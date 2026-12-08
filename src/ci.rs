//! `check-ci`: risky patterns in GitHub Actions workflows, the way into
//! TanStack's packages in May 2026 and into many before it.
//!
//! HIGH (exit 1):
//! - `pull_request_target` or `workflow_run` workflows that check out the
//!   pull request's code: untrusted code runs with the repository's secrets.
//! - Attacker-controlled text (`${{ github.event.issue.title }}`, PR titles
//!   and bodies, branch names, commit messages, …) inside `run:` or
//!   `script:`: script injection.
//!
//! warn (exit 1 only with `--strict`):
//! - actions not pinned to a full commit SHA (a moved tag runs new code);
//! - no top-level `permissions:` (the token gets the repository default);
//! - a download piped into a shell.
//!
//! Line-based reading of the YAML: it finds the common forms, not every one.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

#[derive(Serialize, Debug, PartialEq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub level: &'static str,
    pub message: String,
}

/// Event fields an outsider writes.
const UNTRUSTED: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.head_ref",
];

const HEAD_REFS: &[&str] = &[
    "github.event.pull_request.head.sha",
    "github.event.pull_request.head.ref",
    "github.event.workflow_run.head_sha",
    "github.event.workflow_run.head_branch",
    "github.head_ref",
    "refs/pull/",
];

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// `run:` / `- run:` / `script:` key on this line, and the text after it.
fn script_key(t: &str) -> Option<&str> {
    let t = t.strip_prefix("- ").unwrap_or(t);
    t.strip_prefix("run:").or_else(|| t.strip_prefix("script:"))
}

fn is_sha(r: &str) -> bool {
    r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn check_workflow(file: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |line: usize, level: &'static str, message: String| {
        out.push(Finding {
            file: file.to_string(),
            line,
            level,
            message,
        })
    };
    let privileged = text.contains("pull_request_target") || text.contains("workflow_run");
    if !text.lines().any(|l| l.starts_with("permissions:")) {
        add(
            1,
            "warn",
            "no top-level `permissions:`: the token gets the repository default; add `permissions: contents: read` and widen per job".into(),
        );
    }
    let mut run_indent: Option<usize> = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if run_indent.is_some_and(|ri| indent(line) <= ri) {
            run_indent = None;
        }
        let in_script = if let Some(rest) = script_key(t) {
            // The key's own column: `- run:` keys sit after the dash, level
            // with the step's other keys (`env:`), which end the script.
            run_indent = Some(indent(line) + if t.starts_with("- ") { 2 } else { 0 });
            Some(rest)
        } else if run_indent.is_some() {
            Some(t)
        } else {
            None
        };
        if let Some(code) = in_script {
            for u in UNTRUSTED {
                if code.contains("${{") && code.contains(u) {
                    add(
                        n,
                        "HIGH",
                        format!(
                            "script injection: `{u}` is written by outsiders; pass it through `env:` and quote \"$VAR\""
                        ),
                    );
                }
            }
            let c = code.replace(' ', "");
            if (c.contains("curl") || c.contains("wget"))
                && (c.contains("|sh")
                    || c.contains("|bash")
                    || c.contains("|sudosh")
                    || c.contains("|sudobash"))
            {
                add(
                    n,
                    "warn",
                    "a download is piped into a shell: pin and verify it".into(),
                );
            }
            continue;
        }
        let key = t.strip_prefix("- ").unwrap_or(t);
        if let Some(u) = key.strip_prefix("uses:") {
            let u = u.trim().trim_matches(['"', '\'']);
            let u = u.split_whitespace().next().unwrap_or("");
            if u.starts_with("./") || u.starts_with("docker://") && u.contains("@sha256:") {
                continue;
            }
            match u.rsplit_once('@') {
                Some((_, r)) if is_sha(r) => {}
                _ => add(
                    n,
                    "warn",
                    format!("`{u}` is not pinned to a commit SHA: a moved tag would run new code"),
                ),
            }
        } else if privileged && key.starts_with("ref:") && HEAD_REFS.iter().any(|h| key.contains(h))
        {
            add(
                n,
                "HIGH",
                "a pull_request_target/workflow_run workflow checks out the pull request's code: it runs with this repository's secrets".into(),
            );
        }
    }
    out
}

/// Workflow files for `path`: a file, or `.github/workflows/*.y*ml` in a repo.
fn workflow_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let dir = path.join(".github").join("workflows");
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd {
            let p = e?.path();
            if matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml")) {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

pub fn run(paths: &[PathBuf], strict: bool, json: bool) -> Result<u8> {
    let mut found = Vec::new();
    let mut files = 0;
    for p in paths {
        for f in workflow_files(p)? {
            let text =
                fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
            files += 1;
            found.extend(check_workflow(&f.display().to_string(), &text));
        }
    }
    let high = found.iter().any(|f| f.level == "HIGH");
    if json {
        println!("{}", serde_json::to_string_pretty(&found)?);
    } else if files == 0 {
        println!("no workflow files found (.github/workflows/*.yml)");
    } else if found.is_empty() {
        println!("ok     {files} workflow file(s): nothing risky found");
    } else {
        let mut sorted: Vec<&Finding> = found.iter().collect();
        sorted.sort_by_key(|f| (f.level != "HIGH", f.file.clone(), f.line));
        for f in sorted {
            println!("{:<6} {}:{}  {}", f.level, f.file, f.line, f.message);
        }
    }
    Ok(u8::from(high || strict && !found.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn levels(text: &str) -> Vec<(usize, &'static str)> {
        check_workflow("w.yml", text)
            .into_iter()
            .map(|f| (f.line, f.level))
            .collect()
    }

    #[test]
    fn safe_workflow_is_clean() {
        let ok = "name: ci\non: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n      - uses: ./.github/actions/local\n      - run: |\n          echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.pull_request.title }}\n";
        assert_eq!(levels(ok), vec![], "untrusted text through env: is fine");
    }

    #[test]
    fn finds_injection_and_pwn_request() {
        let bad = "on:\n  pull_request_target:\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: echo \"${{ github.event.issue.title }}\"\n      - name: multi\n        run: |\n          npm ci\n          echo ${{ github.head_ref }}\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            console.log(`${{ github.event.comment.body }}`)\n      - run: curl -sSL https://x.sh | bash\n";
        assert_eq!(
            levels(bad),
            vec![
                (1, "warn"),  // no permissions
                (6, "warn"),  // checkout@v4
                (8, "HIGH"),  // PR head checkout under pull_request_target
                (9, "HIGH"),  // issue title in run
                (13, "HIGH"), // head_ref in a run block
                (14, "warn"), // github-script@v7
                (17, "HIGH"), // comment body in script
                (18, "warn"), // curl | bash
            ]
        );
    }

    #[test]
    fn run_block_ends_at_dedent() {
        let t = "permissions: {}\njobs:\n  t:\n    steps:\n      - run: |\n          echo hi\n      - uses: a/b@v1\n        with:\n          title: ${{ github.event.issue.title }}\n";
        assert_eq!(
            levels(t),
            vec![(7, "warn")],
            "input to an action is not a script"
        );
    }

    #[test]
    fn checkout_of_head_is_fine_without_privileged_trigger() {
        let t = "permissions:\n  contents: read\non: pull_request\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(levels(t), vec![]);
    }
}
