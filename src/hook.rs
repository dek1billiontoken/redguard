//! Git pre-commit guard. The staged version of each added or modified file
//! is copied to a temporary directory and checked offline:
//! - built-in `check-ci` on staged GitHub Actions workflows (HIGH blocks);
//! - built-in offline `check-lock` warnings on staged lock files (install
//!   scripts and unpinned entries);
//! - `reddog` (built-in scanners only, offline) when installed.
//!
//! Because everything runs offline against the staged blobs, the hook is fast,
//! never sends anything out, and judges exactly what is about to be committed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::{ci, lockfile};

const HOOK: &str = "#!/bin/sh\n# Installed by redguard: blocks commits that add secrets or high findings.\n# Bypass once with: git commit --no-verify\nexec redguard hook run\n";

fn git(args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .args(args)
        .output()
        .context("running git")?;
    if !out.status.success() {
        bail!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

pub fn install(force: bool) -> Result<u8> {
    let dir = String::from_utf8(git(&["rev-parse", "--git-path", "hooks"])?)?;
    let dir = PathBuf::from(dir.trim());
    fs::create_dir_all(&dir)?;
    let path = dir.join("pre-commit");
    if path.exists() && !force {
        let current = fs::read_to_string(&path).unwrap_or_default();
        if current == HOOK {
            println!("redguard pre-commit hook already installed");
            return Ok(0);
        }
        bail!(
            "{} already exists; rerun with --force to replace it",
            path.display()
        );
    }
    fs::write(&path, HOOK)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    }
    println!("installed {}", path.display());
    Ok(0)
}

/// Staged files that were added, copied or modified (deletions can't add risk).
fn staged_files() -> Result<Vec<String>> {
    let out = git(&["diff", "--cached", "--name-only", "-z", "--diff-filter=ACM"])?;
    Ok(out
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

/// Writes the staged blob of each file under `dest`, keeping relative paths.
fn export_staged(files: &[String], dest: &Path) -> Result<()> {
    for f in files {
        // Paths come from git itself; still refuse anything that escapes.
        if f.split('/').any(|c| c == "..") || Path::new(f).is_absolute() {
            continue;
        }
        let blob = git(&["show", &format!(":{f}")])?;
        let p = dest.join(f);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, blob)?;
    }
    Ok(())
}

fn reddog_available() -> bool {
    Command::new("reddog")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn is_workflow(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    norm.starts_with(".github/workflows/") && (norm.ends_with(".yml") || norm.ends_with(".yaml"))
}

#[derive(Default, Debug, PartialEq)]
struct BuiltinResult {
    ci_high: Vec<ci::Finding>,
    ci_warn: Vec<ci::Finding>,
    lock_warnings: Vec<String>,
}

/// Runs redguard's built-in offline checks (`check-ci` and offline lockfile
/// inspection) on exported staged files under `src`.
fn check_builtin(files: &[String], src: &Path) -> BuiltinResult {
    let mut res = BuiltinResult::default();
    for f in files {
        if f.split('/').any(|c| c == "..") || Path::new(f).is_absolute() {
            continue;
        }
        let p = src.join(f);
        if !p.is_file() {
            continue;
        }
        if is_workflow(f)
            && let Ok(text) = fs::read_to_string(&p)
        {
            for finding in ci::check_workflow(f, &text) {
                if finding.level == "HIGH" {
                    res.ci_high.push(finding);
                } else {
                    res.ci_warn.push(finding);
                }
            }
        }
        if lockfile::is_known(&p)
            && let Ok(parsed) = lockfile::parse_file(&p)
        {
            let scripts: Vec<String> = parsed
                .deps
                .iter()
                .filter(|d| d.install_script)
                .map(|d| format!("{}@{}", d.name, d.version))
                .collect();
            if !scripts.is_empty() {
                res.lock_warnings.push(format!(
                    "{f}: {} package(s) with install scripts (e.g. {})",
                    scripts.len(),
                    scripts
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !parsed.unpinned.is_empty() {
                res.lock_warnings.push(format!(
                    "{f}: {} unpinned requirement(s)",
                    parsed.unpinned.len()
                ));
            }
        }
    }
    res
}

fn report_builtin(res: &BuiltinResult) -> u8 {
    for w in &res.ci_warn {
        eprintln!("redguard: [warn] {}:{}: {}", w.file, w.line, w.message);
    }
    for w in &res.lock_warnings {
        eprintln!(
            "redguard: [warn] lockfile {w} (run `redguard check-lock` for full OSV/age check)"
        );
    }
    if res.ci_high.is_empty() {
        return 0;
    }
    eprintln!("redguard: commit blocked, staged workflow(s) add HIGH risk:");
    for f in &res.ci_high {
        eprintln!("  [HIGH] {}:{}: {}", f.file, f.line, f.message);
    }
    eprintln!("Fix these workflow issues, or bypass once: git commit --no-verify");
    1
}

pub fn run(strict: bool, fail_on: &str, baseline: Option<&Path>) -> Result<u8> {
    if !matches!(fail_on, "critical" | "high" | "medium" | "low") {
        bail!("--fail-on must be critical, high, medium or low");
    }
    let files = staged_files()?;
    if files.is_empty() {
        return Ok(0);
    }
    let tmp = std::env::temp_dir().join(format!("redguard-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src)?;
    let result = (|| -> Result<u8> {
        export_staged(&files, &src)?;
        let builtin_code = report_builtin(&check_builtin(&files, &src));
        if !reddog_available() {
            eprintln!(
                "redguard: reddog is not installed, code/secret scan skipped \
                 (install: https://github.com/dek1billiontoken/reddog)"
            );
            return Ok(builtin_code.max(u8::from(strict)));
        }
        let baseline = match baseline {
            Some(b) => Some(b.to_path_buf()),
            None => default_baseline().filter(|p| p.is_file()),
        };
        let summary = run_reddog(&src, &tmp.join("out"), fail_on, baseline.as_deref())?;
        let reddog_code = report(&summary, files.len());
        Ok(builtin_code.max(reddog_code))
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

/// `.redguard/reddog-baseline.json` at the repository root.
fn default_baseline() -> Option<PathBuf> {
    let top = String::from_utf8(git(&["rev-parse", "--show-toplevel"]).ok()?).ok()?;
    Some(Path::new(top.trim()).join(BASELINE))
}

const BASELINE: &str = ".redguard/reddog-baseline.json";

/// Scan every tracked file as staged and save the reddog report as the
/// baseline: findings already in the repository stop blocking commits, new
/// ones still do.
pub fn baseline(output: Option<&Path>) -> Result<u8> {
    if !reddog_available() {
        bail!("reddog is not installed (https://github.com/dek1billiontoken/reddog)");
    }
    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => default_baseline().context("not inside a git repository")?,
    };
    let listed = String::from_utf8(git(&["ls-files", "-z"])?)?;
    let files: Vec<String> = listed
        .split('\0')
        .filter(|f| !f.is_empty() && !f.starts_with(".redguard/"))
        .map(String::from)
        .collect();
    let tmp = std::env::temp_dir().join(format!("redguard-base-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src)?;
    let result = (|| -> Result<u8> {
        export_staged(&files, &src)?;
        let summary = run_reddog(&src, &tmp.join("out"), "critical", None)?;
        let report = summary["reports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .find(|p| p.ends_with("reddog-report.json"))
            .context("reddog did not write reddog-report.json")?;
        if let Some(dir) = out_path.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::copy(report, &out_path)?;
        let active = summary["summary"]["active"].as_u64().unwrap_or(0);
        println!(
            "redguard: baseline of {active} active finding(s) from {} file(s) saved to {}; commit it so the hook only blocks new findings",
            files.len(),
            out_path.display()
        );
        Ok(0)
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

fn run_reddog(src: &Path, out: &Path, fail_on: &str, baseline: Option<&Path>) -> Result<Value> {
    let mut cmd = Command::new("reddog");
    cmd.args([
        "scan",
        "-m",
        "code",
        "--no-external",
        "--offline",
        "--json",
        "-q",
    ])
    .arg("-p")
    .arg(src)
    .arg("-o")
    .arg(out)
    .args(["--fail-on", fail_on]);
    // The repository's own policy (suppressions, accepted risk) still applies.
    let top = String::from_utf8(git(&["rev-parse", "--show-toplevel"])?)?;
    let cfg = Path::new(top.trim()).join("reddog.toml");
    if cfg.is_file() {
        cmd.arg("--config").arg(cfg);
    }
    // Findings recorded with `redguard hook baseline` no longer block.
    if let Some(b) = baseline {
        cmd.arg("--baseline").arg(b);
    }
    let output = cmd.output().context("running reddog")?;
    let summary: Value = serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "reddog gave no JSON summary: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
    })?;
    Ok(summary)
}

/// Prints what blocks the commit; 1 when the gate failed, else 0.
fn report(summary: &Value, scanned: usize) -> u8 {
    if !summary["gate"]["failed"].as_bool().unwrap_or(false) {
        println!("redguard: {scanned} staged file(s) scanned, nothing blocks the commit");
        return 0;
    }
    eprintln!("redguard: commit blocked, staged changes add:");
    for f in summary["top_findings"].as_array().into_iter().flatten() {
        eprintln!(
            "  [{}] {} at {} ({})",
            f["severity"].as_str().unwrap_or("?"),
            f["title"].as_str().unwrap_or("?"),
            f["location"].as_str().unwrap_or("?"),
            f["rule_id"].as_str().unwrap_or("?"),
        );
        if let Some(fix) = f["remediation"].as_str() {
            eprintln!("      fix: {fix}");
        }
    }
    eprintln!(
        "Fix these, or accept the risk in reddog.toml ([[suppress]] with a reason). \
         Bypass once: git commit --no-verify"
    );
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn report_blocks_only_when_gate_failed() {
        let pass = json!({"gate": {"failed": false}, "top_findings": []});
        assert_eq!(report(&pass, 2), 0);
        let fail = json!({"gate": {"failed": true}, "top_findings": [
            {"severity": "high", "title": "GitHub token", "location": "a.py:2", "rule_id": "github-token"}
        ]});
        assert_eq!(report(&fail, 1), 1);
    }

    #[test]
    fn hook_script_is_posix_and_calls_run() {
        assert!(HOOK.starts_with("#!/bin/sh\n"));
        assert!(HOOK.contains("redguard hook run"));
    }

    #[test]
    fn builtin_checks_catch_workflow_high_and_lockfile_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(
            wf_dir.join("pr.yml"),
            "on: pull_request_target\njobs:\n  t:\n    steps:\n      - run: echo ${{ github.event.pull_request.title }}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("requirements.txt"),
            "flask\nrequests==2.32.0\n",
        )
        .unwrap();

        let files = vec![
            ".github/workflows/pr.yml".to_string(),
            "requirements.txt".to_string(),
        ];
        let res = check_builtin(&files, dir.path());
        assert!(!res.ci_high.is_empty(), "expected HIGH CI finding");
        assert_eq!(report_builtin(&res), 1);
        assert_eq!(res.lock_warnings.len(), 1);
        assert!(res.lock_warnings[0].contains("unpinned"));
    }
}
