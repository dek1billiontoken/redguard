//! Git pre-commit guard. The staged version of each added or modified file
//! is copied to a temporary directory and scanned with `reddog` (built-in
//! scanners only, offline), so the hook is fast, never sends anything out,
//! and judges exactly what is about to be committed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::Value;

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

pub fn run(strict: bool, fail_on: &str) -> Result<u8> {
    if !matches!(fail_on, "critical" | "high" | "medium" | "low") {
        bail!("--fail-on must be critical, high, medium or low");
    }
    let files = staged_files()?;
    if files.is_empty() {
        return Ok(0);
    }
    if !reddog_available() {
        eprintln!(
            "redguard: reddog is not installed, staged changes were not scanned \
             (install: https://github.com/dek1billiontoken/reddog)"
        );
        return Ok(if strict { 1 } else { 0 });
    }
    let tmp = std::env::temp_dir().join(format!("redguard-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src)?;
    let result = scan(&files, &src, &tmp.join("out"), fail_on);
    let _ = fs::remove_dir_all(&tmp);
    result
}

fn scan(files: &[String], src: &Path, out: &Path, fail_on: &str) -> Result<u8> {
    export_staged(files, src)?;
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
    let output = cmd.output().context("running reddog")?;
    let summary: Value = serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "reddog gave no JSON summary: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
    })?;
    Ok(report(&summary, files.len()))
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
}
