//! Self-integrity verification (`self-check`): hashes the running `redguard`
//! binary (and optional config/rules files), checks Unix file permissions for
//! unsafe group/world write bits, and optionally verifies against an expected
//! SHA-256 digest (`--expect-sha256` or `REDGUARD_SELF_SHA256`).

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct FileCheck {
    pub path: String,
    pub sha256: String,
    pub mode: u32,
    pub world_writable: bool,
    pub group_writable: bool,
    pub ok: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct SelfReport {
    pub exe: FileCheck,
    pub configs: Vec<FileCheck>,
    pub expected_sha256: Option<String>,
    pub expected_sha256_match: Option<bool>,
    pub ok: bool,
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn inspect_file(path: &Path) -> Result<FileCheck> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let sha256 = sha256_file(path)?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    };
    #[cfg(not(unix))]
    let mode = if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    };
    let world_writable = (mode & 0o002) != 0;
    let group_writable = (mode & 0o020) != 0;
    let ok = !world_writable && !group_writable;
    Ok(FileCheck {
        path: path.display().to_string(),
        sha256,
        mode,
        world_writable,
        group_writable,
        ok,
    })
}

pub fn build_report(
    exe_path: &Path,
    config_paths: &[PathBuf],
    expect_sha256: Option<&str>,
) -> Result<SelfReport> {
    let exe = inspect_file(exe_path)?;
    let mut configs = Vec::with_capacity(config_paths.len());
    for p in config_paths {
        configs.push(inspect_file(p)?);
    }
    let expected_norm = expect_sha256
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let expected_sha256_match = expected_norm.as_ref().map(|exp| exe.sha256 == *exp);
    let ok = exe.ok && configs.iter().all(|c| c.ok) && expected_sha256_match.unwrap_or(true);
    Ok(SelfReport {
        exe,
        configs,
        expected_sha256: expected_norm,
        expected_sha256_match,
        ok,
    })
}

pub fn run(config_paths: &[PathBuf], expect_sha256: Option<&str>, json: bool) -> Result<u8> {
    let exe_path = std::env::current_exe().context("resolving current executable path")?;
    let report = build_report(&exe_path, config_paths, expect_sha256)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "exe      {} (sha256: {})",
            report.exe.path, report.exe.sha256
        );
        println!(
            "perms    {:04o} (world_writable={}, group_writable={})",
            report.exe.mode, report.exe.world_writable, report.exe.group_writable
        );
        if let Some(matched) = report.expected_sha256_match {
            println!("digest   {}", if matched { "MATCH" } else { "MISMATCH" });
        }
        for c in &report.configs {
            println!(
                "config   {} {:04o} sha256={} ok={}",
                c.path, c.mode, c.sha256, c.ok
            );
        }
    }
    Ok(if report.ok { 0 } else { 2 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn verifies_matching_and_mismatched_sha256() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"redguard-binary-bytes").unwrap();
        let digest = sha256_file(f.path()).unwrap();

        let ok_rep = build_report(f.path(), &[], Some(&digest.to_uppercase())).unwrap();
        assert_eq!(ok_rep.expected_sha256_match, Some(true));
        assert!(ok_rep.ok);

        let bad_rep = build_report(f.path(), &[], Some("0000")).unwrap();
        assert_eq!(bad_rep.expected_sha256_match, Some(false));
        assert!(!bad_rep.ok);
    }

    #[cfg(unix)]
    #[test]
    fn flags_world_writable_binary_or_config() {
        use std::os::unix::fs::PermissionsExt;

        let mut exe = NamedTempFile::new().unwrap();
        exe.write_all(b"bin").unwrap();
        fs::set_permissions(exe.path(), fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = NamedTempFile::new().unwrap();
        cfg.write_all(b"SECRET=1").unwrap();
        fs::set_permissions(cfg.path(), fs::Permissions::from_mode(0o666)).unwrap();

        let rep = build_report(exe.path(), &[cfg.path().to_path_buf()], None).unwrap();
        assert!(rep.exe.ok);
        assert!(!rep.configs[0].ok);
        assert!(rep.configs[0].world_writable);
        assert!(!rep.ok);
    }
}
