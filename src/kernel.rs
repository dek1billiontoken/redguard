//! Linux kernel event sensor (`redguard kernel-watch`).
//!
//! Reads kernel-level process execution telemetry from Linux `tracefs`
//! (`sched_process_exec` via `/sys/kernel/tracing/trace_pipe`) or Linux
//! `auditd` (`SYSCALL` records from `/var/log/audit/audit.log`).
//!
//! Strictly requires a web/app runtime parent (`DEFAULT_PARENTS`) before
//! flagging or signaling a suspicious binary so routine admin shells (`sshd` ->
//! `bash` -> `curl`) are never false-positived.

use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::{enforce, notify, procwatch};

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct KernelEvent {
    pub source: String,
    pub pid: u32,
    pub ppid: Option<u32>,
    pub parent_comm: String,
    pub comm: String,
    pub exec_path: String,
}

/// Extracts an exact whitespace-delimited `key=value` token (never matching
/// suffix collisions like `ppid=` when looking for `pid=`).
fn extract_kv(line: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for tok in line.split_whitespace() {
        if let Some(rest) = tok.strip_prefix(&prefix) {
            let val = rest.trim_matches('"');
            return Some(val.to_string());
        }
    }
    None
}

fn read_proc_comm(ppid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{ppid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parses a Linux `tracefs` `sched_process_exec` line, e.g.:
/// `nginx-1234 [001] .... 12345.678901: sched_process_exec: filename=/bin/sh pid=5678 old_pid=5678`
pub fn parse_tracefs_line(line: &str) -> Option<KernelEvent> {
    if !line.contains("sched_process_exec:") {
        return None;
    }
    let exec_path = extract_kv(line, "filename")?;
    let pid = extract_kv(line, "pid")?.parse::<u32>().ok()?;
    let parent_comm = line
        .split_whitespace()
        .next()
        .and_then(|tok| tok.rsplit_once('-').map(|(name, _)| name))
        .unwrap_or("unknown")
        .to_string();
    let comm = Path::new(&exec_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&exec_path)
        .to_string();
    Some(KernelEvent {
        source: "tracefs".into(),
        pid,
        ppid: None,
        parent_comm,
        comm,
        exec_path,
    })
}

/// Parses a Linux `auditd` `type=SYSCALL` record line using exact token
/// matching so `ppid=` never collides with `pid=`.
pub fn parse_auditd_line(line: &str) -> Option<KernelEvent> {
    if !(line.contains("type=SYSCALL") && line.contains(" exe=")) {
        return None;
    }
    let pid = extract_kv(line, "pid")?.parse::<u32>().ok()?;
    let ppid = extract_kv(line, "ppid").and_then(|s| s.parse::<u32>().ok());
    let comm = extract_kv(line, "comm").unwrap_or_default();
    let exec_path = extract_kv(line, "exe")?;
    if exec_path.is_empty() {
        return None;
    }
    let parent_comm = extract_kv(line, "parent_comm")
        .or_else(|| ppid.and_then(read_proc_comm))
        .unwrap_or_default();
    Some(KernelEvent {
        source: "auditd".into(),
        pid,
        ppid,
        parent_comm,
        comm,
        exec_path,
    })
}

/// Returns `true` ONLY when a suspicious shell/downloader/interpreter is
/// spawned by a known web or application runtime parent.
pub fn is_suspicious_exec(ev: &KernelEvent) -> bool {
    let base = Path::new(&ev.exec_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&ev.exec_path)
        .to_ascii_lowercase();
    let comm_l = ev.comm.to_ascii_lowercase();
    let parent_l = ev.parent_comm.to_ascii_lowercase();

    let suspicious_bin = procwatch::SUSPICIOUS_CHILDREN
        .iter()
        .any(|c| *c == base || *c == comm_l);
    let web_parent = !parent_l.is_empty()
        && procwatch::DEFAULT_PARENTS
            .iter()
            .any(|p| parent_l == *p || parent_l.starts_with(p));
    suspicious_bin && web_parent
}

pub fn run(
    source_path: &Path,
    json: bool,
    signal: enforce::Signal,
    opts: &enforce::Opts,
    webhook: Option<&str>,
) -> Result<u8> {
    if let Some(u) = webhook {
        notify::validate(u)?;
    }
    let file = File::open(source_path).with_context(|| {
        format!(
            "opening kernel telemetry source {} (requires root/CAP_BPF or auditd log)",
            source_path.display()
        )
    })?;
    let reader = BufReader::new(file);
    let mut hits = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let ev = parse_tracefs_line(&line).or_else(|| parse_auditd_line(&line));
        let Some(ev) = ev else { continue };
        if !is_suspicious_exec(&ev) {
            continue;
        }
        if json {
            println!("{}", serde_json::to_string(&ev)?);
        } else {
            println!(
                "KERNEL    [{}] pid={} parent={} exec={}",
                ev.source, ev.pid, ev.parent_comm, ev.exec_path
            );
        }
        notify::send(
            webhook,
            "kernel-watch",
            "critical",
            &format!("pid:{}", ev.pid),
            &format!("{} spawned {}", ev.parent_comm, ev.exec_path),
            opts.enforce,
            opts.dry_run,
        );
        if opts.enforce && ev.pid > 1 {
            let _ = enforce::signal_pids(
                Path::new("/proc"),
                &[(
                    ev.pid,
                    format!("kernel-watch: {} -> {}", ev.parent_comm, ev.exec_path),
                )],
                signal,
                opts,
                &mut enforce::System,
            );
        }
        hits.push(ev);
    }
    Ok(if hits.is_empty() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tracefs_and_distinguishes_web_parent_from_admin_shell() {
        let web_trace = "nginx-1234 [001] .... 12345.678901: sched_process_exec: filename=/bin/sh pid=5678 old_pid=5678";
        let ev = parse_tracefs_line(web_trace).expect("tracefs line should parse");
        assert_eq!(ev.pid, 5678);
        assert_eq!(ev.parent_comm, "nginx");
        assert_eq!(ev.exec_path, "/bin/sh");
        assert!(is_suspicious_exec(&ev));

        // Routine admin curl under bash must NOT trigger false positive.
        let admin_trace = "bash-2000 [000] .... 12346.000000: sched_process_exec: filename=/usr/bin/curl pid=2001 old_pid=2001";
        let admin_ev = parse_tracefs_line(admin_trace).unwrap();
        assert_eq!(admin_ev.parent_comm, "bash");
        assert!(!is_suspicious_exec(&admin_ev));
    }

    #[test]
    fn auditd_parser_separates_ppid_from_pid() {
        let audit = r#"type=SYSCALL msg=audit(1733745000.123:42): arch=c000003e syscall=59 success=yes ppid=1001 pid=9001 comm="curl" exe="/usr/bin/curl" parent_comm="nginx""#;
        let aev = parse_auditd_line(audit).expect("auditd line should parse");
        assert_eq!(aev.ppid, Some(1001));
        assert_eq!(aev.pid, 9001);
        assert_eq!(aev.parent_comm, "nginx");
        assert!(is_suspicious_exec(&aev));

        let admin_audit = r#"type=SYSCALL msg=audit(1733745000.123:43): arch=c000003e syscall=59 success=yes ppid=500 pid=9002 comm="curl" exe="/usr/bin/curl" parent_comm="sshd""#;
        let aev2 = parse_auditd_line(admin_audit).unwrap();
        assert_eq!(aev2.pid, 9002);
        assert!(!is_suspicious_exec(&aev2));
    }
}
