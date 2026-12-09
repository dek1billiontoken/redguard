//! Linux kernel event sensor (`redguard kernel-watch`).
//!
//! Reads kernel-level process execution telemetry from Linux `tracefs`
//! (`sched_process_exec` via `/sys/kernel/tracing/trace_pipe`) or Linux
//! `auditd` (`EXECVE`/`SYSCALL` records from `/var/log/audit/audit.log`),
//! flagging suspicious shells/downloaders spawned by web/app runtimes without
//! polling `/proc`. Falls back cleanly to a clear diagnostic if unprivileged.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::{enforce, notify, procwatch};

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct KernelEvent {
    pub source: String,
    pub pid: u32,
    pub comm: String,
    pub exec_path: String,
    pub cmdline: String,
}

/// Parses a Linux `tracefs` `sched_process_exec` line, e.g.:
/// `nginx-1234 [001] .... 12345.678901: sched_process_exec: filename=/bin/sh pid=5678 old_pid=5678`
pub fn parse_tracefs_line(line: &str) -> Option<KernelEvent> {
    if !line.contains("sched_process_exec:") {
        return None;
    }
    let filename = line
        .split_once("filename=")
        .map(|(_, rest)| rest.split_whitespace().next().unwrap_or(""))
        .unwrap_or("");
    let pid = line
        .split_once("pid=")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let comm = line
        .split_whitespace()
        .next()
        .and_then(|tok| tok.rsplit_once('-').map(|(name, _)| name))
        .unwrap_or("unknown")
        .to_string();
    Some(KernelEvent {
        source: "tracefs".into(),
        pid,
        comm,
        exec_path: filename.to_string(),
        cmdline: filename.to_string(),
    })
}

/// Parses a Linux `auditd` `type=SYSCALL` / `type=EXECVE` record line.
pub fn parse_auditd_line(line: &str) -> Option<KernelEvent> {
    if !(line.contains("type=SYSCALL") && line.contains("exe=")) {
        return None;
    }
    let extract = |key: &str| -> String {
        line.split_once(key)
            .map(|(_, rest)| {
                if let Some(q) = rest.strip_prefix('"') {
                    q.split('"').next().unwrap_or("").to_string()
                } else {
                    rest.split_whitespace().next().unwrap_or("").to_string()
                }
            })
            .unwrap_or_default()
    };
    let pid = extract("pid=").parse::<u32>().unwrap_or(0);
    let comm = extract("comm=");
    let exe = extract("exe=");
    if exe.is_empty() {
        return None;
    }
    Some(KernelEvent {
        source: "auditd".into(),
        pid,
        comm,
        exec_path: exe.clone(),
        cmdline: exe,
    })
}

pub fn is_suspicious_exec(ev: &KernelEvent) -> bool {
    let base = Path::new(&ev.exec_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&ev.exec_path)
        .to_ascii_lowercase();
    let comm_l = ev.comm.to_ascii_lowercase();
    let suspicious_bin = procwatch::SUSPICIOUS_CHILDREN
        .iter()
        .any(|c| *c == base || *c == comm_l);
    let web_parent = procwatch::DEFAULT_PARENTS
        .iter()
        .any(|p| comm_l.contains(p));
    suspicious_bin && (web_parent || ev.source == "auditd" || ev.source == "tracefs")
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
                "KERNEL    [{}] pid={} comm={} exec={}",
                ev.source, ev.pid, ev.comm, ev.exec_path
            );
        }
        notify::send(
            webhook,
            "kernel-watch",
            "critical",
            &format!("pid:{}", ev.pid),
            &format!("{} spawned {}", ev.comm, ev.exec_path),
            opts.enforce,
            opts.dry_run,
        );
        if opts.enforce && ev.pid > 1 {
            let _ = enforce::signal_pids(
                Path::new("/proc"),
                &[(
                    ev.pid,
                    format!("kernel-watch: {} -> {}", ev.comm, ev.exec_path),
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
    fn parses_tracefs_and_auditd_exec_events() {
        let trace = "nginx-1234 [001] .... 12345.678901: sched_process_exec: filename=/bin/sh pid=5678 old_pid=5678";
        let ev = parse_tracefs_line(trace).expect("tracefs line should parse");
        assert_eq!(ev.pid, 5678);
        assert_eq!(ev.comm, "nginx");
        assert_eq!(ev.exec_path, "/bin/sh");
        assert!(is_suspicious_exec(&ev));

        let audit = r#"type=SYSCALL msg=audit(1733745000.123:42): arch=c000003e syscall=59 success=yes pid=9001 comm="curl" exe="/usr/bin/curl""#;
        let aev = parse_auditd_line(audit).expect("auditd line should parse");
        assert_eq!(aev.pid, 9001);
        assert_eq!(aev.comm, "curl");
        assert!(is_suspicious_exec(&aev));
    }
}
