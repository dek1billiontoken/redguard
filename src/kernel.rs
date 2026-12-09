//! Linux kernel event sensor (`redguard kernel-watch`).
//!
//! Reads kernel-level process execution telemetry from Linux `tracefs`
//! (`sched_process_exec` via `/sys/kernel/tracing/trace_pipe`) or Linux
//! `auditd` (`SYSCALL` + `EXECVE` records from `/var/log/audit/audit.log`).
//!
//! Strictly requires a web/app runtime parent (`DEFAULT_PARENTS`) before
//! flagging or signaling a suspicious binary so routine admin shells (`sshd` ->
//! `bash` -> `curl`) are never false-positived, and captures `/proc/<pid>/stat`
//! `starttime` + `comm` before enforcement to mitigate PID reuse races.

use std::collections::HashMap;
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
    pub starttime: Option<u64>,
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

/// Extracts the `audit(ts:serial)` event ID from an `auditd` line.
fn extract_audit_id(line: &str) -> Option<String> {
    let start = line.find("audit(")? + "audit(".len();
    let end = line[start..].find(')')?;
    Some(line[start..start + end].to_string())
}

fn read_proc_comm(proc_root: &Path, ppid: u32) -> Option<String> {
    fs::read_to_string(proc_root.join(ppid.to_string()).join("comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_proc_ppid(proc_root: &Path, pid: u32) -> Option<u32> {
    let text = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let close = text.rfind(')')?;
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // After `(comm)`: 0=state, 1=ppid.
    rest.get(1).and_then(|s| s.parse::<u32>().ok())
}

/// Stateful correlator for multi-line `auditd` records (`SYSCALL` + `EXECVE`)
/// and live `/proc` parent + `starttime` resolution.
pub struct KernelStreamParser<'a> {
    proc_root: &'a Path,
    pid_comms: HashMap<u32, String>,
    audit_execve: HashMap<String, String>,
}

impl<'a> KernelStreamParser<'a> {
    pub fn new(proc_root: &'a Path) -> Self {
        Self {
            proc_root,
            pid_comms: HashMap::new(),
            audit_execve: HashMap::new(),
        }
    }

    pub fn feed_line(&mut self, line: &str) -> Option<KernelEvent> {
        if let Some(mut ev) = parse_tracefs_line(line) {
            if ev.ppid.is_none() {
                ev.ppid = read_proc_ppid(self.proc_root, ev.pid);
            }
            if (ev.parent_comm.is_empty() || ev.parent_comm == "unknown")
                && let Some(ppid) = ev.ppid
                && let Some(pc) = self
                    .pid_comms
                    .get(&ppid)
                    .cloned()
                    .or_else(|| read_proc_comm(self.proc_root, ppid))
            {
                ev.parent_comm = pc;
            }
            if ev.starttime.is_none()
                && let Some((st, _)) = enforce::read_proc_identity(self.proc_root, ev.pid)
            {
                ev.starttime = st;
            }
            self.pid_comms.insert(ev.pid, ev.comm.clone());
            return Some(ev);
        }

        if line.contains("type=EXECVE")
            && let Some(aid) = extract_audit_id(line)
            && let Some(a0) = extract_kv(line, "a0")
        {
            if self.audit_execve.len() >= 1024 {
                self.audit_execve.clear();
            }
            self.audit_execve.insert(aid, a0);
            return None;
        }

        if let Some(mut ev) = parse_auditd_line_in(line, self.proc_root) {
            if (ev.parent_comm.is_empty() || ev.parent_comm == "unknown")
                && let Some(ppid) = ev.ppid
                && let Some(pc) = self.pid_comms.get(&ppid).cloned()
            {
                ev.parent_comm = pc;
            }
            if let Some(aid) = extract_audit_id(line)
                && let Some(a0) = self.audit_execve.remove(&aid)
                && ev.exec_path.is_empty()
            {
                ev.exec_path = a0;
            }
            self.pid_comms.insert(ev.pid, ev.comm.clone());
            return Some(ev);
        }

        None
    }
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
        starttime: None,
        parent_comm,
        comm,
        exec_path,
    })
}

/// Parses a Linux `auditd` `type=SYSCALL` record line using exact token
/// matching so `ppid=` never collides with `pid=`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_auditd_line(line: &str) -> Option<KernelEvent> {
    parse_auditd_line_in(line, Path::new("/proc"))
}

fn parse_auditd_line_in(line: &str, proc_root: &Path) -> Option<KernelEvent> {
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
        .or_else(|| ppid.and_then(|p| read_proc_comm(proc_root, p)))
        .unwrap_or_default();
    let starttime = enforce::read_proc_identity(proc_root, pid).and_then(|(st, _)| st);
    Some(KernelEvent {
        source: "auditd".into(),
        pid,
        ppid,
        starttime,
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
    let proc_root = Path::new("/proc");
    let mut parser = KernelStreamParser::new(proc_root);
    let mut hits = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let Some(ev) = parser.feed_line(&line) else {
            continue;
        };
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
            let _ = enforce::signal_pid_targets(
                proc_root,
                &[enforce::PidTarget {
                    pid: ev.pid,
                    starttime: ev.starttime,
                    comm: Some(ev.comm.clone()),
                    reason: format!("kernel-watch: {} -> {}", ev.parent_comm, ev.exec_path),
                }],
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
        let web_spawn = "nginx-1234 [001] .... 12345.678901: sched_process_exec: filename=/bin/sh pid=5678 old_pid=5678";
        let ev = parse_tracefs_line(web_spawn).unwrap();
        assert_eq!(ev.pid, 5678);
        assert_eq!(ev.parent_comm, "nginx");
        assert!(is_suspicious_exec(&ev));

        let admin_curl = "bash-2222 [000] .... 12345.999999: sched_process_exec: filename=/usr/bin/curl pid=7777 old_pid=7777";
        let ev2 = parse_tracefs_line(admin_curl).unwrap();
        assert!(!is_suspicious_exec(&ev2));
    }

    #[test]
    fn auditd_extracts_exact_pid_not_ppid_and_ignores_admin_curl() {
        let admin_audit = r#"type=SYSCALL msg=audit(1700000000.123:45): arch=c000003e syscall=59 success=yes exit=0 ppid=1001 pid=2002 comm="curl" exe="/usr/bin/curl" parent_comm="sshd""#;
        let ev = parse_auditd_line(admin_audit).unwrap();
        assert_eq!(ev.pid, 2002);
        assert_eq!(ev.ppid, Some(1001));
        assert!(!is_suspicious_exec(&ev));

        let web_audit = r#"type=SYSCALL msg=audit(1700000001.123:46): arch=c000003e syscall=59 success=yes exit=0 ppid=3003 pid=4004 comm="bash" exe="/bin/bash" parent_comm="node""#;
        let ev2 = parse_auditd_line(web_audit).unwrap();
        assert_eq!(ev2.pid, 4004);
        assert_eq!(ev2.ppid, Some(3003));
        assert!(is_suspicious_exec(&ev2));
    }

    #[test]
    fn kernel_stream_correlates_parent_from_real_proc_and_prior_syscall() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        fs::create_dir_all(proc.join("3003")).unwrap();
        fs::write(proc.join("3003").join("comm"), "node\n").unwrap();
        fs::create_dir_all(proc.join("4004")).unwrap();
        fs::write(
            proc.join("4004").join("stat"),
            "4004 (bash) S 3003 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77777 0 0\n",
        )
        .unwrap();

        let mut parser = KernelStreamParser::new(&proc);
        let line = r#"type=SYSCALL msg=audit(1700000002.000:99): arch=c000003e syscall=59 success=yes exit=0 ppid=3003 pid=4004 comm="bash" exe="/bin/bash""#;
        let ev = parser.feed_line(line).unwrap();
        assert_eq!(ev.parent_comm, "node");
        assert_eq!(ev.starttime, Some(77777));
        assert!(is_suspicious_exec(&ev));
    }
}
