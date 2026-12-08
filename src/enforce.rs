//! Opt-in active response (`--enforce`) for `ssh-watch` and `fim check`.
//!
//! - `ssh-watch --enforce` bans offending IPs through fail2ban
//!   (`fail2ban-client set <jail> banip <ip>`). fail2ban owns the ban: the
//!   jail's `bantime` expires it, and `unbanip` reverses it.
//! - `fim check --enforce` stops processes running an added or modified
//!   file: SIGSTOP by default (frozen, memory kept for investigation,
//!   reversible with `kill -CONT`), SIGKILL with `--signal kill`.
//!
//! Safeguards: an allowlist that is never acted on (loopback, the SSH
//! session running redguard, every `--allow` IP/CIDR); PID 1, redguard and
//! its parent are never signalled; every action is appended to an audit log
//! with the command that reverses it, and if that log can't be opened
//! nothing is done; `--dry-run` prints the plan without acting; a failed
//! action is reported (exit 3), never retried or escalated.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use serde::Serialize;

/// Options shared by every command that can enforce.
#[derive(Args, Debug, Clone)]
pub struct Opts {
    /// Act on what is found instead of only reporting it (needs root).
    #[arg(long)]
    pub enforce: bool,
    /// With --enforce: print what would be done, do nothing.
    #[arg(long, requires = "enforce")]
    pub dry_run: bool,
    /// IP or CIDR never acted on (repeatable). Loopback and the SSH session
    /// running redguard are always allowed.
    #[arg(long = "allow", value_name = "IP/CIDR")]
    pub allow: Vec<String>,
    /// Append-only JSON-lines record of every action taken.
    #[arg(long, default_value = "/var/log/redguard-enforce.jsonl")]
    pub audit_log: PathBuf,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// SIGSTOP: freeze, keep memory for investigation, reversible.
    Stop,
    /// SIGKILL: end the process.
    Kill,
}

impl Signal {
    fn name(self) -> &'static str {
        match self {
            Signal::Stop => "STOP",
            Signal::Kill => "KILL",
        }
    }
}

// ---------------------------------------------------------------- allowlist

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) compared as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Cidr> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let net: IpAddr = addr
            .parse()
            .with_context(|| format!("not an IP or CIDR: {s}"))?;
        let net = canonical(net);
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .with_context(|| format!("bad prefix length in {s}"))?,
            None => max,
        };
        Ok(Cidr { net, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, canonical(ip)) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

/// The IP of the SSH client running redguard, so an operator never bans
/// their own session.
fn own_ssh_client() -> Option<IpAddr> {
    ["SSH_CONNECTION", "SSH_CLIENT"].iter().find_map(|k| {
        std::env::var(k)
            .ok()?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

pub fn allowlist(extra: &[String]) -> Result<Vec<Cidr>> {
    let mut list = vec![
        Cidr::parse("127.0.0.0/8")?,
        Cidr::parse("::1")?,
        Cidr::parse("0.0.0.0")?,
        Cidr::parse("::")?,
    ];
    if let Some(ip) = own_ssh_client() {
        list.push(Cidr {
            net: canonical(ip),
            prefix: if ip.is_ipv4() { 32 } else { 128 },
        });
    }
    for a in extra {
        list.push(Cidr::parse(a)?);
    }
    Ok(list)
}

fn allowed(list: &[Cidr], ip: IpAddr) -> bool {
    list.iter().any(|c| c.contains(ip))
}

// ---------------------------------------------------------------- audit log

#[derive(Serialize)]
struct Record<'a> {
    ts: u64,
    action: &'a str,
    target: &'a str,
    reason: &'a str,
    ok: bool,
    error: Option<&'a str>,
    undo: &'a str,
}

pub struct Audit {
    file: Option<fs::File>,
}

impl Audit {
    /// Opens the log for appending. Enforcing without a record is refused.
    pub fn open(path: &Path, dry_run: bool) -> Result<Audit> {
        if dry_run {
            return Ok(Audit { file: None });
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| {
                format!(
                    "opening audit log {} (nothing was enforced; pick a writable --audit-log)",
                    path.display()
                )
            })?;
        Ok(Audit { file: Some(file) })
    }

    fn write(&mut self, r: &Record) -> Result<()> {
        if let Some(f) = &mut self.file {
            let mut line = serde_json::to_vec(r)?;
            line.push(b'\n');
            f.write_all(&line).context("writing the audit log")?;
        }
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------- runner

/// Runs one command. Swappable in tests so nothing real is executed.
pub trait Runner {
    fn run(&mut self, argv: &[String]) -> Result<()>;
}

pub struct System;

impl Runner for System {
    fn run(&mut self, argv: &[String]) -> Result<()> {
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .with_context(|| format!("running {}", argv[0]))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("{} failed: {}", argv.join(" "), err.trim());
        }
        Ok(())
    }
}

struct Action {
    kind: &'static str,
    target: String,
    reason: String,
    argv: Vec<String>,
    undo: String,
}

/// Performs (or with `dry_run` only prints) each action, logging every one.
/// Returns how many failed.
fn execute(actions: &[Action], dry_run: bool, audit: &mut Audit, r: &mut dyn Runner) -> usize {
    let mut failed = 0;
    for a in actions {
        let cmd = a.argv.join(" ");
        if dry_run {
            println!("DRY-RUN   {cmd}    # {}", a.reason);
            continue;
        }
        let res = r.run(&a.argv);
        let err = res.as_ref().err().map(|e| format!("{e:#}"));
        match &err {
            None => println!("ENFORCED  {cmd}    # undo: {}", a.undo),
            Some(e) => {
                failed += 1;
                eprintln!("FAILED    {cmd}: {e}");
            }
        }
        let rec = Record {
            ts: now(),
            action: a.kind,
            target: &a.target,
            reason: &a.reason,
            ok: err.is_none(),
            error: err.as_deref(),
            undo: &a.undo,
        };
        if let Err(e) = audit.write(&rec) {
            failed += 1;
            eprintln!("redguard: {e:#}");
        }
    }
    failed
}

// ---------------------------------------------------------------- ssh bans

/// `(ip, failures)` pairs to ban, skipping allowlisted IPs (reported).
pub fn ban_ips(
    offenders: &[(String, usize)],
    jail: &str,
    opts: &Opts,
    runner: &mut dyn Runner,
) -> Result<u8> {
    let list = allowlist(&opts.allow)?;
    let mut actions = Vec::new();
    for (ip_s, failures) in offenders {
        let ip: IpAddr = ip_s.parse().with_context(|| format!("bad IP {ip_s}"))?;
        if allowed(&list, ip) {
            println!("SKIPPED   {ip_s} is allowlisted ({failures} failures)");
            continue;
        }
        actions.push(Action {
            kind: "ban",
            target: ip_s.clone(),
            reason: format!("{failures} failed SSH logins"),
            argv: ["fail2ban-client", "set", jail, "banip", ip_s]
                .map(String::from)
                .to_vec(),
            undo: format!("fail2ban-client set {jail} unbanip {ip_s}"),
        });
    }
    if actions.is_empty() {
        return Ok(0);
    }
    let mut audit = Audit::open(&opts.audit_log, opts.dry_run)?;
    let failed = execute(&actions, opts.dry_run, &mut audit, runner);
    Ok(if failed > 0 { 3 } else { 0 })
}

// ---------------------------------------------------------------- processes

const INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "busybox", "python", "python2", "python3", "perl", "ruby",
    "node", "php", "lua",
];

fn is_interpreter(argv0: &str) -> bool {
    let base = argv0.rsplit('/').next().unwrap_or(argv0);
    // python3.12 → python3
    let base = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    INTERPRETERS
        .iter()
        .any(|i| *i == base || i.trim_end_matches(|c: char| c.is_ascii_digit()) == base)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Hit {
    pub pid: u32,
    pub file: String,
    pub how: &'static str,
}

/// Processes under `proc_root` (normally `/proc`) whose executable is one of
/// `files`, or which are an interpreter running one of them as a script.
/// Editors and other readers of a changed file are not matched.
pub fn processes_running(proc_root: &Path, files: &[String]) -> Vec<Hit> {
    let mut hits = Vec::new();
    let Ok(dir) = fs::read_dir(proc_root) else {
        return hits;
    };
    let me = std::process::id();
    let parent = parent_pid(proc_root, me);
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid <= 1 || pid == me || Some(pid) == parent {
            continue;
        }
        let p = e.path();
        if let Ok(exe) = fs::read_link(p.join("exe")) {
            // A replaced binary still running shows " (deleted)".
            let exe = exe.display().to_string();
            let exe = exe.trim_end_matches(" (deleted)");
            if let Some(f) = files.iter().find(|f| f.as_str() == exe) {
                hits.push(Hit {
                    pid,
                    file: f.clone(),
                    how: "executable",
                });
                continue;
            }
        }
        if let Ok(raw) = fs::read(p.join("cmdline")) {
            let argv: Vec<String> = raw
                .split(|b| *b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            if argv.first().is_some_and(|a| is_interpreter(a))
                && let Some(f) = argv
                    .iter()
                    .skip(1)
                    .take(4)
                    .find_map(|a| files.iter().find(|f| *f == a))
            {
                hits.push(Hit {
                    pid,
                    file: f.clone(),
                    how: "script",
                });
            }
        }
    }
    hits.sort_by_key(|h| h.pid);
    hits
}

fn parent_pid(proc_root: &Path, pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    // pid (comm) state ppid ...; comm may contain spaces or parens.
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(1)?.parse().ok()
}

pub fn signal_processes(
    proc_root: &Path,
    files: &[String],
    signal: Signal,
    opts: &Opts,
    runner: &mut dyn Runner,
) -> Result<u8> {
    let hits = processes_running(proc_root, files);
    if hits.is_empty() {
        println!("no running process uses an added or modified file");
        return Ok(0);
    }
    let actions: Vec<Action> = hits
        .iter()
        .map(|h| Action {
            kind: if signal == Signal::Stop {
                "freeze"
            } else {
                "kill"
            },
            target: h.pid.to_string(),
            reason: format!("runs changed file {} ({})", h.file, h.how),
            argv: vec![
                "kill".into(),
                format!("-{}", signal.name()),
                h.pid.to_string(),
            ],
            undo: match signal {
                Signal::Stop => format!("kill -CONT {}", h.pid),
                Signal::Kill => "none (process ended)".into(),
            },
        })
        .collect();
    let mut audit = Audit::open(&opts.audit_log, opts.dry_run)?;
    let failed = execute(&actions, opts.dry_run, &mut audit, runner);
    Ok(if failed > 0 { 3 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        ran: Vec<String>,
        fail: bool,
    }
    impl Runner for Fake {
        fn run(&mut self, argv: &[String]) -> Result<()> {
            self.ran.push(argv.join(" "));
            if self.fail { bail!("boom") } else { Ok(()) }
        }
    }

    fn opts(dir: &Path, allow: &[&str], dry_run: bool) -> Opts {
        Opts {
            enforce: true,
            dry_run,
            allow: allow.iter().map(|s| s.to_string()).collect(),
            audit_log: dir.join("audit.jsonl"),
        }
    }

    #[test]
    fn cidr_matching() {
        let c = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(c.contains("10.1.200.3".parse().unwrap()));
        assert!(!c.contains("10.2.0.1".parse().unwrap()));
        assert!(
            c.contains("::ffff:10.1.0.9".parse().unwrap()),
            "v4-mapped v6"
        );
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.contains("10.1.0.1".parse().unwrap()));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        assert!(Cidr::parse("1.2.3.4/33").is_err());
        assert!(Cidr::parse("nope").is_err());
    }

    #[test]
    fn bans_through_fail2ban_and_skips_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let o = opts(dir.path(), &["198.51.100.0/24"], false);
        let mut r = Fake::default();
        let offenders = vec![
            ("203.0.113.9".to_string(), 7),
            ("198.51.100.4".to_string(), 9),
            ("127.0.0.1".to_string(), 50),
        ];
        assert_eq!(ban_ips(&offenders, "sshd", &o, &mut r).unwrap(), 0);
        assert_eq!(r.ran, vec!["fail2ban-client set sshd banip 203.0.113.9"]);
        let log = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("unbanip 203.0.113.9"));
        assert!(log.contains("\"ok\":true"));
    }

    #[test]
    fn dry_run_runs_nothing_and_writes_no_log() {
        let dir = tempfile::tempdir().unwrap();
        let o = opts(dir.path(), &[], true);
        let mut r = Fake::default();
        let offenders = vec![("203.0.113.9".to_string(), 7)];
        assert_eq!(ban_ips(&offenders, "sshd", &o, &mut r).unwrap(), 0);
        assert!(r.ran.is_empty());
        assert!(!dir.path().join("audit.jsonl").exists());
    }

    #[test]
    fn failure_is_exit_3_and_logged() {
        let dir = tempfile::tempdir().unwrap();
        let o = opts(dir.path(), &[], false);
        let mut r = Fake {
            fail: true,
            ..Default::default()
        };
        let offenders = vec![("203.0.113.9".to_string(), 7)];
        assert_eq!(ban_ips(&offenders, "sshd", &o, &mut r).unwrap(), 3);
        let log = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("\"ok\":false"));
    }

    #[test]
    fn unwritable_audit_log_refuses_to_act() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = opts(dir.path(), &[], false);
        o.audit_log = dir.path().join("missing-dir").join("audit.jsonl");
        let mut r = Fake::default();
        let offenders = vec![("203.0.113.9".to_string(), 7)];
        assert!(ban_ips(&offenders, "sshd", &o, &mut r).is_err());
        assert!(r.ran.is_empty());
    }

    #[cfg(unix)]
    fn fake_proc(root: &Path, pid: u32, exe: &str, cmdline: &[&str]) {
        let d = root.join(pid.to_string());
        fs::create_dir_all(&d).unwrap();
        std::os::unix::fs::symlink(exe, d.join("exe")).unwrap();
        let mut raw = cmdline.join("\0").into_bytes();
        raw.push(0);
        fs::write(d.join("cmdline"), raw).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn finds_processes_running_changed_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fake_proc(p, 1, "/usr/local/bin/backdoor", &["init"]);
        fake_proc(p, 100, "/usr/local/bin/backdoor", &["backdoor"]);
        fake_proc(
            p,
            101,
            "/usr/local/bin/miner (deleted)",
            &["/usr/local/bin/miner"],
        );
        fake_proc(
            p,
            102,
            "/usr/bin/python3.12",
            &["python3", "/tmp/x/drop.py", "-q"],
        );
        fake_proc(p, 103, "/usr/bin/vim", &["vim", "/tmp/x/drop.py"]);
        fake_proc(p, 104, "/usr/bin/sshd", &["sshd"]);
        let files = [
            "/usr/local/bin/backdoor",
            "/usr/local/bin/miner",
            "/tmp/x/drop.py",
        ]
        .map(String::from);
        let hits = processes_running(p, &files);
        let pids: Vec<u32> = hits.iter().map(|h| h.pid).collect();
        assert_eq!(pids, vec![100, 101, 102], "pid 1 and the editor are spared");
        assert_eq!(hits[2].how, "script");

        let mut r = Fake::default();
        let o = opts(p, &[], false);
        assert_eq!(
            signal_processes(p, &files, Signal::Stop, &o, &mut r).unwrap(),
            0
        );
        assert_eq!(
            r.ran,
            vec!["kill -STOP 100", "kill -STOP 101", "kill -STOP 102"]
        );
        let log = fs::read_to_string(p.join("audit.jsonl")).unwrap();
        assert!(log.contains("kill -CONT 100"));
    }

    #[test]
    fn interpreter_names() {
        assert!(is_interpreter("/usr/bin/python3.12"));
        assert!(is_interpreter("bash"));
        assert!(is_interpreter("/bin/sh"));
        assert!(!is_interpreter("vim"));
        assert!(!is_interpreter("less"));
    }
}
