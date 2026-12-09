//! Opt-in active response (`--enforce`) for `ssh-watch` and `fim check`.
//!
//! - `ssh-watch --enforce`, `web-watch --enforce` and `ban` ban IPs through
//!   fail2ban (`fail2ban-client set <jail> banip <ip>`). fail2ban owns the
//!   ban: the jail's `bantime` expires it, `unban` reverses it, `bans` lists.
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

/// Options for `ban` and `unban`, which always act.
#[derive(Args, Debug, Clone)]
pub struct ManualOpts {
    /// Print what would be done, do nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// IP or CIDR that may never be banned (repeatable). Loopback and the
    /// SSH session running redguard are always allowed.
    #[arg(long = "allow", value_name = "IP/CIDR")]
    pub allow: Vec<String>,
    /// Append-only JSON-lines record of every action taken.
    #[arg(long, default_value = "/var/log/redguard-enforce.jsonl")]
    pub audit_log: PathBuf,
}

impl ManualOpts {
    pub fn opts(&self) -> Opts {
        Opts {
            enforce: true,
            dry_run: self.dry_run,
            allow: self.allow.clone(),
            audit_log: self.audit_log.clone(),
        }
    }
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

/// Runs one command and returns its stdout. Swappable in tests so nothing
/// real is executed.
pub trait Runner {
    fn run(&mut self, argv: &[String]) -> Result<String>;
}

pub struct System;

impl Runner for System {
    fn run(&mut self, argv: &[String]) -> Result<String> {
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .with_context(|| format!("running {}", argv[0]))?;
        if !out.status.success() {
            // fail2ban-client puts the useful line ("Sorry but the jail …
            // does not exist") on stdout and only "NOK" on stderr.
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
            let msg: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            bail!("{} ({})", msg.join("; "), out.status);
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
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
            eprintln!("DRY-RUN   {cmd}    # {}", a.reason);
            continue;
        }
        let res = r.run(&a.argv);
        let err = res.as_ref().err().map(|e| format!("{e:#}"));
        match &err {
            None => eprintln!("ENFORCED  {cmd}    # undo: {}", a.undo),
            Some(e) => {
                failed += 1;
                eprintln!("FAILED    {cmd}: {e}");
                if e.contains("does not exist") && a.argv[0] == "fail2ban-client" {
                    eprintln!(
                        "          create the jail first: see \"fail2ban jail\" in the redguard README"
                    );
                }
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

/// Checks up front what a live watch would need to act: a valid allowlist
/// and a writable audit log. Without it the first ban would fail hours in.
pub fn preflight(opts: &Opts) -> Result<()> {
    allowlist(&opts.allow)?;
    Audit::open(&opts.audit_log, opts.dry_run)?;
    Ok(())
}

// ---------------------------------------------------------------- ssh bans

/// Bans `(ip, reason)` pairs in `jail`, skipping allowlisted IPs (reported).
pub fn ban_ips(
    targets: &[(String, String)],
    jail: &str,
    opts: &Opts,
    runner: &mut dyn Runner,
) -> Result<u8> {
    let list = allowlist(&opts.allow)?;
    let mut actions = Vec::new();
    for (ip_s, reason) in targets {
        let ip: IpAddr = ip_s.parse().with_context(|| format!("bad IP {ip_s}"))?;
        if allowed(&list, ip) {
            eprintln!("SKIPPED   {ip_s} is allowlisted ({reason})");
            continue;
        }
        actions.push(Action {
            kind: "ban",
            target: ip_s.clone(),
            reason: reason.clone(),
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

/// `redguard ban`: like `ban_ips`, but an allowlisted IP is an error rather
/// than a skip, since a person asked for it by name.
pub fn manual_ban(
    ips: &[String],
    reason: &str,
    jail: &str,
    opts: &Opts,
    runner: &mut dyn Runner,
) -> Result<u8> {
    let list = allowlist(&opts.allow)?;
    for ip_s in ips {
        let ip: IpAddr = ip_s.parse().with_context(|| format!("bad IP {ip_s}"))?;
        if allowed(&list, ip) {
            bail!("{ip_s} is allowlisted (loopback, your SSH session or --allow); nothing banned");
        }
    }
    let targets: Vec<(String, String)> = ips
        .iter()
        .map(|ip| (ip.clone(), reason.to_string()))
        .collect();
    ban_ips(&targets, jail, opts, runner)
}

/// Lifts bans in `jail`. Logged like a ban, with the ban as its undo.
pub fn unban_ips(ips: &[String], jail: &str, opts: &Opts, runner: &mut dyn Runner) -> Result<u8> {
    let mut actions = Vec::new();
    for ip_s in ips {
        let _: IpAddr = ip_s.parse().with_context(|| format!("bad IP {ip_s}"))?;
        actions.push(Action {
            kind: "unban",
            target: ip_s.clone(),
            reason: "manual unban".into(),
            argv: ["fail2ban-client", "set", jail, "unbanip", ip_s]
                .map(String::from)
                .to_vec(),
            undo: format!("fail2ban-client set {jail} banip {ip_s}"),
        });
    }
    let mut audit = Audit::open(&opts.audit_log, opts.dry_run)?;
    let failed = execute(&actions, opts.dry_run, &mut audit, runner);
    Ok(if failed > 0 { 3 } else { 0 })
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Ban {
    pub ip: String,
    /// Why redguard banned it, from the audit log; None if banned elsewhere.
    pub reason: Option<String>,
    /// Unix time of that ban.
    pub since: Option<u64>,
}

/// IPs in `Banned IP list:` of `fail2ban-client status <jail>`.
fn parse_status(out: &str) -> Vec<String> {
    out.lines()
        .find_map(|l| l.split_once("Banned IP list:"))
        .map(|(_, ips)| ips.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

/// Latest successful redguard ban per IP: `ip -> (reason, ts)`.
fn audit_reasons(audit_log: &Path) -> std::collections::HashMap<String, (String, u64)> {
    let mut m = std::collections::HashMap::new();
    let Ok(text) = fs::read_to_string(audit_log) else {
        return m;
    };
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v["action"] == "ban"
            && v["ok"] == true
            && let (Some(ip), Some(reason), Some(ts)) =
                (v["target"].as_str(), v["reason"].as_str(), v["ts"].as_u64())
        {
            m.insert(ip.to_string(), (reason.to_string(), ts));
        }
    }
    m
}

fn ago(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s ago"),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86400 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86400),
    }
}

/// Currently banned IPs in `jail`, with redguard's reason where it has one.
pub fn bans(jail: &str, audit_log: &Path, runner: &mut dyn Runner) -> Result<Vec<Ban>> {
    let out = runner.run(&["fail2ban-client", "status", jail].map(String::from))?;
    let reasons = audit_reasons(audit_log);
    Ok(parse_status(&out)
        .into_iter()
        .map(|ip| {
            let r = reasons.get(&ip);
            Ban {
                reason: r.map(|(reason, _)| reason.clone()),
                since: r.map(|(_, ts)| *ts),
                ip,
            }
        })
        .collect())
}

/// `redguard bans`: prints `bans`.
pub fn list_bans(jail: &str, audit_log: &Path, json: bool, runner: &mut dyn Runner) -> Result<u8> {
    let bans = bans(jail, audit_log, runner)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&bans)?);
    } else if bans.is_empty() {
        println!("no IP banned in jail {jail}");
    } else {
        let t = now();
        for b in &bans {
            let when = b
                .since
                .map_or_else(String::new, |s| ago(t.saturating_sub(s)));
            println!(
                "{:<40} {:>8}  {}",
                b.ip,
                when,
                b.reason.as_deref().unwrap_or("(not banned by redguard)")
            );
        }
        println!("\nundo: redguard unban --jail {jail} <ip>");
    }
    Ok(0)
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
        eprintln!("no running process uses an added or modified file");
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

#[derive(Debug, Clone)]
pub struct PidTarget {
    pub pid: u32,
    pub starttime: Option<u64>,
    pub comm: Option<String>,
    pub reason: String,
}

/// Reads `(starttime_ticks, comm)` from `<proc_root>/<pid>/stat`.
/// Using `starttime` (field 22) mitigates PID-reuse races in pure safe Rust.
pub fn read_proc_identity(proc_root: &Path, pid: u32) -> Option<(Option<u64>, String)> {
    let text = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // Fields after `(comm)` start at field 3 (state=0, ppid=1, ..., starttime=19).
    let starttime = rest.get(19).and_then(|s| s.parse::<u64>().ok());
    Some((starttime, comm))
}

/// Verifies that `<proc_root>/<pid>` still belongs to the same process instance
/// before sending a signal. Refuses when no expected identity (`starttime` or
/// `comm`) is available or when `/proc/<pid>/stat` cannot be read.
pub fn verify_pid_identity(proc_root: &Path, target: &PidTarget) -> bool {
    let has_comm = target.comm.as_ref().is_some_and(|c| !c.is_empty());
    if target.starttime.is_none() && !has_comm {
        return false;
    }
    let Some((cur_start, cur_comm)) = read_proc_identity(proc_root, target.pid) else {
        return false;
    };
    if let Some(exp_start) = target.starttime
        && cur_start != Some(exp_start)
    {
        return false;
    }
    if let Some(exp_comm) = &target.comm
        && !exp_comm.is_empty()
        && !cur_comm.eq_ignore_ascii_case(exp_comm)
    {
        return false;
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum PidfdOutcome {
    Signaled,
    UnsupportedFallback,
    Refused(&'static str),
    Failed,
}

#[cfg(target_os = "linux")]
fn try_linux_pidfd_signal(
    proc_root: &Path,
    target: &PidTarget,
    signal: Signal,
) -> (PidfdOutcome, String) {
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, Signal as RustixSignal, pidfd_open, pidfd_send_signal};

    let Ok(pid_raw) = i32::try_from(target.pid) else {
        return (PidfdOutcome::Refused("invalid pid"), "invalid pid".into());
    };
    let Some(pid) = Pid::from_raw(pid_raw) else {
        return (
            PidfdOutcome::Refused("non-positive pid"),
            "invalid pid".into(),
        );
    };

    // Open pidfd BEFORE verifying /proc/<pid>/stat so the kernel pins this exact
    // process instance against PID reuse between verification and signaling.
    let pidfd = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOSYS) => {
            return (
                PidfdOutcome::UnsupportedFallback,
                "pidfd_open returned ENOSYS".into(),
            );
        }
        Err(err) => {
            return (
                PidfdOutcome::Refused("pidfd_open failed"),
                format!("pidfd_open failed: {err}"),
            );
        }
    };

    if !verify_pid_identity(proc_root, target) {
        return (
            PidfdOutcome::Refused("process identity mismatch or unverified"),
            "refused: process identity mismatch or unverified".into(),
        );
    }

    let rsig = match signal {
        Signal::Stop => RustixSignal::STOP,
        Signal::Kill => RustixSignal::KILL,
    };
    match pidfd_send_signal(&pidfd, rsig) {
        Ok(()) => (PidfdOutcome::Signaled, "pidfd_send_signal ok".into()),
        Err(Errno::NOSYS) => (
            PidfdOutcome::UnsupportedFallback,
            "pidfd_send_signal returned ENOSYS".into(),
        ),
        Err(err) => (
            PidfdOutcome::Failed,
            format!("pidfd_send_signal failed: {err}"),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn try_linux_pidfd_signal(
    _proc_root: &Path,
    _target: &PidTarget,
    _signal: Signal,
) -> (PidfdOutcome, String) {
    (
        PidfdOutcome::UnsupportedFallback,
        "pidfd is Linux-only".into(),
    )
}

/// Stops or kills `PidTarget` processes after enforcing PID 1 / self / parent
/// guards, opening a Linux `pidfd` when available, and verifying `(starttime,
/// comm)` against `/proc/<pid>/stat`. Refuses enforcement if identity cannot
/// be verified.
pub fn signal_pid_targets(
    proc_root: &Path,
    targets: &[PidTarget],
    signal: Signal,
    opts: &Opts,
    runner: &mut dyn Runner,
) -> Result<u8> {
    signal_pid_targets_with_probe(proc_root, targets, signal, opts, runner, |pr, t, sig| {
        if pr == Path::new("/proc") {
            try_linux_pidfd_signal(pr, t, sig)
        } else {
            (
                PidfdOutcome::UnsupportedFallback,
                "synthetic proc_root".into(),
            )
        }
    })
}

fn signal_pid_targets_with_probe<F>(
    proc_root: &Path,
    targets: &[PidTarget],
    signal: Signal,
    opts: &Opts,
    runner: &mut dyn Runner,
    mut pidfd_probe: F,
) -> Result<u8>
where
    F: FnMut(&Path, &PidTarget, Signal) -> (PidfdOutcome, String),
{
    let me = std::process::id();
    let parent = parent_pid(proc_root, me);
    let mut audit: Option<Audit> = None;
    let ensure_audit = |audit: &mut Option<Audit>| -> Result<()> {
        if audit.is_none() {
            *audit = Some(Audit::open(&opts.audit_log, opts.dry_run)?);
        }
        Ok(())
    };

    let mut fallback_actions = Vec::new();
    let mut failed = 0usize;

    for t in targets {
        if t.pid <= 1 || t.pid == me || Some(t.pid) == parent {
            continue;
        }
        let kind = if signal == Signal::Stop {
            "freeze"
        } else {
            "kill"
        };
        let undo = match signal {
            Signal::Stop => format!("kill -CONT {}", t.pid),
            Signal::Kill => "none (process ended)".into(),
        };

        if opts.dry_run {
            if !verify_pid_identity(proc_root, t) {
                eprintln!(
                    "redguard: refusing pid {} ({}) — process identity unverified or changed",
                    t.pid, t.reason
                );
                continue;
            }
            fallback_actions.push(Action {
                kind,
                target: t.pid.to_string(),
                reason: t.reason.clone(),
                argv: vec![
                    "kill".into(),
                    format!("-{}", signal.name()),
                    t.pid.to_string(),
                ],
                undo,
            });
            continue;
        }

        ensure_audit(&mut audit)?;
        let (outcome, detail) = pidfd_probe(proc_root, t, signal);
        match outcome {
            PidfdOutcome::Signaled => {
                ensure_audit(&mut audit)?;
                if let Some(ref mut au) = audit {
                    let target_s = t.pid.to_string();
                    let _ = au.write(&Record {
                        ts: now(),
                        action: kind,
                        target: &target_s,
                        reason: &t.reason,
                        ok: true,
                        error: None,
                        undo: &undo,
                    });
                }
            }
            PidfdOutcome::Refused(why) => {
                eprintln!("redguard: refusing pid {} ({}) — {why}", t.pid, t.reason);
                ensure_audit(&mut audit)?;
                if let Some(ref mut au) = audit {
                    let target_s = t.pid.to_string();
                    let _ = au.write(&Record {
                        ts: now(),
                        action: "refused",
                        target: &target_s,
                        reason: &t.reason,
                        ok: false,
                        error: Some(&detail),
                        undo: "none",
                    });
                }
            }
            PidfdOutcome::Failed => {
                failed += 1;
                ensure_audit(&mut audit)?;
                if let Some(ref mut au) = audit {
                    let target_s = t.pid.to_string();
                    let _ = au.write(&Record {
                        ts: now(),
                        action: kind,
                        target: &target_s,
                        reason: &t.reason,
                        ok: false,
                        error: Some(&detail),
                        undo: &undo,
                    });
                }
            }
            PidfdOutcome::UnsupportedFallback => {
                if !verify_pid_identity(proc_root, t) {
                    eprintln!(
                        "redguard: refusing pid {} ({}) — process identity unverified or changed ({detail})",
                        t.pid, t.reason
                    );
                    ensure_audit(&mut audit)?;
                    if let Some(ref mut au) = audit {
                        let target_s = t.pid.to_string();
                        let _ = au.write(&Record {
                            ts: now(),
                            action: "refused",
                            target: &target_s,
                            reason: &t.reason,
                            ok: false,
                            error: Some("unverified process identity"),
                            undo: "none",
                        });
                    }
                    continue;
                }
                fallback_actions.push(Action {
                    kind,
                    target: t.pid.to_string(),
                    reason: t.reason.clone(),
                    argv: vec![
                        "kill".into(),
                        format!("-{}", signal.name()),
                        t.pid.to_string(),
                    ],
                    undo,
                });
            }
        }
    }

    if !fallback_actions.is_empty() {
        ensure_audit(&mut audit)?;
        if let Some(ref mut au) = audit {
            failed += execute(&fallback_actions, opts.dry_run, au, runner);
        }
    }
    Ok(if failed > 0 { 3 } else { 0 })
}

/// Stops or kills arbitrary `(pid, reason)` targets (e.g. suspicious child
/// processes spotted by `proc-watch`), reading `/proc/<pid>/stat` to bind
/// identity before enforcement and refusing if identity cannot be verified.
#[cfg(test)]
pub fn signal_pids(
    proc_root: &Path,
    targets: &[(u32, String)],
    signal: Signal,
    opts: &Opts,
    runner: &mut dyn Runner,
) -> Result<u8> {
    let pid_targets: Vec<PidTarget> = targets
        .iter()
        .map(|(pid, reason)| {
            let (starttime, comm) = read_proc_identity(proc_root, *pid)
                .map(|(st, c)| (st, Some(c)))
                .unwrap_or((None, None));
            PidTarget {
                pid: *pid,
                starttime,
                comm,
                reason: reason.clone(),
            }
        })
        .collect();
    signal_pid_targets(proc_root, &pid_targets, signal, opts, runner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        ran: Vec<String>,
        fail: bool,
        out: String,
    }

    fn t(ip: &str) -> (String, String) {
        (ip.to_string(), "test".to_string())
    }
    impl Runner for Fake {
        fn run(&mut self, argv: &[String]) -> Result<String> {
            self.ran.push(argv.join(" "));
            if self.fail {
                bail!("boom")
            } else {
                Ok(self.out.clone())
            }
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
        let offenders = vec![t("203.0.113.9"), t("198.51.100.4"), t("127.0.0.1")];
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
        let offenders = vec![t("203.0.113.9")];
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
        let offenders = vec![t("203.0.113.9")];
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
        let offenders = vec![t("203.0.113.9")];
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

    #[test]
    fn signal_pids_skips_protected_and_logs_audit() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        let me = std::process::id();
        fs::create_dir_all(proc.join(me.to_string())).unwrap();
        fs::write(
            proc.join(me.to_string()).join("stat"),
            format!("{me} (redguard) S 999 1 1\n"),
        )
        .unwrap();
        fs::create_dir_all(proc.join("4242")).unwrap();
        fs::write(
            proc.join("4242").join("stat"),
            "4242 (bash) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 12345\n",
        )
        .unwrap();

        let o = opts(dir.path(), &[], false);
        let mut r = Fake::default();
        let code = signal_pids(
            &proc,
            &[
                (1, "init".into()),
                (me, "self".into()),
                (999, "parent".into()),
                (4242, "nginx spawned bash".into()),
            ],
            Signal::Stop,
            &o,
            &mut r,
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(r.ran, vec!["kill -STOP 4242"]);
        let log = fs::read_to_string(&o.audit_log).unwrap();
        assert!(log.contains("\"target\":\"4242\""));
        assert!(log.contains("\"undo\":\"kill -CONT 4242\""));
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
    fn unban_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let o = opts(dir.path(), &[], false);
        let mut r = Fake::default();
        ban_ips(&[t("203.0.113.9")], "redguard", &o, &mut r).unwrap();
        assert_eq!(
            unban_ips(&["198.51.100.4".into()], "redguard", &o, &mut r).unwrap(),
            0
        );
        assert_eq!(
            r.ran[1],
            "fail2ban-client set redguard unbanip 198.51.100.4"
        );
        assert!(unban_ips(&["nope".into()], "redguard", &o, &mut r).is_err());
        assert!(
            manual_ban(&["127.0.0.1".into()], "x", "redguard", &o, &mut r).is_err(),
            "allowlisted by name is an error"
        );
        assert_eq!(r.ran.len(), 2, "and nothing ran");

        r.out = "Status for the jail: redguard\n`- Actions\n   `- Banned IP list:\t203.0.113.9 192.0.2.7\n".into();
        assert_eq!(
            parse_status(&r.out),
            vec!["203.0.113.9".to_string(), "192.0.2.7".to_string()]
        );
        let reasons = audit_reasons(&o.audit_log);
        assert_eq!(reasons["203.0.113.9"].0, "test");
        assert!(!reasons.contains_key("198.51.100.4"), "unban is not a ban");
        assert_eq!(
            list_bans("redguard", &o.audit_log, true, &mut r).unwrap(),
            0
        );
        assert_eq!(parse_status("no list here"), Vec::<String>::new());
    }

    #[test]
    fn interpreter_names() {
        assert!(is_interpreter("/usr/bin/python3.12"));
        assert!(is_interpreter("bash"));
        assert!(is_interpreter("/bin/sh"));
        assert!(!is_interpreter("vim"));
        assert!(!is_interpreter("less"));
    }

    #[test]
    fn signal_pid_targets_blocks_pid_reuse_race() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        let me = std::process::id();
        fs::create_dir_all(proc.join(me.to_string())).unwrap();
        fs::write(
            proc.join(me.to_string()).join("stat"),
            format!("{me} (redguard) S 999 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
        )
        .unwrap();
        // Simulated reused PID 4242: different starttime (99999 instead of 12345) and different comm.
        fs::create_dir_all(proc.join("4242")).unwrap();
        fs::write(
            proc.join("4242").join("stat"),
            "4242 (postgres) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99999 0 0\n",
        )
        .unwrap();

        let o = opts(dir.path(), &[], false);
        let mut r = Fake::default();
        let code = signal_pid_targets(
            &proc,
            &[PidTarget {
                pid: 4242,
                starttime: Some(12345),
                comm: Some("sh".into()),
                reason: "nginx spawned sh".into(),
            }],
            Signal::Stop,
            &o,
            &mut r,
        )
        .unwrap();
        assert_eq!(code, 0);
        assert!(r.ran.is_empty(), "must never signal a reused PID");
    }

    #[test]
    fn refuses_enforcement_when_process_identity_cannot_be_verified() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        fs::create_dir_all(&proc).unwrap();
        let o = opts(dir.path(), &[], false);
        let mut r = Fake::default();

        // Missing /proc/5555/stat and no starttime/comm -> must refuse safely.
        let code = signal_pid_targets(
            &proc,
            &[PidTarget {
                pid: 5555,
                starttime: None,
                comm: None,
                reason: "unverified target".into(),
            }],
            Signal::Kill,
            &o,
            &mut r,
        )
        .unwrap();
        assert_eq!(code, 0);
        assert!(r.ran.is_empty(), "must not run kill on unverified target");
        let log = fs::read_to_string(&o.audit_log).unwrap();
        assert!(log.contains("\"action\":\"refused\""));
    }

    #[test]
    fn handles_pidfd_supported_and_enosys_fallback_paths() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        fs::create_dir_all(proc.join("6001")).unwrap();
        fs::write(
            proc.join("6001").join("stat"),
            "6001 (sh) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77777\n",
        )
        .unwrap();
        let target = PidTarget {
            pid: 6001,
            starttime: Some(77777),
            comm: Some("sh".into()),
            reason: "test".into(),
        };

        // 1. Kernel supporting pidfd: signals via pidfd without calling kill subprocess.
        let o1 = opts(dir.path(), &[], false);
        let mut r1 = Fake::default();
        let c1 = signal_pid_targets_with_probe(
            &proc,
            std::slice::from_ref(&target),
            Signal::Stop,
            &o1,
            &mut r1,
            |_, _, _| (PidfdOutcome::Signaled, "pidfd_send_signal ok".into()),
        )
        .unwrap();
        assert_eq!(c1, 0);
        assert!(r1.ran.is_empty(), "pidfd path should not shell out to kill");
        let log1 = fs::read_to_string(&o1.audit_log).unwrap();
        assert!(log1.contains("\"action\":\"freeze\""));

        // 2. Kernel NOT supporting pidfd (ENOSYS): falls back to kill after /proc identity check.
        let o2 = opts(dir.path(), &[], false);
        let mut r2 = Fake::default();
        let c2 = signal_pid_targets_with_probe(
            &proc,
            &[target],
            Signal::Stop,
            &o2,
            &mut r2,
            |_, _, _| (PidfdOutcome::UnsupportedFallback, "ENOSYS".into()),
        )
        .unwrap();
        assert_eq!(c2, 0);
        assert_eq!(r2.ran, vec!["kill -STOP 6001"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_linux_pidfd_kills_verified_child_and_refuses_mismatched_starttime() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let (starttime, comm) =
            read_proc_identity(Path::new("/proc"), pid).expect("read child /proc stat");

        let o = opts(dir.path(), &[], false);
        let mut runner = System;

        // 1. Mismatched starttime (simulating PID reuse) must REFUSE and leave child alive.
        let c_refuse = signal_pid_targets(
            Path::new("/proc"),
            &[PidTarget {
                pid,
                starttime: starttime.map(|s| s + 999),
                comm: Some(comm.clone()),
                reason: "simulated pid reuse".into(),
            }],
            Signal::Kill,
            &o,
            &mut runner,
        )
        .unwrap();
        assert_eq!(c_refuse, 0);
        assert!(
            child.try_wait().unwrap().is_none(),
            "child must remain alive when starttime mismatches"
        );

        // 2. Verified identity must kill child via real pidfd_open + pidfd_send_signal.
        let c_kill = signal_pid_targets(
            Path::new("/proc"),
            &[PidTarget {
                pid,
                starttime,
                comm: Some(comm),
                reason: "verified integration test".into(),
            }],
            Signal::Kill,
            &o,
            &mut runner,
        )
        .unwrap();
        assert_eq!(c_kill, 0);
        let status = child.wait().unwrap();
        assert!(!status.success(), "child should be terminated by SIGKILL");
    }

    #[test]
    fn refuses_enforcement_if_audit_log_cannot_be_opened() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        fs::create_dir_all(proc.join("7001")).unwrap();
        fs::write(
            proc.join("7001").join("stat"),
            "7001 (sh) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 88888\n",
        )
        .unwrap();

        let mut o = opts(dir.path(), &[], false);
        // Point audit_log into a non-existent directory so Audit::open fails.
        o.audit_log = dir.path().join("missing_dir").join("audit.jsonl");

        let mut r = Fake::default();
        let mut probed = false;
        let res = signal_pid_targets_with_probe(
            &proc,
            &[PidTarget {
                pid: 7001,
                starttime: Some(88888),
                comm: Some("sh".into()),
                reason: "audit fail closed test".into(),
            }],
            Signal::Kill,
            &o,
            &mut r,
            |_, _, _| {
                probed = true;
                (PidfdOutcome::Signaled, "should not run".into())
            },
        );
        assert!(res.is_err(), "must fail when audit log cannot be opened");
        assert!(
            !probed,
            "must not probe or signal when audit log fails to open"
        );
        assert!(r.ran.is_empty());
    }
}
