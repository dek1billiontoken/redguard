//! `doctor`: a read-only hardening check of the host redguard protects.
//!
//! - SSH: root login, password logins, empty passwords (`sshd -T` when it
//!   can run, else the config files with OpenSSH's defaults).
//! - fail2ban: running, and the `sshd` and `redguard` jails `--enforce`
//!   bans into.
//! - Firewall: ufw, firewalld, or an nftables/iptables input policy that
//!   drops by default.
//! - Automatic security updates (unattended-upgrades, dnf-automatic).
//! - Listening TCP ports: databases, caches, the Docker API and other
//!   services that should never face the internet.
//!
//! Changes nothing. Commands go through `enforce::Runner`, files are read
//! under `root`, so tests run against a fake host.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Serialize;

use crate::enforce::Runner;

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    High,
    Warn,
    Ok,
    /// Could not be checked (usually: not root).
    Skip,
}

#[derive(Serialize, Debug)]
pub struct Check {
    pub area: &'static str,
    pub level: Level,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

pub struct Host<'a> {
    /// `/` on a real host; a temp dir in tests.
    pub root: PathBuf,
    pub runner: &'a mut dyn Runner,
}

impl Host<'_> {
    fn path(&self, p: &str) -> PathBuf {
        self.root.join(p.trim_start_matches('/'))
    }

    fn read(&self, p: &str) -> Option<String> {
        fs::read_to_string(self.path(p)).ok()
    }

    fn exists(&self, p: &str) -> bool {
        self.path(p).exists()
    }

    fn cmd(&mut self, argv: &[&str]) -> Result<String, String> {
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        self.runner.run(&argv).map_err(|e| format!("{e:#}"))
    }
}

fn check(area: &'static str, level: Level, message: String, fix: Option<&str>) -> Check {
    Check {
        area,
        level,
        message,
        fix: fix.map(String::from),
    }
}

/// Every check, in report order.
pub fn checks(h: &mut Host) -> Vec<Check> {
    let mut out = Vec::new();
    ssh(h, &mut out);
    fail2ban(h, &mut out);
    let default_deny = firewall(h, &mut out);
    updates(h, &mut out);
    ports(h, default_deny, &mut out);
    origin_isolation(h, &mut out);
    out
}

fn origin_isolation(h: &Host, out: &mut Vec<Check>) {
    let findings = crate::origin_guard::audit_host_proc(&h.path("/proc"), &[]);
    for f in findings {
        let level = match f.severity {
            "HIGH" => Level::High,
            "WARN" => Level::Warn,
            _ => Level::Ok,
        };
        out.push(check("origin", level, f.issue, Some(&f.remediation)));
    }
}

// ---------------------------------------------------------------- SSH

/// `*` and `?` wildcards, as in sshd `Include` patterns.
fn wildcard(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => wildcard(&p[1..], s) || (!s.is_empty() && wildcard(p, &s[1..])),
        (Some(b'?'), Some(_)) => wildcard(&p[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => wildcard(&p[1..], &s[1..]),
        _ => false,
    }
}

/// Files an `Include` pattern names, sorted as sshd's glob does. Relative
/// patterns are under /etc/ssh.
fn include_files(h: &Host, pattern: &str) -> Vec<PathBuf> {
    let pattern = if pattern.starts_with('/') {
        pattern.to_string()
    } else {
        format!("/etc/ssh/{pattern}")
    };
    let (dir, file) = pattern.rsplit_once('/').unwrap_or(("", &pattern));
    if !file.contains(['*', '?']) {
        return vec![h.path(&pattern)];
    }
    let mut out: Vec<PathBuf> = fs::read_dir(h.path(dir))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| wildcard(file.as_bytes(), e.file_name().to_string_lossy().as_bytes()))
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// Global sshd settings from a config file: the first value of a keyword
/// wins, `Include` is followed, and `Match` blocks (conditional) are left
/// out.
fn read_sshd(h: &Host, path: &Path, map: &mut BTreeMap<String, String>, depth: usize) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or((line, ""));
        let key = key.to_ascii_lowercase();
        let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        match key.as_str() {
            "match" => return,
            "include" if depth < 8 => {
                for pat in value.split_whitespace() {
                    for f in include_files(h, pat) {
                        read_sshd(h, &f, map, depth + 1);
                    }
                }
            }
            _ => {
                map.entry(key).or_insert_with(|| value.to_ascii_lowercase());
            }
        }
    }
}

/// `sshd -T` output: one lower-case "keyword value" per line.
fn parse_sshd_t(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once(' ') {
            map.entry(k.to_ascii_lowercase())
                .or_insert_with(|| v.trim().to_ascii_lowercase());
        }
    }
    map
}

fn ssh(h: &mut Host, out: &mut Vec<Check>) {
    const RELOAD: &str = "edit /etc/ssh/sshd_config (or a file in sshd_config.d), check with `sshd -t`, then `systemctl reload ssh`";
    let mut why = String::new();
    let (cfg, effective) = match h
        .cmd(&["sshd", "-T"])
        .or_else(|_| h.cmd(&["/usr/sbin/sshd", "-T"]))
    {
        Ok(text) if text.contains("permitrootlogin") => (parse_sshd_t(&text), true),
        res => {
            why = match res {
                Err(e) => first_line(&e).to_string(),
                Ok(_) => "no settings printed".into(),
            };
            if !h.exists("/etc/ssh/sshd_config") {
                out.push(check(
                    "ssh",
                    Level::Ok,
                    "no OpenSSH server configuration".into(),
                    None,
                ));
                return;
            }
            let mut map = BTreeMap::new();
            read_sshd(h, &h.path("/etc/ssh/sshd_config"), &mut map, 0);
            (map, false)
        }
    };
    // OpenSSH's defaults for keywords the files leave unset.
    let get = |k: &str, default: &'static str| -> (String, bool) {
        match cfg.get(k) {
            Some(v) => (v.clone(), true),
            None => (default.to_string(), false),
        }
    };
    let shown = |k: &str, v: &str, set: bool| {
        if set || effective {
            format!("{k} {v}")
        } else {
            format!("{k} {v} (OpenSSH default)")
        }
    };
    let (root, set) = get("permitrootlogin", "prohibit-password");
    if root == "yes" {
        out.push(check(
            "ssh",
            Level::High,
            format!(
                "{}: root can log in with a password",
                shown("PermitRootLogin", &root, set)
            ),
            Some(&format!(
                "set `PermitRootLogin prohibit-password` (or `no`): {RELOAD}"
            )),
        ));
    } else {
        out.push(check(
            "ssh",
            Level::Ok,
            shown("PermitRootLogin", &root, set),
            None,
        ));
    }
    let (empty, _) = get("permitemptypasswords", "no");
    if empty == "yes" {
        out.push(check(
            "ssh",
            Level::High,
            "PermitEmptyPasswords yes: accounts without a password can log in".into(),
            Some(&format!("set `PermitEmptyPasswords no`: {RELOAD}")),
        ));
    }
    let (pw, set) = get("passwordauthentication", "yes");
    if pw == "yes" {
        out.push(check(
            "ssh",
            Level::Warn,
            format!(
                "{}: passwords can be guessed by bots, around the clock",
                shown("PasswordAuthentication", &pw, set)
            ),
            Some(&format!(
                "once your SSH key works, set `PasswordAuthentication no`: {RELOAD}. Until then keep `ssh-watch --follow --enforce` running"
            )),
        ));
    } else {
        out.push(check(
            "ssh",
            Level::Ok,
            shown("PasswordAuthentication", &pw, set),
            None,
        ));
        let kbd = cfg
            .get("kbdinteractiveauthentication")
            .or_else(|| cfg.get("challengeresponseauthentication"))
            .map_or("yes", String::as_str);
        let pam = cfg.get("usepam").map_or("no", String::as_str);
        if kbd == "yes" && pam == "yes" {
            out.push(check(
                "ssh",
                Level::Warn,
                "KbdInteractiveAuthentication yes with UsePAM yes: PAM may still accept passwords"
                    .into(),
                Some(&format!("set `KbdInteractiveAuthentication no`: {RELOAD}")),
            ));
        }
    }
    if !effective {
        out.push(check(
            "ssh",
            Level::Ok,
            format!(
                "settings read from the config files with OpenSSH's defaults: `sshd -T` (needs root) said: {why}"
            ),
            None,
        ));
    }
}

// ----------------------------------------------------------- fail2ban

fn fail2ban(h: &mut Host, out: &mut Vec<Check>) {
    const JAIL_FIX: &str = "see \"fail2ban jail\" in redguard's README";
    match h.cmd(&["fail2ban-client", "status"]) {
        Ok(text) => {
            let jails: Vec<String> = text
                .lines()
                .find_map(|l| l.split_once("Jail list:"))
                .map(|(_, list)| {
                    list.split(',')
                        .map(|j| j.trim().to_string())
                        .filter(|j| !j.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            out.push(check(
                "fail2ban",
                Level::Ok,
                format!(
                    "running, jails: {}",
                    if jails.is_empty() {
                        "none".to_string()
                    } else {
                        jails.join(", ")
                    }
                ),
                None,
            ));
            if !jails.iter().any(|j| j == "sshd") {
                out.push(check(
                    "fail2ban",
                    Level::Warn,
                    "no `sshd` jail: `ssh-watch --enforce` has nowhere to ban SSH attackers".into(),
                    Some("enable it: `[sshd]` with `enabled = true` in /etc/fail2ban/jail.local"),
                ));
            }
            if !jails.iter().any(|j| j == "redguard") {
                out.push(check(
                    "fail2ban",
                    Level::Warn,
                    "no `redguard` jail: `web-watch --enforce` and `ban` have nowhere to ban"
                        .into(),
                    Some(JAIL_FIX),
                ));
            }
        }
        Err(e) if e.contains("Permission denied") || e.contains("you must be root") => {
            out.push(check(
                "fail2ban",
                Level::Skip,
                "can't ask fail2ban (run as root)".into(),
                None,
            ));
        }
        Err(e) if e.contains("running fail2ban-client") => out.push(check(
            "fail2ban",
            Level::Warn,
            "fail2ban is not installed: `--enforce` can't ban anyone".into(),
            Some("`apt install fail2ban` (or `dnf install fail2ban`), then add the jails"),
        )),
        Err(e) if e.contains("Is fail2ban running") || e.contains("Failed to access socket") => out
            .push(check(
                "fail2ban",
                Level::Warn,
                "fail2ban is installed but not running: `--enforce` can't ban anyone".into(),
                Some("`systemctl enable --now fail2ban`"),
            )),
        Err(e) => out.push(check(
            "fail2ban",
            Level::Skip,
            format!("can't ask fail2ban: {}", first_line(&e)),
            None,
        )),
    }
}

fn first_line(s: &str) -> &str {
    s.split(['\n', ';']).next().unwrap_or(s).trim()
}

// ----------------------------------------------------------- firewall

/// nftables: an input-hook chain whose policy is drop.
fn nft_default_deny(ruleset: &str) -> bool {
    ruleset
        .lines()
        .any(|l| l.contains("hook input") && l.contains("policy drop"))
}

/// iptables -S INPUT: a DROP policy, or a final catch-all DROP/REJECT.
fn iptables_default_deny(rules: &str) -> bool {
    let lines: Vec<&str> = rules.lines().map(str::trim).collect();
    lines.contains(&"-P INPUT DROP")
        || lines
            .iter()
            .rev()
            .find(|l| l.starts_with("-A INPUT"))
            .is_some_and(|l| *l == "-A INPUT -j DROP" || l.starts_with("-A INPUT -j REJECT"))
}

/// Reports the firewall; returns whether incoming traffic is denied by
/// default.
fn firewall(h: &mut Host, out: &mut Vec<Check>) -> bool {
    let mut readable = false;
    if let Ok(s) = h.cmd(&["ufw", "status"]) {
        readable = true;
        if s.lines().any(|l| l.trim() == "Status: active") {
            out.push(check("firewall", Level::Ok, "ufw active".into(), None));
            return true;
        }
    }
    if let Ok(s) = h.cmd(&["firewall-cmd", "--state"]) {
        readable = true;
        if s.trim() == "running" {
            out.push(check(
                "firewall",
                Level::Ok,
                "firewalld running".into(),
                None,
            ));
            return true;
        }
    }
    if let Ok(s) = h.cmd(&["nft", "list", "ruleset"]) {
        readable = true;
        if nft_default_deny(&s) {
            out.push(check(
                "firewall",
                Level::Ok,
                "nftables: input policy drop".into(),
                None,
            ));
            return true;
        }
    }
    if let Ok(s) = h.cmd(&["iptables", "-S", "INPUT"]) {
        readable = true;
        if iptables_default_deny(&s) {
            out.push(check(
                "firewall",
                Level::Ok,
                "iptables: incoming traffic dropped by default".into(),
                None,
            ));
            return true;
        }
    }
    if readable {
        out.push(check(
            "firewall",
            Level::Warn,
            "no default-deny firewall: every listening port can be reached".into(),
            Some(
                "allow your SSH port first or you lock yourself out: `ufw allow OpenSSH` (or `ufw allow <port>/tcp`), `ufw allow 80,443/tcp`, `ufw default deny incoming`, `ufw enable`",
            ),
        ));
    } else {
        out.push(check(
            "firewall",
            Level::Skip,
            "can't read the firewall (run as root)".into(),
            None,
        ));
    }
    false
}

// ------------------------------------------------------------ updates

/// The last `APT::Periodic::Unattended-Upgrade "N";` across apt.conf.d,
/// read in the order apt reads it.
fn apt_unattended(h: &Host) -> Option<String> {
    let mut files: Vec<PathBuf> = fs::read_dir(h.path("/etc/apt/apt.conf.d"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    files.sort();
    let mut value = None;
    for f in files {
        for line in fs::read_to_string(&f).unwrap_or_default().lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("APT::Periodic::Unattended-Upgrade") {
                value = Some(
                    rest.trim()
                        .trim_end_matches(';')
                        .trim_matches('"')
                        .to_string(),
                );
            }
        }
    }
    value
}

fn updates(h: &mut Host, out: &mut Vec<Check>) {
    if h.exists("/etc/debian_version") {
        let on = apt_unattended(h).is_some_and(|v| v != "0" && !v.is_empty());
        if on && h.exists("/usr/bin/unattended-upgrade") {
            out.push(check(
                "updates",
                Level::Ok,
                "unattended-upgrades installs security updates".into(),
                None,
            ));
        } else {
            out.push(check(
                "updates",
                Level::Warn,
                "security updates are not installed automatically".into(),
                Some("`apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`"),
            ));
        }
        return;
    }
    if h.exists("/etc/redhat-release") || h.exists("/etc/fedora-release") {
        if h.cmd(&["systemctl", "is-enabled", "dnf-automatic-install.timer"])
            .is_ok()
        {
            out.push(check(
                "updates",
                Level::Ok,
                "dnf-automatic installs updates".into(),
                None,
            ));
            return;
        }
        let timer = ["dnf-automatic.timer", "dnf5-automatic.timer"]
            .iter()
            .any(|t| h.cmd(&["systemctl", "is-enabled", t]).is_ok());
        let applies = h
            .read("/etc/dnf/automatic.conf")
            .unwrap_or_default()
            .lines()
            .any(|l| {
                let l = l.replace(' ', "");
                l == "apply_updates=yes" || l == "apply_updates=True" || l == "apply_updates=true"
            });
        let (level, message) = match (timer, applies) {
            (true, true) => (Level::Ok, "dnf-automatic installs updates"),
            (true, false) => (
                Level::Warn,
                "dnf-automatic downloads updates but doesn't install them",
            ),
            _ => (
                Level::Warn,
                "security updates are not installed automatically",
            ),
        };
        out.push(check(
            "updates",
            level,
            message.into(),
            (level != Level::Ok).then_some(
                "`dnf install dnf-automatic`, set `apply_updates = yes` in /etc/dnf/automatic.conf, `systemctl enable --now dnf-automatic.timer`",
            ),
        ));
        return;
    }
    out.push(check(
        "updates",
        Level::Skip,
        "automatic updates: not a Debian/Ubuntu or RHEL/Fedora system".into(),
        None,
    ));
}

// -------------------------------------------------------------- ports

/// Services that should not face the internet: data stores, admin APIs,
/// clear-text logins.
const RISKY: &[(u16, &str, Level)] = &[
    (21, "FTP", Level::Warn),
    (23, "telnet", Level::High),
    (111, "rpcbind", Level::Warn),
    (445, "SMB", Level::Warn),
    (873, "rsync", Level::Warn),
    (1433, "SQL Server", Level::High),
    (1521, "Oracle", Level::High),
    (2049, "NFS", Level::Warn),
    (
        2375,
        "Docker API without TLS: root on this host",
        Level::High,
    ),
    (2379, "etcd", Level::High),
    (3306, "MySQL/MariaDB", Level::High),
    (5432, "PostgreSQL", Level::High),
    (5601, "Kibana", Level::Warn),
    (5672, "RabbitMQ", Level::Warn),
    (5900, "VNC", Level::High),
    (5984, "CouchDB", Level::High),
    (6379, "Redis", Level::High),
    (8086, "InfluxDB", Level::Warn),
    (8500, "Consul", Level::Warn),
    (
        9000,
        "often PHP-FPM, which runs code for anyone who reaches it",
        Level::Warn,
    ),
    (9042, "Cassandra", Level::High),
    (9092, "Kafka", Level::Warn),
    (9200, "Elasticsearch/OpenSearch", Level::High),
    (10250, "kubelet", Level::High),
    (11211, "memcached", Level::High),
    (15672, "RabbitMQ management", Level::Warn),
    (27017, "MongoDB", Level::High),
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    All,
    Loopback,
    Addr(String),
}

#[derive(Debug, PartialEq, Eq)]
struct Listen {
    port: u16,
    scope: Scope,
    inode: u64,
}

fn parse_addr(hex: &str) -> Option<Scope> {
    match hex.len() {
        8 => {
            let ip = Ipv4Addr::from(u32::from_str_radix(hex, 16).ok()?.to_le_bytes());
            Some(if ip.is_unspecified() {
                Scope::All
            } else if ip.is_loopback() {
                Scope::Loopback
            } else {
                Scope::Addr(ip.to_string())
            })
        }
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            let ip = Ipv6Addr::from(b);
            Some(if ip.is_unspecified() {
                Scope::All
            } else if ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v| v.is_loopback()) {
                Scope::Loopback
            } else {
                Scope::Addr(ip.to_string())
            })
        }
        _ => None,
    }
}

/// LISTEN sockets in /proc/net/tcp or tcp6.
fn parse_proc_net(text: &str) -> Vec<Listen> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 || f[3] != "0A" {
                return None;
            }
            let (addr, port) = f[1].split_once(':')?;
            Some(Listen {
                port: u16::from_str_radix(port, 16).ok()?,
                scope: parse_addr(addr)?,
                inode: f[9].parse().ok()?,
            })
        })
        .collect()
}

/// Socket inode → process name, from /proc/<pid>/fd. Without root only
/// our own processes are visible; the rest stay unnamed.
fn socket_owners(h: &Host) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    for e in fs::read_dir(h.path("/proc"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = e.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        let comm = fs::read_to_string(e.path().join("comm"))
            .map(|c| c.trim().to_string())
            .unwrap_or_default();
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path())
                && let Some(inode) = target
                    .to_string_lossy()
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse().ok())
            {
                out.entry(inode).or_insert_with(|| comm.clone());
            }
        }
    }
    out
}

fn ports(h: &mut Host, default_deny: bool, out: &mut Vec<Check>) {
    let mut found = false;
    let mut listens = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Some(text) = h.read(f) {
            found = true;
            listens.extend(parse_proc_net(&text));
        }
    }
    if !found {
        out.push(check(
            "ports",
            Level::Skip,
            "listening ports: no /proc/net/tcp (Linux only)".into(),
            None,
        ));
        return;
    }
    let owners = socket_owners(h);
    // One entry per port and scope; IPv4 and IPv6 sockets of a service
    // fold together.
    let mut seen: BTreeMap<(u16, Scope), String> = BTreeMap::new();
    for l in &listens {
        let owner = owners.get(&l.inode).cloned().unwrap_or_default();
        let e = seen.entry((l.port, l.scope.clone())).or_default();
        if e.is_empty() {
            *e = owner;
        }
    }
    let mut open = Vec::new();
    for ((port, scope), owner) in &seen {
        let where_ = match scope {
            Scope::Loopback => continue,
            Scope::All => "all interfaces".to_string(),
            Scope::Addr(a) => a.clone(),
        };
        let who = if owner.is_empty() {
            String::new()
        } else {
            format!(" [{owner}]")
        };
        match RISKY.iter().find(|(p, _, _)| p == port) {
            Some((_, name, level)) => {
                // Behind a default-deny firewall the port is only reachable
                // if a rule allows it, or Docker published it.
                let (level, tail) = if default_deny {
                    (
                        if *level == Level::High {
                            Level::Warn
                        } else {
                            *level
                        },
                        "; the firewall denies by default, so check that no rule allows it",
                    )
                } else {
                    (*level, "")
                };
                out.push(check(
                    "ports",
                    level,
                    format!("{port} ({name}) listens on {where_}{who}{tail}"),
                    Some(
                        "bind it to 127.0.0.1 (or a private address) in its config, or allow only trusted IPs in the firewall. Ports Docker publishes with -p skip ufw and firewalld: publish as 127.0.0.1:PORT:PORT",
                    ),
                ));
            }
            None => open.push(format!("{port}{who}")),
        }
    }
    if !open.is_empty() {
        open.dedup();
        out.push(check(
            "ports",
            Level::Ok,
            format!("reachable from outside: {}", open.join(", ")),
            None,
        ));
    }
}

// ------------------------------------------------------------- report

pub fn run(runner: &mut dyn Runner, strict: bool, json: bool) -> Result<u8> {
    let mut host = Host {
        root: PathBuf::from("/"),
        runner,
    };
    let found = checks(&mut host);
    report(&found, strict, json)
}

fn report(found: &[Check], strict: bool, json: bool) -> Result<u8> {
    let count = |l: Level| found.iter().filter(|c| c.level == l).count();
    let (high, warn, skip) = (count(Level::High), count(Level::Warn), count(Level::Skip));
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "checks": found, "high": high, "warn": warn, "skipped": skip,
            }))?
        );
    } else {
        for c in found {
            let tag = match c.level {
                Level::High => "HIGH",
                Level::Warn => "warn",
                Level::Ok => "ok",
                Level::Skip => "skip",
            };
            println!("{tag:<6} {:<9} {}", c.area, c.message);
            if let Some(f) = &c.fix {
                println!("       {:<9} fix: {f}", "");
            }
        }
        if high + warn == 0 && skip == 0 {
            println!("doctor: nothing to fix");
        } else {
            println!(
                "doctor: {high} HIGH, {warn} warn{}",
                if skip > 0 {
                    format!(", {skip} not checked (run as root for a full check)")
                } else {
                    String::new()
                }
            );
        }
    }
    Ok(if high > 0 || (strict && warn > 0) {
        1
    } else if skip > 0 {
        3
    } else {
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;

    /// Commands answer from a table; anything else fails as if missing.
    struct Fake(BTreeMap<String, Result<String, String>>);

    impl Runner for Fake {
        fn run(&mut self, argv: &[String]) -> Result<String> {
            match self.0.get(&argv.join(" ")) {
                Some(Ok(s)) => Ok(s.clone()),
                Some(Err(e)) => bail!("{e}"),
                None => bail!(
                    "running {}: No such file or directory (os error 2)",
                    argv[0]
                ),
            }
        }
    }

    fn fake(cmds: &[(&str, Result<&str, &str>)]) -> Fake {
        Fake(
            cmds.iter()
                .map(|(k, v)| (k.to_string(), v.map(String::from).map_err(String::from)))
                .collect(),
        )
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn levels<'a>(found: &'a [Check], area: &str) -> Vec<(Level, &'a str)> {
        found
            .iter()
            .filter(|c| c.area == area)
            .map(|c| (c.level, c.message.as_str()))
            .collect()
    }

    #[test]
    fn wildcards() {
        assert!(wildcard(b"*.conf", b"50-cloud-init.conf"));
        assert!(!wildcard(b"*.conf", b"x.conf.bak"));
        assert!(wildcard(b"a?c", b"abc"));
    }

    #[test]
    fn sshd_files_first_value_wins_and_match_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        // Ubuntu's layout: drop-ins first, so they override the main file.
        write(
            r,
            "etc/ssh/sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin no\nMatch User deploy\n  PasswordAuthentication yes\n",
        );
        write(
            r,
            "etc/ssh/sshd_config.d/50-cloud-init.conf",
            "PasswordAuthentication yes\n",
        );
        let mut f = fake(&[]);
        let h = Host {
            root: r.to_path_buf(),
            runner: &mut f,
        };
        let mut map = BTreeMap::new();
        read_sshd(&h, &h.path("/etc/ssh/sshd_config"), &mut map, 0);
        assert_eq!(map["passwordauthentication"], "yes");
        assert_eq!(map["permitrootlogin"], "no");
    }

    #[test]
    fn ssh_findings() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "etc/ssh/sshd_config", "PermitRootLogin yes\n");
        let mut f = fake(&[]);
        let mut h = Host {
            root: dir.path().to_path_buf(),
            runner: &mut f,
        };
        let mut out = Vec::new();
        ssh(&mut h, &mut out);
        let l = levels(&out, "ssh");
        assert_eq!(l[0].0, Level::High);
        assert!(
            l[1].1
                .contains("PasswordAuthentication yes (OpenSSH default)")
        );
        assert_eq!(l[1].0, Level::Warn);

        // `sshd -T` wins over the files when it can run.
        let mut f = fake(&[(
            "sshd -T",
            Ok(
                "permitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\n",
            ),
        )]);
        let mut h = Host {
            root: dir.path().to_path_buf(),
            runner: &mut f,
        };
        let mut out = Vec::new();
        ssh(&mut h, &mut out);
        assert!(out.iter().all(|c| c.level == Level::Ok), "{out:?}");
    }

    #[test]
    fn fail2ban_states() {
        let run = |cmds: &[(&str, Result<&str, &str>)]| {
            let dir = tempfile::tempdir().unwrap();
            let mut f = fake(cmds);
            let mut h = Host {
                root: dir.path().to_path_buf(),
                runner: &mut f,
            };
            let mut out = Vec::new();
            fail2ban(&mut h, &mut out);
            out.iter().map(|c| c.level).collect::<Vec<_>>()
        };
        assert_eq!(
            run(&[(
                "fail2ban-client status",
                Ok("Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, redguard\n")
            )]),
            vec![Level::Ok]
        );
        assert_eq!(
            run(&[("fail2ban-client status", Ok("`- Jail list:\tsshd\n"))]),
            vec![Level::Ok, Level::Warn]
        );
        assert_eq!(run(&[]), vec![Level::Warn], "not installed");
        assert_eq!(
            run(&[(
                "fail2ban-client status",
                Err(
                    "ERROR   Permission denied to socket: /var/run/fail2ban/fail2ban.sock, (you must be root)"
                )
            )]),
            vec![Level::Skip]
        );
        assert_eq!(
            run(&[(
                "fail2ban-client status",
                Err(
                    "ERROR   Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?"
                )
            )]),
            vec![Level::Warn]
        );
    }

    #[test]
    fn firewall_detection() {
        assert!(nft_default_deny(
            "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
        ));
        assert!(!nft_default_deny(
            "chain input {\n type filter hook input priority filter; policy accept;\n"
        ));
        assert!(iptables_default_deny(
            "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n"
        ));
        assert!(iptables_default_deny(
            "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"
        ));
        assert!(!iptables_default_deny("-P INPUT ACCEPT\n"));

        let dir = tempfile::tempdir().unwrap();
        let mut f = fake(&[("ufw status", Ok("Status: inactive\n"))]);
        let mut h = Host {
            root: dir.path().to_path_buf(),
            runner: &mut f,
        };
        let mut out = Vec::new();
        assert!(!firewall(&mut h, &mut out));
        assert_eq!(out[0].level, Level::Warn);

        let mut f = fake(&[]);
        let mut h = Host {
            root: dir.path().to_path_buf(),
            runner: &mut f,
        };
        let mut out = Vec::new();
        assert!(!firewall(&mut h, &mut out));
        assert_eq!(out[0].level, Level::Skip);
    }

    #[test]
    fn apt_updates() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "etc/debian_version", "12.8\n");
        write(
            r,
            "etc/apt/apt.conf.d/20auto-upgrades",
            "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
        );
        let mut f = fake(&[]);
        let mut h = Host {
            root: r.to_path_buf(),
            runner: &mut f,
        };
        let mut out = Vec::new();
        updates(&mut h, &mut out);
        assert_eq!(out[0].level, Level::Warn, "package missing");
        write(r, "usr/bin/unattended-upgrade", "");
        // A later file turns it off again.
        write(
            r,
            "etc/apt/apt.conf.d/99local",
            "APT::Periodic::Unattended-Upgrade \"0\";\n",
        );
        let mut out = Vec::new();
        updates(&mut h, &mut out);
        assert_eq!(out[0].level, Level::Warn);
        fs::remove_file(r.join("etc/apt/apt.conf.d/99local")).unwrap();
        let mut out = Vec::new();
        updates(&mut h, &mut out);
        assert_eq!(out[0].level, Level::Ok);
    }

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0
   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   111        0 1002 1 0 100 0 0 10 0
   2: 00000000:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1003 1 0 100 0 0 10 0
   3: 0100007F:0CEA 0100007F:D2F0 01 00000000:00000000 00:00000000 00000000   112        0 1004 1 0 100 0 0 10 0
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1005 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1006 1 0 100 0 0 10 0
";

    #[test]
    fn proc_net_parsing() {
        let l = parse_proc_net(TCP);
        assert_eq!(l.len(), 3, "only LISTEN sockets");
        assert_eq!((l[0].port, &l[0].scope), (22, &Scope::All));
        assert_eq!((l[1].port, &l[1].scope), (6379, &Scope::Loopback));
        assert_eq!(
            (l[2].port, &l[2].scope, l[2].inode),
            (3306, &Scope::All, 1003)
        );
        let l6 = parse_proc_net(TCP6);
        assert_eq!((l6[0].port, &l6[0].scope), (22, &Scope::All));
        assert_eq!((l6[1].port, &l6[1].scope), (8080, &Scope::Loopback));
    }

    #[test]
    fn exposed_database() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(r, "proc/net/tcp", TCP);
        write(r, "proc/net/tcp6", TCP6);
        #[cfg(unix)]
        {
            write(r, "proc/812/comm", "mysqld\n");
            fs::create_dir_all(r.join("proc/812/fd")).unwrap();
            std::os::unix::fs::symlink("socket:[1003]", r.join("proc/812/fd/7")).unwrap();
        }
        let mut f = fake(&[]);
        let mut h = Host {
            root: r.to_path_buf(),
            runner: &mut f,
        };
        let mut out = Vec::new();
        ports(&mut h, false, &mut out);
        let l = levels(&out, "ports");
        assert_eq!(l.len(), 2, "{l:?}");
        assert_eq!(l[0].0, Level::High);
        assert!(
            l[0].1
                .starts_with("3306 (MySQL/MariaDB) listens on all interfaces")
        );
        #[cfg(unix)]
        assert!(l[0].1.contains("[mysqld]"));
        assert_eq!(l[1], (Level::Ok, "reachable from outside: 22"));
        // Behind a default-deny firewall it is a warning to verify.
        let mut out = Vec::new();
        ports(&mut h, true, &mut out);
        assert_eq!(out[0].level, Level::Warn);
    }

    #[test]
    fn exit_codes() {
        let c = |level| check("x", level, String::new(), None);
        assert_eq!(report(&[c(Level::Ok)], false, true).unwrap(), 0);
        assert_eq!(report(&[c(Level::Warn)], false, true).unwrap(), 0);
        assert_eq!(report(&[c(Level::Warn)], true, true).unwrap(), 1);
        assert_eq!(report(&[c(Level::Skip)], false, true).unwrap(), 3);
        assert_eq!(
            report(&[c(Level::High), c(Level::Skip)], false, true).unwrap(),
            1
        );
    }
}
