//! Repeated failed SSH logins per source IP, read from an auth log
//! (Debian/Ubuntu `/var/log/auth.log`, RHEL `/var/log/secure`, or
//! `journalctl -u ssh` output saved to a file). Reports by default; with
//! `--enforce` the offenders are banned through fail2ban (see `enforce`).
//! `--follow` watches the log live and reacts within a poll interval.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::{enforce, follow};

#[derive(Serialize, Debug, PartialEq)]
pub struct Offender {
    ip: String,
    failures: usize,
    users: Vec<String>,
}

/// `(ip, user)` from one sshd failure line, if it is one.
pub fn parse_line(line: &str) -> Option<(IpAddr, String)> {
    if !line.contains("sshd") {
        return None;
    }
    let rest = if let Some(i) = line.find("Failed password for ") {
        &line[i + "Failed password for ".len()..]
    } else if let Some(i) = line.find("Failed publickey for ") {
        &line[i + "Failed publickey for ".len()..]
    } else {
        let i = line.find("Invalid user ")?;
        &line[i + "Invalid user ".len()..]
    };
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    let (user, after) = rest.split_once(" from ")?;
    let ip = after.split_whitespace().next()?.parse().ok()?;
    Some((ip, user.trim().to_string()))
}

pub fn offenders(log: &str, threshold: usize) -> Vec<Offender> {
    let mut by_ip: BTreeMap<IpAddr, (usize, Vec<String>)> = BTreeMap::new();
    for line in log.lines() {
        if let Some((ip, user)) = parse_line(line) {
            let e = by_ip.entry(ip).or_default();
            e.0 += 1;
            if !e.1.contains(&user) && e.1.len() < 10 {
                e.1.push(user);
            }
        }
    }
    let mut out: Vec<Offender> = by_ip
        .into_iter()
        .filter(|(_, (n, _))| *n >= threshold)
        .map(|(ip, (failures, users))| Offender {
            ip: ip.to_string(),
            failures,
            users,
        })
        .collect();
    out.sort_by(|a, b| b.failures.cmp(&a.failures).then(a.ip.cmp(&b.ip)));
    out
}

/// Live mode: ban (or report) an IP the moment it reaches `threshold`
/// failures within `window`.
pub fn follow(
    log: &Path,
    threshold: usize,
    window: Duration,
    json: bool,
    jail: &str,
    opts: &enforce::Opts,
) -> Result<u8> {
    if opts.enforce {
        enforce::preflight(opts)?;
    }
    let mut w = follow::Window::new(window);
    let secs = window.as_secs();
    follow::run(log, |line, now| {
        let Some((ip, _user)) = parse_line(line) else {
            return Ok(());
        };
        let n = w.hit(ip, "ssh", now);
        if n >= threshold && w.first_action(ip, now) {
            let reason = format!("{n} failed SSH logins in {secs}s");
            follow::alert(ip, &reason, json, jail, opts)?;
        }
        Ok(())
    })
}

pub fn run(
    log: &Path,
    threshold: usize,
    json: bool,
    jail: &str,
    opts: &enforce::Opts,
) -> Result<u8> {
    let bytes = fs::read(log).with_context(|| format!("reading {}", log.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let found = offenders(&text, threshold.max(1));
    if json {
        println!("{}", serde_json::to_string_pretty(&found)?);
    } else if found.is_empty() {
        println!(
            "no IP with {threshold}+ failed SSH logins in {}",
            log.display()
        );
    } else {
        for o in &found {
            println!(
                "{:<40} {:>5} failures  users: {}",
                o.ip,
                o.failures,
                o.users.join(", ")
            );
        }
        if !opts.enforce {
            println!(
                "\nTo ban through fail2ban: rerun with --enforce (try --dry-run first), or e.g.:"
            );
            for o in found.iter().take(5) {
                println!("  sudo fail2ban-client set {jail} banip {}", o.ip);
            }
            println!("Longer term: key-only logins (PasswordAuthentication no).");
        }
    }
    let mut code = u8::from(!found.is_empty());
    if opts.enforce && !found.is_empty() {
        let list: Vec<(String, String)> = found
            .iter()
            .map(|o| (o.ip.clone(), format!("{} failed SSH logins", o.failures)))
            .collect();
        code = code.max(enforce::ban_ips(&list, jail, opts, &mut enforce::System)?);
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
Dec  8 01:00:01 web sshd[101]: Failed password for root from 203.0.113.9 port 51000 ssh2
Dec  8 01:00:02 web sshd[102]: Failed password for invalid user admin from 203.0.113.9 port 51001 ssh2
Dec  8 01:00:03 web sshd[103]: Invalid user oracle from 203.0.113.9 port 51002
Dec  8 01:00:04 web sshd[104]: Failed password for alice from 2001:db8::7 port 40000 ssh2
Dec  8 01:00:05 web sshd[105]: Accepted publickey for alice from 198.51.100.4 port 1 ssh2
Dec  8 01:00:06 web CRON[1]: Failed password for nobody from 192.0.2.1 port 1
Dec  8 01:00:07 web sshd[106]: Failed password for root from not-an-ip port 1 ssh2
";

    #[test]
    fn parses_failures() {
        assert_eq!(
            parse_line(LOG.lines().nth(1).unwrap()),
            Some(("203.0.113.9".parse().unwrap(), "admin".into()))
        );
        assert!(
            parse_line(LOG.lines().nth(4).unwrap()).is_none(),
            "accepted login"
        );
        assert!(
            parse_line(LOG.lines().nth(5).unwrap()).is_none(),
            "not sshd"
        );
        assert!(parse_line(LOG.lines().nth(6).unwrap()).is_none(), "bad ip");
    }

    #[test]
    fn threshold_and_order() {
        let o = offenders(LOG, 3);
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].ip, "203.0.113.9");
        assert_eq!(o[0].failures, 3);
        assert_eq!(o[0].users, vec!["root", "admin", "oracle"]);
        assert_eq!(offenders(LOG, 1).len(), 2, "IPv6 counted too");
    }
}
