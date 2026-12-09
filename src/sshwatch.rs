//! Repeated failed SSH logins per source IP, read from an auth log
//! (Debian/Ubuntu `/var/log/auth.log`, RHEL `/var/log/secure`) or directly
//! from `systemd-journald` (`--journal`). Reports by default; with
//! `--enforce` the offenders are banned through fail2ban (see `enforce`).
//! `--follow` watches the log live and reacts within a poll interval.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::{enforce, follow, notify};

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

/// Reads recent ssh/sshd log lines from systemd-journald.
pub fn read_journal() -> Result<String> {
    let out = Command::new("journalctl")
        .args(["-u", "ssh", "-u", "sshd", "--no-pager", "-n", "50000"])
        .output()
        .context("running journalctl (is systemd-journald installed?)")?;
    if !out.status.success() {
        bail!(
            "journalctl failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Live mode: ban (or report) an IP the moment it reaches `threshold`
/// failures within `window`.
#[allow(clippy::too_many_arguments)]
pub fn follow(
    log: &Path,
    journal: bool,
    threshold: usize,
    window: Duration,
    json: bool,
    jail: &str,
    opts: &enforce::Opts,
    webhook: Option<&str>,
) -> Result<u8> {
    if let Some(u) = webhook {
        notify::validate(u)?;
    }
    if opts.enforce {
        enforce::preflight(opts)?;
    }
    let mut w = follow::Window::new(window);
    let secs = window.as_secs();
    let mut handle = |line: &str, now: Instant| -> Result<()> {
        let Some((ip, _user)) = parse_line(line) else {
            return Ok(());
        };
        let n = w.hit(ip, "ssh", now);
        if n >= threshold && w.first_action(ip, now) {
            let reason = format!("{n} failed SSH logins in {secs}s");
            follow::alert("ssh-watch", ip, &reason, json, jail, opts, webhook)?;
        }
        Ok(())
    };
    if journal {
        let mut child = Command::new("journalctl")
            .args(["-u", "ssh", "-u", "sshd", "-f", "-n", "0", "--no-pager"])
            .stdout(Stdio::piped())
            .spawn()
            .context("starting journalctl -f")?;
        let stdout = child.stdout.take().context("capturing journalctl stdout")?;
        eprintln!("following journald (ssh/sshd; new lines only; Ctrl-C to stop)");
        for line in BufReader::new(stdout).lines() {
            let line = line.context("reading journalctl output")?;
            handle(&line, Instant::now())?;
        }
        let status = child.wait().context("waiting for journalctl")?;
        if !status.success() {
            bail!("journalctl exited with {status}");
        }
        Ok(0)
    } else {
        follow::run(log, handle)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    log: &Path,
    journal: bool,
    threshold: usize,
    json: bool,
    jail: &str,
    opts: &enforce::Opts,
    webhook: Option<&str>,
) -> Result<u8> {
    if let Some(u) = webhook {
        notify::validate(u)?;
    }
    let (source, text) = if journal {
        ("journald (ssh/sshd)".to_string(), read_journal()?)
    } else {
        let bytes = fs::read(log).with_context(|| format!("reading {}", log.display()))?;
        (
            log.display().to_string(),
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    };
    let found = offenders(&text, threshold.max(1));
    if json {
        println!("{}", serde_json::to_string_pretty(&found)?);
    } else if found.is_empty() {
        println!("no IP with {threshold}+ failed SSH logins in {source}");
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
    if !found.is_empty() {
        for o in &found {
            notify::send(
                webhook,
                "ssh-watch",
                "high",
                &o.ip,
                &format!("{} failed SSH logins", o.failures),
                opts.enforce,
                opts.dry_run,
            );
        }
    }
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
    fn parses_journalctl_lines() {
        let jline = "Dec 09 09:00:01 srv sshd-session[4210]: Failed password for invalid user deploy from 198.51.100.42 port 55112 ssh2";
        assert_eq!(
            parse_line(jline),
            Some(("198.51.100.42".parse().unwrap(), "deploy".into()))
        );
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
