//! `--follow`: watch a log as it grows and react within a poll interval,
//! instead of re-reading the whole file from a timer.
//!
//! `Tail` starts at the end of the file (old lines are not acted on again),
//! survives rotation and truncation, and holds back a half-written last
//! line. `Window` counts events per IP over a sliding time window and makes
//! sure each IP is acted on once per window.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::{enforce, notify};

pub const POLL: Duration = Duration::from_millis(250);
const MAX_READ_CHUNK: usize = 1024 * 1024;
const MAX_PARTIAL_BYTES: usize = 256 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;

pub struct Tail {
    path: PathBuf,
    file: Option<File>,
    pos: u64,
    id: Option<u64>,
    partial: Vec<u8>,
}

/// Something that changes when the file is replaced (rotation).
fn file_id(meta: &fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.ino() ^ meta.dev().rotate_left(32))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

impl Tail {
    /// Opens `path` positioned at its end.
    pub fn open(path: &Path) -> Result<Tail> {
        let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let pos = file.seek(SeekFrom::End(0))?;
        let id = file_id(&file.metadata()?);
        Ok(Tail {
            path: path.to_path_buf(),
            file: Some(file),
            pos,
            id,
            partial: Vec::new(),
        })
    }

    /// Complete lines appended since the last call.
    pub fn poll(&mut self) -> Result<Vec<String>> {
        // The path may point at a new file after rotation, or be briefly
        // missing between rename and re-create.
        if let Ok(meta) = fs::metadata(&self.path) {
            let replaced = file_id(&meta) != self.id;
            let truncated = meta.len() < self.pos;
            if (replaced || truncated)
                && let Ok(f) = File::open(&self.path)
            {
                // Drain what is left of the old file first.
                let mut lines = if replaced {
                    self.read_rest()?
                } else {
                    Vec::new()
                };
                self.id = file_id(&f.metadata()?);
                self.file = Some(f);
                self.pos = 0;
                self.partial.clear();
                lines.extend(self.read_rest()?);
                return Ok(lines);
            }
        }
        self.read_rest()
    }

    fn read_rest(&mut self) -> Result<Vec<String>> {
        let Some(f) = &mut self.file else {
            return Ok(Vec::new());
        };
        f.seek(SeekFrom::Start(self.pos))?;
        let mut buf = Vec::new();
        let n = f.take(MAX_READ_CHUNK as u64).read_to_end(&mut buf)?;
        self.pos += n as u64;
        self.partial.extend_from_slice(&buf);
        if self.partial.len() > MAX_PARTIAL_BYTES {
            // Cap unbounded partial lines from log-flooding attacks.
            let drop_len = self.partial.len() - MAX_PARTIAL_BYTES;
            self.partial.drain(..drop_len);
        }
        let Some(last_nl) = self.partial.iter().rposition(|b| *b == b'\n') else {
            return Ok(Vec::new());
        };
        let rest = self.partial.split_off(last_nl + 1);
        let done = std::mem::replace(&mut self.partial, rest);
        Ok(String::from_utf8_lossy(&done)
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                if l.len() > MAX_LINE_BYTES {
                    let mut end = MAX_LINE_BYTES;
                    while !l.is_char_boundary(end) {
                        end -= 1;
                    }
                    l[..end].to_string()
                } else {
                    l.to_string()
                }
            })
            .collect())
    }
}

/// Calls `on_line` for every new line of `path`, forever.
pub fn run(path: &Path, mut on_line: impl FnMut(&str, Instant) -> Result<()>) -> Result<u8> {
    let mut tail = Tail::open(path)?;
    eprintln!(
        "following {} (new lines only; Ctrl-C to stop)",
        path.display()
    );
    loop {
        for line in tail.poll()? {
            on_line(&line, Instant::now())?;
        }
        sleep(POLL);
    }
}

#[derive(Serialize)]
struct Alert<'a> {
    ip: String,
    reason: &'a str,
}

/// Reports one IP that crossed a threshold (a JSON line with `json`) and,
/// with `--enforce`, bans it. A failed ban is printed and the watch goes on.
pub fn alert(
    kind: &str,
    ip: IpAddr,
    reason: &str,
    json: bool,
    jail: &str,
    opts: &enforce::Opts,
    webhook: Option<&str>,
) -> Result<()> {
    if json {
        let a = Alert {
            ip: ip.to_string(),
            reason,
        };
        println!("{}", serde_json::to_string(&a)?);
    } else {
        println!("ALERT     {ip:<40} {reason}");
    }
    let severity = if reason.contains("CRITICAL") {
        "critical"
    } else {
        "high"
    };
    notify::send(
        webhook,
        kind,
        severity,
        &ip.to_string(),
        reason,
        opts.enforce,
        opts.dry_run,
    );
    if opts.enforce {
        let target = [(ip.to_string(), reason.to_string())];
        if let Err(e) = enforce::ban_ips(&target, jail, opts, &mut enforce::System) {
            eprintln!("ERROR     ban of {ip} not done: {e:#}");
        }
    }
    Ok(())
}

pub struct Window {
    span: Duration,
    hits: HashMap<(IpAddr, &'static str), VecDeque<Instant>>,
    acted: HashMap<IpAddr, Instant>,
    seen: usize,
}

impl Window {
    pub fn new(span: Duration) -> Window {
        Window {
            span,
            hits: HashMap::new(),
            acted: HashMap::new(),
            seen: 0,
        }
    }

    /// Records one `kind` event from `ip`; returns how many are in the window.
    pub fn hit(&mut self, ip: IpAddr, kind: &'static str, now: Instant) -> usize {
        self.seen += 1;
        if self.seen.is_multiple_of(10_000) {
            self.prune(now);
        }
        let q = self.hits.entry((ip, kind)).or_default();
        q.push_back(now);
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) > self.span)
        {
            q.pop_front();
        }
        q.len()
    }

    /// True the first time per window for `ip`; its counts start over.
    pub fn first_action(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self
            .acted
            .get(&ip)
            .is_some_and(|t| now.duration_since(*t) <= self.span)
        {
            return false;
        }
        self.acted.insert(ip, now);
        self.hits.retain(|(i, _), _| *i != ip);
        true
    }

    /// Drops state older than the window, bounding memory under a flood.
    fn prune(&mut self, now: Instant) {
        let span = self.span;
        self.hits
            .retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) <= span));
        self.acted.retain(|_, t| now.duration_since(*t) <= span);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn tail_new_lines_partial_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("log");
        fs::write(&p, "old line\n").unwrap();
        let mut t = Tail::open(&p).unwrap();
        assert!(t.poll().unwrap().is_empty(), "starts at the end");

        let mut f = fs::OpenOptions::new().append(true).open(&p).unwrap();
        write!(f, "one\ntw").unwrap();
        assert_eq!(t.poll().unwrap(), vec!["one"]);
        writeln!(f, "o").unwrap();
        assert_eq!(t.poll().unwrap(), vec!["two"], "partial line held back");

        // Truncated in place (copytruncate).
        fs::write(&p, "").unwrap();
        assert!(t.poll().unwrap().is_empty());
        fs::write(&p, "three\n").unwrap();
        assert_eq!(t.poll().unwrap(), vec!["three"]);

        // Rotated: renamed away, a new file created.
        let mut f = fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "last of old").unwrap();
        fs::rename(&p, dir.path().join("log.1")).unwrap();
        assert_eq!(t.poll().unwrap(), vec!["last of old"], "old file drained");
        fs::write(&p, "first of new\n").unwrap();
        let got = t.poll().unwrap();
        assert!(got.contains(&"first of new".to_string()), "{got:?}");
    }

    #[test]
    fn window_counts_and_acts_once() {
        let mut w = Window::new(Duration::from_secs(60));
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let t0 = Instant::now();
        assert_eq!(w.hit(ip, "ssh", t0), 1);
        assert_eq!(w.hit(ip, "ssh", t0 + Duration::from_secs(30)), 2);
        assert_eq!(
            w.hit(ip, "web", t0 + Duration::from_secs(30)),
            1,
            "per kind"
        );
        assert_eq!(
            w.hit(ip, "ssh", t0 + Duration::from_secs(91)),
            1,
            "old hits leave the window"
        );
        let t1 = t0 + Duration::from_secs(100);
        assert!(w.first_action(ip, t1));
        assert!(!w.first_action(ip, t1 + Duration::from_secs(10)));
        assert_eq!(w.hit(ip, "ssh", t1), 1, "counts start over after acting");
        assert!(w.first_action(ip, t1 + Duration::from_secs(61)));
    }
}
