//! File integrity monitoring: `init` records SHA-256, size and (on Unix)
//! mode of every file under the given paths; `check` reports what was
//! added, removed or modified since. Exit 1 when anything changed. With
//! `--enforce`, processes running an added or modified file are stopped
//! (see `enforce`); files themselves are never touched.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::{enforce, notify};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Entry {
    sha256: String,
    size: u64,
    mode: u32,
}

#[derive(Serialize, Deserialize)]
pub struct Baseline {
    roots: Vec<PathBuf>,
    files: BTreeMap<String, Entry>,
}

#[derive(Serialize, Default, Debug, PartialEq)]
pub struct Changes {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
    pub unreadable: Vec<String>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

fn hash(path: &Path) -> Result<Entry> {
    let mut f = fs::File::open(path)?;
    let meta = f.metadata()?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let mode = u32::from(meta.permissions().readonly());
    let sha256 = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(Entry {
        sha256,
        size: meta.len(),
        mode,
    })
}

/// Every regular file under `roots` (symlinks are not followed).
fn snapshot(roots: &[PathBuf]) -> (BTreeMap<String, Entry>, Vec<String>) {
    let mut files = BTreeMap::new();
    let mut unreadable = Vec::new();
    for root in roots {
        for e in WalkDir::new(root).follow_links(false) {
            let e =
                match e {
                    Ok(e) => e,
                    Err(err) => {
                        unreadable.push(err.path().map_or_else(
                            || root.display().to_string(),
                            |p| p.display().to_string(),
                        ));
                        continue;
                    }
                };
            if !e.file_type().is_file() {
                continue;
            }
            let key = e.path().display().to_string();
            match hash(e.path()) {
                Ok(entry) => {
                    files.insert(key, entry);
                }
                Err(_) => unreadable.push(key),
            }
        }
    }
    (files, unreadable)
}

pub fn diff(old: &BTreeMap<String, Entry>, new: &BTreeMap<String, Entry>) -> Changes {
    let mut c = Changes::default();
    for (k, v) in new {
        match old.get(k) {
            None => c.added.push(k.clone()),
            Some(o) if o != v => c.modified.push(k.clone()),
            _ => {}
        }
    }
    c.removed = old
        .keys()
        .filter(|k| !new.contains_key(*k))
        .cloned()
        .collect();
    c
}

/// Reads `baseline`, hashes its recorded roots and returns `(recorded_count, changes)`.
pub fn inspect_baseline(baseline: &Path) -> Result<(usize, Changes)> {
    let text = fs::read(baseline).with_context(|| {
        format!(
            "reading {} (create it with `redguard fim init`)",
            baseline.display()
        )
    })?;
    let b: Baseline = serde_json::from_slice(&text).context("parsing the baseline")?;
    let (now, unreadable) = snapshot(&b.roots);
    let mut c = diff(&b.files, &now);
    c.unreadable = unreadable;
    Ok((b.files.len(), c))
}

pub fn init(baseline: &Path, paths: &[PathBuf]) -> Result<u8> {
    let roots: Vec<PathBuf> = paths
        .iter()
        .map(|p| fs::canonicalize(p).with_context(|| format!("{}", p.display())))
        .collect::<Result<_>>()?;
    let (files, unreadable) = snapshot(&roots);
    let n = files.len();
    let b = Baseline { roots, files };
    fs::write(baseline, serde_json::to_vec_pretty(&b)?)
        .with_context(|| format!("writing {}", baseline.display()))?;
    println!("recorded {n} file(s) in {}", baseline.display());
    for u in &unreadable {
        eprintln!("unreadable (not recorded): {u}");
    }
    Ok(0)
}

pub fn check(
    baseline: &Path,
    json: bool,
    signal: enforce::Signal,
    opts: &enforce::Opts,
    webhook: Option<&str>,
) -> Result<u8> {
    if let Some(u) = webhook {
        notify::validate(u)?;
    }
    let (recorded, c) = inspect_baseline(baseline)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&c)?);
    } else if c.is_empty() {
        println!("no changes in {recorded} file(s)");
    } else {
        for f in &c.modified {
            println!("MODIFIED  {f}");
        }
        for f in &c.added {
            println!("ADDED     {f}");
        }
        for f in &c.removed {
            println!("REMOVED   {f}");
        }
    }
    for u in &c.unreadable {
        eprintln!("unreadable: {u}");
    }
    let mut code = u8::from(!c.is_empty());
    if !c.is_empty() {
        let reason = format!(
            "{} modified, {} added, {} removed",
            c.modified.len(),
            c.added.len(),
            c.removed.len()
        );
        notify::send(
            webhook,
            "fim",
            "high",
            &baseline.display().to_string(),
            &reason,
            opts.enforce,
            opts.dry_run,
        );
    }
    if opts.enforce && !c.is_empty() {
        let changed: Vec<String> = c.added.iter().chain(&c.modified).cloned().collect();
        code = code.max(enforce::signal_processes(
            Path::new("/proc"),
            &changed,
            signal,
            opts,
            &mut enforce::System,
        )?);
    }
    Ok(code)
}

/// Evaluates one step of `fim watch`: compares `prev` against the current
/// filesystem state under `roots`, reporting and enforcing any new changes.
#[allow(clippy::too_many_arguments)]
pub fn watch_step(
    roots: &[PathBuf],
    prev: &mut BTreeMap<String, Entry>,
    baseline_label: &str,
    json: bool,
    signal: enforce::Signal,
    opts: &enforce::Opts,
    webhook: Option<&str>,
    proc_root: &Path,
    runner: &mut dyn enforce::Runner,
) -> Result<Changes> {
    let (now, unreadable) = snapshot(roots);
    let mut c = diff(prev, &now);
    c.unreadable = unreadable;
    if !c.is_empty() {
        if json {
            println!("{}", serde_json::to_string(&c)?);
        } else {
            for f in &c.modified {
                eprintln!("MODIFIED  {f}");
            }
            for f in &c.added {
                eprintln!("ADDED     {f}");
            }
            for f in &c.removed {
                eprintln!("REMOVED   {f}");
            }
        }
        let reason = format!(
            "{} modified, {} added, {} removed",
            c.modified.len(),
            c.added.len(),
            c.removed.len()
        );
        notify::send(
            webhook,
            "fim-watch",
            "high",
            baseline_label,
            &reason,
            opts.enforce,
            opts.dry_run,
        );
        if opts.enforce {
            let changed: Vec<String> = c.added.iter().chain(&c.modified).cloned().collect();
            enforce::signal_processes(proc_root, &changed, signal, opts, runner)?;
        }
        *prev = now;
    }
    Ok(c)
}

/// Continuously monitors paths recorded in `baseline`, reacting to file
/// additions, modifications, or removals within `interval`.
#[allow(clippy::too_many_arguments)]
pub fn watch(
    baseline: &Path,
    interval: Duration,
    json: bool,
    signal: enforce::Signal,
    opts: &enforce::Opts,
    webhook: Option<&str>,
) -> Result<u8> {
    if let Some(u) = webhook {
        notify::validate(u)?;
    }
    if opts.enforce {
        enforce::preflight(opts)?;
    }
    let text = fs::read(baseline).with_context(|| {
        format!(
            "reading {} (create it with `redguard fim init`)",
            baseline.display()
        )
    })?;
    let b: Baseline = serde_json::from_slice(&text).context("parsing the baseline")?;
    let label = baseline.display().to_string();
    let mut state = b.files;
    eprintln!(
        "watching {} file(s) across {} root(s) every {}ms (Ctrl-C to stop)",
        state.len(),
        b.roots.len(),
        interval.as_millis()
    );
    loop {
        watch_step(
            &b.roots,
            &mut state,
            &label,
            json,
            signal,
            opts,
            webhook,
            Path::new("/proc"),
            &mut enforce::System,
        )?;
        sleep(interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_added_removed_modified() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::write(d.join("a"), "one").unwrap();
        fs::write(d.join("b"), "two").unwrap();
        let roots = vec![d.to_path_buf()];
        let (before, _) = snapshot(&roots);
        assert_eq!(before.len(), 2);

        fs::write(d.join("a"), "changed").unwrap();
        fs::remove_file(d.join("b")).unwrap();
        fs::write(d.join("c"), "new").unwrap();
        let (after, _) = snapshot(&roots);
        let c = diff(&before, &after);
        let name = |n: &str| d.join(n).display().to_string();
        assert_eq!(c.modified, vec![name("a")]);
        assert_eq!(c.removed, vec![name("b")]);
        assert_eq!(c.added, vec![name("c")]);
        assert!(diff(&after, &after).is_empty());
    }

    #[test]
    fn init_then_check_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("etc");
        fs::create_dir(&watched).unwrap();
        fs::write(watched.join("passwd"), "root:x:0:0").unwrap();
        let base = dir.path().join("base.json");
        assert_eq!(init(&base, std::slice::from_ref(&watched)).unwrap(), 0);
        let o = enforce::Opts {
            enforce: false,
            dry_run: false,
            allow: vec![],
            audit_log: dir.path().join("audit.jsonl"),
        };
        let sig = enforce::Signal::Stop;
        assert_eq!(check(&base, true, sig, &o, None).unwrap(), 0);
        fs::write(watched.join("passwd"), "root:x:0:0\nevil:x:0:0").unwrap();
        assert_eq!(check(&base, true, sig, &o, None).unwrap(), 1);
    }

    struct NoopRunner;
    impl enforce::Runner for NoopRunner {
        fn run(&mut self, _argv: &[String]) -> Result<String> {
            Ok(String::new())
        }
    }

    #[test]
    fn watch_step_detects_new_changes_without_repeating() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("www");
        fs::create_dir(&watched).unwrap();
        fs::write(watched.join("index.html"), "ok").unwrap();
        let roots = vec![watched.clone()];
        let (mut state, _) = snapshot(&roots);
        let o = enforce::Opts {
            enforce: false,
            dry_run: false,
            allow: vec![],
            audit_log: dir.path().join("audit.jsonl"),
        };
        let mut runner = NoopRunner;

        // First drop: detected
        fs::write(
            watched.join("drop.sh"),
            "#!/bin/sh
id
",
        )
        .unwrap();
        let c1 = watch_step(
            &roots,
            &mut state,
            "test",
            false,
            enforce::Signal::Stop,
            &o,
            None,
            Path::new("/nonexistent"),
            &mut runner,
        )
        .unwrap();
        assert_eq!(c1.added.len(), 1);

        // Second poll with no further edits: clean
        let c2 = watch_step(
            &roots,
            &mut state,
            "test",
            false,
            enforce::Signal::Stop,
            &o,
            None,
            Path::new("/nonexistent"),
            &mut runner,
        )
        .unwrap();
        assert!(c2.is_empty());

        // Modification: detected again
        fs::write(
            watched.join("drop.sh"),
            "#!/bin/sh
curl evil
",
        )
        .unwrap();
        let c3 = watch_step(
            &roots,
            &mut state,
            "test",
            false,
            enforce::Signal::Stop,
            &o,
            None,
            Path::new("/nonexistent"),
            &mut runner,
        )
        .unwrap();
        assert_eq!(c3.modified.len(), 1);
    }
}
