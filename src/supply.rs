//! Supply-chain checks on exact versions: `check-lock` and the release-age
//! check that `check-pkg` shares.
//!
//! - Malware and known vulnerabilities for every locked version, through
//!   OSV's batch API. Malware: `MAL-*` ids, and GHSA records of the
//!   malicious-code CWEs or titled as malware.
//! - Release age: a version published less than `--min-age` ago blocks.
//!   The 2026 npm/PyPI worms (CanisterWorm, TanStack, Miasma, ChainDrop)
//!   pushed malicious versions of real packages that were caught within
//!   hours to days, so waiting a few days before taking a new version
//!   avoids most of them. Checked for npm and PyPI from the registries.
//! - Install scripts: packages the lock file says run code on install, the
//!   way those worms spread.
//!
//! A lookup that fails is never a pass (exit 3).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Value, json};

use crate::lockfile::{self, Dep};

const OSV_BATCH: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN: &str = "https://api.osv.dev/v1/vulns";
/// The CWE "malicious code" family: embedded malicious code, trojan,
/// virus/worm, trapdoor, logic bomb, spyware.
const MALICIOUS_CWES: [&str; 7] = [
    "CWE-506", "CWE-507", "CWE-508", "CWE-509", "CWE-510", "CWE-511", "CWE-512",
];
/// How GitHub's malware advisories that predate `MAL-*` ids are titled
/// ("Malicious Package in x", "x is malware"). "malicious" alone is not
/// enough: "a malicious website can …" is an ordinary vulnerability.
const MALWARE_PHRASES: [&str; 6] = [
    "malicious package in",
    "malicious code in",
    "is malware",
    "contains malware",
    "embedded malware",
    "malware in ",
];
const NPM: &str = "https://registry.npmjs.org";
const PYPI: &str = "https://pypi.org/pypi";
/// Registry documents of popular npm packages run to tens of MB.
const BODY_LIMIT: u64 = 128 * 1024 * 1024;
const WORKERS: usize = 8;

/// The HTTP client for every lookup. Trusts the CA bundle in
/// `SSL_CERT_FILE` when that is set, as curl and OpenSSL do, so lookups work
/// behind a TLS-inspecting proxy; otherwise Mozilla's roots.
pub fn agent() -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(60)));
    if let Some(roots) = env_roots() {
        cfg = cfg.tls_config(ureq::tls::TlsConfig::builder().root_certs(roots).build());
    }
    ureq::Agent::new_with_config(cfg.build())
}

fn env_roots() -> Option<ureq::tls::RootCerts> {
    use ureq::tls::{PemItem, RootCerts, parse_pem};
    let path = std::env::var_os("SSL_CERT_FILE")?;
    let pem = match std::fs::read(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "redguard: SSL_CERT_FILE {}: {e}; using built-in roots",
                PathBuf::from(&path).display()
            );
            return None;
        }
    };
    let certs: Vec<_> = parse_pem(&pem)
        .filter_map(|i| match i {
            Ok(PemItem::Certificate(c)) => Some(c),
            _ => None,
        })
        .collect();
    (!certs.is_empty()).then(|| RootCerts::new_with_certs(&certs))
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `72h`, `3d`, `30m`, `0` → seconds.
pub fn parse_duration(s: &str) -> Result<i64> {
    let s = s.trim();
    if s == "0" {
        return Ok(0);
    }
    let at = s.char_indices().last().map_or(0, |(i, _)| i);
    let (num, unit) = s.split_at(at);
    let n: i64 = num
        .parse()
        .ok()
        .filter(|n| *n >= 0)
        .with_context(|| format!("bad duration {s:?} (use e.g. 72h, 3d, 0)"))?;
    let mult = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => bail!("bad duration {s:?} (use e.g. 72h, 3d, 0)"),
    };
    Ok(n * mult)
}

/// `2024-05-29T15:37:47.027275Z` or `…+07:00` → Unix seconds.
pub fn parse_iso(s: &str) -> Option<i64> {
    if s.len() < 19 {
        return None;
    }
    let num = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, se) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let mut t = crate::webwatch::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    let rest = &s[19..];
    let rest = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if let Some(sign) = rest.chars().next().filter(|c| *c == '+' || *c == '-') {
        let hh: i64 = rest.get(1..3)?.parse().ok()?;
        let mm: i64 = rest.get(4..6).and_then(|m| m.parse().ok()).unwrap_or(0);
        let off = hh * 3600 + mm * 60;
        t -= if sign == '+' { off } else { -off };
    }
    Some(t)
}

pub fn fmt_age(secs: i64) -> String {
    match secs {
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Age {
    /// Published at this Unix time.
    At(i64),
    /// Nothing about the package changed since the cutoff, so the version
    /// is older than it.
    OlderThanCutoff,
    /// Not on the public registry (private package).
    NotFound,
    /// Registry not checked for this ecosystem.
    Unsupported,
    Failed(String),
}

fn get_json(agent: &ureq::Agent, url: &str, accept: Option<&str>) -> Result<Option<Value>> {
    let mut req = agent.get(url);
    if let Some(a) = accept {
        req = req.header("Accept", a);
    }
    match req.call() {
        Ok(mut resp) => Ok(Some(
            resp.body_mut()
                .with_config()
                .limit(BODY_LIMIT)
                .read_json()
                .with_context(|| format!("reading {url}"))?,
        )),
        Err(ureq::Error::StatusCode(404)) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("fetching {url}")),
    }
}

fn npm_url(name: &str) -> String {
    format!("{NPM}/{}", name.replace('/', "%2f"))
}

/// When `version` (or, if None, the latest) of a package was published,
/// and which version that is.
pub fn published(
    agent: &ureq::Agent,
    eco: &str,
    name: &str,
    version: Option<&str>,
    cutoff: i64,
) -> (Option<String>, Age) {
    let r = match eco {
        "npm" => npm_published(agent, name, version, cutoff),
        "PyPI" => pypi_published(agent, name, version),
        _ => return (version.map(String::from), Age::Unsupported),
    };
    match r {
        Ok(v) => v,
        Err(e) => (version.map(String::from), Age::Failed(format!("{e:#}"))),
    }
}

fn npm_published(
    agent: &ureq::Agent,
    name: &str,
    version: Option<&str>,
    cutoff: i64,
) -> Result<(Option<String>, Age)> {
    // The abbreviated document is what `npm install` fetches: small and
    // cached. Its `modified` is the last change to the package at all.
    let Some(abbr) = get_json(
        agent,
        &npm_url(name),
        Some("application/vnd.npm.install-v1+json"),
    )?
    else {
        return Ok((version.map(String::from), Age::NotFound));
    };
    let ver = match version {
        Some(v) => v.to_string(),
        None => abbr["dist-tags"]["latest"]
            .as_str()
            .context("no latest version")?
            .to_string(),
    };
    if abbr["modified"]
        .as_str()
        .and_then(parse_iso)
        .is_some_and(|m| m < cutoff)
    {
        return Ok((Some(ver), Age::OlderThanCutoff));
    }
    let Some(full) = get_json(agent, &npm_url(name), None)? else {
        return Ok((Some(ver), Age::NotFound));
    };
    let at = full["time"][&ver]
        .as_str()
        .and_then(parse_iso)
        .with_context(|| format!("no publish time for {name}@{ver}"))?;
    Ok((Some(ver), Age::At(at)))
}

fn pypi_published(
    agent: &ureq::Agent,
    name: &str,
    version: Option<&str>,
) -> Result<(Option<String>, Age)> {
    let url = match version {
        Some(v) => format!("{PYPI}/{name}/{v}/json"),
        None => format!("{PYPI}/{name}/json"),
    };
    let Some(doc) = get_json(agent, &url, None)? else {
        return Ok((version.map(String::from), Age::NotFound));
    };
    let ver = doc["info"]["version"]
        .as_str()
        .map(String::from)
        .or(version.map(String::from));
    // The earliest file upload of that release.
    let at = doc["urls"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|u| u["upload_time_iso_8601"].as_str().and_then(parse_iso))
        .min()
        .context("no upload time")?;
    Ok((ver, Age::At(at)))
}

/// OSV advisory ids per dep, in order.
pub fn osv_batch(agent: &ureq::Agent, deps: &[Dep]) -> Result<Vec<Vec<String>>> {
    let mut out = Vec::with_capacity(deps.len());
    for chunk in deps.chunks(1000) {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|d| json!({"package": {"name": d.name, "ecosystem": d.eco}, "version": d.version}))
            .collect();
        let resp: Value = agent
            .post(OSV_BATCH)
            .send_json(json!({ "queries": queries }))
            .context("querying api.osv.dev")?
            .body_mut()
            .with_config()
            .limit(BODY_LIMIT)
            .read_json()
            .context("reading OSV response")?;
        let results = resp["results"].as_array().context("OSV: no results")?;
        if results.len() != chunk.len() {
            bail!(
                "OSV returned {} results for {} queries",
                results.len(),
                chunk.len()
            );
        }
        out.extend(results.iter().map(|r| {
            r["vulns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["id"].as_str().map(String::from))
                .collect()
        }));
    }
    Ok(out)
}

/// An OSV record that describes malware rather than a bug: a `MAL-*` id, a
/// CWE of the malicious-code family, or a summary that says so. Hundreds of
/// npm malware advisories (crossenv, the 2025 color-string takeover) exist
/// only as GHSA records marked CWE-506.
pub fn is_malware(v: &Value) -> bool {
    if v["id"].as_str().is_some_and(|i| i.starts_with("MAL-")) {
        return true;
    }
    let cwe = v["database_specific"]["cwe_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|c| MALICIOUS_CWES.contains(&c));
    let summary = v["summary"].as_str().unwrap_or("").to_lowercase();
    cwe || MALWARE_PHRASES.iter().any(|p| summary.contains(p))
}

/// Of the advisory ids OSV matched, those that are malware: `MAL-*` by id,
/// the rest by fetching their records.
fn malware_ids(agent: &ureq::Agent, ids: &[Vec<String>]) -> Result<BTreeSet<String>> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut other: BTreeSet<&str> = BTreeSet::new();
    for id in ids.iter().flatten() {
        if id.starts_with("MAL-") {
            out.insert(id.clone());
        } else {
            other.insert(id);
        }
    }
    let other: Vec<&str> = other.into_iter().collect();
    let records = parallel(&other, |id| {
        get_json(agent, &format!("{OSV_VULN}/{id}"), None)
    });
    for (id, rec) in other.iter().zip(records) {
        if rec?.is_some_and(|v| is_malware(&v)) {
            out.insert(id.to_string());
        }
    }
    Ok(out)
}

/// `name` matches an `--allow-new` entry: exact, or a prefix ending in `*`
/// (`@typescript/*`).
fn allowed_new(allow: &[String], name: &str) -> bool {
    allow.iter().any(|a| match a.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => a == name,
    })
}

/// Runs `f` over `items` on a few threads, keeping order.
fn parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..WORKERS.min(items.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let r = f(item);
                    out.lock().unwrap()[i] = Some(r);
                }
            });
        }
    });
    out.into_inner()
        .unwrap()
        .into_iter()
        .map(|r| r.expect("every item processed"))
        .collect()
}

#[derive(Serialize, Debug)]
pub struct Finding {
    pub eco: &'static str,
    pub name: String,
    pub version: String,
    /// Advisory ids, or the version's age.
    pub detail: String,
}

#[derive(Serialize, Debug, Default)]
pub struct Report {
    pub files: Vec<String>,
    pub packages: usize,
    pub malware: Vec<Finding>,
    pub too_new: Vec<Finding>,
    pub vulnerable: Vec<Finding>,
    pub install_scripts: Vec<String>,
    pub unpinned: Vec<String>,
    pub skipped: usize,
    pub errors: Vec<String>,
}

fn finding(d: &Dep, detail: String) -> Finding {
    Finding {
        eco: d.eco,
        name: d.name.clone(),
        version: d.version.clone(),
        detail,
    }
}

/// Reads every lock file under `paths` into one de-duplicated list.
pub fn collect(paths: &[PathBuf], r: &mut Report) -> Result<Vec<Dep>> {
    let mut by_key: BTreeMap<(&'static str, String, String), Dep> = BTreeMap::new();
    for path in paths {
        for f in lockfile::find(path)? {
            let p = lockfile::parse_file(&f)?;
            r.files.push(f.display().to_string());
            r.skipped += p.skipped;
            r.unpinned.extend(p.unpinned);
            for d in p.deps {
                by_key
                    .entry((d.eco, d.name.clone(), d.version.clone()))
                    .and_modify(|e| e.install_script |= d.install_script)
                    .or_insert(d);
            }
        }
    }
    Ok(by_key.into_values().collect())
}

pub fn analyze(deps: &[Dep], min_age: i64, allow_new: &[String], offline: bool, r: &mut Report) {
    r.packages = deps.len();
    let mut scripts: Vec<String> = deps
        .iter()
        .filter(|d| d.install_script)
        .map(|d| d.name.clone())
        .collect();
    scripts.dedup();
    r.install_scripts = scripts;
    if offline {
        return;
    }
    let agent = agent();
    match osv_batch(&agent, deps).and_then(|ids| Ok((malware_ids(&agent, &ids)?, ids))) {
        Ok((malicious, ids)) => {
            for (d, ids) in deps.iter().zip(ids) {
                let (mal, vul): (Vec<String>, Vec<String>) =
                    ids.into_iter().partition(|i| malicious.contains(i));
                if !mal.is_empty() {
                    r.malware.push(finding(d, mal.join(", ")));
                }
                if !vul.is_empty() {
                    r.vulnerable.push(finding(d, vul.join(", ")));
                }
            }
        }
        Err(e) => r
            .errors
            .push(format!("OSV lookup failed, malware not checked: {e:#}")),
    }
    if min_age <= 0 {
        return;
    }
    let t = now();
    let cutoff = t - min_age;
    let todo: Vec<&Dep> = deps
        .iter()
        .filter(|d| matches!(d.eco, "npm" | "PyPI") && !allowed_new(allow_new, &d.name))
        .collect();
    let ages = parallel(&todo, |d| {
        published(&agent, d.eco, &d.name, Some(&d.version), cutoff).1
    });
    for (d, age) in todo.into_iter().zip(ages) {
        match age {
            Age::At(at) if at > cutoff => r
                .too_new
                .push(finding(d, format!("published {} ago", fmt_age(t - at)))),
            Age::Failed(e) => r.errors.push(format!("{} {}: {e}", d.eco, d.name)),
            _ => {}
        }
    }
}

fn line(f: &Finding) -> String {
    format!("{} {} {}", f.eco, f.name, f.version)
}

pub fn check_lock(
    paths: &[PathBuf],
    min_age: i64,
    allow_new: &[String],
    offline: bool,
    json: bool,
) -> Result<u8> {
    let mut r = Report::default();
    let deps = collect(paths, &mut r)?;
    analyze(&deps, min_age, allow_new, offline, &mut r);
    let blocked = !r.malware.is_empty() || !r.too_new.is_empty();
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        for f in &r.malware {
            println!("BLOCK  {}: known malicious ({})", line(f), f.detail);
        }
        for f in &r.too_new {
            println!(
                "BLOCK  {}: {}, newer than --min-age {}",
                line(f),
                f.detail,
                fmt_age(min_age)
            );
        }
        for f in r.vulnerable.iter().take(20) {
            println!("warn   {}: {}", line(f), f.detail);
        }
        if r.vulnerable.len() > 20 {
            println!(
                "warn   ... and {} more vulnerable packages",
                r.vulnerable.len() - 20
            );
        }
        if !r.install_scripts.is_empty() {
            let shown: Vec<&str> = r
                .install_scripts
                .iter()
                .take(15)
                .map(String::as_str)
                .collect();
            println!(
                "warn   {} package(s) run a script on install: {}{}",
                r.install_scripts.len(),
                shown.join(", "),
                if r.install_scripts.len() > 15 {
                    ", …"
                } else {
                    ""
                }
            );
            println!(
                "       install-time scripts are how 2026's npm worms spread: consider `npm config set ignore-scripts true` and allowing only the ones you need"
            );
        }
        for u in &r.unpinned {
            println!("warn   not pinned to one version, not checked: {u}");
        }
        for e in &r.errors {
            println!("warn   {e}");
        }
        if r.skipped > 0 {
            println!(
                "note   {} entr{} from git, path or private sources not checked",
                r.skipped,
                if r.skipped == 1 { "y" } else { "ies" }
            );
        }
        if offline {
            println!("note   --offline: malware, vulnerabilities and release age not checked");
        } else if !r.too_new.is_empty() {
            println!(
                "note   a new version that is really needed now (a security fix): --allow-new <name> (or '@scope/*')"
            );
        }
        if offline {
            println!(
                "ok     {} package(s) read from {}",
                r.packages,
                r.files.join(", ")
            );
        } else if !blocked && r.errors.is_empty() {
            println!(
                "ok     {} package(s) in {}: no malware{}",
                r.packages,
                r.files.join(", "),
                if min_age <= 0 {
                    String::new()
                } else {
                    format!(", none newer than {}", fmt_age(min_age))
                }
            );
        }
    }
    Ok(if blocked {
        1
    } else if !r.errors.is_empty() {
        3
    } else {
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("3d").unwrap(), 259_200);
        assert_eq!(parse_duration("72h").unwrap(), 259_200);
        assert_eq!(parse_duration("30m").unwrap(), 1800);
        assert_eq!(parse_duration("0").unwrap(), 0);
        assert!(parse_duration("3w").is_err());
        assert!(parse_duration("").is_err());
        assert!(
            parse_duration("3д").is_err(),
            "no panic on a multi-byte unit"
        );
        assert!(
            parse_duration("-3d").is_err(),
            "a negative age would switch it off"
        );
        assert_eq!(fmt_age(5 * 3600), "5h");
        assert_eq!(fmt_age(259_200), "3d");
        assert_eq!(fmt_age(600), "10m");
    }

    #[test]
    fn iso_times() {
        assert_eq!(parse_iso("2021-02-20T15:42:16.891Z"), Some(1_613_835_736));
        assert_eq!(
            parse_iso("2024-05-29T15:37:47.027275Z"),
            Some(1_716_997_067)
        );
        assert_eq!(
            parse_iso("2024-05-29T22:37:47+07:00"),
            parse_iso("2024-05-29T15:37:47Z")
        );
        assert_eq!(parse_iso("nope"), None);
    }

    #[test]
    fn allow_new_patterns() {
        let a = vec!["typescript".to_string(), "@typescript/*".to_string()];
        assert!(allowed_new(&a, "typescript"));
        assert!(allowed_new(&a, "@typescript/typescript-linux-x64"));
        assert!(!allowed_new(&a, "typescript-eslint"), "exact unless *");
        assert!(!allowed_new(&[], "x"));
    }

    #[test]
    fn malware_records() {
        let mal = [
            json!({"id": "MAL-2025-46969"}),
            json!({"id": "GHSA-c2m4-w5hm-vqjw", "summary": "crossenv is malware"}),
            json!({"id": "GHSA-x", "summary": "Malicious Package in cal_rd"}),
            json!({"id": "GHSA-y", "summary": "Backdoor", "database_specific": {"cwe_ids": ["CWE-506"]}}),
        ];
        for v in &mal {
            assert!(is_malware(v), "{v}");
        }
        let not = [
            json!({"id": "GHSA-a", "summary": "Opening a malicious website while running a dev server leaks code", "database_specific": {"cwe_ids": ["CWE-200"]}}),
            json!({"id": "GHSA-b", "summary": "Denial of service via malicious Content-Type"}),
            json!({"id": "GHSA-c", "summary": "contains hidden functionality", "database_specific": {"cwe_ids": ["CWE-912"]}}),
            json!({"id": "PYSEC-1"}),
        ];
        for v in &not {
            assert!(!is_malware(v), "{v}");
        }
    }

    #[test]
    fn parallel_keeps_order() {
        let v: Vec<u32> = (0..100).collect();
        assert_eq!(
            parallel(&v, |x| x * 2),
            (0..100).map(|x| x * 2).collect::<Vec<_>>()
        );
        assert!(parallel(&Vec::<u32>::new(), |x| *x).is_empty());
    }

    #[test]
    fn offline_report() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages":{"node_modules/esbuild":{"version":"0.20.0","hasInstallScript":true},"node_modules/lodash":{"version":"4.17.21"}}}"#,
        )
        .unwrap();
        let mut r = Report::default();
        let deps = collect(&[dir.path().to_path_buf()], &mut r).unwrap();
        analyze(&deps, 259_200, &[], true, &mut r);
        assert_eq!(r.packages, 2);
        assert_eq!(r.install_scripts, vec!["esbuild"]);
        assert!(r.errors.is_empty() && r.malware.is_empty());
        assert_eq!(
            check_lock(&[dir.path().to_path_buf()], 259_200, &[], true, true).unwrap(),
            0
        );
    }
}
