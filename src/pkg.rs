//! Package check before install: known malware (OSV `MAL-*` advisories),
//! names one or two edits away from a popular package (typosquatting), and
//! known vulnerabilities, and (npm, PyPI) a version newer than `--min-age`.
//! Exit 1 blocks (malware, a look-alike, too new), 0 passes, with
//! vulnerabilities reported as warnings.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::supply::{self, Age};

const OSV_QUERY: &str = "https://api.osv.dev/v1/query";

/// A short list of the most installed packages per ecosystem: the names
/// typosquatters imitate. Not exhaustive; a miss only means no warning.
fn popular(eco: &str) -> &'static [&'static str] {
    match eco {
        "npm" => &[
            "react",
            "react-dom",
            "lodash",
            "express",
            "axios",
            "chalk",
            "commander",
            "debug",
            "moment",
            "request",
            "typescript",
            "webpack",
            "vue",
            "jquery",
            "next",
            "eslint",
            "prettier",
            "dotenv",
            "uuid",
            "yargs",
            "async",
            "bluebird",
            "underscore",
            "body-parser",
            "cross-env",
            "colors",
            "node-fetch",
            "mongoose",
            "socket.io",
            "jsonwebtoken",
            "bcrypt",
            "babel-core",
            "electron",
            "rxjs",
            "tslib",
            "semver",
            "glob",
            "minimist",
            "ws",
            "nodemon",
        ],
        "PyPI" => &[
            "requests",
            "numpy",
            "pandas",
            "urllib3",
            "boto3",
            "setuptools",
            "django",
            "flask",
            "pyyaml",
            "cryptography",
            "pillow",
            "scipy",
            "matplotlib",
            "tensorflow",
            "torch",
            "beautifulsoup4",
            "selenium",
            "pytest",
            "sqlalchemy",
            "jinja2",
            "colorama",
            "certifi",
            "idna",
            "six",
            "python-dateutil",
            "pip",
            "wheel",
            "scikit-learn",
            "openai",
            "fastapi",
            "pydantic",
            "httpx",
            "aiohttp",
            "psycopg2",
            "redis",
            "celery",
            "paramiko",
            "jwt",
            "pyjwt",
            "click",
        ],
        "crates.io" => &[
            "serde",
            "serde_json",
            "tokio",
            "rand",
            "clap",
            "regex",
            "log",
            "anyhow",
            "thiserror",
            "reqwest",
            "hyper",
            "futures",
            "chrono",
            "libc",
            "syn",
            "quote",
            "proc-macro2",
            "lazy_static",
            "once_cell",
            "bytes",
            "tracing",
            "itertools",
            "base64",
            "uuid",
            "url",
            "sha2",
            "rustls",
            "openssl",
            "env_logger",
            "toml",
        ],
        "RubyGems" => &[
            "rails",
            "rake",
            "bundler",
            "rack",
            "nokogiri",
            "json",
            "rspec",
            "puma",
            "devise",
            "sinatra",
            "activesupport",
            "thor",
            "minitest",
            "rest-client",
            "faraday",
        ],
        _ => &[],
    }
}

fn normalize(eco: &str, name: &str) -> String {
    let n = name.to_ascii_lowercase();
    match eco {
        // PEP 503: a run of -, _ and . is one -.
        "PyPI" => {
            let mut out = String::with_capacity(n.len());
            for c in n.chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !out.ends_with('-') {
                        out.push('-');
                    }
                } else {
                    out.push(c);
                }
            }
            out
        }
        "crates.io" => n.replace('_', "-"),
        _ => n,
    }
}

/// Optimal string alignment distance: insert, delete, substitute, or swap
/// two adjacent characters ("reqeusts") each cost one.
fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[a.len()][b.len()]
}

/// The popular package this name imitates, if any.
pub fn lookalike(eco: &str, name: &str) -> Option<&'static str> {
    let n = normalize(eco, name);
    let list = popular(eco);
    if list.iter().any(|p| normalize(eco, p) == n) {
        return None;
    }
    // Separators added or dropped: "lo-dash", "pythondateutil".
    let squash = |s: &str| s.replace(['-', '_', '.'], "");
    for p in list {
        let pn = normalize(eco, p);
        let max = if pn.len() >= 8 { 2 } else { 1 };
        if pn.len() >= 4 && (distance(&n, &pn) <= max || squash(&n) == squash(&pn)) {
            return Some(p);
        }
    }
    None
}

fn canonical_eco(eco: &str) -> Result<&'static str> {
    Ok(match eco.to_ascii_lowercase().as_str() {
        "npm" => "npm",
        "pypi" | "pip" => "PyPI",
        "crates.io" | "cargo" | "crates" => "crates.io",
        "rubygems" | "gem" => "RubyGems",
        "go" => "Go",
        "maven" => "Maven",
        "nuget" => "NuGet",
        "packagist" | "composer" => "Packagist",
        _ => bail!("unknown ecosystem {eco:?}"),
    })
}

struct Advisories {
    /// Malware that affects the version asked about, or every version.
    malware: Vec<String>,
    /// Malware in only some versions, when no version was given: the
    /// takeover releases of a real package (chalk 5.6.1).
    malware_some: Vec<String>,
    vulns: Vec<String>,
}

fn classify(resp: &Value, eco: &str, name: &str, version_given: bool) -> Advisories {
    let mut a = Advisories {
        malware: Vec::new(),
        malware_some: Vec::new(),
        vulns: Vec::new(),
    };
    for v in resp["vulns"].as_array().into_iter().flatten() {
        let id = v["id"].as_str().unwrap_or("?").to_string();
        let summary = v["summary"].as_str().unwrap_or("").to_string();
        let line = if summary.is_empty() {
            id.clone()
        } else {
            format!("{id}: {summary}")
        };
        if !supply::is_malware(v) {
            a.vulns.push(line);
        } else if version_given || affects_all_versions(v, eco, name) {
            a.malware.push(line);
        } else {
            let versions: Vec<&str> = affected(v, eco, name)
                .into_iter()
                .flat_map(|x| x["versions"].as_array().into_iter().flatten())
                .filter_map(Value::as_str)
                .take(5)
                .collect();
            a.malware_some.push(if versions.is_empty() {
                line
            } else {
                format!("{line} ({})", versions.join(", "))
            });
        }
    }
    a
}

/// The advisory's `affected` entries for `name`, compared the way the
/// registry compares names (PyPI `My_Pkg` is `my-pkg`). When none matches,
/// all of them: an entry we can't place is never read as "other versions".
fn affected<'a>(v: &'a Value, eco: &str, name: &str) -> Vec<&'a Value> {
    let all: Vec<&Value> = v["affected"].as_array().into_iter().flatten().collect();
    let want = normalize(eco, name);
    let mine: Vec<&Value> = all
        .iter()
        .copied()
        .filter(|a| a["package"]["name"].as_str().map(|n| normalize(eco, n)) == Some(want.clone()))
        .collect();
    if mine.is_empty() { all } else { mine }
}

/// The advisory covers every version of `name`: a range from 0 that never
/// ends, as for a package that was malware from the start.
fn affects_all_versions(v: &Value, eco: &str, name: &str) -> bool {
    affected(v, eco, name)
        .into_iter()
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .any(|r| {
            let events: Vec<&Value> = r["events"].as_array().into_iter().flatten().collect();
            events.iter().any(|e| e["introduced"].as_str() == Some("0"))
                && !events.iter().any(|e| {
                    e.get("fixed").is_some()
                        || e.get("last_affected").is_some()
                        || e.get("limit").is_some()
                })
        })
}

fn query_osv(eco: &str, name: &str, version: Option<&str>) -> Result<Value> {
    let mut body = json!({"package": {"name": name, "ecosystem": eco}});
    if let Some(v) = version {
        body["version"] = json!(v);
    }
    let resp: Value = supply::agent()
        .post(OSV_QUERY)
        .send_json(&body)
        .context("querying api.osv.dev")?
        .body_mut()
        .read_json()
        .context("reading OSV response")?;
    Ok(resp)
}

pub fn check(
    eco: &str,
    name: &str,
    version: Option<&str>,
    offline: bool,
    min_age: i64,
) -> Result<u8> {
    let eco = canonical_eco(eco)?;
    let mut block = false;
    if let Some(p) = lookalike(eco, name) {
        println!("BLOCK  {name} looks like the popular package {p:?} (possible typosquat)");
        block = true;
    }
    let mut lookup_failed = false;
    if offline {
        println!("note   OSV lookup skipped (--offline)");
    } else {
        match query_osv(eco, name, version) {
            Ok(resp) => {
                let adv = classify(&resp, eco, name, version.is_some());
                for m in &adv.malware {
                    println!("BLOCK  known malicious package: {m}");
                }
                for m in &adv.malware_some {
                    println!("warn   malicious versions were published: {m}");
                }
                if !adv.malware_some.is_empty() {
                    println!("note   pass --version to check the version you install");
                }
                block |= !adv.malware.is_empty();
                let shown = adv.vulns.len().min(10);
                for v in &adv.vulns[..shown] {
                    println!("warn   {v}");
                }
                if adv.vulns.len() > shown {
                    println!("warn   ... and {} more", adv.vulns.len() - shown);
                }
                if version.is_none() && !adv.vulns.is_empty() {
                    println!(
                        "note   pass --version to see only advisories for the version you install"
                    );
                }
            }
            Err(e) => {
                // Not a pass: malware could not be ruled out.
                println!("warn   OSV lookup failed, malware not checked: {e:#}");
                lookup_failed = true;
            }
        }
    }
    if !offline && min_age > 0 {
        let t = supply::now();
        let cutoff = t - min_age;
        let (ver, age) = supply::published(&supply::agent(), eco, name, version, cutoff);
        let shown = ver.as_deref().unwrap_or("(latest)");
        match age {
            Age::At(at) if at > cutoff => {
                println!(
                    "BLOCK  {name} {shown} was published {} ago, newer than --min-age {}",
                    supply::fmt_age(t - at),
                    supply::fmt_age(min_age)
                );
                println!(
                    "       malicious new versions of real packages spread 2026's npm/PyPI worms; wait, pin an older version, or pass --min-age 0"
                );
                block = true;
            }
            Age::At(at) => println!(
                "ok     {name} {shown} published {} ago",
                supply::fmt_age(t - at)
            ),
            Age::OlderThanCutoff => println!(
                "ok     {name} {shown} older than {}",
                supply::fmt_age(min_age)
            ),
            Age::NotFound => {
                println!("note   {name} not found on the {eco} registry: release age not checked")
            }
            Age::Unsupported => {
                println!("note   release age is checked for npm and PyPI only, not {eco}")
            }
            Age::Failed(e) => {
                println!("warn   release age lookup failed: {e}");
                lookup_failed = true;
            }
        }
    }
    if block {
        return Ok(1);
    }
    if lookup_failed {
        return Ok(3);
    }
    if offline {
        println!("ok     {eco} {name}: no look-alike found (malware not checked offline)");
    } else {
        println!("ok     {eco} {name}: no malware or look-alike found");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookalikes() {
        assert_eq!(lookalike("PyPI", "reqeusts"), Some("requests"));
        assert_eq!(lookalike("PyPI", "requestss"), Some("requests"));
        assert_eq!(lookalike("npm", "lodahs"), Some("lodash"));
        assert_eq!(lookalike("npm", "cross-env"), None, "the real one");
        assert_eq!(lookalike("npm", "crossenv"), Some("cross-env"));
        assert_eq!(lookalike("PyPI", "PyYAML"), None, "case and PEP 503");
        assert_eq!(lookalike("PyPI", "python_dateutil"), None);
        assert_eq!(
            lookalike("crates.io", "serde-json"),
            None,
            "_ and - are one crate"
        );
        assert_eq!(lookalike("crates.io", "serde_jsom"), Some("serde_json"));
        assert_eq!(lookalike("npm", "left-pad"), None);
        assert_eq!(
            lookalike("npm", "ws2"),
            None,
            "short names are not compared"
        );
    }

    #[test]
    fn osv_classification() {
        let r = json!({"vulns": [
            {"id": "MAL-2024-1", "summary": "Malicious code in x"},
            {"id": "GHSA-aaaa", "summary": "ReDoS"},
            {"id": "PYSEC-1"}
        ]});
        let a = classify(&r, "npm", "x", true);
        assert_eq!(a.malware, vec!["MAL-2024-1: Malicious code in x"]);
        assert_eq!(a.vulns, vec!["GHSA-aaaa: ReDoS", "PYSEC-1"]);
        assert!(classify(&json!({}), "npm", "x", false).malware.is_empty());
    }

    #[test]
    fn malware_without_version() {
        // A takeover release of a real package: only that version blocks.
        let r = json!({"vulns": [
            {"id": "MAL-2025-46969", "summary": "Malicious code in chalk (npm)",
             "affected": [{"package": {"name": "chalk"}, "versions": ["5.6.1"]}]},
            {"id": "MAL-2022-1", "summary": "Malicious code in chalk (npm)",
             "affected": [{"package": {"name": "chalk"},
                           "ranges": [{"events": [{"introduced": "0"}, {"last_affected": "1.0.1"}]}]}]}
        ]});
        let a = classify(&r, "npm", "chalk", false);
        assert!(a.malware.is_empty());
        assert_eq!(a.malware_some.len(), 2);
        assert!(a.malware_some[0].ends_with("(5.6.1)"));
        assert_eq!(classify(&r, "npm", "chalk", true).malware.len(), 2);
        // Malware from the start: every version blocks.
        let r = json!({"vulns": [{"id": "MAL-2024-9", "affected": [{"package": {"name": "crossenvv"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}]});
        assert_eq!(classify(&r, "npm", "crossenvv", false).malware.len(), 1);
        // PyPI names compare as the registry does: Evil_Pkg is evil-pkg.
        let r = json!({"vulns": [{"id": "MAL-2025-7", "affected": [{"package": {"name": "evil-pkg"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}]});
        assert_eq!(classify(&r, "PyPI", "Evil__Pkg", false).malware.len(), 1);
        // An entry under a name we can't place still counts.
        assert_eq!(classify(&r, "npm", "other", false).malware.len(), 1);
        assert_eq!(normalize("PyPI", "My_.Pkg"), "my-pkg");
    }

    #[test]
    fn ecosystems() {
        assert_eq!(canonical_eco("pip").unwrap(), "PyPI");
        assert_eq!(canonical_eco("cargo").unwrap(), "crates.io");
        assert!(canonical_eco("cobol").is_err());
    }
}
