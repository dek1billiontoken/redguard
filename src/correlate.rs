//! Multi-source behavioral correlation (`redguard correlate`).
//!
//! Correlates JSONL alert streams emitted by `proxy`, `web-watch`, `ssh-watch`,
//! `proc-watch`, `kernel-watch`, `fim`, and `self-check` within a configurable
//! time window into higher-confidence multi-stage security incidents, and
//! optionally correlates runtime attacks against static `reddog-report.json`
//! findings for active-exploitation triage.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::notify;

pub const DEFAULT_WINDOW_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalKind {
    WebAttack,
    Honeypot,
    SshAttack,
    ProcSpawn,
    FimChange,
    SelfTamper,
}

#[derive(Debug, Clone)]
pub struct Signal {
    pub kind: SignalKind,
    pub actor: String,
    pub detail: String,
    /// Optional Unix epoch timestamp in seconds for time-window correlation.
    pub ts_secs: Option<u64>,
    /// Normalized attack classes inferred from this runtime signal
    /// (`sqli`, `xss`, `cmdi`, `traversal`, `ssrf`, `xxe`, `ssti`, `auth`, `secrets`, `webshell`).
    pub attack_classes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReddogFinding {
    pub rule_id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub attack_classes: Vec<String>,
}

impl ReddogFinding {
    pub fn label(&self) -> String {
        if self.location.is_empty() {
            self.rule_id.clone()
        } else {
            format!("{} ({})", self.rule_id, self.location)
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub id: String,
    pub severity: String,
    pub rule: String,
    pub actor: String,
    pub signals: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub active_exploitation: bool,
    #[serde(default)]
    pub matched_static_findings: Vec<String>,
}

fn extract_ts(v: &Value) -> Option<u64> {
    v.get("ts")
        .or_else(|| v.get("ts_secs"))
        .or_else(|| v.get("timestamp"))
        .and_then(|x| x.as_u64())
}

fn within_window(a: Option<u64>, b: Option<u64>, window_secs: u64) -> bool {
    match (a, b) {
        (Some(ta), Some(tb)) => ta.abs_diff(tb) <= window_secs,
        // Untimed legacy lines still correlate together.
        _ => true,
    }
}

fn extract_cwe_numbers(raw: &str) -> Vec<u32> {
    let upper = raw.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if upper[i..].starts_with("CWE-") {
            let start = i + 4;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && let Ok(num) = upper[start..end].parse::<u32>()
            {
                out.push(num);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    if out.is_empty()
        && let Ok(num) = upper.trim().parse::<u32>()
    {
        out.push(num);
    }
    out
}

fn map_cwe_to_class(cwe_num: u32) -> Option<&'static str> {
    match cwe_num {
        89 => Some("sqli"),
        79 | 80 => Some("xss"),
        77 | 78 | 88 | 94 | 95 => Some("cmdi"),
        22 | 23 | 36 | 73 | 98 => Some("traversal"),
        918 => Some("ssrf"),
        611 | 776 => Some("xxe"),
        1336 => Some("ssti"),
        287 | 288 | 306 | 307 | 328 | 347 | 639 | 862 | 863 => Some("auth"),
        200 | 312 | 321 | 522 | 532 | 538 | 798 => Some("secrets"),
        434 => Some("webshell"),
        _ => None,
    }
}

/// Maps a static `reddog` finding (`rule_id`, CWE strings, and `title`) to
/// normalized attack classes (`sqli`, `xss`, `cmdi`, `traversal`, `ssrf`,
/// `xxe`, `ssti`, `auth`, `secrets`, `webshell`).
pub fn map_static_finding_classes(rule_id: &str, cwes: &[String], title: &str) -> Vec<String> {
    let mut classes: BTreeSet<&'static str> = BTreeSet::new();

    for cwe in cwes {
        for num in extract_cwe_numbers(cwe) {
            if let Some(cls) = map_cwe_to_class(num) {
                classes.insert(cls);
            }
        }
    }

    let rid = rule_id.to_ascii_lowercase();
    let ttl = title.to_ascii_lowercase();

    if rid.contains("sqli") || rid.contains("sql") {
        classes.insert("sqli");
    }
    if rid.contains("xss")
        || rid.contains("innerhtml")
        || rid.contains("dangerouslysetinnerhtml")
        || rid.contains("script-inject")
    {
        classes.insert("xss");
    }
    if rid.contains("webshell")
        || rid.contains("file-upload")
        || rid.contains("unrestricted-upload")
    {
        classes.insert("webshell");
    }
    if rid.contains("cmdi")
        || rid.contains("cmd")
        || rid.contains("command")
        || rid.contains("exec")
        || rid.contains("rce")
        || rid.contains("subprocess")
        || rid.contains("popen")
        || rid.contains("shell-inject")
        || (rid.contains("shell") && !rid.contains("webshell"))
    {
        classes.insert("cmdi");
    }
    if rid.contains("travers")
        || rid.contains("lfi")
        || rid.contains("path-inject")
        || rid.contains("dotdot")
        || rid.contains("zip-slip")
    {
        classes.insert("traversal");
    }
    if rid.contains("ssrf") {
        classes.insert("ssrf");
    }
    if rid.contains("xxe") || rid.contains("xml-external") || rid.contains("xml-entity") {
        classes.insert("xxe");
    }
    if rid.contains("ssti")
        || rid.contains("template-inject")
        || rid.contains("jinja")
        || rid.contains("twig")
        || (ttl.contains("template") && ttl.contains("inject"))
    {
        classes.insert("ssti");
    }
    if rid.contains("jwt")
        || rid.contains("auth")
        || rid.contains("idor")
        || rid.contains("weak-hash")
        || rid.contains("md5")
        || rid.contains("sha1")
        || rid.contains("access-control")
        || rid.contains("csrf")
    {
        classes.insert("auth");
    }
    if rid.contains("secret")
        || rid.contains("hardcoded")
        || rid.contains("credential")
        || rid.contains("api-key")
        || rid.contains("apikey")
        || rid.contains("aws-key")
        || rid.contains("private-key")
        || rid.contains("passwd")
        || rid.contains("dotenv")
    {
        classes.insert("secrets");
    }

    classes.into_iter().map(str::to_string).collect()
}

/// Parses a `reddog-report.json` payload into normalized `ReddogFinding` items.
pub fn parse_reddog_report_str(text: &str) -> Result<Vec<ReddogFinding>> {
    let v: Value = serde_json::from_str(text).context("parsing reddog JSON report")?;
    let Some(arr) = v.get("findings").and_then(|x| x.as_array()) else {
        bail!("reddog report JSON is missing a 'findings' array");
    };

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let rule_id = obj
            .get("rule_id")
            .or_else(|| obj.get("id"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if rule_id.is_empty() {
            continue;
        }
        let severity = obj
            .get("severity")
            .and_then(|x| x.as_str())
            .unwrap_or("MEDIUM")
            .to_string();
        let mut cwes = Vec::new();
        if let Some(cwe_val) = obj.get("cwe") {
            if let Some(s) = cwe_val.as_str() {
                if !s.trim().is_empty() {
                    cwes.push(s.trim().to_string());
                }
            } else if let Some(list) = cwe_val.as_array() {
                for entry in list {
                    if let Some(s) = entry.as_str()
                        && !s.trim().is_empty()
                    {
                        cwes.push(s.trim().to_string());
                    }
                }
            }
        }
        let cwe = if cwes.is_empty() {
            None
        } else {
            Some(cwes.join(","))
        };
        let title = obj
            .get("title")
            .or_else(|| obj.get("message"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let location = obj
            .get("location")
            .and_then(|loc| {
                loc.as_str().or_else(|| {
                    loc.get("path")
                        .or_else(|| loc.get("file"))
                        .and_then(|x| x.as_str())
                })
            })
            .or_else(|| {
                obj.get("path")
                    .or_else(|| obj.get("file"))
                    .and_then(|x| x.as_str())
            })
            .unwrap_or("")
            .to_string();
        let attack_classes = map_static_finding_classes(&rule_id, &cwes, &title);
        out.push(ReddogFinding {
            rule_id,
            severity,
            cwe,
            title,
            location,
            attack_classes,
        });
    }
    Ok(out)
}

/// Loads a `reddog-report.json` file from disk.
pub fn load_reddog_report(path: &Path) -> Result<Vec<ReddogFinding>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading reddog report {}", path.display()))?;
    parse_reddog_report_str(&text)
        .with_context(|| format!("loading reddog report {}", path.display()))
}

fn classify_runtime_tokens(tokens: &[&str], context: &str) -> Vec<String> {
    let mut classes: BTreeSet<&'static str> = BTreeSet::new();
    let ctx_lower = context.to_ascii_lowercase();

    for tok in tokens {
        let t = tok.to_ascii_lowercase();
        if t.contains("sqli") || t.contains("942100") || t.contains("sql") {
            classes.insert("sqli");
        }
        if t.contains("xss") || t.contains("941100") {
            classes.insert("xss");
        }
        if t.contains("webshell") {
            classes.insert("webshell");
        }
        if t.contains("ssti") {
            classes.insert("ssti");
        }
        if t.contains("cmdi")
            || t.contains("injection")
            || t.contains(":rce")
            || t.contains("932100")
            || t.contains("rce")
        {
            classes.insert("cmdi");
            if ctx_lower.contains("{{")
                || ctx_lower.contains("${7*7}")
                || ctx_lower.contains("#{7*7}")
                || ctx_lower.contains("ssti")
            {
                classes.insert("ssti");
            }
        }
        if t.contains("traversal")
            || t.contains(":lfi")
            || t.contains("lfi")
            || t.contains("930100")
        {
            classes.insert("traversal");
        }
        if t.contains("ssrf") || t.contains("931100") {
            classes.insert("ssrf");
        }
        if t.contains("xxe") || t.contains("933100") {
            classes.insert("xxe");
        }
        if t.contains("jwt")
            || t.contains("943100")
            || t.contains("idor")
            || t.contains("auth")
            || t.contains("login")
            || t.contains("ssh-watch")
        {
            classes.insert("auth");
        }
        if t.contains("response-dlp")
            || t.contains("probe")
            || t.contains("secret")
            || t.contains("credential")
        {
            classes.insert("secrets");
        }
    }

    if ctx_lower.contains("/.env") || ctx_lower.contains("/.git") {
        classes.insert("secrets");
    }

    classes.into_iter().map(str::to_string).collect()
}

pub fn parse_jsonl_line(line: &str) -> Option<Signal> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let v: Value = serde_json::from_str(trimmed).ok()?;
    let ts_secs = extract_ts(&v);

    // Format 1: `redguard proxy --json` (`ProxyEvent`) or hub live proxy stream (`ip` + `reasons`)
    if let Some(reasons) = v.get("reasons").and_then(|r| r.as_array()) {
        let actor = v
            .get("client_ip")
            .or_else(|| v.get("ip"))
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string();
        let names: Vec<&str> = reasons.iter().filter_map(|r| r.as_str()).collect();
        let kind = if names.contains(&"honeypot") {
            SignalKind::Honeypot
        } else {
            SignalKind::WebAttack
        };
        let target = v.get("target").and_then(|x| x.as_str()).unwrap_or("");
        let attack_classes = classify_runtime_tokens(&names, target);
        return Some(Signal {
            kind,
            actor,
            detail: format!("proxy({}): {}", names.join(","), target),
            ts_secs,
            attack_classes,
        });
    }

    // Format 2: `redguard proc-watch --json` (`Finding`) or `kernel-watch --json`
    if let (Some(parent), Some(child)) = (
        v.get("parent_name")
            .or_else(|| v.get("parent_comm"))
            .and_then(|x| x.as_str()),
        v.get("child_name")
            .or_else(|| v.get("comm"))
            .and_then(|x| x.as_str()),
    ) {
        let cmd = v
            .get("cmdline")
            .or_else(|| v.get("exec_path"))
            .and_then(|x| x.as_str())
            .unwrap_or(child);
        return Some(Signal {
            kind: SignalKind::ProcSpawn,
            actor: "host".into(),
            detail: format!("proc({parent}->{child}): {cmd}"),
            ts_secs,
            attack_classes: vec!["cmdi".into()],
        });
    }

    // Format 3: `redguard self-check --json` (`SelfReport`)
    if v.get("exe").is_some() && v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
        let path = v["exe"]["path"].as_str().unwrap_or("redguard");
        return Some(Signal {
            kind: SignalKind::SelfTamper,
            actor: "host".into(),
            detail: format!("self-check failed: {path}"),
            ts_secs,
            attack_classes: Vec::new(),
        });
    }

    // Format 4: `redguard fim check --json` (`Changes`)
    if let (Some(added), Some(modified)) = (
        v.get("added").and_then(|x| x.as_array()),
        v.get("modified").and_then(|x| x.as_array()),
    ) && (!added.is_empty() || !modified.is_empty())
    {
        return Some(Signal {
            kind: SignalKind::FimChange,
            actor: "host".into(),
            detail: format!("fim(added={}, modified={})", added.len(), modified.len()),
            ts_secs,
            attack_classes: vec!["webshell".into()],
        });
    }

    // Format 5: Generic `AUDIT` / webhook JSON event (`kind`, `target`, `reason`)
    if let Some(kind_str) = v.get("kind").and_then(|x| x.as_str()) {
        let actor = v
            .get("target")
            .and_then(|x| x.as_str())
            .unwrap_or("host")
            .to_string();
        let reason = v.get("reason").and_then(|x| x.as_str()).unwrap_or(kind_str);
        let kind = match kind_str {
            "proc-watch" | "kernel-watch" => SignalKind::ProcSpawn,
            "fim" => SignalKind::FimChange,
            "self-check" => SignalKind::SelfTamper,
            "ssh-watch" => SignalKind::SshAttack,
            _ if reason.contains("honeypot") => SignalKind::Honeypot,
            _ => SignalKind::WebAttack,
        };
        let mut tokens: Vec<&str> = reason
            .split([',', ';', ' ', '[', ']'])
            .filter(|s| !s.is_empty())
            .collect();
        tokens.push(kind_str);
        let mut attack_classes = classify_runtime_tokens(&tokens, reason);
        if kind == SignalKind::ProcSpawn && !attack_classes.iter().any(|c| c == "cmdi") {
            attack_classes.push("cmdi".into());
        }
        return Some(Signal {
            kind,
            actor,
            detail: format!("{kind_str}: {reason}"),
            ts_secs,
            attack_classes,
        });
    }

    None
}

/// Returns the deduplicated static finding labels matching the given signal's
/// attack classes.
pub fn match_static_findings(
    signals: &[&Signal],
    static_findings: &[ReddogFinding],
) -> (Vec<String>, Vec<String>) {
    if static_findings.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut matched_classes: BTreeSet<String> = BTreeSet::new();
    let mut matched_labels: BTreeSet<String> = BTreeSet::new();

    for sig in signals {
        for cls in &sig.attack_classes {
            for f in static_findings {
                if f.attack_classes.iter().any(|fc| fc == cls) {
                    matched_classes.insert(cls.clone());
                    matched_labels.insert(f.label());
                }
            }
        }
    }

    (
        matched_classes.into_iter().collect(),
        matched_labels.into_iter().collect(),
    )
}

#[allow(dead_code)]
pub fn correlate_signals_window(signals: &[Signal], window_secs: u64) -> Vec<Incident> {
    correlate_signals_with_static(signals, window_secs, &[])
}

pub fn correlate_signals_with_static(
    signals: &[Signal],
    window_secs: u64,
    static_findings: &[ReddogFinding],
) -> Vec<Incident> {
    let mut incidents = Vec::new();
    let web_sigs: Vec<&Signal> = signals
        .iter()
        .filter(|s| matches!(s.kind, SignalKind::WebAttack | SignalKind::Honeypot))
        .collect();
    let proc_sigs: Vec<&Signal> = signals
        .iter()
        .filter(|s| s.kind == SignalKind::ProcSpawn)
        .collect();
    let fim_sigs: Vec<&Signal> = signals
        .iter()
        .filter(|s| s.kind == SignalKind::FimChange)
        .collect();
    let self_sigs: Vec<&Signal> = signals
        .iter()
        .filter(|s| s.kind == SignalKind::SelfTamper)
        .collect();

    if !self_sigs.is_empty() {
        incidents.push(Incident {
            id: "INC-SELF-TAMPER".into(),
            severity: "critical".into(),
            rule: "security_agent_tampering".into(),
            actor: "host".into(),
            signals: self_sigs.iter().map(|s| s.detail.clone()).collect(),
            summary: "Security agent binary/config integrity failure detected".into(),
            active_exploitation: false,
            matched_static_findings: Vec::new(),
        });
    }

    // Web/Honeypot + ProcSpawn within `window_secs`
    let rce_pair = web_sigs.iter().find_map(|w| {
        proc_sigs
            .iter()
            .find(|p| within_window(w.ts_secs, p.ts_secs, window_secs))
            .map(|p| (*w, *p))
    });
    if let Some((w, p)) = rce_pair {
        let (_, matched) = match_static_findings(&[w, p], static_findings);
        let active = !matched.is_empty();
        incidents.push(Incident {
            id: "INC-RCE-CHAIN".into(),
            severity: if active { "CRITICAL" } else { "critical" }.into(),
            rule: "active_exploitation_chain".into(),
            actor: "host".into(),
            signals: vec![w.detail.clone(), p.detail.clone()],
            summary: format!(
                "Web attack correlated with suspicious child process spawn within {window_secs}s (likely RCE)"
            ),
            active_exploitation: active,
            matched_static_findings: matched,
        });
    }

    // (Web or Proc) + FIM within `window_secs`
    let fim_pair = fim_sigs.iter().find_map(|f| {
        web_sigs
            .iter()
            .chain(proc_sigs.iter())
            .find(|e| within_window(e.ts_secs, f.ts_secs, window_secs))
            .map(|e| (*e, *f))
    });
    if let Some((e, f)) = fim_pair {
        let (_, matched) = match_static_findings(&[e, f], static_findings);
        let active = !matched.is_empty();
        incidents.push(Incident {
            id: "INC-POST-EXPLOIT-FIM".into(),
            severity: if active { "CRITICAL" } else { "critical" }.into(),
            rule: "post_exploitation_tampering".into(),
            actor: "host".into(),
            signals: vec![f.detail.clone(), e.detail.clone()],
            summary: format!(
                "Runtime attack correlated with unauthorized file integrity modification within {window_secs}s"
            ),
            active_exploitation: active,
            matched_static_findings: matched,
        });
    }

    // Multi-vector single attacker IP within `window_secs`
    let mut by_actor: BTreeMap<&str, Vec<&Signal>> = BTreeMap::new();
    for s in signals {
        if s.actor != "host"
            && matches!(
                s.kind,
                SignalKind::WebAttack | SignalKind::Honeypot | SignalKind::SshAttack
            )
        {
            by_actor.entry(&s.actor).or_default().push(s);
        }
    }
    let mut elevated_actors: BTreeSet<String> = BTreeSet::new();
    for (actor, evs) in by_actor {
        let mut matched_kinds: BTreeSet<&str> = BTreeSet::new();
        let mut matched_details = Vec::new();
        let mut matched_sigs: Vec<&Signal> = Vec::new();
        for (i, a) in evs.iter().enumerate() {
            for b in &evs[i + 1..] {
                if a.kind != b.kind && within_window(a.ts_secs, b.ts_secs, window_secs) {
                    matched_kinds.insert(kind_label(&a.kind));
                    matched_kinds.insert(kind_label(&b.kind));
                    if !matched_details.contains(&a.detail) {
                        matched_details.push(a.detail.clone());
                        matched_sigs.push(*a);
                    }
                    if !matched_details.contains(&b.detail) {
                        matched_details.push(b.detail.clone());
                        matched_sigs.push(*b);
                    }
                }
            }
        }
        if matched_kinds.len() >= 2 {
            let (_, matched_static) = match_static_findings(&matched_sigs, static_findings);
            let active = !matched_static.is_empty();
            if active {
                elevated_actors.insert(actor.to_string());
            }
            incidents.push(Incident {
                id: format!("INC-MULTI-STAGE-{actor}"),
                severity: if active { "CRITICAL" } else { "high" }.into(),
                rule: "multi_vector_attacker".into(),
                actor: actor.to_string(),
                signals: matched_details,
                summary: format!(
                    "Single IP triggered {} distinct attack vectors within {window_secs}s ({})",
                    matched_kinds.len(),
                    matched_kinds.into_iter().collect::<Vec<_>>().join(" + ")
                ),
                active_exploitation: active,
                matched_static_findings: matched_static,
            });
        }
    }

    // Track 2: Static (reddog) <-> Runtime (redguard) correlation.
    // Even a single runtime attack event matching a known static finding class
    // emits a CRITICAL active-exploitation incident for prioritized triage.
    if !static_findings.is_empty() {
        let mut runtime_by_actor: BTreeMap<&str, Vec<&Signal>> = BTreeMap::new();
        for s in signals {
            if !s.attack_classes.is_empty() {
                runtime_by_actor.entry(&s.actor).or_default().push(s);
            }
        }
        for (actor, sigs) in runtime_by_actor {
            if elevated_actors.contains(actor) {
                continue;
            }
            let mut matched_sigs = Vec::new();
            let mut matched_classes: BTreeSet<String> = BTreeSet::new();
            let mut matched_labels: BTreeSet<String> = BTreeSet::new();
            for s in &sigs {
                let (cls, labels) = match_static_findings(&[*s], static_findings);
                if !labels.is_empty() {
                    if !matched_sigs.contains(&s.detail) {
                        matched_sigs.push(s.detail.clone());
                    }
                    matched_classes.extend(cls);
                    matched_labels.extend(labels);
                }
            }
            if !matched_labels.is_empty() {
                let cls_list: Vec<String> = matched_classes.into_iter().collect();
                let label_list: Vec<String> = matched_labels.into_iter().collect();
                incidents.push(Incident {
                    id: format!("INC-ACTIVE-EXPLOIT-{actor}"),
                    severity: "CRITICAL".into(),
                    rule: "static_runtime_exploitation".into(),
                    actor: actor.to_string(),
                    signals: matched_sigs,
                    summary: format!(
                        "Runtime {} attack matches {} static reddog finding(s) — active exploitation detected",
                        cls_list.join(", "),
                        label_list.len()
                    ),
                    active_exploitation: true,
                    matched_static_findings: label_list,
                });
            }
        }
    }

    incidents
}

fn kind_label(k: &SignalKind) -> &'static str {
    match k {
        SignalKind::WebAttack => "web_attack",
        SignalKind::Honeypot => "honeypot",
        SignalKind::SshAttack => "ssh_attack",
        SignalKind::ProcSpawn => "proc_spawn",
        SignalKind::FimChange => "fim_change",
        SignalKind::SelfTamper => "self_tamper",
    }
}

pub fn run(
    inputs: &[PathBuf],
    reddog_reports: &[PathBuf],
    window_secs: u64,
    json: bool,
    webhook: Option<&str>,
) -> Result<u8> {
    if let Some(u) = webhook {
        notify::validate(u)?;
    }
    let mut static_findings = Vec::new();
    for report_path in reddog_reports {
        static_findings.extend(load_reddog_report(report_path)?);
    }
    let mut signals = Vec::new();
    for path in inputs {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading event log {}", path.display()))?;
        for line in text.lines() {
            let candidate = line.strip_prefix("AUDIT").map(|s| s.trim()).unwrap_or(line);
            if let Some(sig) = parse_jsonl_line(candidate) {
                signals.push(sig);
            }
        }
    }
    let incidents = correlate_signals_with_static(&signals, window_secs, &static_findings);
    if json {
        println!("{}", serde_json::to_string_pretty(&incidents)?);
    } else if incidents.is_empty() {
        println!(
            "no correlated multi-stage incidents across {} signal(s)",
            signals.len()
        );
    } else {
        for inc in &incidents {
            println!(
                "[{}] {} ({}) actor={}: {}",
                inc.severity.to_uppercase(),
                inc.id,
                inc.rule,
                inc.actor,
                inc.summary
            );
            if !inc.matched_static_findings.is_empty() {
                println!(
                    "    matched static findings: {}",
                    inc.matched_static_findings.join(", ")
                );
            }
        }
    }
    for inc in &incidents {
        notify::send(
            webhook,
            "correlate",
            &inc.severity,
            &inc.actor,
            &format!("{}: {}", inc.rule, inc.summary),
            false,
            false,
        );
    }
    Ok(if incidents.is_empty() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_within_time_window_and_ignores_stale_pairs() {
        let close = [
            r#"{"ts":1000,"client_ip":"203.0.113.5","method":"GET","target":"/api/ping?host=127.0.0.1;id","reasons":["injection"],"blocked":false}"#,
            r#"{"ts":1015,"pid":4242,"ppid":100,"parent_name":"ast","child_name":"sh","cmdline":"sh -c id"}"#,
        ];
        let sigs: Vec<Signal> = close.iter().filter_map(|l| parse_jsonl_line(l)).collect();
        let incs = correlate_signals_window(&sigs, 300);
        assert!(incs.iter().any(|i| i.rule == "active_exploitation_chain"));

        // Events 2 hours apart must NOT correlate in a 300s window.
        let far = [
            r#"{"ts":1000,"client_ip":"203.0.113.5","method":"GET","target":"/api/ping?host=127.0.0.1;id","reasons":["injection"],"blocked":false}"#,
            r#"{"ts":9000,"pid":4242,"ppid":100,"parent_name":"ast","child_name":"sh","cmdline":"sh -c id"}"#,
        ];
        let far_sigs: Vec<Signal> = far.iter().filter_map(|l| parse_jsonl_line(l)).collect();
        assert!(correlate_signals_window(&far_sigs, 300).is_empty());
    }

    #[test]
    fn reddog_report_loader_maps_cwes_and_rule_ids_and_elevates_single_runtime_event() {
        let report_json = r#"{
            "findings": [
                {
                    "rule_id": "sast.rs-sql-format",
                    "severity": "HIGH",
                    "cwe": "CWE-89",
                    "title": "SQL query built via format!",
                    "location": { "path": "src/routes/auth.rs", "line": 42 }
                },
                {
                    "rule_id": "secrets.hardcoded-aws-key",
                    "severity": "CRITICAL",
                    "cwe": "CWE-798",
                    "title": "Hardcoded AWS key",
                    "location": { "file": "config/prod.toml" }
                },
                {
                    "rule_id": "sast.weak-md5-auth",
                    "severity": "MEDIUM",
                    "cwe": "CWE-328",
                    "title": "Weak password hash",
                    "location": { "path": "src/auth.rs" }
                }
            ]
        }"#;
        let findings = parse_reddog_report_str(report_json).unwrap();
        assert_eq!(findings.len(), 3);
        assert!(findings[0].attack_classes.contains(&"sqli".to_string()));
        assert_eq!(
            findings[0].label(),
            "sast.rs-sql-format (src/routes/auth.rs)"
        );
        assert!(findings[1].attack_classes.contains(&"secrets".to_string()));
        assert_eq!(
            findings[1].label(),
            "secrets.hardcoded-aws-key (config/prod.toml)"
        );
        assert!(findings[2].attack_classes.contains(&"auth".to_string()));

        // A single SQLi runtime proxy event elevates to CRITICAL active exploitation.
        let sqli_sig = parse_jsonl_line(
            r#"{"source":"proxy","ts":1700000100,"ip":"203.0.113.42","target":"/login?u=' union select 1--","reasons":["sqli","CRS-942100:sqli"],"blocked":true,"crs_score":5}"#,
        )
        .unwrap();
        assert_eq!(sqli_sig.actor, "203.0.113.42");

        // Without reddog findings, a single web attack produces 0 incidents.
        assert!(correlate_signals_window(std::slice::from_ref(&sqli_sig), 300).is_empty());

        // With reddog findings, the single matching attack emits CRITICAL active_exploitation=true.
        let incs = correlate_signals_with_static(&[sqli_sig], 300, &findings);
        assert_eq!(incs.len(), 1);
        let inc = &incs[0];
        assert_eq!(inc.severity, "CRITICAL");
        assert!(inc.active_exploitation);
        assert_eq!(
            inc.matched_static_findings,
            vec!["sast.rs-sql-format (src/routes/auth.rs)"]
        );

        // Unrelated runtime class (e.g. XSS when only SQLi/secrets/auth in static report) does NOT elevate.
        let xss_sig = parse_jsonl_line(
            r#"{"source":"proxy","ts":1700000200,"ip":"203.0.113.99","target":"/q=<script>alert(1)</script>","reasons":["xss"],"blocked":true}"#,
        )
        .unwrap();
        assert!(correlate_signals_with_static(&[xss_sig], 300, &findings).is_empty());
    }

    #[test]
    fn correlate_run_loads_reddog_report_file_and_maps_all_attack_classes() {
        let dir = tempfile::tempdir().unwrap();
        let events_path = dir.path().join("proxy.jsonl");
        let report_path = dir.path().join("reddog-report.json");
        fs::write(
            &events_path,
            r#"{"client_ip":"198.51.100.77","method":"GET","target":"/download?f=../../etc/passwd","reasons":["traversal","CRS-930100:lfi"],"blocked":true,"crs_score":5}
"#,
        )
        .unwrap();
        fs::write(
            &report_path,
            r#"{
                "findings": [
                    {"rule_id":"sast.path-traversal","severity":"HIGH","cwe":"CWE-22","title":"Path traversal","location":{"path":"src/files.rs"}},
                    {"rule_id":"sast.xss-dom","severity":"HIGH","cwe":"CWE-79","title":"XSS","location":{"path":"web/app.js"}},
                    {"rule_id":"sast.os-cmd","severity":"HIGH","cwe":"CWE-78","title":"CMDi","location":{"path":"src/run.rs"}},
                    {"rule_id":"sast.ssrf-fetch","severity":"HIGH","cwe":"CWE-918","title":"SSRF","location":{"path":"src/fetch.rs"}},
                    {"rule_id":"sast.xxe-xml","severity":"HIGH","cwe":"CWE-611","title":"XXE","location":{"path":"src/xml.rs"}},
                    {"rule_id":"sast.jinja-ssti","severity":"HIGH","cwe":"CWE-1336","title":"SSTI","location":{"path":"src/tpl.py"}},
                    {"rule_id":"sast.file-upload","severity":"HIGH","cwe":"CWE-434","title":"Upload","location":{"path":"src/up.php"}}
                ]
            }"#,
        )
        .unwrap();

        let loaded = load_reddog_report(&report_path).unwrap();
        let all_classes: BTreeSet<String> = loaded
            .iter()
            .flat_map(|f| f.attack_classes.iter().cloned())
            .collect();
        for cls in [
            "traversal",
            "xss",
            "cmdi",
            "ssrf",
            "xxe",
            "ssti",
            "webshell",
        ] {
            assert!(
                all_classes.contains(cls),
                "missing class {cls} in {all_classes:?}"
            );
        }

        // Without reddog report: single event -> exit 0 (no incident).
        assert_eq!(
            run(std::slice::from_ref(&events_path), &[], 300, true, None).unwrap(),
            0
        );
        // With reddog report: matching CWE-22 elevates to CRITICAL -> exit 1.
        assert_eq!(
            run(
                std::slice::from_ref(&events_path),
                std::slice::from_ref(&report_path),
                300,
                true,
                None
            )
            .unwrap(),
            1
        );
    }
}
