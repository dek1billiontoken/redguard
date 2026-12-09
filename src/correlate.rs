//! Multi-source behavioral correlation (`redguard correlate`).
//!
//! Correlates JSONL alert streams emitted by `proxy`, `web-watch`, `ssh-watch`,
//! `proc-watch`, `kernel-watch`, `fim`, and `self-check` within a configurable
//! time window into higher-confidence multi-stage security incidents.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Serialize;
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
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub id: String,
    pub severity: String,
    pub rule: String,
    pub actor: String,
    pub signals: Vec<String>,
    pub summary: String,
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

pub fn parse_jsonl_line(line: &str) -> Option<Signal> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let v: Value = serde_json::from_str(trimmed).ok()?;
    let ts_secs = extract_ts(&v);

    // Format 1: `redguard proxy --json` (`ProxyEvent`)
    if let Some(reasons) = v.get("reasons").and_then(|r| r.as_array()) {
        let actor = v
            .get("client_ip")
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
        return Some(Signal {
            kind,
            actor,
            detail: format!("proxy({}): {}", names.join(","), target),
            ts_secs,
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
        return Some(Signal {
            kind,
            actor,
            detail: format!("{kind_str}: {reason}"),
            ts_secs,
        });
    }

    None
}

pub fn correlate_signals_window(signals: &[Signal], window_secs: u64) -> Vec<Incident> {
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
        incidents.push(Incident {
            id: "INC-RCE-CHAIN".into(),
            severity: "critical".into(),
            rule: "active_exploitation_chain".into(),
            actor: "host".into(),
            signals: vec![w.detail.clone(), p.detail.clone()],
            summary: format!(
                "Web attack correlated with suspicious child process spawn within {window_secs}s (likely RCE)"
            ),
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
        incidents.push(Incident {
            id: "INC-POST-EXPLOIT-FIM".into(),
            severity: "critical".into(),
            rule: "post_exploitation_tampering".into(),
            actor: "host".into(),
            signals: vec![f.detail.clone(), e.detail.clone()],
            summary: format!(
                "Runtime attack correlated with unauthorized file integrity modification within {window_secs}s"
            ),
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
    for (actor, evs) in by_actor {
        let mut matched_kinds: BTreeSet<&str> = BTreeSet::new();
        let mut matched_details = Vec::new();
        for (i, a) in evs.iter().enumerate() {
            for b in &evs[i + 1..] {
                if a.kind != b.kind && within_window(a.ts_secs, b.ts_secs, window_secs) {
                    matched_kinds.insert(kind_label(&a.kind));
                    matched_kinds.insert(kind_label(&b.kind));
                    if !matched_details.contains(&a.detail) {
                        matched_details.push(a.detail.clone());
                    }
                    if !matched_details.contains(&b.detail) {
                        matched_details.push(b.detail.clone());
                    }
                }
            }
        }
        if matched_kinds.len() >= 2 {
            incidents.push(Incident {
                id: format!("INC-MULTI-STAGE-{actor}"),
                severity: "high".into(),
                rule: "multi_vector_attacker".into(),
                actor: actor.to_string(),
                signals: matched_details,
                summary: format!(
                    "Single IP triggered {} distinct attack vectors within {window_secs}s ({})",
                    matched_kinds.len(),
                    matched_kinds.into_iter().collect::<Vec<_>>().join(" + ")
                ),
            });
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

pub fn run(inputs: &[PathBuf], window_secs: u64, json: bool, webhook: Option<&str>) -> Result<u8> {
    if let Some(u) = webhook {
        notify::validate(u)?;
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
    let incidents = correlate_signals_window(&signals, window_secs);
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
}
