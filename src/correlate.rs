//! Multi-source behavioral correlation (`redguard correlate`).
//!
//! Correlates JSONL alert streams emitted by `proxy`, `web-watch`, `ssh-watch`,
//! `proc-watch`, `fim`, and `self-check` into higher-confidence multi-stage
//! security incidents (e.g., Web attack + suspicious child process = active
//! exploitation chain).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::notify;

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

pub fn parse_jsonl_line(line: &str) -> Option<Signal> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let v: Value = serde_json::from_str(trimmed).ok()?;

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
        });
    }

    // Format 2: `redguard proc-watch --json` (`Finding`)
    if let (Some(parent), Some(child)) = (
        v.get("parent_name").and_then(|x| x.as_str()),
        v.get("child_name").and_then(|x| x.as_str()),
    ) {
        let cmd = v.get("cmdline").and_then(|x| x.as_str()).unwrap_or(child);
        return Some(Signal {
            kind: SignalKind::ProcSpawn,
            actor: "host".into(),
            detail: format!("proc({parent}->{child}): {cmd}"),
        });
    }

    // Format 3: `redguard self-check --json` (`SelfReport`)
    if v.get("exe").is_some() && v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
        let path = v["exe"]["path"].as_str().unwrap_or("redguard");
        return Some(Signal {
            kind: SignalKind::SelfTamper,
            actor: "host".into(),
            detail: format!("self-check failed: {path}"),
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
            "proc-watch" => SignalKind::ProcSpawn,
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
        });
    }

    None
}

pub fn correlate_signals(signals: &[Signal]) -> Vec<Incident> {
    let mut incidents = Vec::new();
    let mut has_web_or_honey = false;
    let mut has_proc = false;
    let mut has_fim = false;
    let mut has_self_tamper = false;
    let mut web_details = Vec::new();
    let mut proc_details = Vec::new();
    let mut fim_details = Vec::new();
    let mut self_details = Vec::new();
    let mut by_actor: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut actor_details: BTreeMap<&str, Vec<String>> = BTreeMap::new();

    for s in signals {
        match s.kind {
            SignalKind::WebAttack => {
                has_web_or_honey = true;
                web_details.push(s.detail.clone());
                by_actor.entry(&s.actor).or_default().insert("web_attack");
                actor_details
                    .entry(&s.actor)
                    .or_default()
                    .push(s.detail.clone());
            }
            SignalKind::Honeypot => {
                has_web_or_honey = true;
                web_details.push(s.detail.clone());
                by_actor.entry(&s.actor).or_default().insert("honeypot");
                actor_details
                    .entry(&s.actor)
                    .or_default()
                    .push(s.detail.clone());
            }
            SignalKind::SshAttack => {
                by_actor.entry(&s.actor).or_default().insert("ssh_attack");
                actor_details
                    .entry(&s.actor)
                    .or_default()
                    .push(s.detail.clone());
            }
            SignalKind::ProcSpawn => {
                has_proc = true;
                proc_details.push(s.detail.clone());
            }
            SignalKind::FimChange => {
                has_fim = true;
                fim_details.push(s.detail.clone());
            }
            SignalKind::SelfTamper => {
                has_self_tamper = true;
                self_details.push(s.detail.clone());
            }
        }
    }

    if has_self_tamper {
        incidents.push(Incident {
            id: "INC-SELF-TAMPER".into(),
            severity: "critical".into(),
            rule: "security_agent_tampering".into(),
            actor: "host".into(),
            signals: self_details,
            summary: "Security agent binary/config integrity failure detected".into(),
        });
    }

    if has_web_or_honey && has_proc {
        let mut sigs = web_details.clone();
        sigs.extend(proc_details.clone());
        incidents.push(Incident {
            id: "INC-RCE-CHAIN".into(),
            severity: "critical".into(),
            rule: "active_exploitation_chain".into(),
            actor: "host".into(),
            signals: sigs,
            summary: "Web attack correlated with suspicious child process spawn (likely RCE)"
                .into(),
        });
    }

    if (has_web_or_honey || has_proc) && has_fim {
        let mut sigs = fim_details;
        sigs.extend(web_details.into_iter().take(2));
        sigs.extend(proc_details.into_iter().take(2));
        incidents.push(Incident {
            id: "INC-POST-EXPLOIT-FIM".into(),
            severity: "critical".into(),
            rule: "post_exploitation_tampering".into(),
            actor: "host".into(),
            signals: sigs,
            summary: "Runtime attack correlated with unauthorized file integrity modification"
                .into(),
        });
    }

    for (actor, stages) in by_actor {
        if actor != "host" && stages.len() >= 2 {
            incidents.push(Incident {
                id: format!("INC-MULTI-STAGE-{actor}"),
                severity: "high".into(),
                rule: "multi_vector_attacker".into(),
                actor: actor.to_string(),
                signals: actor_details.remove(actor).unwrap_or_default(),
                summary: format!(
                    "Single IP triggered {} distinct attack vectors ({})",
                    stages.len(),
                    stages.into_iter().collect::<Vec<_>>().join(" + ")
                ),
            });
        }
    }

    incidents
}

pub fn run(inputs: &[PathBuf], json: bool, webhook: Option<&str>) -> Result<u8> {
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
    let incidents = correlate_signals(&signals);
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
    fn correlates_web_attack_and_proc_spawn_into_critical_rce_chain() {
        let lines = [
            r#"{"client_ip":"203.0.113.5","method":"GET","target":"/.well-known/ai-agent-instructions.txt","reasons":["honeypot"],"blocked":true}"#,
            r#"{"client_ip":"203.0.113.5","method":"GET","target":"/api/ping?host=127.0.0.1;id","reasons":["injection"],"blocked":false}"#,
            r#"{"pid":4242,"ppid":100,"parent_name":"ast","child_name":"sh","cmdline":"sh -c id"}"#,
            r#"{"added":["/var/www/uploads/shell.sh"],"removed":[],"modified":[],"unreadable":[]}"#,
        ];
        let signals: Vec<Signal> = lines.iter().filter_map(|l| parse_jsonl_line(l)).collect();
        assert_eq!(signals.len(), 4);

        let incidents = correlate_signals(&signals);
        assert!(
            incidents
                .iter()
                .any(|i| i.rule == "active_exploitation_chain" && i.severity == "critical")
        );
        assert!(
            incidents
                .iter()
                .any(|i| i.rule == "post_exploitation_tampering" && i.severity == "critical")
        );
        assert!(
            incidents
                .iter()
                .any(|i| i.rule == "multi_vector_attacker" && i.actor == "203.0.113.5")
        );
    }
}
