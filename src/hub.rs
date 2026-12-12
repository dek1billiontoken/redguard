//! Enterprise central management hub (`redguard hub`).
//!
//! Receives JSONL alert events from multiple `redguard` agents over HTTP
//! (`POST /api/v1/ingest`), accepts static `reddog-report.json` uploads
//! (`POST /api/v1/reddog`), and provides fleet-wide status and correlated
//! cross-host / static-runtime incident queries (`GET /api/v1/status`,
//! `GET /api/v1/incidents`).
//!
//! Hardened for production:
//! - Per-agent scoped bearer tokens (`--agent-token HOST=TOKEN`) enforcing host identity
//! - Fail-closed append-only JSONL persistence (`--state PATH`) with `sync_data()`
//!   before HTTP `200 OK` acknowledgement
//! - Bounded storage & retention (`--max-state-bytes`, `--retention-secs`) with
//!   atomic compaction
//! - Crash recovery tolerating a truncated/corrupt trailing JSONL line on startup
//! - Time-windowed cross-host correlation (`--window-secs`, default 300s)
//! - Static (`reddog`) <-> Runtime (`redguard`) active-exploitation triage

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use crate::correlate::{self, Incident, ReddogFinding, Signal};

const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_REDDOG_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_STORED_SIGNALS: usize = 10_000;
pub const DEFAULT_MAX_STATE_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_RETENTION_SECS: u64 = 86_400;

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct IngestEnvelope {
    pub host: String,
    pub event: serde_json::Value,
}

#[derive(Deserialize, Debug)]
struct IngestPayload {
    host: String,
    #[serde(default)]
    event: Option<serde_json::Value>,
    #[serde(default)]
    events: Option<Vec<serde_json::Value>>,
}

#[derive(Serialize, Debug, Clone)]
pub struct HostSummary {
    pub host: String,
    pub events_received: usize,
    pub incidents: usize,
}

#[derive(Serialize, Debug, Clone)]
pub struct FleetIncidents {
    pub cross_host: Vec<Incident>,
    pub by_host: BTreeMap<String, Vec<Incident>>,
}

struct StoredEnvelope {
    env: IngestEnvelope,
    ts_secs: Option<u64>,
}

pub(crate) struct HubState {
    signals_by_host: BTreeMap<String, Vec<Signal>>,
    events_count: BTreeMap<String, usize>,
    history: Vec<StoredEnvelope>,
    reddog_findings: Vec<ReddogFinding>,
    state_path: Option<PathBuf>,
    window_secs: u64,
    max_state_bytes: u64,
    retention_secs: u64,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl HubState {
    pub(crate) fn open(
        state_path: Option<PathBuf>,
        window_secs: u64,
        max_state_bytes: u64,
        retention_secs: u64,
    ) -> Result<Self> {
        let mut st = HubState {
            signals_by_host: BTreeMap::new(),
            events_count: BTreeMap::new(),
            history: Vec::new(),
            reddog_findings: Vec::new(),
            state_path: state_path.clone(),
            window_secs,
            max_state_bytes: max_state_bytes.max(1024),
            retention_secs,
        };
        if let Some(path) = state_path {
            if path.is_file() {
                let file = File::open(&path)
                    .with_context(|| format!("loading hub state {}", path.display()))?;
                let lines: Vec<String> = BufReader::new(file)
                    .lines()
                    .collect::<std::io::Result<Vec<_>>>()
                    .with_context(|| format!("reading hub state {}", path.display()))?;
                let total = lines.len();
                let mut needs_repair = false;
                for (idx, line) in lines.iter().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<IngestEnvelope>(trimmed) {
                        Ok(env) => {
                            let event_str = env.event.to_string();
                            st.record_in_memory(env.clone(), &event_str);
                        }
                        Err(err) if idx + 1 == total => {
                            eprintln!(
                                "redguard hub: repairing truncated trailing state line during crash recovery: {err}"
                            );
                            needs_repair = true;
                        }
                        Err(err) => {
                            bail!(
                                "corrupt hub state line {} in {}: {err}",
                                idx + 1,
                                path.display()
                            );
                        }
                    }
                }
                if needs_repair {
                    st.compact_state_file(&path)?;
                }
                st.prune_and_compact_if_needed()?;
            } else {
                // Fail closed at startup if the configured state path cannot be created/opened.
                let f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .with_context(|| format!("creating hub state {}", path.display()))?;
                drop(f);
            }
        }
        Ok(st)
    }

    pub(crate) fn set_reddog_findings(&mut self, findings: Vec<ReddogFinding>) {
        self.reddog_findings = findings;
    }

    fn record_in_memory(&mut self, env: IngestEnvelope, raw_json: &str) -> Option<u64> {
        let sig = correlate::parse_jsonl_line(raw_json)?;
        let ts_secs = sig.ts_secs;
        let host = env.host.clone();
        *self.events_count.entry(host.clone()).or_default() += 1;
        let list = self.signals_by_host.entry(host).or_default();
        if list.len() >= MAX_STORED_SIGNALS {
            list.remove(0);
        }
        list.push(sig);
        self.history.push(StoredEnvelope { env, ts_secs });
        if self.history.len() > MAX_STORED_SIGNALS * 4 {
            let excess = self.history.len() - MAX_STORED_SIGNALS * 4;
            self.history.drain(0..excess);
        }
        Some(ts_secs.unwrap_or(0))
    }

    fn prune_expired(&mut self, now_secs: u64) {
        if self.retention_secs == 0 {
            return;
        }
        let cutoff = now_secs.saturating_sub(self.retention_secs);
        self.history
            .retain(|entry| entry.ts_secs.is_none_or(|t| t >= cutoff));
        for list in self.signals_by_host.values_mut() {
            list.retain(|sig| sig.ts_secs.is_none_or(|t| t >= cutoff));
        }
    }

    fn compact_state_file(&self, path: &Path) -> Result<()> {
        let tmp_path = path.with_extension("jsonl.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .with_context(|| format!("opening temp state {}", tmp_path.display()))?;
            for entry in &self.history {
                let line = serde_json::to_string(&entry.env)?;
                writeln!(f, "{line}")?;
            }
            f.flush()?;
            f.sync_data()?;
        }
        fs::rename(&tmp_path, path)
            .with_context(|| format!("replacing hub state {}", path.display()))?;
        Ok(())
    }

    fn prune_and_compact_if_needed(&mut self) -> Result<()> {
        let Some(path) = self.state_path.clone() else {
            return Ok(());
        };
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size > self.max_state_bytes {
            self.prune_expired(now_unix_secs());
            if self.history.len() > MAX_STORED_SIGNALS {
                let excess = self.history.len() - MAX_STORED_SIGNALS;
                self.history.drain(0..excess);
            }
            self.compact_state_file(&path)?;
        }
        Ok(())
    }

    /// Fail-closed ingestion: persists to disk (`flush` + `sync_data`) BEFORE
    /// acknowledging `200 OK` or mutating permanent in-memory state.
    fn ingest(&mut self, env: &IngestEnvelope) -> Result<bool> {
        let event_str = env.event.to_string();
        if correlate::parse_jsonl_line(&event_str).is_none() {
            return Ok(false);
        }
        if let Some(path) = self.state_path.clone() {
            let line = serde_json::to_string(env)?;
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .with_context(|| format!("opening hub state {}", path.display()))?;
            writeln!(f, "{line}")
                .with_context(|| format!("writing hub state {}", path.display()))?;
            f.flush()
                .with_context(|| format!("flushing hub state {}", path.display()))?;
            f.sync_data()
                .with_context(|| format!("syncing hub state {}", path.display()))?;
        }
        self.record_in_memory(env.clone(), &event_str);
        self.prune_and_compact_if_needed()?;
        Ok(true)
    }

    fn cross_host_incidents(&self) -> Vec<Incident> {
        type ActorHit<'a> = (Option<u64>, &'a str, String, &'a Signal);
        let mut by_actor: BTreeMap<&str, Vec<ActorHit<'_>>> = BTreeMap::new();
        for (host, sigs) in &self.signals_by_host {
            for s in sigs {
                if s.actor != "host" {
                    by_actor.entry(&s.actor).or_default().push((
                        s.ts_secs,
                        host.as_str(),
                        format!("[{host}] {}", s.detail),
                        s,
                    ));
                }
            }
        }
        let mut out = Vec::new();
        for (actor, mut items) in by_actor {
            items.sort_by_key(|(ts, _, _, _)| ts.unwrap_or(u64::MAX));
            let mut clusters: Vec<Vec<ActorHit<'_>>> = Vec::new();
            for item in items {
                let placed = if let Some(last) = clusters.last_mut() {
                    let prev_ts = last.iter().filter_map(|(t, _, _, _)| *t).next_back();
                    let fits = match (prev_ts, item.0) {
                        (Some(a), Some(b)) => b.saturating_sub(a) <= self.window_secs,
                        _ => true,
                    };
                    if fits {
                        last.push(item.clone());
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !placed {
                    clusters.push(vec![item]);
                }
            }

            let mut matched_hosts: BTreeSet<&str> = BTreeSet::new();
            let mut matched_details: Vec<String> = Vec::new();
            let mut matched_sigs: Vec<&Signal> = Vec::new();
            for cluster in clusters {
                let hosts: BTreeSet<&str> = cluster.iter().map(|(_, h, _, _)| *h).collect();
                if hosts.len() >= 2 {
                    matched_hosts.extend(hosts);
                    for (_, _, d, sig) in cluster {
                        matched_details.push(d);
                        matched_sigs.push(sig);
                    }
                }
            }
            if matched_hosts.len() >= 2 {
                let host_list: Vec<&str> = matched_hosts.into_iter().collect();
                let (_, matched_static) =
                    correlate::match_static_findings(&matched_sigs, &self.reddog_findings);
                let active = !matched_static.is_empty();
                out.push(Incident {
                    id: format!("INC-CROSS-HOST-{actor}"),
                    severity: if active { "CRITICAL" } else { "critical" }.into(),
                    rule: "cross_host_campaign".into(),
                    actor: actor.to_string(),
                    signals: matched_details,
                    summary: format!(
                        "Attacker {actor} targeted {} hosts ({}) within {}s",
                        host_list.len(),
                        host_list.join(", "),
                        self.window_secs
                    ),
                    active_exploitation: active,
                    matched_static_findings: matched_static,
                });
            }
        }
        out
    }

    pub(crate) fn all_incidents(&self) -> FleetIncidents {
        let mut by_host = BTreeMap::new();
        for (host, sigs) in &self.signals_by_host {
            let incs = correlate::correlate_signals_with_static(
                sigs,
                self.window_secs,
                &self.reddog_findings,
            );
            if !incs.is_empty() {
                by_host.insert(host.clone(), incs);
            }
        }
        FleetIncidents {
            cross_host: self.cross_host_incidents(),
            by_host,
        }
    }

    pub(crate) fn status(&self) -> Vec<HostSummary> {
        self.events_count
            .iter()
            .map(|(host, &events_received)| {
                let incidents = self
                    .signals_by_host
                    .get(host)
                    .map(|s| {
                        correlate::correlate_signals_with_static(
                            s,
                            self.window_secs,
                            &self.reddog_findings,
                        )
                        .len()
                    })
                    .unwrap_or(0);
                HostSummary {
                    host: host.clone(),
                    events_received,
                    incidents,
                }
            })
            .collect()
    }
}

pub(crate) struct AuthConfig {
    pub(crate) admin_token: String,
    pub(crate) agent_tokens: BTreeMap<String, String>,
}

enum AuthIdentity<'a> {
    Admin,
    Agent(&'a str),
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn bearer_token(req: &Request) -> Option<&str> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv("Authorization"))
        .and_then(|h| h.value.as_str().strip_prefix("Bearer "))
}

fn authenticate<'a>(req: &Request, auth: &'a AuthConfig) -> Option<AuthIdentity<'a>> {
    let tok = bearer_token(req)?;
    if ct_eq(tok, &auth.admin_token) {
        return Some(AuthIdentity::Admin);
    }
    for (host, htok) in &auth.agent_tokens {
        if ct_eq(tok, htok) {
            return Some(AuthIdentity::Agent(host.as_str()));
        }
    }
    None
}

fn json_response(status: u16, body: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut resp = Response::from_string(body).with_status_code(StatusCode(status));
    if let Ok(h) = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]) {
        resp = resp.with_header(h);
    }
    resp
}

pub(crate) fn handle_request(mut req: Request, auth: &AuthConfig, state: &Arc<Mutex<HubState>>) {
    let Some(identity) = authenticate(&req, auth) else {
        let _ = req.respond(json_response(401, r#"{"error":"unauthorized"}"#));
        return;
    };

    let url = req.url().to_string();
    let method = req.method().clone();
    match (method, url.as_str()) {
        (Method::Post, "/api/v1/ingest") => {
            let mut body = String::new();
            let mut limited = req.as_reader().take(MAX_BODY_BYTES as u64 + 1);
            if std::io::Read::read_to_string(&mut limited, &mut body).is_err()
                || body.len() > MAX_BODY_BYTES
            {
                let _ = req.respond(json_response(413, r#"{"error":"payload too large"}"#));
                return;
            }
            let Ok(payload) = serde_json::from_str::<IngestPayload>(&body) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid JSON envelope"}"#));
                return;
            };
            if payload.host.trim().is_empty() {
                let _ = req.respond(json_response(400, r#"{"error":"host is required"}"#));
                return;
            }
            if let AuthIdentity::Agent(bound_host) = identity
                && payload.host != bound_host
            {
                let _ = req.respond(json_response(
                    403,
                    r#"{"error":"token not authorized for requested host"}"#,
                ));
                return;
            }
            let mut items = Vec::new();
            if let Some(ev) = payload.event {
                items.push(ev);
            }
            if let Some(evs) = payload.events {
                items.extend(evs);
            }
            if items.is_empty() {
                let _ = req.respond(json_response(
                    400,
                    r#"{"error":"event or events array is required"}"#,
                ));
                return;
            }
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            let mut ingested = 0usize;
            for ev in items {
                let env = IngestEnvelope {
                    host: payload.host.clone(),
                    event: ev,
                };
                match st.ingest(&env) {
                    Ok(true) => ingested += 1,
                    Ok(false) => {}
                    Err(e) => {
                        let msg =
                            serde_json::json!({"error": format!("persistence failed: {e:#}")});
                        let _ = req.respond(json_response(500, &msg.to_string()));
                        return;
                    }
                }
            }
            if ingested > 0 {
                let ok_body = serde_json::json!({"ok": true, "ingested": ingested}).to_string();
                let _ = req.respond(json_response(200, &ok_body));
            } else {
                let _ = req.respond(json_response(
                    422,
                    r#"{"error":"unrecognized event format"}"#,
                ));
            }
        }
        (Method::Post, "/api/v1/reddog") => {
            let mut body = String::new();
            let mut limited = req.as_reader().take(MAX_REDDOG_BODY_BYTES as u64 + 1);
            if std::io::Read::read_to_string(&mut limited, &mut body).is_err()
                || body.len() > MAX_REDDOG_BODY_BYTES
            {
                let _ = req.respond(json_response(413, r#"{"error":"payload too large"}"#));
                return;
            }
            let findings = match correlate::parse_reddog_report_str(&body) {
                Ok(f) => f,
                Err(e) => {
                    let msg = serde_json::json!({"error": format!("invalid reddog report: {e:#}")});
                    let _ = req.respond(json_response(400, &msg.to_string()));
                    return;
                }
            };
            let count = findings.len();
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.set_reddog_findings(findings);
            let ok_body = serde_json::json!({"ok": true, "findings_loaded": count}).to_string();
            let _ = req.respond(json_response(200, &ok_body));
        }
        (Method::Get, "/api/v1/status") => {
            if !matches!(identity, AuthIdentity::Admin) {
                let _ = req.respond(json_response(403, r#"{"error":"admin token required"}"#));
                return;
            }
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            let body = serde_json::to_string(&st.status()).unwrap_or_else(|_| "[]".into());
            let _ = req.respond(json_response(200, &body));
        }
        (Method::Get, "/api/v1/incidents") => {
            if !matches!(identity, AuthIdentity::Admin) {
                let _ = req.respond(json_response(403, r#"{"error":"admin token required"}"#));
                return;
            }
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            let body = serde_json::to_string(&st.all_incidents()).unwrap_or_else(|_| "{}".into());
            let _ = req.respond(json_response(200, &body));
        }
        _ => {
            let _ = req.respond(json_response(404, r#"{"error":"not found"}"#));
        }
    }
}

fn parse_agent_tokens(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for pair in pairs {
        let Some((host, tok)) = pair.split_once('=') else {
            bail!("invalid --agent-token '{pair}': expected HOST=TOKEN");
        };
        let host = host.trim();
        let tok = tok.trim();
        if host.is_empty() || tok.len() < 12 {
            bail!("--agent-token for '{host}' must have non-empty host and >=12 char token");
        }
        map.insert(host.to_string(), tok.to_string());
    }
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
pub fn serve(
    listen: &str,
    token: &str,
    agent_token_pairs: &[String],
    state_path: Option<&Path>,
    reddog_reports: &[PathBuf],
    window_secs: u64,
    max_state_bytes: u64,
    retention_secs: u64,
) -> Result<u8> {
    if token.trim().len() < 12 {
        bail!("--token (or REDGUARD_HUB_TOKEN) must be at least 12 characters");
    }
    let agent_tokens = parse_agent_tokens(agent_token_pairs)?;
    let mut initial_findings = Vec::new();
    for report_path in reddog_reports {
        initial_findings.extend(correlate::load_reddog_report(report_path)?);
    }
    let auth = Arc::new(AuthConfig {
        admin_token: token.to_string(),
        agent_tokens,
    });
    let mut initial_state = HubState::open(
        state_path.map(Path::to_path_buf),
        window_secs,
        max_state_bytes,
        retention_secs,
    )?;
    let findings_count = initial_findings.len();
    initial_state.set_reddog_findings(initial_findings);
    let state = Arc::new(Mutex::new(initial_state));
    let server = Server::http(listen)
        .map_err(|e| anyhow::anyhow!("binding redguard hub on {listen}: {e}"))?;
    eprintln!(
        "redguard central hub listening on http://{listen} (agents={}, persistent={}, max_state_bytes={}, reddog_findings={})",
        auth.agent_tokens.len(),
        state_path.is_some(),
        max_state_bytes,
        findings_count
    );
    for req in server.incoming_requests() {
        handle_request(req, &auth, &state);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use tempfile::NamedTempFile;

    #[test]
    fn hub_persists_state_enforces_per_agent_identity_and_correlates_cross_host() {
        let state_file = NamedTempFile::new().unwrap();
        let state_path = state_file.path().to_path_buf();

        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let mut agent_tokens = BTreeMap::new();
        agent_tokens.insert("web-01".into(), "web01-token-123456".into());
        agent_tokens.insert("web-02".into(), "web02-token-123456".into());
        let auth = Arc::new(AuthConfig {
            admin_token: "admin-secret-token-123".into(),
            agent_tokens,
        });
        let state = Arc::new(Mutex::new(
            HubState::open(
                Some(state_path.clone()),
                300,
                DEFAULT_MAX_STATE_BYTES,
                DEFAULT_RETENTION_SECS,
            )
            .unwrap(),
        ));

        let a_clone = Arc::clone(&auth);
        let s_clone = Arc::clone(&state);
        thread::spawn(move || {
            for req in server.incoming_requests().take(5) {
                handle_request(req, &a_clone, &s_clone);
            }
        });

        let unauth = ureq::get(&format!("http://{addr}/api/v1/status")).call();
        assert!(unauth.is_err());

        // Host spoofing: web-01 token attempting to ingest for web-02 must fail with 403.
        let spoof = ureq::post(&format!("http://{addr}/api/v1/ingest"))
            .header("Authorization", "Bearer web01-token-123456")
            .send_json(serde_json::json!({
                "host": "web-02",
                "event": {"client_ip":"203.0.113.9","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}
            }));
        assert!(spoof.is_err());

        for (host, tok) in [
            ("web-01", "web01-token-123456"),
            ("web-02", "web02-token-123456"),
        ] {
            let resp = ureq::post(&format!("http://{addr}/api/v1/ingest"))
                .header("Authorization", &format!("Bearer {tok}"))
                .send_json(serde_json::json!({
                    "host": host,
                    "event": {"ts_secs":1700000000,"client_ip":"203.0.113.9","method":"GET","target":"/search?q=' union select 1--","reasons":["sqli"],"blocked":true}
                }))
                .unwrap();
            assert_eq!(resp.status(), 200);
        }

        let inc_body = ureq::get(&format!("http://{addr}/api/v1/incidents"))
            .header("Authorization", "Bearer admin-secret-token-123")
            .call()
            .unwrap()
            .into_body()
            .read_to_string()
            .unwrap();
        assert!(inc_body.contains("cross_host_campaign"));
        assert!(inc_body.contains("203.0.113.9"));

        // Verify persistence survives restart by reloading HubState from disk.
        let reloaded = HubState::open(
            Some(state_path),
            300,
            DEFAULT_MAX_STATE_BYTES,
            DEFAULT_RETENTION_SECS,
        )
        .unwrap();
        assert_eq!(reloaded.status().len(), 2);
        assert_eq!(reloaded.cross_host_incidents().len(), 1);
    }

    #[test]
    fn hub_fails_closed_when_persistence_fails_and_recovers_truncated_tail() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("hub.jsonl");
        let valid_line = serde_json::json!({
            "host": "web-01",
            "event": {"ts_secs":1700000000,"client_ip":"198.51.100.7","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}
        });
        // Simulate crash leaving a truncated trailing JSON line.
        fs::write(
            &state_path,
            format!("{valid_line}\n{{\"host\":\"web-02\",\"ev"),
        )
        .unwrap();

        let reloaded = HubState::open(
            Some(state_path.clone()),
            300,
            DEFAULT_MAX_STATE_BYTES,
            DEFAULT_RETENTION_SECS,
        )
        .unwrap();
        assert_eq!(reloaded.status().len(), 1);

        // Make state_path a directory so appending fails (simulating permission/disk failure).
        let bad_path = dir.path().join("unwritable_dir");
        fs::create_dir(&bad_path).unwrap();
        let mut st = HubState {
            signals_by_host: BTreeMap::new(),
            events_count: BTreeMap::new(),
            history: Vec::new(),
            reddog_findings: Vec::new(),
            state_path: Some(bad_path),
            window_secs: 300,
            max_state_bytes: DEFAULT_MAX_STATE_BYTES,
            retention_secs: DEFAULT_RETENTION_SECS,
        };
        let env = IngestEnvelope {
            host: "web-01".into(),
            event: serde_json::json!({"ts_secs":1700000000,"client_ip":"198.51.100.7","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}),
        };
        assert!(
            st.ingest(&env).is_err(),
            "persistence failure must fail closed and not acknowledge"
        );
        assert!(
            st.status().is_empty(),
            "failed persistence must not mutate in-memory state"
        );
    }

    #[test]
    fn cross_host_correlation_respects_time_window_and_compacts_bounded_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("bounded.jsonl");
        let mut st = HubState::open(Some(state_path.clone()), 60, 1024, 0).unwrap();

        // Two events from same IP on web-01 and web-02, 500s apart (> 60s window) -> NO cross_host_campaign.
        let e1 = IngestEnvelope {
            host: "web-01".into(),
            event: serde_json::json!({"ts_secs":1700000000,"client_ip":"203.0.113.88","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}),
        };
        let e2 = IngestEnvelope {
            host: "web-02".into(),
            event: serde_json::json!({"ts_secs":1700000500,"client_ip":"203.0.113.88","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}),
        };
        assert!(st.ingest(&e1).unwrap());
        assert!(st.ingest(&e2).unwrap());
        assert!(
            st.cross_host_incidents().is_empty(),
            "events outside window_secs must not correlate cross-host"
        );

        // Add another event within 30s of e2 on web-01 -> NOW correlates!
        let e3 = IngestEnvelope {
            host: "web-01".into(),
            event: serde_json::json!({"ts_secs":1700000530,"client_ip":"203.0.113.88","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}),
        };
        assert!(st.ingest(&e3).unwrap());
        assert_eq!(st.cross_host_incidents().len(), 1);

        // Verify bounded compaction keeps state file within limits.
        for i in 0..15 {
            let ev = IngestEnvelope {
                host: "web-01".into(),
                event: serde_json::json!({"ts_secs":1700000600 + i,"client_ip":"203.0.113.89","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}),
            };
            assert!(st.ingest(&ev).unwrap());
        }
        assert!(fs::metadata(&state_path).unwrap().len() <= 4096);
    }

    #[test]
    fn hub_accepts_reddog_upload_and_elevates_runtime_events_to_critical_active_exploitation() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let auth = Arc::new(AuthConfig {
            admin_token: "admin-secret-token-123".into(),
            agent_tokens: BTreeMap::new(),
        });
        let state = Arc::new(Mutex::new(
            HubState::open(None, 300, DEFAULT_MAX_STATE_BYTES, DEFAULT_RETENTION_SECS).unwrap(),
        ));

        let a_clone = Arc::clone(&auth);
        let s_clone = Arc::clone(&state);
        thread::spawn(move || {
            for req in server.incoming_requests().take(4) {
                handle_request(req, &a_clone, &s_clone);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        // 1. Unauthenticated upload to /api/v1/reddog is rejected with 401.
        let unauth = client
            .post(&format!("http://{addr}/api/v1/reddog"))
            .send_json(serde_json::json!({ "findings": [] }))
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 401);

        // 2. Upload reddog-report.json dynamically via POST /api/v1/reddog.
        let upload = client
            .post(&format!("http://{addr}/api/v1/reddog"))
            .header("Authorization", "Bearer admin-secret-token-123")
            .send_json(serde_json::json!({
                "findings": [
                    {
                        "rule_id": "sast.rs-sql-format",
                        "severity": "HIGH",
                        "cwe": "CWE-89",
                        "title": "SQL query built via format!",
                        "location": { "path": "src/routes/auth.rs", "line": 42 }
                    }
                ]
            }))
            .unwrap();
        assert_eq!(upload.status().as_u16(), 200);

        // 3. Ingest a single SQLi proxy event via batch `events` array.
        let ingest = client
            .post(&format!("http://{addr}/api/v1/ingest"))
            .header("Authorization", "Bearer admin-secret-token-123")
            .send_json(serde_json::json!({
                "host": "edge-proxy-1",
                "events": [
                    {
                        "source": "proxy",
                        "ts": 1700001000,
                        "ip": "203.0.113.77",
                        "reasons": ["sqli", "CRS-942100:sqli"],
                        "target": "/login?u=' union select 1--",
                        "blocked": true,
                        "crs_score": 5
                    }
                ]
            }))
            .unwrap();
        assert_eq!(ingest.status().as_u16(), 200);

        // 4. Query /api/v1/incidents and verify CRITICAL + active_exploitation=true + matched static finding.
        let inc_body = client
            .get(&format!("http://{addr}/api/v1/incidents"))
            .header("Authorization", "Bearer admin-secret-token-123")
            .call()
            .unwrap()
            .into_body()
            .read_to_string()
            .unwrap();
        let val: serde_json::Value = serde_json::from_str(&inc_body).unwrap();
        let host_incs = val["by_host"]["edge-proxy-1"].as_array().unwrap();
        assert_eq!(host_incs.len(), 1);
        assert_eq!(host_incs[0]["severity"], "CRITICAL");
        assert_eq!(host_incs[0]["active_exploitation"], true);
        assert_eq!(
            host_incs[0]["matched_static_findings"][0],
            "sast.rs-sql-format (src/routes/auth.rs)"
        );
    }
}
