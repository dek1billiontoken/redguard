//! Central multi-host management hub (`redguard hub`).
//!
//! Features:
//! - Persistent append-only JSONL state (`--state PATH`) reloaded on startup so
//!   restarts never lose event history.
//! - Per-agent identity tokens (`--agent-token HOST=TOKEN`) enforcing that each
//!   agent can only ingest events for its own host, plus an admin `--token` for
//!   fleet-wide queries (`GET /api/v1/status`, `GET /api/v1/incidents`).
//! - Per-host AND **cross-host** behavioral correlation (detecting the same
//!   attacker IP targeting multiple hosts in the fleet).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tiny_http::{Header, Method, Response, Server, StatusCode};

use crate::correlate::{self, Incident, Signal};

const MAX_INGEST_BYTES: usize = 256 * 1024;
const MAX_STORED_SIGNALS: usize = 10_000;

#[derive(Serialize, Deserialize, Debug)]
struct IngestEnvelope {
    host: String,
    event: serde_json::Value,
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

struct HubState {
    signals_by_host: BTreeMap<String, Vec<Signal>>,
    events_count: BTreeMap<String, usize>,
    state_path: Option<PathBuf>,
    window_secs: u64,
}

impl HubState {
    fn open(state_path: Option<PathBuf>, window_secs: u64) -> Result<Self> {
        let mut st = HubState {
            signals_by_host: BTreeMap::new(),
            events_count: BTreeMap::new(),
            state_path: state_path.clone(),
            window_secs,
        };
        if let Some(path) = state_path
            && path.is_file()
        {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("loading hub state {}", path.display()))?;
            for line in text.lines() {
                if let Ok(env) = serde_json::from_str::<IngestEnvelope>(line) {
                    let event_str = env.event.to_string();
                    st.record_in_memory(env.host, &event_str);
                }
            }
        }
        Ok(st)
    }

    fn record_in_memory(&mut self, host: String, raw_json: &str) -> bool {
        let Some(sig) = correlate::parse_jsonl_line(raw_json) else {
            return false;
        };
        *self.events_count.entry(host.clone()).or_default() += 1;
        let list = self.signals_by_host.entry(host).or_default();
        if list.len() >= MAX_STORED_SIGNALS {
            list.remove(0);
        }
        list.push(sig);
        true
    }

    fn ingest(&mut self, env: &IngestEnvelope) -> bool {
        let event_str = env.event.to_string();
        if !self.record_in_memory(env.host.clone(), &event_str) {
            return false;
        }
        if let Some(path) = &self.state_path
            && let Ok(line) = serde_json::to_string(env)
            && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(f, "{line}");
        }
        true
    }

    fn cross_host_incidents(&self) -> Vec<Incident> {
        let mut actor_hosts: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut actor_details: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (host, sigs) in &self.signals_by_host {
            for s in sigs {
                if s.actor != "host" {
                    actor_hosts
                        .entry(&s.actor)
                        .or_default()
                        .insert(host.as_str());
                    actor_details
                        .entry(&s.actor)
                        .or_default()
                        .push(format!("[{host}] {}", s.detail));
                }
            }
        }
        let mut out = Vec::new();
        for (actor, hosts) in actor_hosts {
            if hosts.len() >= 2 {
                let host_list: Vec<&str> = hosts.into_iter().collect();
                out.push(Incident {
                    id: format!("INC-CROSS-HOST-{actor}"),
                    severity: "critical".into(),
                    rule: "cross_host_campaign".into(),
                    actor: actor.to_string(),
                    signals: actor_details.remove(actor).unwrap_or_default(),
                    summary: format!(
                        "Attacker {actor} targeted {} hosts ({})",
                        host_list.len(),
                        host_list.join(", ")
                    ),
                });
            }
        }
        out
    }

    fn all_incidents(&self) -> FleetIncidents {
        let mut by_host = BTreeMap::new();
        for (host, sigs) in &self.signals_by_host {
            let incs = correlate::correlate_signals_window(sigs, self.window_secs);
            if !incs.is_empty() {
                by_host.insert(host.clone(), incs);
            }
        }
        FleetIncidents {
            cross_host: self.cross_host_incidents(),
            by_host,
        }
    }

    fn status(&self) -> Vec<HostSummary> {
        self.events_count
            .iter()
            .map(|(host, &events_received)| {
                let incidents = self
                    .signals_by_host
                    .get(host)
                    .map(|s| correlate::correlate_signals_window(s, self.window_secs).len())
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

#[derive(Clone)]
pub struct AuthConfig {
    pub admin_token: String,
    /// Per-host tokens (`host -> token`). When an agent authenticates with its
    /// host token, it may only ingest events for that exact host.
    pub agent_tokens: BTreeMap<String, String>,
}

enum AuthRole {
    Admin,
    Agent(String),
}

fn authenticate(req: &tiny_http::Request, auth: &AuthConfig) -> Option<AuthRole> {
    let header_val = req
        .headers()
        .iter()
        .find(|h| {
            h.field
                .as_str()
                .as_str()
                .eq_ignore_ascii_case("authorization")
        })?
        .value
        .as_str();
    let tok = header_val.strip_prefix("Bearer ")?;
    if tok == auth.admin_token {
        return Some(AuthRole::Admin);
    }
    for (host, agent_tok) in &auth.agent_tokens {
        if tok == agent_tok {
            return Some(AuthRole::Agent(host.clone()));
        }
    }
    None
}

fn json_response(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut r = Response::from_string(body).with_status_code(StatusCode(status));
    if let Ok(h) = Header::from_bytes(b"Content-Type", b"application/json") {
        r = r.with_header(h);
    }
    r
}

fn handle_request(mut req: tiny_http::Request, state: &Arc<Mutex<HubState>>, auth: &AuthConfig) {
    let Some(role) = authenticate(&req, auth) else {
        let _ = req.respond(json_response(401, r#"{"error":"unauthorized"}"#.into()));
        return;
    };
    let path = req.url().split('?').next().unwrap_or("/");
    match (req.method(), path) {
        (&Method::Post, "/api/v1/ingest") => {
            let mut buf = Vec::new();
            let _ = req
                .as_reader()
                .take(MAX_INGEST_BYTES as u64)
                .read_to_end(&mut buf);
            let parsed: Result<IngestEnvelope, _> = serde_json::from_slice(&buf);
            match parsed {
                Ok(env) => {
                    if let AuthRole::Agent(ref bound_host) = role
                        && *bound_host != env.host
                    {
                        let _ = req.respond(json_response(
                            403,
                            r#"{"error":"agent token does not match host identity"}"#.into(),
                        ));
                        return;
                    }
                    let accepted = state.lock().unwrap().ingest(&env);
                    let resp_body = serde_json::json!({ "accepted": accepted }).to_string();
                    let _ = req.respond(json_response(200, resp_body));
                }
                Err(e) => {
                    let _ = req.respond(json_response(
                        400,
                        serde_json::json!({ "error": e.to_string() }).to_string(),
                    ));
                }
            }
        }
        (&Method::Get, "/api/v1/status") => {
            if !matches!(role, AuthRole::Admin) {
                let _ = req.respond(json_response(
                    403,
                    r#"{"error":"admin token required"}"#.into(),
                ));
                return;
            }
            let status = state.lock().unwrap().status();
            let body = serde_json::to_string_pretty(&status).unwrap_or_else(|_| "[]".into());
            let _ = req.respond(json_response(200, body));
        }
        (&Method::Get, "/api/v1/incidents") => {
            if !matches!(role, AuthRole::Admin) {
                let _ = req.respond(json_response(
                    403,
                    r#"{"error":"admin token required"}"#.into(),
                ));
                return;
            }
            let incidents = state.lock().unwrap().all_incidents();
            let body = serde_json::to_string_pretty(&incidents).unwrap_or_else(|_| "{}".into());
            let _ = req.respond(json_response(200, body));
        }
        _ => {
            let _ = req.respond(json_response(404, r#"{"error":"not found"}"#.into()));
        }
    }
}

pub fn parse_agent_tokens(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for p in pairs {
        let Some((host, tok)) = p.split_once('=') else {
            bail!("--agent-token must be HOST=TOKEN, got `{p}`");
        };
        if host.trim().is_empty() || tok.trim().len() < 12 {
            bail!("--agent-token requires non-empty host and token >= 12 chars");
        }
        map.insert(host.trim().to_string(), tok.trim().to_string());
    }
    Ok(map)
}

pub fn serve(
    listen: &str,
    token: &str,
    agent_token_pairs: &[String],
    state_path: Option<&Path>,
    window_secs: u64,
) -> Result<u8> {
    if token.trim().len() < 12 {
        bail!("--token (or REDGUARD_HUB_TOKEN) must be at least 12 characters");
    }
    let agent_tokens = parse_agent_tokens(agent_token_pairs)?;
    let auth = AuthConfig {
        admin_token: token.to_string(),
        agent_tokens,
    };
    let state = Arc::new(Mutex::new(HubState::open(
        state_path.map(Path::to_path_buf),
        window_secs,
    )?));
    let server = Server::http(listen)
        .map_err(|e| anyhow::anyhow!("binding redguard hub on {listen}: {e}"))?;
    eprintln!(
        "redguard central hub listening on http://{listen} (agents={}, persistent={})",
        auth.agent_tokens.len(),
        state_path.is_some()
    );
    for req in server.incoming_requests() {
        handle_request(req, &state, &auth);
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
        let state = Arc::new(Mutex::new(
            HubState::open(Some(state_path.clone()), 300).unwrap(),
        ));
        let mut agent_tokens = BTreeMap::new();
        agent_tokens.insert("web-01".into(), "agent-web-01-secret-tok".into());
        agent_tokens.insert("web-02".into(), "agent-web-02-secret-tok".into());
        let auth = AuthConfig {
            admin_token: "admin-hub-secret-token-9999".into(),
            agent_tokens,
        };
        let st_clone = Arc::clone(&state);
        let auth_clone = auth.clone();
        thread::spawn(move || {
            for req in server.incoming_requests() {
                handle_request(req, &st_clone, &auth_clone);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        // Agent web-01 cannot spoof host web-02 (403).
        let spoof = client
            .post(&format!("http://{addr}/api/v1/ingest"))
            .header("Authorization", "Bearer agent-web-01-secret-tok")
            .send_json(serde_json::json!({
                "host": "web-02",
                "event": {"client_ip":"203.0.113.9","method":"GET","target":"/.env","reasons":["probe"],"blocked":true}
            }))
            .unwrap();
        assert_eq!(spoof.status().as_u16(), 403);

        // Same attacker IP hits both web-01 and web-02 using each agent's own token.
        for (host, tok) in [
            ("web-01", "agent-web-01-secret-tok"),
            ("web-02", "agent-web-02-secret-tok"),
        ] {
            let r = client
                .post(&format!("http://{addr}/api/v1/ingest"))
                .header("Authorization", &format!("Bearer {tok}"))
                .send_json(serde_json::json!({
                    "host": host,
                    "event": {"client_ip":"203.0.113.9","method":"GET","target":"/search?q=' union select 1--","reasons":["sqli"],"blocked":true}
                }))
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
        }

        // Admin queries cross-host incidents.
        let inc_body = client
            .get(&format!("http://{addr}/api/v1/incidents"))
            .header("Authorization", "Bearer admin-hub-secret-token-9999")
            .call()
            .unwrap()
            .into_body()
            .read_to_string()
            .unwrap();
        assert!(inc_body.contains("cross_host_campaign"));
        assert!(inc_body.contains("203.0.113.9"));

        // Verify persistence survives restart by reloading HubState from disk.
        let reloaded = HubState::open(Some(state_path), 300).unwrap();
        assert_eq!(reloaded.status().len(), 2);
        assert_eq!(reloaded.cross_host_incidents().len(), 1);
    }
}
