//! Central multi-host management hub (`redguard hub`).
//!
//! Receives JSON alert streams from multiple distributed `redguard` agents via
//! `POST /api/v1/ingest` (protected by Bearer token authentication), runs
//! cross-host behavioral correlation (`correlate::correlate_signals`), and
//! exposes live fleet status and incidents at `GET /api/v1/status` and
//! `GET /api/v1/incidents`.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use tiny_http::{Header, Method, Response, Server, StatusCode};

use crate::correlate::{self, Incident, Signal};

const MAX_INGEST_BYTES: usize = 256 * 1024;
const MAX_STORED_SIGNALS: usize = 10_000;

#[derive(Deserialize, Debug)]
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

#[derive(Default)]
struct HubState {
    signals_by_host: BTreeMap<String, Vec<Signal>>,
    events_count: BTreeMap<String, usize>,
}

impl HubState {
    fn ingest(&mut self, host: String, raw_json: &str) -> bool {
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

    fn all_incidents(&self) -> BTreeMap<String, Vec<Incident>> {
        let mut out = BTreeMap::new();
        for (host, sigs) in &self.signals_by_host {
            let incs = correlate::correlate_signals(sigs);
            if !incs.is_empty() {
                out.insert(host.clone(), incs);
            }
        }
        out
    }

    fn status(&self) -> Vec<HostSummary> {
        self.events_count
            .iter()
            .map(|(host, &events_received)| {
                let incidents = self
                    .signals_by_host
                    .get(host)
                    .map(|s| correlate::correlate_signals(s).len())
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

fn authorized(req: &tiny_http::Request, token: &str) -> bool {
    let expected = format!("Bearer {token}");
    req.headers().iter().any(|h| {
        h.field
            .as_str()
            .as_str()
            .eq_ignore_ascii_case("authorization")
            && h.value.as_str() == expected
    })
}

fn json_response(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut r = Response::from_string(body).with_status_code(StatusCode(status));
    if let Ok(h) = Header::from_bytes(b"Content-Type", b"application/json") {
        r = r.with_header(h);
    }
    r
}

fn handle_request(mut req: tiny_http::Request, state: &Arc<Mutex<HubState>>, token: &str) {
    if !authorized(&req, token) {
        let _ = req.respond(json_response(401, r#"{"error":"unauthorized"}"#.into()));
        return;
    }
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
                    let event_str = env.event.to_string();
                    let accepted = state.lock().unwrap().ingest(env.host, &event_str);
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
            let status = state.lock().unwrap().status();
            let body = serde_json::to_string_pretty(&status).unwrap_or_else(|_| "[]".into());
            let _ = req.respond(json_response(200, body));
        }
        (&Method::Get, "/api/v1/incidents") => {
            let incidents = state.lock().unwrap().all_incidents();
            let body = serde_json::to_string_pretty(&incidents).unwrap_or_else(|_| "{}".into());
            let _ = req.respond(json_response(200, body));
        }
        _ => {
            let _ = req.respond(json_response(404, r#"{"error":"not found"}"#.into()));
        }
    }
}

pub fn serve(listen: &str, token: &str) -> Result<u8> {
    if token.trim().len() < 12 {
        bail!("--token (or REDGUARD_HUB_TOKEN) must be at least 12 characters");
    }
    let server = Server::http(listen)
        .map_err(|e| anyhow::anyhow!("binding redguard hub on {listen}: {e}"))?;
    let state = Arc::new(Mutex::new(HubState::default()));
    eprintln!("redguard central hub listening on http://{listen} (Bearer token auth enabled)");
    for req in server.incoming_requests() {
        handle_request(req, &state, token);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn hub_ingests_multi_host_events_and_correlates_incidents() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let state = Arc::new(Mutex::new(HubState::default()));
        let token = "test-hub-secret-token-1234";
        let st_clone = Arc::clone(&state);
        thread::spawn(move || {
            for req in server.incoming_requests() {
                handle_request(req, &st_clone, token);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        // Unauthenticated request rejected with 401.
        let unauth = client
            .get(&format!("http://{addr}/api/v1/status"))
            .call()
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 401);

        // Ingest web attack + proc spawn from host "web-prod-01".
        for ev in [
            serde_json::json!({
                "host": "web-prod-01",
                "event": {"client_ip":"203.0.113.9","method":"GET","target":"/api/ping?host=127.0.0.1;id","reasons":["injection"],"blocked":false}
            }),
            serde_json::json!({
                "host": "web-prod-01",
                "event": {"pid":7777,"ppid":100,"parent_name":"nginx","child_name":"sh","cmdline":"sh -c id"}
            }),
        ] {
            let r = client
                .post(&format!("http://{addr}/api/v1/ingest"))
                .header("Authorization", &format!("Bearer {token}"))
                .send_json(&ev)
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
        }

        let inc_resp = client
            .get(&format!("http://{addr}/api/v1/incidents"))
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .unwrap()
            .into_body()
            .read_to_string()
            .unwrap();
        assert!(inc_resp.contains("web-prod-01"));
        assert!(inc_resp.contains("active_exploitation_chain"));
    }
}
