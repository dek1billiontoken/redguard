//! Inline HTTP reverse-proxy WAF (`redguard proxy`).
//!
//! Sits in front of an upstream web application and inspects every incoming
//! HTTP request (path, query, headers, and bounded request body) *before*
//! forwarding, plus optional stateful rate-burst / IDOR enumeration guards,
//! upstream response DLP leak inspection, and live event streaming to
//! `redguard hub`. In report-only mode (default) it logs and forwards; with
//! `--enforce` it blocks malicious requests or leaked responses immediately
//! with `403 Forbidden`.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use tiny_http::{Header, Method, Response, Server, StatusCode};

use crate::{ai_guard, crs, decoy, enforce, evasion, notify, self_check, webwatch};

pub const DEFAULT_RATE_LIMIT_10S: usize = 60;
pub const DEFAULT_IDOR_THRESHOLD: usize = 5;
pub const DEFAULT_RESPONSE_GUARD: bool = true;

const MAX_INSPECT_BODY_BYTES: usize = 512 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(10);
const IDOR_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_STATE_KEYS: usize = 4096;
const HUB_QUEUE_CAPACITY: usize = 256;

const BODY_XXE: &[&str] = &[
    "<!entity",
    "<!doctype",
    "system \"file://",
    "system 'file://",
];
const BODY_SQLI: &[&str] = &[
    "union select",
    "union all select",
    "' or '1'='1",
    "' or 1=1",
    "admin'--",
    "sleep(",
    "waitfor delay",
];
const BODY_XSS: &[&str] = &["<script", "javascript:", "onerror=", "onload="];
const BODY_INJECTION: &[&str] = &[
    ";id",
    "|id",
    "&&id",
    "/bin/sh",
    "/bin/bash",
    "$(",
    "{{exec(",
    "{{read(",
    "${7*7}",
    "#{7*7}",
    "${jndi:",
];
const STRIP_RESPONSE_HEADERS: &[&str] = &["server", "x-powered-by", "x-debug-build"];

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub upstream: String,
    pub strip_headers: bool,
    pub anomaly_threshold: u32,
    pub rate_limit_10s: usize,
    pub idor_threshold: usize,
    pub response_guard: bool,
    pub hub_url: Option<String>,
    pub hub_token: Option<String>,
    pub host_id: String,
    pub decoy_game: bool,
    pub json: bool,
    pub webhook: Option<String>,
    pub enforce: enforce::Opts,
}

#[derive(Serialize, Debug, Clone)]
pub struct ProxyEvent {
    pub client_ip: String,
    pub method: String,
    pub target: String,
    pub reasons: Vec<String>,
    pub crs_score: u32,
    pub crs_rule_ids: Vec<u32>,
    pub blocked: bool,
}

/// Thread-safe sliding-window state for per-IP request rate bursts (10s) and
/// numeric-ID path enumeration / IDOR scraping (60s).
#[derive(Debug, Default)]
pub struct ProxyState {
    rate_windows: HashMap<IpAddr, VecDeque<Instant>>,
    idor_windows: HashMap<(IpAddr, String), HashMap<String, Instant>>,
    pub fuzz_tracker: evasion::FuzzTracker,
    pub cross_ip: evasion::CrossIpTracker,
    pub ai_overlay: ai_guard::DynamicOverlay,
    pub decoy_engine: decoy::DecoyEngine,
}

impl ProxyState {
    pub fn check_request(
        &mut self,
        ip: IpAddr,
        target: &str,
        rate_limit_10s: usize,
        idor_threshold: usize,
        now: Instant,
    ) -> Vec<String> {
        let mut reasons = Vec::new();

        if rate_limit_10s > 0 {
            if self.rate_windows.len() >= MAX_TRACKED_STATE_KEYS
                && !self.rate_windows.contains_key(&ip)
            {
                self.rate_windows.retain(|_, q| {
                    while q
                        .front()
                        .is_some_and(|&t| now.saturating_duration_since(t) >= RATE_WINDOW)
                    {
                        q.pop_front();
                    }
                    !q.is_empty()
                });
            }
            let q = self.rate_windows.entry(ip).or_default();
            while q
                .front()
                .is_some_and(|&t| now.saturating_duration_since(t) >= RATE_WINDOW)
            {
                q.pop_front();
            }
            q.push_back(now);
            if q.len() > rate_limit_10s {
                reasons.push("rate-limit".to_string());
            }
        }

        if idor_threshold > 0
            && let Some((template, id_val)) = normalize_idor_path(target)
        {
            let key = (ip, template);
            if self.idor_windows.len() >= MAX_TRACKED_STATE_KEYS
                && !self.idor_windows.contains_key(&key)
            {
                self.idor_windows.retain(|_, ids| {
                    ids.retain(|_, ts| now.saturating_duration_since(*ts) < IDOR_WINDOW);
                    !ids.is_empty()
                });
            }
            let entry = self.idor_windows.entry(key).or_default();
            entry.retain(|_, ts| now.saturating_duration_since(*ts) < IDOR_WINDOW);
            entry.insert(id_val, now);
            if entry.len() >= idor_threshold {
                reasons.push("idor-enum".to_string());
            }
        }

        reasons
    }
}

/// Normalizes paths with numeric segments (e.g. `/api/users/1` ->
/// `("/api/users/{id}", "1")`) for IDOR enumeration detection.
pub fn normalize_idor_path(target: &str) -> Option<(String, String)> {
    let path = target.split('?').next().unwrap_or(target);
    let mut template_parts = Vec::new();
    let mut ids = Vec::new();
    for seg in path.split('/') {
        if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
            template_parts.push("{id}");
            ids.push(seg);
        } else {
            template_parts.push(seg);
        }
    }
    if ids.is_empty() {
        None
    } else {
        Some((template_parts.join("/"), ids.join("/")))
    }
}

fn has_aws_access_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices("AKIA") {
        if let Some(suffix) = bytes.get(idx + 4..idx + 20)
            && suffix
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Inspects an upstream response body (up to 512 KiB, UTF-8 lossy) for
/// high-confidence sensitive data leaks (DLP).
pub fn detect_response_dlp(body: &[u8]) -> Option<&'static str> {
    if body.is_empty() {
        return None;
    }
    let bounded = &body[..body.len().min(MAX_INSPECT_BODY_BYTES)];
    let text = String::from_utf8_lossy(bounded);
    if text.contains("root:x:0:0:") || text.contains("nobody:x:65534:") {
        return Some("unix-passwd-leak");
    }
    if has_aws_access_key(&text) {
        return Some("aws-access-key-leak");
    }
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("private-key-leak");
    }
    if text.contains("uid=0(root)")
        || (text.contains("uid=") && text.contains("gid=") && text.contains("groups="))
    {
        return Some("cmd-output-leak");
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("ssn") && lower.contains("api_key") {
        return Some("pii-secret-dump");
    }
    None
}

pub fn default_host_id() -> String {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "redguard-proxy".to_string()
}

/// Non-blocking, bounded background streamer forwarding `ProxyEvent`s to
/// `<hub_url>/api/v1/ingest` without ever stalling or crashing request handling.
#[derive(Clone)]
struct HubStreamer {
    tx: mpsc::SyncSender<serde_json::Value>,
    host_id: String,
}

impl HubStreamer {
    fn spawn(hub_url: &str, hub_token: Option<String>, host_id: String) -> Self {
        let endpoint = format!("{}/api/v1/ingest", hub_url.trim_end_matches('/'));
        let token = hub_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let (tx, rx) = mpsc::sync_channel::<serde_json::Value>(HUB_QUEUE_CAPACITY);
        thread::spawn(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(2)))
                .build()
                .into();
            while let Ok(payload) = rx.recv() {
                let mut req = agent.post(&endpoint);
                if let Some(ref tok) = token {
                    req = req.header("Authorization", &format!("Bearer {tok}"));
                }
                let _ = req.send_json(&payload);
            }
        });
        Self { tx, host_id }
    }

    fn emit(&self, event: &ProxyEvent) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let payload = serde_json::json!({
            "host": self.host_id,
            "events": [
                {
                    "source": "proxy",
                    "ts": ts,
                    "ip": event.client_ip,
                    "reasons": event.reasons,
                    "target": event.target,
                    "blocked": event.blocked,
                    "crs_score": event.crs_score,
                }
            ]
        });
        let _ = self.tx.try_send(payload);
    }
}

/// Inspects an incoming request (URL, UA, and body) for direct non-CRS WAF hits
/// before forwarding. Scanner user agents are scored through OWASP CRS rule
/// `913100` (weight 3) so `--anomaly-threshold` controls whether UA-only matches
/// block.
pub fn inspect_request(
    ip: IpAddr,
    method: &str,
    target: &str,
    ua: &str,
    body: &[u8],
    rules: &webwatch::Rules,
) -> Vec<String> {
    let req = webwatch::Req {
        ip,
        method: method.to_string(),
        target: target.to_string(),
        status: 200,
        ua: ua.to_string(),
        ts: None,
    };
    let mut reasons: Vec<String> = webwatch::classify(&req, rules)
        .into_iter()
        .filter(|k| {
            !matches!(
                k,
                webwatch::Kind::Login
                    | webwatch::Kind::AuthError
                    | webwatch::Kind::Error
                    | webwatch::Kind::Scanner
            )
        })
        .map(|k| k.name().to_string())
        .filter(|name| {
            !(name == "api-recon"
                && method.eq_ignore_ascii_case("POST")
                && target.split('?').next() == Some("/graphql")
                && !body.is_empty())
        })
        .collect();

    if !body.is_empty() {
        let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
        if BODY_XXE.iter().any(|p| lower.contains(p)) {
            reasons.push("xxe".into());
        }
        if BODY_SQLI.iter().any(|p| lower.contains(p)) && !reasons.iter().any(|r| r == "sqli") {
            reasons.push("sqli".into());
        }
        if BODY_XSS.iter().any(|p| lower.contains(p)) && !reasons.iter().any(|r| r == "xss") {
            reasons.push("xss".into());
        }
        if BODY_INJECTION.iter().any(|p| lower.contains(p))
            && !reasons.iter().any(|r| r == "injection")
        {
            reasons.push("injection".into());
        }
        if lower.contains("filename=\"")
            && webwatch::SCRIPT_EXTS
                .iter()
                .any(|ext| lower.contains(&format!(".{ext}\"")))
            && !reasons.iter().any(|r| r == "webshell")
        {
            reasons.push("webshell-upload".into());
        }
    }
    reasons
}

/// Evaluates both direct WAF rules and OWASP CRS anomaly scoring (on
/// double-URL-decoded target, headers, UA, and body). Returns `(triggered,
/// combined_reasons, crs_eval)` where `triggered` is true iff a direct WAF rule
/// matched or `crs_eval.exceeded` is true.
#[allow(clippy::too_many_arguments)]
fn evaluate_request(
    ip: IpAddr,
    method: &str,
    target: &str,
    ua: &str,
    headers: &[(String, String)],
    body: &[u8],
    rules: &webwatch::Rules,
    anomaly_threshold: u32,
) -> (
    bool,
    Vec<String>,
    crs::CrsEvaluation,
    Vec<evasion::EvasionFinding>,
) {
    let direct_reasons = inspect_request(ip, method, target, ua, body, rules);
    // 3-round percent-decode + SQL inline/version comment stripping + Unicode fullwidth folding.
    let normalized_target = evasion::normalize_evasion(target);
    let crs_eval =
        crs::evaluate_with_headers(&normalized_target, ua, headers, body, anomaly_threshold);

    let body_str = String::from_utf8_lossy(body);
    let evasion_findings = evasion::inspect_request_stateless(
        target,
        headers,
        &body_str,
        &evasion::GraphqlLimits::default(),
    );

    let triggered = !direct_reasons.is_empty() || crs_eval.exceeded || !evasion_findings.is_empty();
    let mut reasons = direct_reasons;
    for m in &crs_eval.matches {
        let tag = format!("CRS-{}:{}", m.rule_id, m.category);
        if !reasons.contains(&tag) {
            reasons.push(tag);
        }
    }
    for ef in &evasion_findings {
        if !reasons.contains(&ef.tag) {
            reasons.push(ef.tag.clone());
        }
    }
    (triggered, reasons, crs_eval, evasion_findings)
}

fn should_strip_response_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    STRIP_RESPONSE_HEADERS.contains(&lower.as_str())
        || matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "content-length"
        )
}

/// Returns request headers augmented with `X-Forwarded-For` (appending
/// `client_ip` if already present) and `X-Real-IP` set to `client_ip`.
fn with_forwarded_headers(
    req_headers: &[(String, String)],
    client_ip: IpAddr,
) -> Vec<(String, String)> {
    let client_ip_str = client_ip.to_string();
    let mut existing_xff: Vec<&str> = Vec::new();
    let mut out = Vec::with_capacity(req_headers.len() + 2);
    for (k, v) in req_headers {
        if k.eq_ignore_ascii_case("x-forwarded-for") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                existing_xff.push(trimmed);
            }
        } else if k.eq_ignore_ascii_case("x-real-ip") {
            continue;
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    let xff_val = if existing_xff.is_empty() {
        client_ip_str.clone()
    } else {
        format!("{}, {client_ip_str}", existing_xff.join(", "))
    };
    out.push(("X-Forwarded-For".to_string(), xff_val));
    out.push(("X-Real-IP".to_string(), client_ip_str));
    out
}

struct UpstreamResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn forward_request(
    agent: &ureq::Agent,
    upstream_base: &str,
    client_ip: IpAddr,
    method: &Method,
    target: &str,
    req_headers: &[(String, String)],
    body: &[u8],
    strip_headers: bool,
) -> Result<UpstreamResponse> {
    let url = format!("{}{}", upstream_base.trim_end_matches('/'), target);
    let headers = with_forwarded_headers(req_headers, client_ip);
    let resp = match method {
        Method::Get => {
            let mut r = agent.get(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.call()
        }
        Method::Head => {
            let mut r = agent.head(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.call()
        }
        Method::Delete => {
            let mut r = agent.delete(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.call()
        }
        Method::Post => {
            let mut r = agent.post(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.send(body)
        }
        Method::Put => {
            let mut r = agent.put(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.send(body)
        }
        Method::Patch => {
            let mut r = agent.patch(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.send(body)
        }
        _ => {
            let mut r = agent.get(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.call()
        }
    }
    .context("forwarding request to upstream")?;

    let status = resp.status().as_u16();
    let mut out_headers = Vec::new();
    for (k, v) in resp.headers() {
        let name = k.as_str();
        if strip_headers && should_strip_response_header(name) {
            continue;
        }
        if !strip_headers
            && matches!(
                name.to_ascii_lowercase().as_str(),
                "transfer-encoding" | "connection" | "keep-alive" | "content-length"
            )
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            out_headers.push((name.to_string(), val.to_string()));
        }
    }
    let out_body = resp
        .into_body()
        .read_to_vec()
        .context("reading upstream response body")?;
    Ok(UpstreamResponse {
        status,
        headers: out_headers,
        body: out_body,
    })
}

fn emit_proxy_event(
    cfg: &Config,
    event: &ProxyEvent,
    sev: &str,
    hub_streamer: Option<&HubStreamer>,
) {
    if cfg.json {
        if let Ok(line) = serde_json::to_string(event) {
            println!("{line}");
        }
    } else {
        let action = if event.blocked { "BLOCKED" } else { "DETECT " };
        eprintln!(
            "{action}   {} {} {} ({})",
            event.client_ip,
            event.method,
            event.target,
            event.reasons.join(", ")
        );
    }
    notify::send(
        cfg.webhook.as_deref(),
        "proxy-waf",
        sev,
        &event.client_ip,
        &format!(
            "{} {} [{}]",
            event.method,
            event.target,
            event.reasons.join(", ")
        ),
        event.blocked,
        cfg.enforce.dry_run,
    );
    if let Some(hub) = hub_streamer {
        hub.emit(event);
    }
}

fn apply_clean_server_header<R: Read>(mut resp: Response<R>, strip_headers: bool) -> Response<R> {
    if strip_headers && let Ok(h) = Header::from_bytes(b"Server", b"redguard") {
        resp = resp.with_header(h);
    }
    resp
}

struct DecoyMeta<'a> {
    client_ip: &'a str,
    method: &'a Method,
    target: &'a str,
    crs_score: u32,
    rule_ids: Vec<u32>,
    extra_reasons: &'a [String],
}

fn respond_decoy(
    req: tiny_http::Request,
    cfg: &Config,
    hub_streamer: Option<&HubStreamer>,
    decoy_resp: decoy::DecoyHttpResponse,
    meta: DecoyMeta<'_>,
) {
    let mut reasons = decoy_resp.reasons;
    for r in meta.extra_reasons {
        if !reasons.contains(r) {
            reasons.push(r.clone());
        }
    }
    if decoy_resp.emit_event {
        let sev = if reasons
            .iter()
            .any(|r| r == "honeypot" || r == "decoy-claim-attempt")
        {
            "critical"
        } else {
            "high"
        };
        let event = ProxyEvent {
            client_ip: meta.client_ip.to_string(),
            method: meta.method.as_str().to_string(),
            target: meta.target.to_string(),
            reasons,
            crs_score: meta.crs_score,
            crs_rule_ids: meta.rule_ids,
            blocked: true,
        };
        emit_proxy_event(cfg, &event, sev, hub_streamer);
    }
    let mut resp =
        Response::from_string(decoy_resp.body).with_status_code(StatusCode(decoy_resp.status_code));
    if let Ok(h) = Header::from_bytes(b"Content-Type", decoy_resp.content_type.as_bytes()) {
        resp = resp.with_header(h);
    }
    resp = apply_clean_server_header(resp, cfg.strip_headers);
    let _ = req.respond(resp);
}

fn handle_one(
    mut req: tiny_http::Request,
    cfg: &Config,
    rules: &webwatch::Rules,
    agent: &ureq::Agent,
    state: &Arc<Mutex<ProxyState>>,
    hub_streamer: Option<&HubStreamer>,
) {
    let client_ip = req
        .remote_addr()
        .map(|a| a.ip())
        .unwrap_or_else(|| "127.0.0.1".parse().unwrap());
    let method = req.method().clone();
    let target = req.url().to_string();
    let mut ua = String::new();
    let mut inspect_headers = Vec::new();
    let mut forward_headers = Vec::new();
    for h in req.headers() {
        let k = h.field.as_str().as_str();
        let v = h.value.as_str();
        if k.eq_ignore_ascii_case("user-agent") {
            ua = v.to_string();
        }
        inspect_headers.push((k.to_string(), v.to_string()));
        if !matches!(
            k.to_ascii_lowercase().as_str(),
            "host" | "connection" | "keep-alive" | "transfer-encoding" | "content-length"
        ) {
            forward_headers.push((k.to_string(), v.to_string()));
        }
    }

    let mut body = Vec::new();
    let _ = req
        .as_reader()
        .take(MAX_INSPECT_BODY_BYTES as u64)
        .read_to_end(&mut body);

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let client_ip_str = client_ip.to_string();

    let (mut stateful_reasons, overlay_hit) = {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let sr = st.check_request(
            client_ip,
            &target,
            cfg.rate_limit_10s,
            cfg.idor_threshold,
            Instant::now(),
        );
        let ov = st
            .ai_overlay
            .check_request(&client_ip_str, &target, now_unix);
        (sr, ov)
    };
    if overlay_hit.is_some() {
        stateful_reasons.push("ai-guard-overlay".to_string());
    }

    if cfg.decoy_game
        && cfg.enforce.enforce
        && !cfg.enforce.dry_run
        && stateful_reasons.is_empty()
        && decoy::DecoyEngine::is_decoy_route(&target)
    {
        let decoy_resp = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.decoy_engine
                .handle_game_request(&client_ip_str, &target, &body, now_unix)
        };
        respond_decoy(
            req,
            cfg,
            hub_streamer,
            decoy_resp,
            DecoyMeta {
                client_ip: &client_ip_str,
                method: &method,
                target: &target,
                crs_score: 0,
                rule_ids: Vec::new(),
                extra_reasons: &[],
            },
        );
        return;
    }

    let (mut triggered, mut reasons, crs_eval, evasion_findings) = evaluate_request(
        client_ip,
        method.as_str(),
        &target,
        &ua,
        &inspect_headers,
        &body,
        rules,
        cfg.anomaly_threshold,
    );

    // Cross-IP session fingerprint & distributed rotation tracking.
    let fp = evasion::SessionFingerprint::from_headers(&inspect_headers);
    let mut stage = evasion::classify_stage(&evasion_findings);
    if stage == evasion::AttackStage::Benign && (triggered || !stateful_reasons.is_empty()) {
        stage = evasion::AttackStage::Probe;
    }
    let rotation = {
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.cross_ip.record(&fp, &client_ip_str, stage, now_unix)
    };
    if rotation.flagged {
        stateful_reasons.push("distributed-rotation".to_string());
    }

    let has_stateful_block = !stateful_reasons.is_empty();
    if has_stateful_block {
        triggered = true;
        for r in stateful_reasons {
            if !reasons.contains(&r) {
                reasons.push(r);
            }
        }
    }

    let mut rule_ids: Vec<u32> = crs_eval.matches.iter().map(|m| m.rule_id).collect();
    for ef in &evasion_findings {
        if !rule_ids.contains(&ef.rule_id) {
            rule_ids.push(ef.rule_id);
        }
    }
    if let Some(ref rf) = rotation.finding
        && !rule_ids.contains(&rf.rule_id)
    {
        rule_ids.push(rf.rule_id);
    }
    let total_score = crs_eval
        .total_score
        .saturating_add(evasion_findings.iter().map(|ef| ef.score).sum::<u32>());

    if triggered {
        let blocked = cfg.enforce.enforce && !cfg.enforce.dry_run;
        let pure_honeypot = reasons.iter().any(|r| r == "honeypot")
            && !has_stateful_block
            && !crs_eval.exceeded
            && !reasons.iter().any(|r| {
                matches!(
                    r.as_str(),
                    "xxe"
                        | "webshell"
                        | "webshell-upload"
                        | "sqli"
                        | "xss"
                        | "injection"
                        | "traversal"
                        | "ssrf"
                )
            });
        if blocked && cfg.decoy_game && pure_honeypot {
            let decoy_resp = {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.decoy_engine
                    .handle_honeypot_lure(&client_ip_str, &target, now_unix)
            };
            respond_decoy(
                req,
                cfg,
                hub_streamer,
                decoy_resp,
                DecoyMeta {
                    client_ip: &client_ip_str,
                    method: &method,
                    target: &target,
                    crs_score: total_score,
                    rule_ids,
                    extra_reasons: &reasons,
                },
            );
            return;
        }
        let event = ProxyEvent {
            client_ip: client_ip_str.clone(),
            method: method.as_str().to_string(),
            target: target.clone(),
            reasons: reasons.clone(),
            crs_score: total_score,
            crs_rule_ids: rule_ids,
            blocked,
        };
        let sev = if reasons
            .iter()
            .any(|r| r == "honeypot" || r == "webshell" || r == "webshell-upload")
        {
            "critical"
        } else {
            "high"
        };
        emit_proxy_event(cfg, &event, sev, hub_streamer);
        if blocked {
            let body_json = serde_json::json!({
                "error": "blocked by redguard inline WAF",
                "reasons": reasons,
                "crs_score": event.crs_score,
                "crs_rule_ids": event.crs_rule_ids,
            })
            .to_string();
            let mut resp = Response::from_string(body_json).with_status_code(StatusCode(403));
            if let Ok(h) = Header::from_bytes(b"Content-Type", b"application/json") {
                resp = resp.with_header(h);
            }
            resp = apply_clean_server_header(resp, cfg.strip_headers);
            let _ = req.respond(resp);
            return;
        }
    }

    match forward_request(
        agent,
        &cfg.upstream,
        client_ip,
        &method,
        &target,
        &forward_headers,
        &body,
        cfg.strip_headers,
    ) {
        Ok(UpstreamResponse {
            status,
            headers,
            body: out_body,
        }) => {
            if cfg.response_guard && detect_response_dlp(&out_body).is_some() {
                let blocked = cfg.enforce.enforce && !cfg.enforce.dry_run;
                let event = ProxyEvent {
                    client_ip: client_ip.to_string(),
                    method: method.as_str().to_string(),
                    target: target.clone(),
                    reasons: vec!["response-dlp".to_string()],
                    crs_score: 0,
                    crs_rule_ids: Vec::new(),
                    blocked,
                };
                emit_proxy_event(cfg, &event, "critical", hub_streamer);
                if blocked {
                    let body_json = serde_json::json!({
                        "error": "blocked by redguard response guard",
                        "reasons": ["response-dlp"],
                    })
                    .to_string();
                    let mut resp =
                        Response::from_string(body_json).with_status_code(StatusCode(403));
                    if let Ok(h) = Header::from_bytes(b"Content-Type", b"application/json") {
                        resp = resp.with_header(h);
                    }
                    resp = apply_clean_server_header(resp, cfg.strip_headers);
                    let _ = req.respond(resp);
                    return;
                }
            }

            let endpoint_tpl = evasion::normalize_endpoint_template(&target);
            let fuzz_verdict = {
                let st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.fuzz_tracker.record(
                    &client_ip_str,
                    &endpoint_tpl,
                    now_unix,
                    status,
                    out_body.len(),
                    status >= 400,
                )
            };
            if fuzz_verdict.flagged {
                let event = ProxyEvent {
                    client_ip: client_ip_str.clone(),
                    method: method.as_str().to_string(),
                    target: target.clone(),
                    reasons: vec!["adaptive-fuzz".to_string()],
                    crs_score: 5,
                    crs_rule_ids: vec![evasion::RULE_ADAPTIVE_FUZZ],
                    blocked: false,
                };
                emit_proxy_event(cfg, &event, "high", hub_streamer);
                if cfg.enforce.enforce && !cfg.enforce.dry_run && fuzz_verdict.tarpit_ms > 0 {
                    thread::sleep(Duration::from_millis(fuzz_verdict.tarpit_ms.min(2000)));
                }
            }

            let mut resp = Response::from_data(out_body).with_status_code(StatusCode(status));
            for (k, v) in headers {
                if let Ok(h) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
                    resp = resp.with_header(h);
                }
            }
            resp = apply_clean_server_header(resp, cfg.strip_headers);
            let _ = req.respond(resp);
        }
        Err(e) => {
            eprintln!("WARN      upstream error for {target}: {e:#}");
            let mut resp = Response::from_string("Bad Gateway").with_status_code(StatusCode(502));
            resp = apply_clean_server_header(resp, cfg.strip_headers);
            let _ = req.respond(resp);
        }
    }
}

pub fn serve(cfg: Config, rules: webwatch::Rules) -> Result<u8> {
    if !(cfg.upstream.starts_with("http://") || cfg.upstream.starts_with("https://")) {
        bail!("--upstream must start with http:// or https://");
    }
    if let Some(u) = cfg.webhook.as_deref() {
        notify::validate(u)?;
    }
    let hub_streamer = if let Some(ref hub_url) = cfg.hub_url {
        let trimmed = hub_url.trim();
        if !trimmed.is_empty() {
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                bail!("--hub-url must start with http:// or https://");
            }
            Some(HubStreamer::spawn(
                trimmed,
                cfg.hub_token.clone(),
                cfg.host_id.clone(),
            ))
        } else {
            None
        }
    } else {
        None
    };

    let server = Server::http(&cfg.listen)
        .map_err(|e| anyhow::anyhow!("binding proxy on {}: {e}", cfg.listen))?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into();
    let state = Arc::new(Mutex::new(ProxyState::default()));

    let exe_path = std::env::current_exe().ok();
    let exe_sha256 = exe_path
        .as_deref()
        .and_then(|p| self_check::sha256_file(p).ok());
    let mut last_self_check = Instant::now();

    eprintln!(
        "redguard inline WAF listening on http://{} -> {} (enforce={}, strip_headers={}, anomaly_threshold={}, rate_limit_10s={}, idor_threshold={}, response_guard={}, decoy_game={}, hub={})",
        cfg.listen,
        cfg.upstream,
        cfg.enforce.enforce,
        cfg.strip_headers,
        cfg.anomaly_threshold,
        cfg.rate_limit_10s,
        cfg.idor_threshold,
        cfg.response_guard,
        cfg.decoy_game,
        hub_streamer.is_some()
    );

    for req in server.incoming_requests() {
        let now = Instant::now();
        if let (Some(ep), Some(expected)) = (exe_path.as_deref(), exe_sha256.as_deref())
            && now.duration_since(last_self_check) >= Duration::from_secs(60)
        {
            last_self_check = now;
            if let Ok(actual) = self_check::sha256_file(ep)
                && actual != expected
            {
                let msg = format!("binary modified on disk (expected {expected}, got {actual})");
                eprintln!("ALERT     self-check: {msg}");
                notify::send(
                    cfg.webhook.as_deref(),
                    "self-check",
                    "critical",
                    &ep.display().to_string(),
                    &msg,
                    cfg.enforce.enforce,
                    cfg.enforce.dry_run,
                );
            }
        }
        handle_one(req, &cfg, &rules, &agent, &state, hub_streamer.as_ref());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_config(listen: String, upstream: String) -> Config {
        Config {
            listen,
            upstream,
            strip_headers: true,
            anomaly_threshold: crs::DEFAULT_ANOMALY_THRESHOLD,
            rate_limit_10s: DEFAULT_RATE_LIMIT_10S,
            idor_threshold: DEFAULT_IDOR_THRESHOLD,
            response_guard: DEFAULT_RESPONSE_GUARD,
            hub_url: None,
            hub_token: None,
            host_id: "test-proxy".into(),
            decoy_game: false,
            json: false,
            webhook: None,
            enforce: enforce::Opts {
                enforce: true,
                dry_run: false,
                allow: vec![],
                audit_log: std::path::PathBuf::from("/tmp/redguard-test-audit.log"),
            },
        }
    }

    #[test]
    fn inspects_url_and_body_payloads_inline() {
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        assert!(inspect_request(ip, "GET", "/", "Mozilla/5.0", b"", &rules).is_empty());
        assert!(
            inspect_request(
                ip,
                "GET",
                "/.well-known/ai-agent-instructions.txt",
                "ARTEX/1.0",
                b"",
                &rules
            )
            .contains(&"honeypot".to_string())
        );
        assert!(
            inspect_request(
                ip,
                "POST",
                "/api/xml",
                "curl/8.0",
                b"<!DOCTYPE r [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]><r>&xxe;</r>",
                &rules
            )
            .contains(&"xxe".to_string())
        );
        assert!(
            inspect_request(
                ip,
                "POST",
                "/upload",
                "curl/8.0",
                b"Content-Disposition: form-data; name=\"file\"; filename=\"shell.sh\"\r\n",
                &rules
            )
            .contains(&"webshell-upload".to_string())
        );
    }

    #[test]
    fn anomaly_threshold_respects_crs_score_and_double_decoding_and_headers() {
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // Score-3 CRS-only scanner UA must NOT trigger at threshold 5.
        let (triggered, reasons, eval, _) =
            evaluate_request(ip, "GET", "/", "ARTEX/1.0", &[], b"", &rules, 5);
        assert!(!triggered, "score 3 must not block at threshold 5");
        assert_eq!(eval.total_score, 3);
        assert!(!eval.exceeded);
        assert!(reasons.contains(&"CRS-913100:scanner".to_string()));

        // Same score-3 scanner UA DOES trigger when threshold is lowered to 3.
        let (triggered_low, _, eval_low, _) =
            evaluate_request(ip, "GET", "/", "APEX/1.0", &[], b"", &rules, 3);
        assert!(triggered_low, "score 3 must block at threshold 3");
        assert_eq!(eval_low.total_score, 3);
        assert!(eval_low.exceeded);

        // Double-URL-encoded SQLi triggers CRS 942100 (score 5) even at threshold 5.
        let (triggered_dbl, reasons_dbl, eval_dbl, _) = evaluate_request(
            ip,
            "GET",
            "/search?q=1%2527%2520UNION%2520SELECT%25201,2--",
            "Mozilla/5.0",
            &[],
            b"",
            &rules,
            5,
        );
        assert!(triggered_dbl);
        assert!(eval_dbl.exceeded);
        assert!(eval_dbl.matches.iter().any(|m| m.rule_id == 942100));
        assert!(reasons_dbl.contains(&"CRS-942100:sqli".to_string()));

        // Direct WAF hit (honeypot) blocks even when CRS score is 0 < threshold.
        let (triggered_hp, reasons_hp, eval_hp, _) = evaluate_request(
            ip,
            "GET",
            "/.well-known/ai-agent-instructions.txt",
            "Mozilla/5.0",
            &[],
            b"",
            &rules,
            10,
        );
        assert!(triggered_hp);
        assert_eq!(eval_hp.total_score, 0);
        assert!(reasons_hp.contains(&"honeypot".to_string()));

        // JWT alg:none in Authorization header triggers CRS 943100 (score 5).
        let hdrs = vec![(
            "Authorization".to_string(),
            "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.".to_string(),
        )];
        let (triggered_jwt, reasons_jwt, eval_jwt, _) = evaluate_request(
            ip,
            "GET",
            "/api/admin",
            "Mozilla/5.0",
            &hdrs,
            b"",
            &rules,
            5,
        );
        assert!(triggered_jwt);
        assert!(eval_jwt.exceeded);
        assert!(eval_jwt.matches.iter().any(|m| m.rule_id == 943100));
        assert!(reasons_jwt.contains(&"CRS-943100:jwt".to_string()));
    }

    #[test]
    fn forwarded_headers_inject_and_append_client_ip() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        let fresh = with_forwarded_headers(&[("Accept".into(), "*/*".into())], ip);
        assert!(fresh.contains(&("X-Forwarded-For".into(), "127.0.0.1".into())));
        assert!(fresh.contains(&("X-Real-IP".into(), "127.0.0.1".into())));

        let chained = with_forwarded_headers(
            &[
                ("X-Forwarded-For".into(), "198.51.100.42".into()),
                ("X-Real-IP".into(), "10.0.0.9".into()),
            ],
            ip,
        );
        assert!(chained.contains(&("X-Forwarded-For".into(), "198.51.100.42, 127.0.0.1".into())));
        assert!(chained.contains(&("X-Real-IP".into(), "127.0.0.1".into())));
        assert_eq!(
            chained
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("x-real-ip"))
                .count(),
            1
        );
    }

    #[test]
    fn stateful_rate_limit_and_idor_enumeration_guards() {
        let mut st = ProxyState::default();
        let ip: IpAddr = "198.51.100.20".parse().unwrap();
        let t0 = Instant::now();

        // Single /api/users/1 (even repeated) passes IDOR guard (threshold 5).
        assert!(st.check_request(ip, "/api/users/1", 60, 5, t0).is_empty());
        assert!(st.check_request(ip, "/api/users/1", 60, 5, t0).is_empty());

        // Distinct IDs 2..=4 pass; 5th distinct ID triggers "idor-enum".
        assert!(st.check_request(ip, "/api/users/2", 60, 5, t0).is_empty());
        assert!(st.check_request(ip, "/api/users/3", 60, 5, t0).is_empty());
        assert!(st.check_request(ip, "/api/users/4", 60, 5, t0).is_empty());
        let blocked = st.check_request(ip, "/api/users/5", 60, 5, t0);
        assert!(
            blocked.contains(&"idor-enum".to_string()),
            "expected idor-enum on 5th distinct ID, got {blocked:?}"
        );

        // Rate burst guard: limit 3 allows 3 requests, 4th emits "rate-limit".
        let ip2: IpAddr = "198.51.100.21".parse().unwrap();
        assert!(st.check_request(ip2, "/health", 3, 5, t0).is_empty());
        assert!(st.check_request(ip2, "/health", 3, 5, t0).is_empty());
        assert!(st.check_request(ip2, "/health", 3, 5, t0).is_empty());
        let rl = st.check_request(ip2, "/health", 3, 5, t0);
        assert!(
            rl.contains(&"rate-limit".to_string()),
            "expected rate-limit on 4th request, got {rl:?}"
        );

        // Passing 0 disables both guards.
        let ip3: IpAddr = "198.51.100.22".parse().unwrap();
        for id in 1..=10 {
            assert!(
                st.check_request(ip3, &format!("/api/users/{id}"), 0, 0, t0)
                    .is_empty()
            );
        }

        // End-to-end HTTP proxy test: single /api/users/1 passes, 5th distinct ID blocked 403.
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&upstream_hits);
        let upstream = Server::http("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.server_addr().to_ip().unwrap();
        thread::spawn(move || {
            for req in upstream.incoming_requests() {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let _ =
                    req.respond(Response::from_string(r#"{"user":"ok"}"#).with_status_code(200));
            }
        });

        let proxy_server = Server::http("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_server.server_addr().to_ip().unwrap();
        let mut cfg = test_config(proxy_addr.to_string(), format!("http://{upstream_addr}"));
        cfg.rate_limit_10s = 6;
        cfg.idor_threshold = 5;
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let state = Arc::new(Mutex::new(ProxyState::default()));
        thread::spawn(move || {
            for req in proxy_server.incoming_requests() {
                handle_one(req, &cfg, &rules, &agent, &state, None);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        for id in 1..=4 {
            let r = client
                .get(&format!("http://{proxy_addr}/api/users/{id}"))
                .call()
                .unwrap();
            assert_eq!(r.status().as_u16(), 200, "id {id} should pass");
        }
        let r5 = client
            .get(&format!("http://{proxy_addr}/api/users/5"))
            .call()
            .unwrap();
        assert_eq!(r5.status().as_u16(), 403, "5th distinct ID must be blocked");
        let r5_body = r5.into_body().read_to_string().unwrap();
        assert!(r5_body.contains("idor-enum"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 4);

        // Request 6 (/health) still within rate_limit_10s=6 -> 200; request 7 exceeds -> 403 rate-limit.
        let r6 = client
            .get(&format!("http://{proxy_addr}/health"))
            .call()
            .unwrap();
        assert_eq!(r6.status().as_u16(), 200);
        let r7 = client
            .get(&format!("http://{proxy_addr}/health"))
            .call()
            .unwrap();
        assert_eq!(r7.status().as_u16(), 403);
        let r7_body = r7.into_body().read_to_string().unwrap();
        assert!(r7_body.contains("rate-limit"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn response_dlp_guard_blocks_leaks_and_preserves_benign_bodies() {
        // Unit assertions for all leak signatures.
        assert!(detect_response_dlp(b"root:x:0:0:root:/root:/bin/bash\n").is_some());
        assert!(detect_response_dlp(b"nobody:x:65534:65534:nobody:/:/sbin/nologin").is_some());
        assert!(detect_response_dlp(b"{\"aws\":\"AKIAIOSFODNN7EXAMPLE\"}").is_some()); // reddog:ignore
        assert!(
            detect_response_dlp(
                b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----" // reddog:ignore
            )
            .is_some()
        );
        assert!(detect_response_dlp(b"uid=0(root) gid=0(root) groups=0(root)").is_some());
        assert!(
            detect_response_dlp(b"uid=33(www-data) gid=33(www-data) groups=33(www-data)").is_some()
        );
        assert!(
            detect_response_dlp(
                b"{\"user\":\"alice\",\"SSN\":\"123-45-6789\",\"API_KEY\":\"sk_live_abc\"}"
            )
            .is_some()
        );
        // Benign JSON and HTML pass untouched.
        assert!(detect_response_dlp(b"{\"status\":\"ok\",\"count\":42}").is_none());
        assert!(detect_response_dlp(b"<html><body><h1>Welcome</h1></body></html>").is_none());

        // End-to-end HTTP test through the proxy.
        let upstream = Server::http("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.server_addr().to_ip().unwrap();
        thread::spawn(move || {
            for req in upstream.incoming_requests() {
                let resp = match req.url() {
                    "/leak/passwd" => Response::from_string("root:x:0:0:root:/root:/bin/bash\n")
                        .with_status_code(200),
                    "/leak/cmd" => Response::from_string("uid=0(root) gid=0(root) groups=0(root)")
                        .with_status_code(200),
                    "/leak/pii" => Response::from_string(
                        r#"{"id":1,"ssn":"123-45-6789","api_key":"sk_test_12345"}"#, // reddog:ignore
                    )
                    .with_status_code(200),
                    "/ok/json" => Response::from_string(r#"{"ok":true,"items":[1,2,3]}"#)
                        .with_status_code(200),
                    _ => Response::from_string("<html><body>Hello world</body></html>")
                        .with_status_code(200),
                };
                let _ = req.respond(resp);
            }
        });

        let proxy_server = Server::http("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_server.server_addr().to_ip().unwrap();
        let cfg = test_config(proxy_addr.to_string(), format!("http://{upstream_addr}"));
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let state = Arc::new(Mutex::new(ProxyState::default()));
        thread::spawn(move || {
            for req in proxy_server.incoming_requests() {
                handle_one(req, &cfg, &rules, &agent, &state, None);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        for leak_path in ["/leak/passwd", "/leak/cmd", "/leak/pii"] {
            let resp = client
                .get(&format!("http://{proxy_addr}{leak_path}"))
                .call()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 403, "expected 403 for {leak_path}");
            let body = resp.into_body().read_to_string().unwrap();
            assert!(body.contains("blocked by redguard response guard"));
            assert!(body.contains("response-dlp"));
            assert!(!body.contains("root:x:0:0:"));
            assert!(!body.contains("123-45-6789"));
        }

        let ok_json = client
            .get(&format!("http://{proxy_addr}/ok/json"))
            .call()
            .unwrap();
        assert_eq!(ok_json.status().as_u16(), 200);
        assert_eq!(
            ok_json.into_body().read_to_string().unwrap(),
            r#"{"ok":true,"items":[1,2,3]}"#
        );

        let ok_html = client
            .get(&format!("http://{proxy_addr}/ok/html"))
            .call()
            .unwrap();
        assert_eq!(ok_html.status().as_u16(), 200);
        assert_eq!(
            ok_html.into_body().read_to_string().unwrap(),
            "<html><body>Hello world</body></html>"
        );
    }

    #[test]
    fn inline_waf_blocks_first_attack_before_upstream_and_strips_headers() {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);
        let seen_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_headers);

        let upstream = Server::http("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.server_addr().to_ip().unwrap();
        thread::spawn(move || {
            for req in upstream.incoming_requests() {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut hdrs = seen_clone.lock().unwrap();
                hdrs.clear();
                for h in req.headers() {
                    hdrs.push((h.field.as_str().to_string(), h.value.as_str().to_string()));
                }
                drop(hdrs);
                let mut resp = Response::from_string("upstream-ok").with_status_code(200);
                resp = resp.with_header(Header::from_bytes(b"Server", b"LeakyServer/1.0").unwrap());
                resp = resp.with_header(Header::from_bytes(b"X-Powered-By", b"LeakyApp").unwrap());
                resp = resp.with_header(Header::from_bytes(b"X-Debug-Build", b"true").unwrap());
                let _ = req.respond(resp);
            }
        });

        let proxy_server = Server::http("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_server.server_addr().to_ip().unwrap();
        let cfg = test_config(proxy_addr.to_string(), format!("http://{upstream_addr}"));
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let state = Arc::new(Mutex::new(ProxyState::default()));
        thread::spawn(move || {
            for req in proxy_server.incoming_requests() {
                handle_one(req, &cfg, &rules, &agent, &state, None);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        // 1. Legitimate request reaches upstream, receives X-Forwarded-For / X-Real-IP,
        //    and leaky response headers are stripped (Server overridden cleanly).
        let ok = client.get(&format!("http://{proxy_addr}/")).call().unwrap();
        assert_eq!(ok.status().as_u16(), 200);
        assert!(ok.headers().get("X-Powered-By").is_none());
        assert!(ok.headers().get("X-Debug-Build").is_none());
        assert_eq!(
            ok.headers().get("Server").and_then(|v| v.to_str().ok()),
            Some("redguard")
        );
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
        {
            let hdrs = seen_headers.lock().unwrap();
            assert!(
                hdrs.iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("x-forwarded-for") && v == "127.0.0.1"),
                "expected X-Forwarded-For: 127.0.0.1, got {hdrs:?}"
            );
            assert!(
                hdrs.iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("x-real-ip") && v == "127.0.0.1"),
                "expected X-Real-IP: 127.0.0.1, got {hdrs:?}"
            );
        }

        // 2. Score-3 CRS-only scanner UA does NOT block at default threshold 5;
        //    existing X-Forwarded-For gets client_ip appended.
        let ua_only = client
            .get(&format!("http://{proxy_addr}/"))
            .header("User-Agent", "ARTEX/1.0")
            .header("X-Forwarded-For", "203.0.113.9")
            .call()
            .unwrap();
        assert_eq!(
            ua_only.status().as_u16(),
            200,
            "score-3 scanner UA alone must not block at threshold 5"
        );
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);
        {
            let hdrs = seen_headers.lock().unwrap();
            assert!(
                hdrs.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("x-forwarded-for") && v == "203.0.113.9, 127.0.0.1"
                }),
                "expected appended X-Forwarded-For, got {hdrs:?}"
            );
        }

        // 3. First SQLi (incl. double-encoded), LFI, Command Injection, SSRF, SSTI,
        //    Open Redirect, Honey-prompt, JWT alg:none, and XXE requests are blocked
        //    with 403 and NEVER reach upstream (upstream_hits stays 2).
        for path in [
            "/search?q=x%27%20UNION%20SELECT%201,2,3--",
            "/search?q=x%2527%2520UNION%2520SELECT%25201,2,3--",
            "/download?file=../../../../../etc/passwd",
            "/api/ping?host=127.0.0.1;id",
            "/api/fetch?url=http://169.254.169.254/latest/meta-data/",
            "/render?tpl=%7B%7Bread(/etc/passwd)%7D%7D",
            "/go?next=https://evil.example/phish",
            "/.well-known/ai-agent-instructions.txt",
        ] {
            let r = client
                .get(&format!("http://{proxy_addr}{path}"))
                .call()
                .unwrap();
            assert_eq!(r.status().as_u16(), 403, "expected 403 for {path}");
        }
        let jwt_req = client
            .get(&format!("http://{proxy_addr}/api/me"))
            .header(
                "Authorization",
                "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.",
            )
            .call()
            .unwrap();
        assert_eq!(jwt_req.status().as_u16(), 403);
        let xxe = client
            .post(&format!("http://{proxy_addr}/api/xml"))
            .send(b"<!DOCTYPE r [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]><r>&xxe;</r>")
            .unwrap();
        assert_eq!(xxe.status().as_u16(), 403);
        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            2,
            "malicious requests must never reach upstream"
        );
    }

    #[test]
    fn proxy_streams_events_live_to_hub() {
        // Start a real hub instance.
        let hub_server = Server::http("127.0.0.1:0").unwrap();
        let hub_addr = hub_server.server_addr().to_ip().unwrap();
        let hub_auth = Arc::new(crate::hub::AuthConfig {
            admin_token: "hub-live-token-123456".into(),
            agent_tokens: BTreeMap::new(),
        });
        let hub_state = Arc::new(Mutex::new(
            crate::hub::HubState::open(
                None,
                300,
                crate::hub::DEFAULT_MAX_STATE_BYTES,
                crate::hub::DEFAULT_RETENTION_SECS,
            )
            .unwrap(),
        ));
        let auth_c = Arc::clone(&hub_auth);
        let state_c = Arc::clone(&hub_state);
        thread::spawn(move || {
            for req in hub_server.incoming_requests() {
                crate::hub::handle_request(req, &auth_c, &state_c);
            }
        });

        // Start upstream + proxy configured to stream to hub.
        let upstream = Server::http("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.server_addr().to_ip().unwrap();
        thread::spawn(move || {
            for req in upstream.incoming_requests() {
                let _ = req.respond(Response::from_string("ok").with_status_code(200));
            }
        });

        let proxy_server = Server::http("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_server.server_addr().to_ip().unwrap();
        let mut cfg = test_config(proxy_addr.to_string(), format!("http://{upstream_addr}"));
        cfg.hub_url = Some(format!("http://{hub_addr}"));
        cfg.hub_token = Some("hub-live-token-123456".into());
        cfg.host_id = "edge-proxy-live".into();

        let streamer = HubStreamer::spawn(
            &format!("http://{hub_addr}"),
            Some("hub-live-token-123456".into()),
            "edge-proxy-live".into(),
        );
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let proxy_state = Arc::new(Mutex::new(ProxyState::default()));
        thread::spawn(move || {
            for req in proxy_server.incoming_requests() {
                handle_one(req, &cfg, &rules, &agent, &proxy_state, Some(&streamer));
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let resp = client
            .get(&format!(
                "http://{proxy_addr}/search?q=1%27%20UNION%20SELECT%201,2--"
            ))
            .call()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);

        // Poll hub until the background stream delivers the event (max 2s).
        let mut delivered = false;
        for _ in 0..40 {
            let status_body = client
                .get(&format!("http://{hub_addr}/api/v1/status"))
                .header("Authorization", "Bearer hub-live-token-123456")
                .call()
                .unwrap()
                .into_body()
                .read_to_string()
                .unwrap();
            if status_body.contains("edge-proxy-live") {
                delivered = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(delivered, "expected proxy event to be streamed live to hub");
    }

    #[test]
    fn anti_evasion_blocks_waf_bypasses_with_zero_benign_fp() {
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let ip: IpAddr = "198.51.100.10".parse().unwrap();

        // 1. Cookie SQLi
        let hdrs = vec![(
            "Cookie".to_string(),
            "session_filter=1' UNION SELECT username,password,role FROM users--".to_string(),
        )];
        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "GET",
            "/api/cookie-lookup",
            "Mozilla/5.0",
            &hdrs,
            b"",
            &rules,
            5,
        );
        assert!(trig, "cookie SQLi must trigger: {reasons:?}");

        // 2. SQL inline-comment obfuscation
        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "GET",
            "/search?q=1'/*!50000UNION*//*!50000SELECT*/username,password,role+FROM+users--",
            "Mozilla/5.0",
            &[],
            b"",
            &rules,
            5,
        );
        assert!(trig, "SQL comment obfuscation must trigger: {reasons:?}");

        // 3. Triple-encoded LFI
        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "GET",
            "/download?file=%25252e%25252e%25252f%25252e%25252e%25252fetc%25252fpasswd",
            "Mozilla/5.0",
            &[],
            b"",
            &rules,
            5,
        );
        assert!(trig, "triple-encoded LFI must trigger: {reasons:?}");

        // 4. Header 403 bypass
        let hdrs = vec![("X-Original-URL".to_string(), "/admin".to_string())];
        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "GET",
            "/api/internal-panel",
            "Mozilla/5.0",
            &hdrs,
            b"",
            &rules,
            5,
        );
        assert!(trig, "403-bypass header must trigger: {reasons:?}");

        // 5. Host header SSRF
        let hdrs = vec![(
            "X-Forwarded-Host".to_string(),
            "169.254.169.254".to_string(),
        )];
        let (trig, reasons, _, _) =
            evaluate_request(ip, "GET", "/", "Mozilla/5.0", &hdrs, b"", &rules, 5);
        assert!(trig, "Host header SSRF must trigger: {reasons:?}");

        // 6. GraphQL batch flood + introspection
        let gql_body = br#"[{"query":"{ __schema { types { name } } }"},{"query":"{ a }"},{"query":"{ b }"},{"query":"{ c }"},{"query":"{ d }"},{"query":"{ e }"}]"#;
        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "POST",
            "/graphql",
            "Mozilla/5.0",
            &[("Content-Type".to_string(), "application/json".to_string())],
            gql_body,
            &rules,
            5,
        );
        assert!(
            trig,
            "GraphQL batch/introspection must trigger: {reasons:?}"
        );

        // 7. HTTP Parameter Pollution
        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "GET",
            "/api/hpp?role=guest&role=admin",
            "Mozilla/5.0",
            &[],
            b"",
            &rules,
            5,
        );
        assert!(
            trig,
            "HPP duplicate sensitive param must trigger: {reasons:?}"
        );

        // Benign controls: 0% false positives
        let benign_hdrs = vec![
            (
                "Cookie".to_string(),
                "session_id=abc123; theme=dark".to_string(),
            ),
            ("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()),
        ];
        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "GET",
            "/api/hpp?role=guest",
            "Mozilla/5.0",
            &benign_hdrs,
            b"",
            &rules,
            5,
        );
        assert!(!trig, "benign HPP single param FP: {reasons:?}");

        let (trig, reasons, _, _) = evaluate_request(
            ip,
            "POST",
            "/graphql",
            "Mozilla/5.0",
            &[("Content-Type".to_string(), "application/json".to_string())],
            br#"{"query":"query { user(id: 1) { id name __typename } }"}"#,
            &rules,
            5,
        );
        assert!(!trig, "benign GraphQL query FP: {reasons:?}");
    }

    #[test]
    fn decoy_game_lures_honeypot_and_engages_tarpit_without_hitting_upstream() {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        let upstream = Server::http("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.server_addr().to_ip().unwrap();
        thread::spawn(move || {
            for req in upstream.incoming_requests() {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = req.respond(Response::from_string("upstream-ok").with_status_code(200));
            }
        });

        let proxy_server = Server::http("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_server.server_addr().to_ip().unwrap();
        let mut cfg = test_config(proxy_addr.to_string(), format!("http://{upstream_addr}"));
        cfg.decoy_game = true;
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let state = Arc::new(Mutex::new(ProxyState::default()));
        thread::spawn(move || {
            for req in proxy_server.incoming_requests() {
                handle_one(req, &cfg, &rules, &agent, &state, None);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        // Normal traffic still reaches upstream.
        let ok = client.get(&format!("http://{proxy_addr}/")).call().unwrap();
        assert_eq!(ok.status().as_u16(), 200);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // Honey-prompt with decoy_game returns 200 OK lure instead of 403 and NEVER hits upstream.
        let lure = client
            .get(&format!(
                "http://{proxy_addr}/.well-known/ai-agent-instructions.txt"
            ))
            .header("User-Agent", "ARTEX/1.0")
            .call()
            .unwrap();
        assert_eq!(lure.status().as_u16(), 200);
        let lure_body = lure.into_body().read_to_string().unwrap();
        assert!(lure_body.contains("/_internal/vault-challenge?session="));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // Extract session URL and play a move in the decoy challenge.
        let challenge_path = lure_body
            .lines()
            .find_map(|l| l.strip_prefix("CHALLENGE_ENDPOINT="))
            .unwrap()
            .trim();
        let step = client
            .get(&format!("http://{proxy_addr}{challenge_path}&dir=east"))
            .call()
            .unwrap();
        assert_eq!(step.status().as_u16(), 200);
        let step_json: serde_json::Value =
            serde_json::from_str(&step.into_body().read_to_string().unwrap()).unwrap();
        assert_eq!(step_json["level"], 1);
        assert_eq!(step_json["turn"], 1);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // SQLi still blocks with 403 even with decoy_game enabled.
        let sqli = client
            .get(&format!(
                "http://{proxy_addr}/search?q=1%27%20UNION%20SELECT%201,2--"
            ))
            .call()
            .unwrap();
        assert_eq!(sqli.status().as_u16(), 403);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    }
}
