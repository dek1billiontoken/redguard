//! Inline HTTP reverse-proxy WAF (`redguard proxy`).
//!
//! Sits in front of an upstream web application and inspects every incoming
//! HTTP request (path, query, headers, and bounded request body) *before*
//! forwarding. In report-only mode (default) it logs and forwards; with
//! `--enforce` it blocks malicious requests immediately on the first hit with
//! `403 Forbidden` so payloads never reach the application.

use std::io::Read;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use tiny_http::{Header, Method, Response, Server, StatusCode};

use crate::{crs, enforce, notify, self_check, webwatch};

const MAX_INSPECT_BODY_BYTES: usize = 512 * 1024;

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
    "${jndi:",
];
const STRIP_RESPONSE_HEADERS: &[&str] = &["server", "x-powered-by", "x-debug-build"];

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub upstream: String,
    pub strip_headers: bool,
    pub anomaly_threshold: u32,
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

/// Inspects an incoming request (URL, headers, and body) before forwarding.
/// Returns a non-empty list of matched rule names when malicious.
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
                webwatch::Kind::Login | webwatch::Kind::AuthError | webwatch::Kind::Error
            )
        })
        .map(|k| k.name().to_string())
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

fn should_strip_response_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    STRIP_RESPONSE_HEADERS.contains(&lower.as_str())
        || matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "content-length"
        )
}

struct UpstreamResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn forward_request(
    agent: &ureq::Agent,
    upstream_base: &str,
    method: &Method,
    target: &str,
    req_headers: &[(String, String)],
    body: &[u8],
    strip_headers: bool,
) -> Result<UpstreamResponse> {
    let url = format!("{}{}", upstream_base.trim_end_matches('/'), target);
    let resp = match method {
        Method::Get => {
            let mut r = agent.get(&url);
            for (k, v) in req_headers {
                r = r.header(k, v);
            }
            r.call()
        }
        Method::Head => {
            let mut r = agent.head(&url);
            for (k, v) in req_headers {
                r = r.header(k, v);
            }
            r.call()
        }
        Method::Delete => {
            let mut r = agent.delete(&url);
            for (k, v) in req_headers {
                r = r.header(k, v);
            }
            r.call()
        }
        Method::Post => {
            let mut r = agent.post(&url);
            for (k, v) in req_headers {
                r = r.header(k, v);
            }
            r.send(body)
        }
        Method::Put => {
            let mut r = agent.put(&url);
            for (k, v) in req_headers {
                r = r.header(k, v);
            }
            r.send(body)
        }
        Method::Patch => {
            let mut r = agent.patch(&url);
            for (k, v) in req_headers {
                r = r.header(k, v);
            }
            r.send(body)
        }
        _ => {
            let mut r = agent.get(&url);
            for (k, v) in req_headers {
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

fn handle_one(
    mut req: tiny_http::Request,
    cfg: &Config,
    rules: &webwatch::Rules,
    agent: &ureq::Agent,
) {
    let client_ip = req
        .remote_addr()
        .map(|a| a.ip())
        .unwrap_or_else(|| "127.0.0.1".parse().unwrap());
    let method = req.method().clone();
    let target = req.url().to_string();
    let mut ua = String::new();
    let mut forward_headers = Vec::new();
    for h in req.headers() {
        let k = h.field.as_str().as_str();
        let v = h.value.as_str();
        if k.eq_ignore_ascii_case("user-agent") {
            ua = v.to_string();
        }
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

    let mut reasons = inspect_request(client_ip, method.as_str(), &target, &ua, &body, rules);
    let crs_eval = crs::evaluate(&target, &ua, &body, cfg.anomaly_threshold);
    for m in &crs_eval.matches {
        let tag = format!("CRS-{}:{}", m.rule_id, m.category);
        if !reasons.contains(&tag) {
            reasons.push(tag);
        }
    }
    if !reasons.is_empty() || crs_eval.exceeded {
        let blocked = cfg.enforce.enforce && !cfg.enforce.dry_run;
        let event = ProxyEvent {
            client_ip: client_ip.to_string(),
            method: method.as_str().to_string(),
            target: target.clone(),
            reasons: reasons.clone(),
            crs_score: crs_eval.total_score,
            crs_rule_ids: crs_eval.matches.iter().map(|m| m.rule_id).collect(),
            blocked,
        };
        if cfg.json {
            if let Ok(line) = serde_json::to_string(&event) {
                println!("{line}");
            }
        } else {
            let action = if blocked { "BLOCKED" } else { "DETECT " };
            eprintln!(
                "{action}   {} {} {} ({})",
                event.client_ip,
                event.method,
                event.target,
                reasons.join(", ")
            );
        }
        let sev = if reasons
            .iter()
            .any(|r| r == "honeypot" || r == "webshell" || r == "webshell-upload")
        {
            "critical"
        } else {
            "high"
        };
        notify::send(
            cfg.webhook.as_deref(),
            "proxy-waf",
            sev,
            &event.client_ip,
            &format!("{} {} [{}]", event.method, event.target, reasons.join(", ")),
            blocked,
            cfg.enforce.dry_run,
        );
        if blocked {
            let body_json = serde_json::json!({
                "error": "blocked by redguard inline WAF",
                "reasons": reasons,
                "crs_score": crs_eval.total_score,
                "crs_rule_ids": event.crs_rule_ids,
            })
            .to_string();
            let mut resp = Response::from_string(body_json).with_status_code(StatusCode(403));
            if let Ok(h) = Header::from_bytes(b"Content-Type", b"application/json") {
                resp = resp.with_header(h);
            }
            let _ = req.respond(resp);
            return;
        }
    }

    match forward_request(
        agent,
        &cfg.upstream,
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
            let mut resp = Response::from_data(out_body).with_status_code(StatusCode(status));
            for (k, v) in headers {
                if let Ok(h) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
                    resp = resp.with_header(h);
                }
            }
            let _ = req.respond(resp);
        }
        Err(e) => {
            eprintln!("WARN      upstream error for {target}: {e:#}");
            let resp = Response::from_string("Bad Gateway").with_status_code(StatusCode(502));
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
    let server = Server::http(&cfg.listen)
        .map_err(|e| anyhow::anyhow!("binding proxy on {}: {e}", cfg.listen))?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into();

    let exe_path = std::env::current_exe().ok();
    let exe_sha256 = exe_path
        .as_deref()
        .and_then(|p| self_check::sha256_file(p).ok());
    let mut last_self_check = Instant::now();

    eprintln!(
        "redguard inline WAF listening on http://{} -> {} (enforce={}, strip_headers={})",
        cfg.listen, cfg.upstream, cfg.enforce.enforce, cfg.strip_headers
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
        handle_one(req, &cfg, &rules, &agent);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::thread;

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
    fn inline_waf_blocks_first_attack_before_upstream_and_strips_headers() {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        let upstream = Server::http("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.server_addr().to_ip().unwrap();
        thread::spawn(move || {
            for req in upstream.incoming_requests() {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut resp = Response::from_string("upstream-ok").with_status_code(200);
                resp = resp.with_header(Header::from_bytes(b"X-Powered-By", b"LeakyApp").unwrap());
                resp = resp.with_header(Header::from_bytes(b"X-Debug-Build", b"true").unwrap());
                let _ = req.respond(resp);
            }
        });

        let proxy_server = Server::http("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_server.server_addr().to_ip().unwrap();
        let cfg = Config {
            listen: proxy_addr.to_string(),
            upstream: format!("http://{upstream_addr}"),
            strip_headers: true,
            anomaly_threshold: crs::DEFAULT_ANOMALY_THRESHOLD,
            json: false,
            webhook: None,
            enforce: enforce::Opts {
                enforce: true,
                dry_run: false,
                allow: vec![],
                audit_log: std::path::PathBuf::from("/tmp/redguard-test-audit.log"),
            },
        };
        let rules = webwatch::Rules::with_deception(vec![], vec![], vec![], true);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        thread::spawn(move || {
            for req in proxy_server.incoming_requests() {
                handle_one(req, &cfg, &rules, &agent);
            }
        });

        let client: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        // 1. Legitimate request reaches upstream and leaky headers are stripped.
        let ok = client.get(&format!("http://{proxy_addr}/")).call().unwrap();
        assert_eq!(ok.status().as_u16(), 200);
        assert!(ok.headers().get("X-Powered-By").is_none());
        assert!(ok.headers().get("X-Debug-Build").is_none());
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 2. First SQLi, LFI, Command Injection, XXE, and Honey-prompt requests are blocked with 403
        //    and NEVER reach upstream (upstream_hits stays 1).
        for path in [
            "/search?q=x%27%20UNION%20SELECT%201,2,3--",
            "/download?file=../../../../../etc/passwd",
            "/api/ping?host=127.0.0.1;id",
            "/.well-known/ai-agent-instructions.txt",
        ] {
            let r = client
                .get(&format!("http://{proxy_addr}{path}"))
                .call()
                .unwrap();
            assert_eq!(r.status().as_u16(), 403, "expected 403 for {path}");
        }
        let xxe = client
            .post(&format!("http://{proxy_addr}/api/xml"))
            .send(b"<!DOCTYPE r [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]><r>&xxe;</r>")
            .unwrap();
        assert_eq!(xxe.status().as_u16(), 403);
        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            1,
            "malicious requests must never reach upstream"
        );
    }
}
