//! Optional webhook notifications for runtime alerts (`--webhook URL`).
//!
//! Sends a JSON payload that works with generic HTTP receivers as well as
//! Slack (`text`) and Discord (`content`) webhooks. Retries transient failures
//! with bounded backoff and emits a structured JSON audit line to stderr when
//! delivery fails so `systemd-journald` still preserves the alert.

use std::thread::sleep;
use std::time::Duration;

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::supply;

const WEBHOOK_RETRY_DELAYS_MS: [u64; 2] = [250, 750];

/// Validates that `url` is an `http://` or `https://` URL before a watcher starts.
pub fn validate(url: &str) -> Result<()> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        bail!("--webhook must start with http:// or https://");
    }
    if url.len() <= "https://".len() {
        bail!("--webhook URL is missing a host");
    }
    Ok(())
}

/// Builds the JSON payload sent to a webhook.
pub fn payload(kind: &str, severity: &str, target: &str, reason: &str, enforced: bool) -> Value {
    let mode = if enforced { "enforced" } else { "report" };
    let line = format!("[redguard/{kind}] ({severity}, {mode}) {target}: {reason}");
    json!({
        "source": "redguard",
        "kind": kind,
        "severity": severity,
        "target": target,
        "reason": reason,
        "enforced": enforced,
        "text": line,
        "content": line,
    })
}

fn post_with_retry(url: &str, body: &Value, retry_delays_ms: &[u64]) -> Result<()> {
    let mut last_err = None;
    for attempt in 0..=retry_delays_ms.len() {
        match supply::agent().post(url).send_json(body) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if let Some(&delay_ms) = retry_delays_ms.get(attempt) {
                    sleep(Duration::from_millis(delay_ms));
                }
            }
        }
    }
    Err(last_err.unwrap().into())
}

/// Sends a notification if `webhook` is configured. In `dry_run`, prints what
/// would be sent without making a network request. Transient errors are retried
/// and final failures emit a structured JSON fallback line to stderr.
pub fn send(
    webhook: Option<&str>,
    kind: &str,
    severity: &str,
    target: &str,
    reason: &str,
    enforced: bool,
    dry_run: bool,
) {
    let Some(url) = webhook else {
        return;
    };
    if dry_run {
        eprintln!("DRY-RUN   would notify webhook ({kind}): {target}: {reason}");
        return;
    }
    let body = payload(kind, severity, target, reason, enforced);
    if let Err(e) = post_with_retry(url, &body, &WEBHOOK_RETRY_DELAYS_MS) {
        eprintln!("WARN      webhook notification failed after retries: {e}");
        eprintln!(
            "AUDIT     {}",
            json!({
                "event": "webhook_delivery_failed",
                "kind": kind,
                "severity": severity,
                "target": target,
                "reason": reason,
                "enforced": enforced,
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_http_and_https_only() {
        assert!(validate("https://hooks.example.com/abc").is_ok());
        assert!(validate("http://127.0.0.1:9000/hook").is_ok());
        assert!(validate("ftp://example.com").is_err());
        assert!(validate("not-a-url").is_err());
        assert!(validate("https://").is_err());
    }

    #[test]
    fn payload_includes_slack_and_discord_fields() {
        let p = payload("web-watch", "critical", "203.0.113.9", "webshell", true);
        assert_eq!(p["source"], "redguard");
        assert_eq!(p["kind"], "web-watch");
        assert_eq!(p["severity"], "critical");
        assert_eq!(p["target"], "203.0.113.9");
        assert_eq!(p["enforced"], true);
        let text = p["text"].as_str().unwrap();
        assert!(text.contains("[redguard/web-watch]"));
        assert!(text.contains("203.0.113.9"));
        assert_eq!(p["content"], p["text"]);
    }

    #[test]
    fn retry_returns_err_when_unreachable() {
        let body = payload("test", "high", "127.0.0.1", "unreachable", false);
        assert!(post_with_retry("http://127.0.0.1:1/unreachable", &body, &[1]).is_err());
    }
}
