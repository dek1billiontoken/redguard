//! OWASP Core Rule Set (CRS)-aligned inline WAF anomaly scoring.
//!
//! Maps HTTP request features (URL, query, headers, and body) to standard
//! OWASP CRS rule IDs and severity weights:
//! - CRITICAL = 5 (blocks immediately at default threshold 5)
//! - ERROR    = 4
//! - WARNING  = 3
//! - NOTICE   = 2

use serde::Serialize;

pub const DEFAULT_ANOMALY_THRESHOLD: u32 = 5;

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct CrsMatch {
    pub rule_id: u32,
    pub category: &'static str,
    pub score: u32,
    pub msg: &'static str,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct CrsEvaluation {
    pub total_score: u32,
    pub threshold: u32,
    pub exceeded: bool,
    pub matches: Vec<CrsMatch>,
}

const CRS_RULES: &[(u32, &str, u32, &str, &[&str])] = &[
    (
        942100,
        "sqli",
        5,
        "SQL Injection Attack Detected",
        &[
            "union select",
            "union all select",
            "' or '1'='1",
            "' or 1=1",
            "admin'--",
            "sleep(",
            "waitfor delay",
            "information_schema",
        ],
    ),
    (
        941100,
        "xss",
        5,
        "XSS Attack Detected",
        &[
            "<script",
            "javascript:",
            "onerror=",
            "onload=",
            "document.cookie",
        ],
    ),
    (
        930100,
        "lfi",
        5,
        "Path Traversal / Local File Inclusion",
        &[
            "../",
            "..\\",
            "/etc/passwd",
            "/etc/shadow",
            "win.ini",
            "boot.ini",
        ],
    ),
    (
        931100,
        "ssrf",
        5,
        "Server-Side Request Forgery (SSRF) Attempt",
        &[
            "169.254.169.254",
            "metadata.google.internal",
            "169.254.170.2",
            "gopher://",
            "dict://",
            "file:///",
            "http://127.0.0.1",
            "http://localhost",
            "http://[::1]",
            "http://0.0.0.0",
        ],
    ),
    (
        931130,
        "redirect",
        5,
        "Open Redirect Attempt",
        &[
            "next=http://",
            "next=https://",
            "next=//",
            "redirect=http://",
            "redirect=https://",
            "redirect=//",
            "return_to=http://",
            "return_to=https://",
            "return_to=//",
        ],
    ),
    (
        932100,
        "rce",
        5,
        "Remote Command Execution / SSTI",
        &[
            ";id",
            "|id",
            "&&id",
            ";uname",
            ";nc ",
            "|nc ",
            "/bin/sh",
            "/bin/bash",
            "$(",
            "${jndi:",
            "{{7*7}}",
            "{{exec(",
            "{{read(",
            "${7*7}",
            "#{7*7}",
        ],
    ),
    (
        933100,
        "xxe",
        5,
        "XML External Entity / Injection Attack",
        &[
            "<!entity",
            "<!doctype",
            "system \"file://",
            "system 'file://",
        ],
    ),
    (
        943100,
        "jwt",
        5,
        "JWT alg:none Authentication Bypass Attempt",
        &["eyjhbgcioijub25l", "\"alg\":\"none\"", "\"alg\": \"none\""],
    ),
    (
        920270,
        "protocol",
        4,
        "Null Byte / Protocol Smuggling Attempt",
        &["%00", "\0", "\r\n\r\n", "transfer-encoding: chunked"],
    ),
    (
        913100,
        "scanner",
        3,
        "Security Scanner / Autonomous Attack Agent Detected",
        &[
            "sqlmap", "nikto", "nuclei", "artex", "apex", "ffuf", "gobuster", "dalfox",
        ],
    ),
];

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64url(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim_end_matches('=');
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in trimmed.as_bytes() {
        let v = b64url_val(b)?;
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Checks whether `text` contains a base64url-encoded JWT header (`eyJ...`)
/// whose JSON specifies `"alg":"none"` (case-insensitive, any key order).
fn has_jwt_alg_none(text: &str) -> bool {
    let mut rest = text;
    while let Some(idx) = rest.find("eyJ") {
        let candidate = &rest[idx..];
        let seg_len = candidate
            .bytes()
            .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/'))
            .count();
        if seg_len >= 12
            && let Some(decoded) = decode_base64url(&candidate[..seg_len])
        {
            let compact: String = String::from_utf8_lossy(&decoded)
                .to_ascii_lowercase()
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            if compact.contains("\"alg\":\"none\"") {
                return true;
            }
        }
        rest = &candidate[3..];
    }
    false
}

/// Evaluates normalized target, User-Agent, and body against OWASP CRS-aligned rules.
#[allow(dead_code)]
pub fn evaluate(normalized_target: &str, ua: &str, body: &[u8], threshold: u32) -> CrsEvaluation {
    evaluate_with_headers(normalized_target, ua, &[], body, threshold)
}

/// Evaluates normalized target, User-Agent, request headers, and body against
/// OWASP CRS-aligned rules.
pub fn evaluate_with_headers(
    normalized_target: &str,
    ua: &str,
    headers: &[(String, String)],
    body: &[u8],
    threshold: u32,
) -> CrsEvaluation {
    let target_l = normalized_target.to_ascii_lowercase();
    let ua_l = ua.to_ascii_lowercase();
    let body_raw = String::from_utf8_lossy(body);
    let body_l = body_raw.to_ascii_lowercase();

    let all_header_vals_l: Vec<String> = headers
        .iter()
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect();
    let auth_cookie_vals_l: Vec<String> = headers
        .iter()
        .filter(|(k, _)| {
            k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("cookie")
                || k.eq_ignore_ascii_case("x-auth-token")
                || k.eq_ignore_ascii_case("x-access-token")
        })
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect();
    let auth_only_vals_l: Vec<String> = headers
        .iter()
        .filter(|(k, _)| {
            k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("x-auth-token")
                || k.eq_ignore_ascii_case("x-access-token")
        })
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect();

    let mut matches = Vec::new();
    let mut total_score = 0u32;

    for &(rule_id, category, score, msg, patterns) in CRS_RULES {
        let hit = match category {
            "scanner" => patterns.iter().any(|p| ua_l.contains(p)),
            "jwt" => {
                patterns.iter().any(|p| {
                    target_l.contains(p)
                        || body_l.contains(p)
                        || all_header_vals_l.iter().any(|h| h.contains(p))
                }) || has_jwt_alg_none(normalized_target)
                    || has_jwt_alg_none(&body_raw)
                    || headers.iter().any(|(_, v)| has_jwt_alg_none(v))
            }
            "sqli" | "xss" | "xxe" => patterns.iter().any(|p| {
                target_l.contains(p)
                    || body_l.contains(p)
                    || auth_cookie_vals_l.iter().any(|h| h.contains(p))
            }),
            "rce" => {
                patterns.iter().any(|p| {
                    target_l.contains(p)
                        || body_l.contains(p)
                        || auth_only_vals_l.iter().any(|h| h.contains(p))
                }) || ua_l.contains("${jndi:")
            }
            _ => patterns
                .iter()
                .any(|p| target_l.contains(p) || body_l.contains(p)),
        };
        if hit {
            total_score += score;
            matches.push(CrsMatch {
                rule_id,
                category,
                score,
                msg,
            });
        }
    }

    CrsEvaluation {
        total_score,
        threshold,
        exceeded: total_score >= threshold,
        matches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_and_blocks_at_crs_anomaly_threshold() {
        let clean = evaluate(
            "/products?page=2",
            "Mozilla/5.0",
            b"",
            DEFAULT_ANOMALY_THRESHOLD,
        );
        assert!(!clean.exceeded);
        assert_eq!(clean.total_score, 0);

        // Scanner UA alone (score 3) does not exceed threshold 5.
        let ua_only = evaluate("/", "ARTEX/1.0", b"", DEFAULT_ANOMALY_THRESHOLD);
        assert_eq!(ua_only.total_score, 3);
        assert!(!ua_only.exceeded);

        let apex_only = evaluate("/", "APEX-Agent/2.0", b"", DEFAULT_ANOMALY_THRESHOLD);
        assert_eq!(apex_only.total_score, 3);
        assert!(!apex_only.exceeded);
        assert!(apex_only.matches.iter().any(|m| m.rule_id == 913100));

        // SQLi (score 5) + Scanner UA (score 3) = score 8 >= 5 -> blocked.
        let sqli = evaluate(
            "/search?q=x' union select 1,2--",
            "ARTEX/1.0",
            b"",
            DEFAULT_ANOMALY_THRESHOLD,
        );
        assert!(sqli.exceeded);
        assert_eq!(sqli.total_score, 8);
        assert!(sqli.matches.iter().any(|m| m.rule_id == 942100));
        assert!(sqli.matches.iter().any(|m| m.rule_id == 913100));
    }

    #[test]
    fn detects_ssrf_ssti_jwt_and_open_redirect_rules() {
        // SSRF (931100, score 5)
        for url in [
            "/api/fetch?url=http://169.254.169.254/latest/meta-data/",
            "/api/fetch?url=http://metadata.google.internal/computeMetadata/v1/",
            "/api/fetch?url=http://169.254.170.2/v2/credentials",
            "/api/fetch?url=gopher://127.0.0.1:6379/_INFO",
            "/api/fetch?url=dict://127.0.0.1:11211/stat",
            "/api/fetch?url=file:///etc/passwd",
            "/api/fetch?url=http://127.0.0.1:8080/admin",
            "/api/fetch?url=http://localhost:3000/internal",
            "/api/fetch?url=http://[::1]:8080/",
            "/api/fetch?url=http://0.0.0.0:8080/",
        ] {
            let ev = evaluate(url, "Mozilla/5.0", b"", DEFAULT_ANOMALY_THRESHOLD);
            assert!(ev.exceeded, "expected SSRF exceeded for {url}");
            assert!(
                ev.matches.iter().any(|m| m.rule_id == 931100),
                "expected 931100 for {url}"
            );
        }

        // SSTI (932100, score 5)
        for target in [
            "/render?tpl={{read(/etc/passwd)}}",
            "/render?tpl=${7*7}",
            "/render?tpl=#{7*7}",
            "/render?tpl={{7*7}}",
            "/render?tpl={{exec(id)}}",
        ] {
            let ev = evaluate(target, "Mozilla/5.0", b"", DEFAULT_ANOMALY_THRESHOLD);
            assert!(ev.exceeded, "expected SSTI exceeded for {target}");
            assert!(
                ev.matches.iter().any(|m| m.rule_id == 932100),
                "expected 932100 for {target}"
            );
        }

        // JWT alg:none (943100, score 5) in query, body, Authorization, and Cookie headers
        let jwt_query = evaluate(
            "/api/me?token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.",
            "Mozilla/5.0",
            b"",
            DEFAULT_ANOMALY_THRESHOLD,
        );
        assert!(jwt_query.exceeded);
        assert!(jwt_query.matches.iter().any(|m| m.rule_id == 943100));

        let jwt_body = evaluate(
            "/api/auth",
            "Mozilla/5.0",
            br#"{"header":{"alg": "none"}}"#,
            DEFAULT_ANOMALY_THRESHOLD,
        );
        assert!(jwt_body.exceeded);
        assert!(jwt_body.matches.iter().any(|m| m.rule_id == 943100));

        let headers = vec![(
            "Authorization".to_string(),
            "Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.".to_string(),
        )];
        let jwt_hdr = evaluate_with_headers(
            "/api/admin",
            "Mozilla/5.0",
            &headers,
            b"",
            DEFAULT_ANOMALY_THRESHOLD,
        );
        assert!(jwt_hdr.exceeded);
        assert!(jwt_hdr.matches.iter().any(|m| m.rule_id == 943100));

        // Base64url JWT with typ before alg: {"typ":"JWT","alg":"None"}
        let cookie_hdr = vec![(
            "Cookie".to_string(),
            "session=eyJ0eXAiOiJKV1QiLCJhbGciOiJOb25lIn0.eyJzdWIiOiIxIn0.".to_string(),
        )];
        let jwt_cookie = evaluate_with_headers(
            "/api/admin",
            "Mozilla/5.0",
            &cookie_hdr,
            b"",
            DEFAULT_ANOMALY_THRESHOLD,
        );
        assert!(jwt_cookie.exceeded);
        assert!(jwt_cookie.matches.iter().any(|m| m.rule_id == 943100));

        // Legitimate HS256 JWT must NOT trigger 943100: {"alg":"HS256","typ":"JWT"}
        let hs256_hdr = vec![(
            "Authorization".to_string(),
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"
                .to_string(),
        )];
        let jwt_ok = evaluate_with_headers(
            "/api/me",
            "Mozilla/5.0",
            &hs256_hdr,
            b"",
            DEFAULT_ANOMALY_THRESHOLD,
        );
        assert!(!jwt_ok.exceeded);
        assert!(jwt_ok.matches.is_empty());

        // Open Redirect (931130, score 5)
        for url in [
            "/go?next=http://evil.example/phish",
            "/go?next=https://evil.example/phish",
            "/go?next=//evil.example/phish",
            "/login?redirect=http://evil.example",
            "/login?redirect=https://evil.example",
            "/login?redirect=//evil.example",
            "/auth?return_to=http://evil.example",
            "/auth?return_to=https://evil.example",
        ] {
            let ev = evaluate(url, "Mozilla/5.0", b"", DEFAULT_ANOMALY_THRESHOLD);
            assert!(ev.exceeded, "expected Open Redirect exceeded for {url}");
            assert!(
                ev.matches.iter().any(|m| m.rule_id == 931130),
                "expected 931130 for {url}"
            );
        }

        // Relative redirect path must NOT trigger 931130
        let rel = evaluate("/login?next=/dashboard", "Mozilla/5.0", b"", 5);
        assert!(!rel.exceeded);
        assert!(rel.matches.is_empty());
    }
}
