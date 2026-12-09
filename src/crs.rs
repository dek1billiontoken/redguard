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
        920270,
        "protocol",
        4,
        "Null Byte / Protocol Smuggling Attempt",
        &["%00", "\r\n\r\n", "transfer-encoding: chunked"],
    ),
    (
        913100,
        "scanner",
        3,
        "Security Scanner / Autonomous Attack Agent Detected",
        &[
            "sqlmap", "nikto", "nuclei", "artex", "ffuf", "gobuster", "dalfox",
        ],
    ),
];

/// Evaluates normalized target, User-Agent, and body against OWASP CRS-aligned rules.
pub fn evaluate(normalized_target: &str, ua: &str, body: &[u8], threshold: u32) -> CrsEvaluation {
    let target_l = normalized_target.to_ascii_lowercase();
    let ua_l = ua.to_ascii_lowercase();
    let body_l = String::from_utf8_lossy(body).to_ascii_lowercase();

    let mut matches = Vec::new();
    let mut total_score = 0u32;

    for &(rule_id, category, score, msg, patterns) in CRS_RULES {
        let hit = if category == "scanner" {
            patterns.iter().any(|p| ua_l.contains(p))
        } else {
            patterns
                .iter()
                .any(|p| target_l.contains(p) || body_l.contains(p))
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
}
