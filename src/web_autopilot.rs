//! Chat-driven autonomous operations ("autopilot") for `redguard web`.
//!
//! - **Planner**: a rule-based intent parser (Thai and English) that turns one
//!   chat message into ordered [`Step`]s. Used when no LLM is connected (or it
//!   fails); with an LLM, the same capabilities are exposed as agent tools.
//! - **Scans**: on-demand runs over startup-authorized local sources only (web
//!   and SSH logs, host `doctor`, FIM / web roots / self-check, and, with
//!   `online`, OSV lookups for lock files under the web roots). History is kept
//!   for comparisons; at most one scan runs at a time.
//! - **Schedules**: recurring scans created from chat (minimum interval 15
//!   minutes, bounded count) that skip a run while another scan is in progress
//!   and notify configured channels only about findings that are new since the
//!   previous run.
//!
//! Nothing here accepts a destination URL, token or webhook: outbound delivery
//! always goes through channels configured on the Notifications / Chat bot pages.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::web_admin::{
    AdminHub, FindingSources, SeverityLevel, SummaryFinding, collect_findings_scoped,
    format_text_summary,
};
use crate::web_agents::{WebBridge, extract_first_ip, iso_at, iso_now, unix_now};
use crate::{ai_guard, supply, web};

pub const MIN_SCHEDULE_INTERVAL_SECS: u64 = 15 * 60;
pub const MAX_SCHEDULE_INTERVAL_SECS: u64 = 7 * 24 * 3600;
pub const MAX_SCHEDULES: usize = 8;
const MAX_SCAN_HISTORY: usize = 10;
const MAX_SCAN_FINDINGS: usize = 200;
const SCHEDULER_TICK: Duration = Duration::from_secs(20);

// ---- Scan kinds -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    /// Logs + code (no host commands): the default.
    #[default]
    Quick,
    Logs,
    Code,
    Host,
    /// Logs + code + host.
    Full,
}

impl ScanKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "quick" | "default" => Some(Self::Quick),
            "logs" | "log" => Some(Self::Logs),
            "code" => Some(Self::Code),
            "host" => Some(Self::Host),
            "full" | "all" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Logs => "logs",
            Self::Code => "code",
            Self::Host => "host",
            Self::Full => "full",
        }
    }

    pub fn sources(self) -> FindingSources {
        let (logs, host, code) = match self {
            Self::Quick => (true, false, true),
            Self::Logs => (true, false, false),
            Self::Code => (false, false, true),
            Self::Host => (false, true, false),
            Self::Full => (true, true, true),
        };
        FindingSources { logs, host, code }
    }

    /// Host checks run commands on this machine, so they need human approval.
    pub fn touches_host(self) -> bool {
        self.sources().host
    }
}

// ---- Planner ----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsChange {
    pub check_mode: Option<String>,
    pub language: Option<String>,
    pub log_retention_limit: Option<usize>,
    pub overview_ttl_secs: Option<u64>,
}

impl SettingsChange {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Scan {
        kind: ScanKind,
        target: Option<String>,
        online: bool,
    },
    Findings {
        min_severity: SeverityLevel,
    },
    Compare,
    AssetSync,
    SearchAssets {
        query: String,
    },
    Notify {
        channel: Option<String>,
    },
    Logs {
        level: Option<String>,
    },
    Settings(SettingsChange),
    Workspace {
        path: String,
    },
    Schedule {
        every_secs: u64,
        kind: ScanKind,
        online: bool,
        notify: Option<String>,
        min_severity: SeverityLevel,
    },
    CancelSchedule {
        id: Option<String>,
    },
    ListSchedules,
    Refuse {
        reason: String,
    },
}

fn has_any(text: &str, words: &[&str]) -> bool {
    words.iter().any(|w| text.contains(w))
}

/// ASCII word match (so `line` does not match `online`, `log` not `login`).
fn has_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(pos) = text[start..].find(word) {
        let i = start + pos;
        let end = i + word.len();
        let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let after_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = end;
    }
    false
}

fn parse_severity(l: &str) -> Option<SeverityLevel> {
    if has_word(l, "critical") || has_any(l, &["วิกฤต", "ร้ายแรงมาก"])
    {
        Some(SeverityLevel::Critical)
    } else if has_word(l, "high") || has_any(l, &["ระดับสูง", "รุนแรง"])
    {
        Some(SeverityLevel::High)
    } else if has_word(l, "medium") || has_any(l, &["ปานกลาง"]) {
        Some(SeverityLevel::Medium)
    } else if has_word(l, "low") || has_any(l, &["ระดับต่ำ"]) {
        Some(SeverityLevel::Low)
    } else {
        None
    }
}

fn parse_channel(l: &str) -> Option<String> {
    let ch = if has_word(l, "telegram") || has_any(l, &["เทเลแกรม", "เทเลแกรม"])
    {
        "telegram"
    } else if has_word(l, "line") || has_any(l, &["ไลน์"]) {
        "line"
    } else if has_word(l, "slack") || has_any(l, &["สแลค", "สแล็ค"]) {
        "slack"
    } else if has_any(l, &["webhook", "teams", "เว็บฮุค"]) {
        "webhook"
    } else {
        return None;
    };
    Some(ch.into())
}

fn parse_kind(l: &str) -> ScanKind {
    let full = has_any(l, &["ทั้งหมด", "ทุกอย่าง", "เต็มรูปแบบ"])
        || has_word(l, "full")
        || has_word(l, "everything");
    if full {
        return ScanKind::Full;
    }
    let code = has_any(
        l,
        &[
            "โค้ด",
            "code",
            "source",
            "webshell",
            "web shell",
            "เว็บเชลล์",
            "dependenc",
            "lockfile",
            "lock file",
            "ไลบรารี",
            "แพ็กเกจ",
            "fim",
        ],
    );
    let host = has_any(l, &["โฮสต์", "เครื่อง", "เซิร์ฟเวอร์", "doctor", "hardening"])
        || has_word(l, "host")
        || has_word(l, "server");
    let logs = has_word(l, "log")
        || has_word(l, "logs")
        || has_any(l, &["ล็อก", "ล็อค", "ssh", "ผู้โจมตี", "การโจมตี", "attack"]);
    match (code, host, logs) {
        (true, false, false) => ScanKind::Code,
        (false, true, false) => ScanKind::Host,
        (false, false, true) => ScanKind::Logs,
        (false, false, false) => ScanKind::Quick,
        (true, false, true) => ScanKind::Quick,
        _ => ScanKind::Full,
    }
}

/// `ทุก 6 ชั่วโมง`, `ทุก6ชม.`, `every 30 minutes`, `every 2h`, `hourly`, `daily`.
fn parse_interval(l: &str) -> Option<u64> {
    if has_word(l, "hourly") || l.contains("ทุกชั่วโมง") {
        return Some(3600);
    }
    if has_word(l, "daily") || l.contains("ทุกวัน") {
        return Some(86_400);
    }
    if has_word(l, "weekly") || l.contains("ทุกสัปดาห์") {
        return Some(7 * 86_400);
    }
    for marker in ["ทุก", "every"] {
        let mut start = 0;
        while let Some(pos) = l[start..].find(marker) {
            let rest = l[start + pos + marker.len()..].trim_start();
            start += pos + marker.len();
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            let n: u64 = if digits.is_empty() {
                1
            } else {
                digits.parse().ok()?
            };
            let unit = rest[digits.len()..].trim_start();
            let short_unit = |u: &str| {
                unit.starts_with(u)
                    && !unit[u.len()..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic())
            };
            let mult = if has_prefix(unit, &["ชั่วโมง", "ชม", "hour", "hr"]) || short_unit("h")
            {
                3600
            } else if has_prefix(unit, &["นาที", "minute", "min"]) || short_unit("m") {
                60
            } else if has_prefix(unit, &["วัน", "day"]) || short_unit("d") {
                86_400
            } else if has_prefix(unit, &["สัปดาห์", "week"]) || short_unit("w") {
                7 * 86_400
            } else {
                continue;
            };
            return n.checked_mul(mult);
        }
    }
    None
}

fn has_prefix(s: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| s.starts_with(p))
}

fn extract_schedule_id(l: &str) -> Option<String> {
    let pos = l.find("sched-")?;
    let digits: String = l[pos + 6..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    (!digits.is_empty()).then(|| format!("sched-{digits}"))
}

/// A filesystem path the user typed (`/var/www`, `reports/x.json`, `C:\data`).
fn extract_path(msg: &str) -> Option<String> {
    msg.split_whitespace()
        .map(|t| t.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ',' | '(' | ')')))
        .find(|t| {
            !t.contains("://")
                && t.parse::<std::net::IpAddr>().is_err()
                && (t.starts_with('/')
                    || t.starts_with("./")
                    || t.contains('/')
                    || t.contains('\\')
                    || t.get(1..3) == Some(":\\"))
        })
        .map(str::to_string)
}

fn text_after(msg: &str, l: &str, keywords: &[&str]) -> String {
    for k in keywords {
        if let Some(pos) = l.find(k) {
            let end = pos + k.len();
            // `l` is `msg.to_lowercase()`; only trust the offset when it maps back.
            if msg.is_char_boundary(end) && msg.len() == l.len() {
                return msg[end..].trim().to_string();
            }
            return l[end..].trim().to_string();
        }
    }
    String::new()
}

fn parse_settings(l: &str) -> Option<std::result::Result<SettingsChange, String>> {
    let settings_ctx = has_any(l, &["ตั้งค่า", "setting", "เปลี่ยน", "ปรับ", "change ", "set "]);
    if !settings_ctx {
        return None;
    }
    if has_any(
        l,
        &[
            "online lookup",
            "ค้นหาออนไลน์",
            "external tool",
            "เครื่องมือภายนอก",
            "allow_remote",
            "target",
            "allowlist",
            "web root",
            "access log",
            "access_log",
        ],
    ) {
        return Some(Err(
            "การเปิด online lookup / external tools หรือเปลี่ยน target, path และ allowlist เป็นการขยายสิทธิ์ เอเจนต์ทำให้ไม่ได้ ต้องทำเองที่หน้า System Settings หรือ redguard.toml ตอนเริ่ม".into(),
        ));
    }
    let mut c = SettingsChange::default();
    if has_any(l, &["ภาษาไทย", "thai"]) {
        c.language = Some("th".into());
    } else if has_any(l, &["english", "ภาษาอังกฤษ", "อังกฤษ"]) {
        c.language = Some("en".into());
    }
    if has_any(l, &["strict", "เข้มงวด"]) {
        c.check_mode = Some("strict_ai".into());
    } else if has_any(l, &["standard", "มาตรฐาน"]) {
        c.check_mode = Some("standard".into());
    }
    let number_after = |keys: &[&str]| -> Option<u64> {
        keys.iter().find_map(|k| {
            let pos = l.find(k)?;
            let digits: String = l[pos + k.len()..]
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        })
    };
    if let Some(n) = number_after(&["retention", "เก็บ log", "เก็บ ล็อก", "เก็บล็อก"])
    {
        c.log_retention_limit = usize::try_from(n).ok();
    }
    if let Some(n) = number_after(&["ttl", "แคช", "cache"]) {
        c.overview_ttl_secs = Some(n);
    }
    (!c.is_empty()).then_some(Ok(c))
}

/// True when the message carries something that looks like a credential or an
/// outbound hook URL. Such messages are never acted on or stored unmasked.
pub fn contains_secret(msg: &str) -> bool {
    if ai_guard::mask_secrets(msg) != msg {
        return true;
    }
    let l = msg.to_ascii_lowercase();
    if has_any(
        &l,
        &[
            "hooks.slack.com",
            "discord.com/api/webhooks",
            "discordapp.com/api/webhooks",
            "webhook.office.com",
            "outlook.office.com/webhook",
            "api.telegram.org/bot",
            "notify-api.line.me",
            "xoxb-",
            "xoxp-",
            "xapp-",
        ],
    ) {
        return true;
    }
    if msg.split_whitespace().any(is_secret_token) {
        return true;
    }
    let mentions_cred = has_any(
        &l,
        &["token", "webhook", "hook", "secret", "apikey", "api key"],
    ) || has_any(msg, &["โทเค็น", "เว็บฮุค", "รหัสลับ"]);
    mentions_cred && has_any(&l, &["http://", "https://"])
}

/// Telegram bot tokens (`123456789:AA...`) and long opaque key-like strings.
fn is_secret_token(tok: &str) -> bool {
    let t =
        tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':' && c != '-' && c != '_');
    if let Some((id, rest)) = t.split_once(':')
        && id.len() >= 6
        && id.chars().all(|c| c.is_ascii_digit())
        && rest.len() >= 30
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    (lower.starts_with("sk-") && t.len() >= 23)
        || (t.starts_with("AKIA") && t.len() == 20)
        || (t.len() >= 40
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            && t.chars().any(|c| c.is_ascii_digit())
            && t.chars().any(|c| c.is_ascii_alphabetic()))
}

/// Masks credentials and hook URLs before a chat message is stored or shown.
pub fn redact_chat_secrets(msg: &str) -> String {
    let masked = ai_guard::mask_secrets(msg);
    masked
        .split_inclusive(char::is_whitespace)
        .map(|chunk| {
            let word = chunk.trim_end();
            let tail = &chunk[word.len()..];
            let lw = word.to_ascii_lowercase();
            let url_like = lw.contains("://")
                && has_any(
                    &lw,
                    &[
                        "hook", "token", "bot", "secret", "key", "telegram", "line.me",
                    ],
                );
            if url_like || is_secret_token(word) || has_any(&lw, &["xoxb-", "xoxp-", "xapp-"]) {
                format!("[REDACTED]{tail}")
            } else {
                chunk.to_string()
            }
        })
        .collect()
}

const SECRET_REFUSAL: &str = "ข้อความนี้มี token / webhook / คีย์ลับ เอเจนต์จะไม่รับหรือบันทึกค่าเหล่านี้จากแชท (ข้อความถูก mask แล้ว) กรุณาตั้งค่าช่องทางที่หน้า **Administration → Notifications** หรือ **Chat bot** เท่านั้น";

/// Turns one chat message into ordered steps. Empty when nothing matched, so the
/// caller can fall back to the general triage orchestrator.
pub fn plan(msg: &str) -> Vec<Step> {
    let l = msg.to_lowercase();
    let set_cred_intent =
        has_any(&l, &["token", "webhook url", "api key", "apikey"]) || has_any(&l, &["โทเค็น"]);
    let set_words =
        has_any(&l, &["ตั้งค่า", "บันทึก", "save", "configure", "เพิ่ม", "add "]) || has_word(&l, "set");
    if contains_secret(msg) || (set_cred_intent && set_words) {
        return vec![Step::Refuse {
            reason: SECRET_REFUSAL.into(),
        }];
    }

    let severity = parse_severity(&l);
    let channel = parse_channel(&l);
    let scan = has_any(&l, &["สแกน", "ตรวจหา", "ตรวจช่องโหว่"]) || has_word(&l, "scan");
    let online = (has_any(&l, &["ออนไลน์", "osv"]) || has_word(&l, "online"))
        && !has_any(&l, &["ออฟไลน์", "offline"]);
    let kind = parse_kind(&l);
    let cancel = has_any(&l, &["ยกเลิก", "หยุด", "ลบ", "ปิด"])
        || has_word(&l, "cancel")
        || has_word(&l, "stop")
        || has_word(&l, "delete")
        || has_word(&l, "remove");
    let schedule_word = has_any(&l, &["ตาราง", "ตั้งเวลา", "schedule"]);
    let notify_word = has_any(&l, &["ส่ง", "แจ้ง", "send", "notify", "alert", "report to"]);

    if schedule_word && cancel {
        return vec![Step::CancelSchedule {
            id: extract_schedule_id(&l),
        }];
    }
    if let Some(every_secs) = parse_interval(&l) {
        if cancel {
            return vec![Step::CancelSchedule {
                id: extract_schedule_id(&l),
            }];
        }
        return vec![Step::Schedule {
            every_secs,
            kind,
            online,
            notify: channel.clone().filter(|_| notify_word || channel.is_some()),
            min_severity: severity.unwrap_or(SeverityLevel::High),
        }];
    }
    if schedule_word {
        return vec![Step::ListSchedules];
    }

    let mut steps = Vec::new();
    if has_any(&l, &["ซิงค์", "ซิงก์", "ซิงค"]) || has_word(&l, "sync")
    {
        steps.push(Step::AssetSync);
    }
    if scan {
        let target = extract_first_ip(msg).or_else(|| {
            (kind == ScanKind::Code || kind == ScanKind::Host)
                .then(|| extract_path(msg))
                .flatten()
        });
        steps.push(Step::Scan {
            kind,
            target,
            online,
        });
    }
    if has_any(
        &l,
        &["เทียบ", "compare", "diff", "เปรียบเทียบ", "ต่างจากรอบก่อน"],
    ) {
        steps.push(Step::Compare);
    }
    let findings_word = has_any(
        &l,
        &[
            "finding",
            "ผลสแกน",
            "ผลการสแกน",
            "ช่องโหว่",
            "vulnerab",
            "ปัญหา",
        ],
    );
    if !scan && (findings_word || (severity.is_some() && steps.is_empty() && !notify_word)) {
        steps.push(Step::Findings {
            min_severity: severity.unwrap_or(SeverityLevel::Low),
        });
    }
    let asset_word = has_any(&l, &["asset", "แอสเซท", "แอสเซ็ท", "ทรัพย์สิน"]);
    let search_kw = ["ค้นหา", "ค้น", "search", "find", "หา", "กรอง", "filter"];
    if asset_word && has_any(&l, &search_kw) {
        let after = text_after(msg, &l, &["assets", "asset", "แอสเซท", "แอสเซ็ท", "ทรัพย์สิน"]);
        let query = after
            .trim_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '"' | '\''))
            .to_string();
        steps.push(Step::SearchAssets { query });
    } else if asset_word
        && !steps.contains(&Step::AssetSync)
        && has_any(&l, &["ดู", "list", "show", "แสดง", "รายการ"])
    {
        steps.push(Step::SearchAssets {
            query: String::new(),
        });
    }
    let settings_res = parse_settings(&l);
    let is_log_retention_setting = matches!(
        &settings_res,
        Some(Ok(c)) if c.log_retention_limit.is_some()
    );
    let log_word = has_word(&l, "log") || has_word(&l, "logs") || has_any(&l, &["ล็อก", "ล็อค"]);
    if log_word && !scan && !is_log_retention_setting {
        let level = if has_word(&l, "error") || has_any(&l, &["ผิดพลาด", "ข้อผิดพลาด", "เออเร่อ"])
        {
            Some("error".to_string())
        } else if has_word(&l, "warn") || has_word(&l, "warning") || has_any(&l, &["คำเตือน"])
        {
            Some("warn".to_string())
        } else {
            None
        };
        steps.push(Step::Logs { level });
    }
    let workspace_word = has_any(&l, &["workspace", "เวิร์กสเปซ", "เวิร์คสเปซ"]);
    let file_word = has_any(&l, &["ไฟล์", "โฟลเดอร์", "folder"]) || has_word(&l, "file");
    let open_word = has_any(
        &l,
        &[
            "ดู",
            "เปิด",
            "อ่าน",
            "open",
            "read",
            "show",
            "list",
            "browse",
            "เบราว์",
        ],
    );
    if workspace_word || (file_word && open_word && !scan) {
        steps.push(Step::Workspace {
            path: extract_path(msg).unwrap_or_default(),
        });
    }
    match settings_res {
        Some(Ok(change)) => steps.push(Step::Settings(change)),
        Some(Err(reason)) => steps.push(Step::Refuse { reason }),
        None => {}
    }
    if notify_word && (channel.is_some() || has_any(&l, &["สรุป", "summary", "report"])) {
        steps.push(Step::Notify { channel });
    }
    steps
}

// ---- Scans and schedules ------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScanFinding {
    /// Stable identity across runs (counts in titles are ignored).
    pub key: String,
    pub title: String,
    pub severity: String,
    pub location: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanRecord {
    pub id: String,
    pub kind: ScanKind,
    pub online: bool,
    pub target: Option<String>,
    pub origin: String,
    pub started_at: String,
    pub finished_at: String,
    pub total: usize,
    pub counts: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
    pub findings: Vec<ScanFinding>,
}

impl ScanRecord {
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "online": self.online,
            "target": self.target,
            "origin": self.origin,
            "finished_at": self.finished_at,
            "total": self.total,
            "counts": self.counts,
            "warnings": self.warnings,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Schedule {
    pub id: String,
    pub every_secs: u64,
    pub kind: ScanKind,
    pub online: bool,
    pub notify: Option<String>,
    pub min_severity: SeverityLevel,
    pub created_at: String,
    pub created_from: String,
    pub next_run_at: String,
    #[serde(skip)]
    next_run_unix: u64,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
    pub last_new_findings: usize,
    pub runs: u64,
    #[serde(skip)]
    known_keys: BTreeSet<String>,
}

pub struct NewSchedule {
    pub every_secs: u64,
    pub kind: ScanKind,
    pub online: bool,
    pub notify: Option<String>,
    pub min_severity: SeverityLevel,
    pub created_from: String,
}

#[derive(Default)]
struct OpsState {
    scans: VecDeque<ScanRecord>,
    schedules: Vec<Schedule>,
}

pub struct Ops {
    bridge: Arc<WebBridge>,
    admin: Arc<AdminHub>,
    state: Mutex<OpsState>,
    scan_running: AtomicBool,
    ticker_started: AtomicBool,
    seq: AtomicU64,
}

/// Clears `scan_running` however the scan ends.
struct ScanSlot<'a>(&'a AtomicBool);

impl Drop for ScanSlot<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn finding_key(source: &str, title: &str, location: &str) -> String {
    let stable: String = title.chars().filter(|c| !c.is_ascii_digit()).collect();
    format!("{source}|{location}|{stable}")
}

impl Ops {
    pub fn new(bridge: Arc<WebBridge>, admin: Arc<AdminHub>) -> Self {
        Self {
            bridge,
            admin,
            state: Mutex::new(OpsState::default()),
            scan_running: AtomicBool::new(false),
            ticker_started: AtomicBool::new(false),
            seq: AtomicU64::new(1),
        }
    }

    pub fn admin(&self) -> &AdminHub {
        &self.admin
    }

    fn next_id(&self, prefix: &str) -> String {
        format!("{prefix}-{}", self.seq.fetch_add(1, Ordering::Relaxed))
    }

    fn log(&self, level: &str, message: &str, detail: &str) {
        self.bridge.logs.push(level, "autopilot", message, detail);
    }

    /// Accepts only targets inside the scope authorized at startup: this host
    /// (by name or loopback), the configured web roots, and the configured logs.
    pub fn validate_target(&self, target: Option<&str>) -> Result<Option<String>> {
        let Some(t) = target.map(str::trim).filter(|t| !t.is_empty()) else {
            return Ok(None);
        };
        let host = web::hostname();
        let lower = t.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "local" | "localhost" | "127.0.0.1" | "::1" | "this host"
        ) || lower == host.to_ascii_lowercase()
        {
            return Ok(Some(t.to_string()));
        }
        let cfg = self.bridge.cfg.read().unwrap_or_else(|e| e.into_inner());
        let wanted = canonical(Path::new(t));
        let allowed = cfg
            .web_roots
            .iter()
            .any(|root| wanted.starts_with(canonical(root)))
            || [&cfg.access_log, &cfg.auth_log]
                .iter()
                .any(|p| canonical(p) == wanted);
        if allowed {
            return Ok(Some(t.to_string()));
        }
        bail!(
            "target `{t}` is outside the scope authorized at startup (this host, the configured web roots and logs); redguard does not scan other machines and the agent cannot add targets"
        )
    }

    pub fn scan_in_progress(&self) -> bool {
        self.scan_running.load(Ordering::Acquire)
    }

    /// Runs one scan. Fails instead of waiting when another scan is running.
    pub fn run_scan(
        &self,
        kind: ScanKind,
        online: bool,
        target: Option<String>,
        origin: &str,
    ) -> Result<ScanRecord> {
        if self
            .scan_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            bail!("another scan is already running; try again when it finishes");
        }
        let _slot = ScanSlot(&self.scan_running);
        if online && !self.admin.current_settings().online_lookup_enabled {
            bail!(
                "online lookups are disabled in System Settings; an operator has to enable them there first"
            );
        }
        let started_at = iso_now();
        let mut warnings = Vec::new();
        let mut findings: Vec<ScanFinding> = collect_findings_scoped(&self.bridge, kind.sources())
            .into_iter()
            .map(|f| ScanFinding {
                key: finding_key(f.source, &f.finding.title, &f.finding.location),
                title: f.finding.title,
                severity: f.finding.severity,
                location: f.finding.location,
                source: f.source.into(),
            })
            .collect();
        if online && kind.sources().code {
            findings.extend(self.dependency_findings(&mut warnings));
        }
        findings.sort_by_key(|f| std::cmp::Reverse(SeverityLevel::from_str_lossy(&f.severity)));
        findings.dedup_by(|a, b| a.key == b.key);
        findings.truncate(MAX_SCAN_FINDINGS);
        let mut counts = BTreeMap::new();
        for f in &findings {
            *counts.entry(f.severity.clone()).or_insert(0) += 1;
        }
        let record = ScanRecord {
            id: self.next_id("scan"),
            kind,
            online,
            target,
            origin: origin.into(),
            started_at,
            finished_at: iso_now(),
            total: findings.len(),
            counts,
            warnings,
            findings,
        };
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.scans.push_front(record.clone());
            st.scans.truncate(MAX_SCAN_HISTORY);
        }
        self.log(
            "info",
            &format!(
                "Scan {} ({}{}) finished: {} findings",
                record.id,
                kind.as_str(),
                if online { ", online" } else { "" },
                record.total
            ),
            &format!("origin={origin}"),
        );
        Ok(record)
    }

    /// OSV advisories for lock files directly under the configured web roots.
    fn dependency_findings(&self, warnings: &mut Vec<String>) -> Vec<ScanFinding> {
        let roots: Vec<PathBuf> = {
            let cfg = self.bridge.cfg.read().unwrap_or_else(|e| e.into_inner());
            cfg.web_roots.clone()
        };
        let mut report = supply::Report::default();
        let mut deps = Vec::new();
        for root in &roots {
            match supply::collect(std::slice::from_ref(root), &mut report) {
                Ok(mut d) => deps.append(&mut d),
                Err(e) => warnings.push(format!("{}: {e:#}", root.display())),
            }
        }
        if deps.is_empty() {
            warnings.push("no lock files found under the web roots for online lookup".into());
            return Vec::new();
        }
        supply::analyze(&deps, 0, &[], false, &mut report);
        warnings.extend(report.errors.iter().cloned());
        let mut out = Vec::new();
        for (list, sev, label) in [
            (&report.malware, "critical", "Malicious package"),
            (&report.vulnerable, "high", "Vulnerable dependency"),
        ] {
            for f in list {
                let title = format!("{label}: {} {}@{} ({})", f.eco, f.name, f.version, f.detail);
                let location = format!("deps:{}/{}", f.eco, f.name);
                out.push(ScanFinding {
                    key: format!("deps|{location}|{}|{}", f.version, f.detail),
                    title,
                    severity: sev.into(),
                    location,
                    source: "deps".into(),
                });
            }
        }
        out
    }

    pub fn latest_scan(&self) -> Option<ScanRecord> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scans
            .front()
            .cloned()
    }

    pub fn scan_summaries(&self) -> Vec<Value> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scans
            .iter()
            .map(ScanRecord::summary)
            .collect()
    }

    /// Latest scan against the previous one of the same kind.
    pub fn compare_latest(&self) -> Result<Value> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let latest = st.scans.front().context("no scan has run yet")?;
        let Some(prev) = st.scans.iter().skip(1).find(|s| s.kind == latest.kind) else {
            bail!(
                "only one `{}` scan so far; run another scan to compare",
                latest.kind.as_str()
            );
        };
        let (new, resolved, unchanged) = diff_findings(&prev.findings, &latest.findings);
        Ok(json!({
            "latest": latest.summary(),
            "previous": prev.summary(),
            "new": new,
            "resolved": resolved,
            "unchanged": unchanged.len(),
        }))
    }

    pub fn add_schedule(self: &Arc<Self>, req: NewSchedule) -> Result<Schedule> {
        if req.every_secs < MIN_SCHEDULE_INTERVAL_SECS {
            bail!("the minimum schedule interval is 15 minutes");
        }
        if req.every_secs > MAX_SCHEDULE_INTERVAL_SECS {
            bail!("the maximum schedule interval is 7 days");
        }
        let now = unix_now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.schedules.len() >= MAX_SCHEDULES {
            bail!("at most {MAX_SCHEDULES} schedules may exist; cancel one first");
        }
        // Findings already in the latest scan of this kind count as known, so the
        // first run reports only what is new since then.
        let known_keys = st
            .scans
            .iter()
            .find(|s| s.kind == req.kind)
            .map(|s| s.findings.iter().map(|f| f.key.clone()).collect())
            .unwrap_or_default();
        let next = now + req.every_secs;
        let sched = Schedule {
            id: self.next_id("sched"),
            every_secs: req.every_secs,
            kind: req.kind,
            online: req.online,
            notify: req.notify,
            min_severity: req.min_severity,
            created_at: iso_now(),
            created_from: req.created_from,
            next_run_at: iso_at(next),
            next_run_unix: next,
            last_run_at: None,
            last_status: None,
            last_new_findings: 0,
            runs: 0,
            known_keys,
        };
        st.schedules.push(sched.clone());
        drop(st);
        self.log(
            "info",
            &format!(
                "Created schedule {} (every {} min, {} scan)",
                sched.id,
                sched.every_secs / 60,
                sched.kind.as_str()
            ),
            &format!(
                "notify={} min_severity={}",
                sched.notify.as_deref().unwrap_or("none"),
                sched.min_severity.as_str()
            ),
        );
        self.ensure_ticker();
        Ok(sched)
    }

    /// `id` of `None` or `all` cancels every schedule. Returns the cancelled ids.
    pub fn cancel_schedules(&self, id: Option<&str>) -> Result<Vec<String>> {
        let id = id.map(str::trim).filter(|i| !i.is_empty() && *i != "all");
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut cancelled = Vec::new();
        st.schedules.retain(|s| {
            let hit = id.is_none_or(|i| i == s.id);
            if hit {
                cancelled.push(s.id.clone());
            }
            !hit
        });
        drop(st);
        if let Some(i) = id
            && cancelled.is_empty()
        {
            bail!("no schedule with id `{i}`");
        }
        for c in &cancelled {
            self.log("info", &format!("Cancelled schedule {c}"), "");
        }
        Ok(cancelled)
    }

    pub fn schedules(&self) -> Vec<Schedule> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .schedules
            .clone()
    }

    fn ensure_ticker(self: &Arc<Self>) {
        if self.ticker_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak: Weak<Self> = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("redguard-autopilot".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(SCHEDULER_TICK);
                    let Some(ops) = weak.upgrade() else { return };
                    ops.run_due(unix_now());
                }
            });
        if let Err(e) = spawned {
            self.ticker_started.store(false, Ordering::Release);
            self.log(
                "error",
                "Could not start the schedule runner",
                &format!("{e:#}"),
            );
        }
    }

    /// Runs every schedule whose time has come. Returns the ids that ran or were skipped.
    pub fn run_due(&self, now: u64) -> Vec<String> {
        let due: Vec<String> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.schedules
                .iter_mut()
                .filter(|s| s.next_run_unix <= now)
                .map(|s| {
                    // Advance first so a slow run is never triggered twice.
                    s.next_run_unix = now + s.every_secs;
                    s.next_run_at = iso_at(s.next_run_unix);
                    s.id.clone()
                })
                .collect()
        };
        for id in &due {
            self.run_schedule(id);
        }
        due
    }

    fn run_schedule(&self, id: &str) {
        let Some(sched) = self.schedules().into_iter().find(|s| s.id == id) else {
            return;
        };
        if self.scan_in_progress() {
            self.finish_run(id, "skipped: another scan was running", 0, None);
            self.log(
                "warn",
                &format!("Schedule {id} skipped: a scan was already running"),
                "",
            );
            return;
        }
        let record = match self.run_scan(sched.kind, sched.online, None, &format!("schedule:{id}"))
        {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("{e:#}");
                self.finish_run(id, &format!("error: {msg}"), 0, None);
                self.log("error", &format!("Schedule {id} scan failed"), &msg);
                return;
            }
        };
        let keys: BTreeSet<String> = record.findings.iter().map(|f| f.key.clone()).collect();
        let new: Vec<&ScanFinding> = record
            .findings
            .iter()
            .filter(|f| SeverityLevel::from_str_lossy(&f.severity) >= sched.min_severity)
            .filter(|f| !sched.known_keys.contains(&f.key))
            .collect();
        let mut status = format!("ok: {} findings, {} new", record.total, new.len());
        if !new.is_empty()
            && let Some(channel) = sched.notify.as_deref()
        {
            let items: Vec<SummaryFinding> = new
                .iter()
                .map(|f| SummaryFinding {
                    title: f.title.clone(),
                    severity: f.severity.clone(),
                    location: f.location.clone(),
                })
                .collect();
            let text = format!(
                "{}\n(scheduled {id}: new since the previous run)",
                format_text_summary(&web::hostname(), sched.min_severity, &items)
            );
            match self.admin.deliver_text(Some(channel), &text, &items) {
                Ok(v) if v["ok"].as_bool() == Some(true) => {
                    status.push_str(&format!(", sent to {channel}"));
                }
                Ok(v) => {
                    status.push_str(&format!(", delivery to {channel} failed: {}", v["results"]))
                }
                Err(e) => status.push_str(&format!(", delivery to {channel} failed: {e:#}")),
            }
        }
        let new_count = new.len();
        self.finish_run(id, &status, new_count, Some(keys));
        self.log("info", &format!("Schedule {id} ran"), &status);
    }

    fn finish_run(&self, id: &str, status: &str, new: usize, keys: Option<BTreeSet<String>>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = st.schedules.iter_mut().find(|s| s.id == id) {
            s.last_run_at = Some(iso_now());
            s.last_status = Some(status.into());
            s.last_new_findings = new;
            s.runs += 1;
            if let Some(k) = keys {
                s.known_keys = k;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn force_due(&self, id: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = st.schedules.iter_mut().find(|s| s.id == id) {
            s.next_run_unix = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn hold_scan_slot(&self) -> bool {
        self.scan_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// (new, resolved, unchanged) between two finding lists, by stable key.
pub fn diff_findings(
    prev: &[ScanFinding],
    cur: &[ScanFinding],
) -> (Vec<ScanFinding>, Vec<ScanFinding>, Vec<ScanFinding>) {
    let prev_keys: BTreeSet<&str> = prev.iter().map(|f| f.key.as_str()).collect();
    let cur_keys: BTreeSet<&str> = cur.iter().map(|f| f.key.as_str()).collect();
    let new = cur
        .iter()
        .filter(|f| !prev_keys.contains(f.key.as_str()))
        .cloned()
        .collect();
    let unchanged = cur
        .iter()
        .filter(|f| prev_keys.contains(f.key.as_str()))
        .cloned()
        .collect();
    let resolved = prev
        .iter()
        .filter(|f| !cur_keys.contains(f.key.as_str()))
        .cloned()
        .collect();
    (new, resolved, unchanged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(kind: ScanKind, target: Option<&str>, online: bool) -> Step {
        Step::Scan {
            kind,
            target: target.map(String::from),
            online,
        }
    }

    #[test]
    fn plans_thai_commands() {
        assert_eq!(
            plan("สแกนโค้ดแล้วส่งสรุปไป telegram"),
            vec![
                scan(ScanKind::Code, None, false),
                Step::Notify {
                    channel: Some("telegram".into())
                }
            ]
        );
        assert_eq!(
            plan("สแกนโฮสต์ 10.0.0.5 แบบออนไลน์"),
            vec![scan(ScanKind::Host, Some("10.0.0.5"), true)]
        );
        assert_eq!(plan("sync asset"), vec![Step::AssetSync]);
        assert_eq!(plan("ซิงค์ asset ให้หน่อย"), vec![Step::AssetSync]);
        assert_eq!(
            plan("ดู log error"),
            vec![Step::Logs {
                level: Some("error".into())
            }]
        );
        assert_eq!(
            plan("สแกนทุก 6 ชั่วโมง แจ้ง telegram เมื่อมี critical ใหม่"),
            vec![Step::Schedule {
                every_secs: 6 * 3600,
                kind: ScanKind::Quick,
                online: false,
                notify: Some("telegram".into()),
                min_severity: SeverityLevel::Critical,
            }]
        );
        assert_eq!(
            plan("ยกเลิกตารางสแกน"),
            vec![Step::CancelSchedule { id: None }]
        );
        assert_eq!(plan("ดูตารางสแกน"), vec![Step::ListSchedules]);
        assert_eq!(
            plan("สแกนแล้วเทียบกับรอบก่อน"),
            vec![scan(ScanKind::Quick, None, false), Step::Compare]
        );
        assert_eq!(
            plan("ค้นหา asset nginx"),
            vec![Step::SearchAssets {
                query: "nginx".into()
            }]
        );
        assert_eq!(
            plan("ดู findings ระดับ critical"),
            vec![Step::Findings {
                min_severity: SeverityLevel::Critical
            }]
        );
        assert_eq!(
            plan("ตั้งค่าภาษาไทย และเก็บ log 1000"),
            vec![Step::Settings(SettingsChange {
                language: Some("th".into()),
                log_retention_limit: Some(1000),
                ..SettingsChange::default()
            })]
        );
        assert_eq!(
            plan("เปิดไฟล์ reports/latest.json ใน workspace"),
            vec![Step::Workspace {
                path: "reports/latest.json".into()
            }]
        );
    }

    #[test]
    fn plans_english_commands() {
        assert_eq!(
            plan("Scan the code and send a summary to Slack"),
            vec![
                scan(ScanKind::Code, None, false),
                Step::Notify {
                    channel: Some("slack".into())
                }
            ]
        );
        assert_eq!(
            plan("scan host 10.0.0.5 online"),
            vec![scan(ScanKind::Host, Some("10.0.0.5"), true)]
        );
        assert_eq!(
            plan("show error logs"),
            vec![Step::Logs {
                level: Some("error".into())
            }]
        );
        assert_eq!(
            plan("scan every 30 minutes and notify line on new high findings"),
            vec![Step::Schedule {
                every_secs: 1800,
                kind: ScanKind::Quick,
                online: false,
                notify: Some("line".into()),
                min_severity: SeverityLevel::High,
            }]
        );
        assert_eq!(
            plan("every 2h full scan"),
            vec![Step::Schedule {
                every_secs: 7200,
                kind: ScanKind::Full,
                online: false,
                notify: None,
                min_severity: SeverityLevel::High,
            }]
        );
        assert_eq!(
            plan("cancel schedule sched-4"),
            vec![Step::CancelSchedule {
                id: Some("sched-4".into())
            }]
        );
        assert_eq!(plan("compare the last two scans"), vec![Step::Compare]);
        assert_eq!(
            plan("set language to english"),
            vec![Step::Settings(SettingsChange {
                language: Some("en".into()),
                ..SettingsChange::default()
            })]
        );
        // "online" is not the LINE channel; "login" is not a log request.
        assert_eq!(
            plan("scan logs online"),
            vec![scan(ScanKind::Logs, None, true)]
        );
        assert!(plan("hello there").is_empty());
    }

    #[test]
    fn refuses_secrets_and_scope_expansion() {
        let tg = "ตั้ง token telegram 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw2 ให้หน่อย";
        assert!(contains_secret(tg));
        assert!(matches!(plan(tg).as_slice(), [Step::Refuse { .. }]));
        let hook = "send alerts to https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX";
        assert!(matches!(plan(hook).as_slice(), [Step::Refuse { .. }]));
        assert!(matches!(
            plan("please save my webhook url").as_slice(),
            [Step::Refuse { .. }]
        ));
        assert!(matches!(
            plan("เปลี่ยน settings เปิด online lookup").as_slice(),
            [Step::Refuse { .. }]
        ));
        let redacted = redact_chat_secrets(tg);
        assert!(!redacted.contains("AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw2"));
        assert!(redacted.contains("[REDACTED]"));
        let redacted = redact_chat_secrets(hook);
        assert!(!redacted.contains("hooks.slack.com/services"));
        // An ordinary request that names a channel is not a secret.
        assert!(!contains_secret("สแกนโค้ดแล้วส่งสรุปไป telegram"));
    }

    #[test]
    fn interval_parsing() {
        assert_eq!(parse_interval("ทุก6ชม."), Some(6 * 3600));
        assert_eq!(parse_interval("ทุก 15 นาที"), Some(900));
        assert_eq!(parse_interval("ทุกวัน"), Some(86_400));
        assert_eq!(parse_interval("every 45 min"), Some(2700));
        assert_eq!(parse_interval("ทุกตัว"), None);
        assert_eq!(parse_interval("everything"), None);
    }

    #[test]
    fn diff_by_stable_key() {
        let f = |k: &str| ScanFinding {
            key: k.into(),
            title: k.into(),
            severity: "high".into(),
            location: "x".into(),
            source: "web-watch".into(),
        };
        let (new, resolved, unchanged) = diff_findings(&[f("a"), f("b")], &[f("b"), f("c")]);
        assert_eq!(new, vec![f("c")]);
        assert_eq!(resolved, vec![f("a")]);
        assert_eq!(unchanged, vec![f("b")]);
        assert_eq!(
            finding_key(
                "web-watch",
                "Web attack: sqli (3 requests)",
                "web-watch:1.2.3.4"
            ),
            finding_key(
                "web-watch",
                "Web attack: sqli (9 requests)",
                "web-watch:1.2.3.4"
            )
        );
    }

    struct DummyRunner;
    impl crate::enforce::Runner for DummyRunner {
        fn run(&mut self, _argv: &[String]) -> Result<String> {
            Ok(String::new())
        }
    }

    #[test]
    fn schedule_enforces_min_interval_skips_when_busy_and_runs_when_due() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = web::Config {
            listen: "127.0.0.1:8765".parse().unwrap(),
            allow_remote: false,
            hosts: vec![],
            token_file: dir.path().join("token"),
            access_log: dir.path().join("access.log"),
            auth_log: dir.path().join("auth.log"),
            jails: vec![],
            audit_log: dir.path().join("audit.jsonl"),
            allow: vec![],
            journal: false,
            upload_dirs: vec![],
            login_paths: vec![],
            fim_baseline: None,
            web_roots: vec![],
            read_only: false,
            strict_ai: false,
            honey_prompts: false,
            honeypot_paths: vec![],
            config_path: None,
            enforce_default: false,
        };
        let bridge = Arc::new(WebBridge::new(
            cfg,
            dir.path().to_path_buf(),
            Box::new(DummyRunner),
        ));
        let admin = Arc::new(AdminHub::new(Arc::clone(&bridge), Arc::clone(&bridge.logs)));
        let ops = Arc::new(Ops::new(bridge, admin));

        // Reject < 15 minutes
        assert!(
            ops.add_schedule(NewSchedule {
                every_secs: 60,
                kind: ScanKind::Quick,
                online: false,
                notify: None,
                min_severity: SeverityLevel::High,
                created_from: "test".into(),
            })
            .is_err()
        );

        let sched = ops
            .add_schedule(NewSchedule {
                every_secs: MIN_SCHEDULE_INTERVAL_SECS,
                kind: ScanKind::Code,
                online: false,
                notify: None,
                min_severity: SeverityLevel::High,
                created_from: "test".into(),
            })
            .unwrap();

        // While scan slot is busy, due schedule skips without overlapping
        assert!(ops.hold_scan_slot());
        ops.force_due(&sched.id);
        let ran = ops.run_due(unix_now());
        assert_eq!(ran, vec![sched.id.clone()]);
        let after_busy = ops.schedules();
        assert!(
            after_busy[0]
                .last_status
                .as_deref()
                .unwrap_or("")
                .contains("skipped")
        );
        ops.scan_running.store(false, Ordering::Release);

        // Once free, due schedule executes cleanly
        ops.force_due(&sched.id);
        ops.run_due(unix_now());
        let after_ok = ops.schedules();
        assert_eq!(after_ok[0].runs, 2);
        assert!(
            after_ok[0]
                .last_status
                .as_deref()
                .unwrap_or("")
                .starts_with("ok:")
        );
    }
}
