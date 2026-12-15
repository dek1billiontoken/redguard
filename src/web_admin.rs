//! Administration backend for `redguard web`:
//! - **Notifications**: Manage outbound webhooks (Slack, Microsoft Teams, generic JSON),
//!   send tests and findings summaries (title, severity, location only — never source code).
//!   Webhook URLs are treated as credentials: masked to host-only in API/UI and redacted in errors.
//! - **Chat bot**: Outbound-only alert delivery via Telegram Bot API, LINE Messaging API,
//!   or Slack incoming webhook (inbound commands are never accepted or executed).
//! - **Logs**: Read-only bounded in-memory ring buffer recording system/guard/API/approval/tool
//!   events with automatic secret & token redaction.
//! - **System Settings**: Non-scope-expanding runtime preferences (check mode, online lookup,
//!   external tools toggle, log retention, cache TTL, language, and theme).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::web_agents::{
    WebBridge, iso_now, mask_api_key_preview, scan_doctor, scan_ssh_summary, scan_web_summary,
};
use crate::{ai_guard, enforce, fim, notify, self_check, supply, web, webshell, webwatch};

pub const DEFAULT_LOG_LIMIT: usize = 500;
pub const MIN_LOG_LIMIT: usize = 100;
pub const MAX_LOG_LIMIT: usize = 2000;
const MAX_HTTP_RESP_BYTES: u64 = 512 * 1024;
const MAX_WORKSPACE_FILE_BYTES: usize = 64 * 1024;
const MAX_WORKSPACE_ENTRIES: usize = 250;
const DEFAULT_TELEGRAM_BASE: &str = "https://api.telegram.org";
const DEFAULT_LINE_BASE: &str = "https://api.line.me";

// ---- Ring Buffer System Logs ----------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SystemLogEntry {
    pub id: u64,
    pub ts: String,
    pub level: String,
    pub category: String,
    pub message: String,
    pub detail: String,
}

pub struct LogBuffer {
    inner: Mutex<LogBufferInner>,
    seq: AtomicU64,
}

struct LogBufferInner {
    limit: usize,
    entries: VecDeque<SystemLogEntry>,
}

impl LogBuffer {
    pub fn new(limit: usize) -> Self {
        let clamped = limit.clamp(MIN_LOG_LIMIT, MAX_LOG_LIMIT);
        Self {
            inner: Mutex::new(LogBufferInner {
                limit: clamped,
                entries: VecDeque::with_capacity(clamped),
            }),
            seq: AtomicU64::new(1),
        }
    }

    pub fn push(&self, level: &str, category: &str, message: &str, detail: &str) {
        let norm_level = match level.trim().to_ascii_lowercase().as_str() {
            "warn" | "warning" => "warn",
            "error" | "err" => "error",
            _ => "info",
        };
        let norm_cat = category
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(24)
            .collect::<String>()
            .to_ascii_lowercase();
        let entry = SystemLogEntry {
            id: self.seq.fetch_add(1, Ordering::Relaxed),
            ts: iso_now(),
            level: norm_level.to_string(),
            category: if norm_cat.is_empty() {
                "system".to_string()
            } else {
                norm_cat
            },
            message: sanitize_log_text(message, 280),
            detail: sanitize_log_text(detail, 400),
        };
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.push_front(entry);
        while guard.entries.len() > guard.limit {
            guard.entries.pop_back();
        }
    }

    pub fn set_limit(&self, new_limit: usize) -> usize {
        let clamped = new_limit.clamp(MIN_LOG_LIMIT, MAX_LOG_LIMIT);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.limit = clamped;
        while guard.entries.len() > clamped {
            guard.entries.pop_back();
        }
        clamped
    }

    pub fn list(&self, level: &str, category: &str, query: &str) -> Vec<SystemLogEntry> {
        let lv = level.trim().to_ascii_lowercase();
        let cat = category.trim().to_ascii_lowercase();
        let q = query.trim().to_ascii_lowercase();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .iter()
            .filter(|e| lv.is_empty() || e.level == lv)
            .filter(|e| cat.is_empty() || e.category == cat)
            .filter(|e| {
                q.is_empty()
                    || e.message.to_ascii_lowercase().contains(&q)
                    || e.detail.to_ascii_lowercase().contains(&q)
                    || e.category.to_ascii_lowercase().contains(&q)
            })
            .cloned()
            .collect()
    }
}

/// Sanitizes log strings so credentials, tokens, and full webhook/bot URLs never enter logs.
pub fn sanitize_log_text(raw: &str, max_bytes: usize) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' {
                ' '
            } else if c.is_control() {
                '?'
            } else {
                c
            }
        })
        .collect();
    let masked_kv = ai_guard::mask_secrets(&single_line);
    let masked_urls = redact_urls_in_text(&masked_kv);
    if masked_urls.len() <= max_bytes {
        masked_urls
    } else {
        let cut = masked_urls.floor_char_boundary(max_bytes);
        format!("{}…", &masked_urls[..cut])
    }
}

// ---- Severity & Summary Findings ------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SeverityLevel {
    Low = 1,
    Medium = 2,
    #[default]
    High = 3,
    Critical = 4,
}

impl SeverityLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" | "warn" => Self::Medium,
            _ => Self::Low,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SummaryFinding {
    pub title: String,
    pub severity: String,
    pub location: String,
}

/// Which startup-authorized sources a findings collection reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindingSources {
    /// Web access log and SSH auth log attackers.
    pub logs: bool,
    /// Read-only host hardening checks (`doctor`).
    pub host: bool,
    /// FIM baseline, web-shell scan of the web roots, and redguard self-check.
    pub code: bool,
}

impl FindingSources {
    pub const ALL: Self = Self {
        logs: true,
        host: true,
        code: true,
    };
}

/// A finding with its severity and the guard source that produced it.
#[derive(Debug, Clone)]
pub struct SourcedFinding {
    pub level: SeverityLevel,
    pub source: &'static str,
    pub finding: SummaryFinding,
}

fn collect_summary_findings(bridge: &WebBridge, min_sev: SeverityLevel) -> Vec<SummaryFinding> {
    collect_findings_scoped(bridge, FindingSources::ALL)
        .into_iter()
        .filter(|f| f.level >= min_sev)
        .take(15)
        .map(|f| f.finding)
        .collect()
}

/// Collects findings (title, severity, location only: never source code or raw
/// payloads) from the requested local sources, most severe first.
pub fn collect_findings_scoped(bridge: &WebBridge, sources: FindingSources) -> Vec<SourcedFinding> {
    let cfg = bridge.cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mut out: Vec<(SeverityLevel, &'static str, SummaryFinding)> = Vec::new();

    // 1. Web attackers (summary only: IP + reason/count, no raw payloads/source)
    let web_v = if sources.logs {
        scan_web_summary(&cfg, 25)
    } else {
        json!({})
    };
    if web_v["ok"].as_bool() == Some(true)
        && let Some(arr) = web_v["offenders"].as_array()
    {
        for o in arr {
            let ip = o["ip"].as_str().unwrap_or("unknown");
            let reqs = o["requests"].as_u64().unwrap_or(0);
            let reason = o["reason"].as_str().unwrap_or("web attack");
            let has_shell = o["webshell"].as_bool() == Some(true);
            let has_honeypot = o["kinds"]["honeypot"].as_u64().unwrap_or(0) > 0;
            let sev = if has_shell || has_honeypot {
                SeverityLevel::Critical
            } else {
                SeverityLevel::High
            };
            out.push((
                sev,
                "web-watch",
                SummaryFinding {
                    title: ai_guard::mask_secrets(&format!(
                        "Web attack: {reason} ({reqs} requests)"
                    )),
                    severity: sev.as_str().into(),
                    location: format!("web-watch:{ip}"),
                },
            ));
        }
    }

    // 2. SSH attackers
    let ssh_v = if sources.logs {
        scan_ssh_summary(&cfg, 25)
    } else {
        json!({})
    };
    if ssh_v["ok"].as_bool() == Some(true)
        && let Some(arr) = ssh_v["offenders"].as_array()
    {
        for o in arr {
            let ip = o["ip"].as_str().unwrap_or("unknown");
            let fails = o["failures"].as_u64().unwrap_or(0);
            let sev = if fails >= 15 {
                SeverityLevel::Critical
            } else {
                SeverityLevel::High
            };
            out.push((
                sev,
                "ssh-watch",
                SummaryFinding {
                    title: format!("SSH brute force ({fails} failed logins)"),
                    severity: sev.as_str().into(),
                    location: format!("ssh-watch:{ip}"),
                },
            ));
        }
    }

    // 3. Host hardening (doctor)
    let doc = if sources.host {
        scan_doctor(&bridge.root, &bridge.runner)
    } else {
        json!({})
    };
    if let Some(checks) = doc["checks"].as_array() {
        for c in checks {
            let level = c["level"].as_str().unwrap_or("ok");
            let sev = match level {
                "high" => SeverityLevel::High,
                "warn" => SeverityLevel::Medium,
                _ => continue,
            };
            let area = c["area"].as_str().unwrap_or("host");
            let msg = c["message"].as_str().unwrap_or("host check finding");
            out.push((
                sev,
                "doctor",
                SummaryFinding {
                    title: ai_guard::mask_secrets(msg),
                    severity: sev.as_str().into(),
                    location: format!("doctor:{area}"),
                },
            ));
        }
    }

    // 4. FIM baseline changes (paths only, never file content)
    if sources.code
        && let Some(ref baseline) = cfg.fim_baseline
        && let Ok((_, changes)) = fim::inspect_baseline(baseline)
    {
        for p in changes.modified {
            out.push((
                SeverityLevel::Critical,
                "fim",
                SummaryFinding {
                    title: "FIM file modified".into(),
                    severity: "critical".into(),
                    location: p,
                },
            ));
        }
        for p in changes.added {
            out.push((
                SeverityLevel::High,
                "fim",
                SummaryFinding {
                    title: "FIM file added".into(),
                    severity: "high".into(),
                    location: p,
                },
            ));
        }
        for p in changes.removed {
            out.push((
                SeverityLevel::Medium,
                "fim",
                SummaryFinding {
                    title: "FIM file removed".into(),
                    severity: "medium".into(),
                    location: p,
                },
            ));
        }
    }

    // 5. Webshell static scan (paths & rule reasons only, never file source)
    if sources.code && !cfg.web_roots.is_empty() {
        let dirs: Vec<String> = if cfg.upload_dirs.is_empty() {
            webwatch::DEFAULT_UPLOAD_DIRS
                .iter()
                .map(|s| s.to_string())
                .collect()
        } else {
            cfg.upload_dirs
                .iter()
                .map(|d| webwatch::dir_pattern(d))
                .collect()
        };
        let (found, _) = webshell::scan(&cfg.web_roots, &dirs);
        for f in found.into_iter().take(20) {
            out.push((
                SeverityLevel::Critical,
                "webshell",
                SummaryFinding {
                    title: format!("Web shell detected ({})", f.reasons.join(", ")),
                    severity: "critical".into(),
                    location: f.path,
                },
            ));
        }
    }

    // 6. Self-check integrity
    if sources.code
        && let Ok(exe) = std::env::current_exe()
        && let Ok(rep) = self_check::build_report(&exe, &[], None)
        && !rep.ok
    {
        out.push((
            SeverityLevel::Critical,
            "self-check",
            SummaryFinding {
                title: "redguard binary permissions or integrity warning".into(),
                severity: "critical".into(),
                location: rep.exe.path,
            },
        ));
    }

    out.sort_by_key(|b| std::cmp::Reverse(b.0));
    out.into_iter()
        .map(|(level, source, finding)| SourcedFinding {
            level,
            source,
            finding,
        })
        .collect()
}

// ---- Notifications (Webhooks) ---------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookKind {
    Slack,
    Teams,
    Generic,
}

#[derive(Clone)]
pub struct WebhookEntry {
    pub id: String,
    pub name: String,
    pub kind: WebhookKind,
    url: String,
    pub min_severity: SeverityLevel,
    pub enabled: bool,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub last_sent_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookPublicView {
    pub id: String,
    pub name: String,
    pub kind: WebhookKind,
    pub host: String,
    pub url_masked: String,
    pub min_severity: SeverityLevel,
    pub enabled: bool,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub last_sent_at: Option<String>,
}

impl WebhookEntry {
    fn to_public(&self) -> WebhookPublicView {
        let (host, url_masked) = mask_url_to_host(&self.url);
        WebhookPublicView {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            host,
            url_masked,
            min_severity: self.min_severity,
            enabled: self.enabled,
            last_status: self.last_status.clone(),
            last_error: self.last_error.clone(),
            last_sent_at: self.last_sent_at.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertWebhookRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub kind: WebhookKind,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub min_severity: Option<SeverityLevel>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteWebhookRequest {
    pub id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetWebhookRequest {
    #[serde(default)]
    pub id: Option<String>,
}

fn default_true() -> bool {
    true
}

// ---- Chat Bot (Outbound-Only) ---------------------------------------------

#[derive(Clone)]
pub struct ChatbotConfig {
    pub telegram_enabled: bool,
    telegram_bot_token: Option<String>,
    pub telegram_chat_id: String,
    pub telegram_api_base: String,
    pub telegram_min_severity: SeverityLevel,

    pub line_enabled: bool,
    line_channel_token: Option<String>,
    pub line_to: String,
    pub line_api_base: String,
    pub line_min_severity: SeverityLevel,

    pub slack_enabled: bool,
    slack_webhook_url: Option<String>,
    pub slack_min_severity: SeverityLevel,

    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub last_sent_at: Option<String>,
}

impl Default for ChatbotConfig {
    fn default() -> Self {
        Self {
            telegram_enabled: false,
            telegram_bot_token: None,
            telegram_chat_id: String::new(),
            telegram_api_base: DEFAULT_TELEGRAM_BASE.into(),
            telegram_min_severity: SeverityLevel::High,

            line_enabled: false,
            line_channel_token: None,
            line_to: String::new(),
            line_api_base: DEFAULT_LINE_BASE.into(),
            line_min_severity: SeverityLevel::High,

            slack_enabled: false,
            slack_webhook_url: None,
            slack_min_severity: SeverityLevel::High,

            last_status: None,
            last_error: None,
            last_sent_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChatbotPublicView {
    pub outbound_only: bool,
    pub telegram_enabled: bool,
    pub telegram_has_token: bool,
    pub telegram_token_preview: String,
    pub telegram_chat_id: String,
    pub telegram_api_base: String,
    pub telegram_min_severity: SeverityLevel,

    pub line_enabled: bool,
    pub line_has_token: bool,
    pub line_token_preview: String,
    pub line_to: String,
    pub line_api_base: String,
    pub line_min_severity: SeverityLevel,

    pub slack_enabled: bool,
    pub slack_has_webhook: bool,
    pub slack_webhook_masked: String,
    pub slack_min_severity: SeverityLevel,

    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub last_sent_at: Option<String>,
}

impl ChatbotConfig {
    pub fn to_public(&self) -> ChatbotPublicView {
        let slack_masked = self
            .slack_webhook_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|u| mask_url_to_host(u).1)
            .unwrap_or_default();
        ChatbotPublicView {
            outbound_only: true,
            telegram_enabled: self.telegram_enabled,
            telegram_has_token: self
                .telegram_bot_token
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            telegram_token_preview: self
                .telegram_bot_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(mask_api_key_preview)
                .unwrap_or_default(),
            telegram_chat_id: self.telegram_chat_id.clone(),
            telegram_api_base: self.telegram_api_base.clone(),
            telegram_min_severity: self.telegram_min_severity,

            line_enabled: self.line_enabled,
            line_has_token: self
                .line_channel_token
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            line_token_preview: self
                .line_channel_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(mask_api_key_preview)
                .unwrap_or_default(),
            line_to: self.line_to.clone(),
            line_api_base: self.line_api_base.clone(),
            line_min_severity: self.line_min_severity,

            slack_enabled: self.slack_enabled,
            slack_has_webhook: self
                .slack_webhook_url
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            slack_webhook_masked: slack_masked,
            slack_min_severity: self.slack_min_severity,

            last_status: self.last_status.clone(),
            last_error: self.last_error.clone(),
            last_sent_at: self.last_sent_at.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateChatbotRequest {
    pub telegram_enabled: bool,
    #[serde(default)]
    pub telegram_bot_token: Option<String>,
    #[serde(default)]
    pub clear_telegram_token: bool,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default)]
    pub telegram_api_base: Option<String>,
    #[serde(default)]
    pub telegram_min_severity: Option<SeverityLevel>,

    pub line_enabled: bool,
    #[serde(default)]
    pub line_channel_token: Option<String>,
    #[serde(default)]
    pub clear_line_token: bool,
    #[serde(default)]
    pub line_to: String,
    #[serde(default)]
    pub line_api_base: Option<String>,
    #[serde(default)]
    pub line_min_severity: Option<SeverityLevel>,

    pub slack_enabled: bool,
    #[serde(default)]
    pub slack_webhook_url: Option<String>,
    #[serde(default)]
    pub clear_slack_webhook: bool,
    #[serde(default)]
    pub slack_min_severity: Option<SeverityLevel>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestChatbotRequest {
    #[serde(default)]
    pub channel: Option<String>,
}

// ---- System Settings (Non-Scope-Expanding) --------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSettings {
    pub default_check_mode: String,
    pub online_lookup_enabled: bool,
    pub external_tools_enabled: bool,
    pub log_retention_limit: usize,
    pub overview_ttl_secs: u64,
    pub language: String,
    pub theme: String,
}

impl SystemSettings {
    pub fn from_bridge(cfg: &web::Config) -> Self {
        Self {
            default_check_mode: if cfg.strict_ai {
                "strict_ai".into()
            } else {
                "standard".into()
            },
            online_lookup_enabled: false,
            external_tools_enabled: true,
            log_retention_limit: DEFAULT_LOG_LIMIT,
            overview_ttl_secs: 10,
            language: "en".into(),
            theme: "light".into(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSystemSettingsRequest {
    pub default_check_mode: String,
    pub online_lookup_enabled: bool,
    pub external_tools_enabled: bool,
    pub log_retention_limit: usize,
    pub overview_ttl_secs: u64,
    pub language: String,
    pub theme: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeSummary {
    pub listen: String,
    pub allow_remote: bool,
    pub read_only: bool,
    pub access_log: String,
    pub auth_source: String,
    pub audit_log: String,
    pub jails: Vec<String>,
    pub fim_baseline: Option<String>,
    pub web_roots: Vec<String>,
    pub allow: Vec<String>,
}

impl ScopeSummary {
    fn from_cfg(cfg: &web::Config) -> Self {
        Self {
            listen: cfg.listen.to_string(),
            allow_remote: cfg.allow_remote,
            read_only: cfg.read_only,
            access_log: cfg.access_log.display().to_string(),
            auth_source: if cfg.journal {
                "systemd-journald (ssh/sshd)".into()
            } else {
                cfg.auth_log.display().to_string()
            },
            audit_log: cfg.audit_log.display().to_string(),
            jails: cfg.jails.clone(),
            fim_baseline: cfg.fim_baseline.as_ref().map(|p| p.display().to_string()),
            web_roots: cfg
                .web_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            allow: cfg.allow.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetEntry {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub source: String,
    pub findings_count: usize,
    pub severity: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AssetSyncState {
    pub last_synced_at: Option<String>,
    pub total: usize,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub sources: Vec<String>,
    pub assets: Vec<AssetEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminSnapshot {
    pub webhooks: Vec<WebhookPublicView>,
    pub chatbot: ChatbotPublicView,
    pub settings: SystemSettings,
    pub scope: ScopeSummary,
    pub logs: Vec<SystemLogEntry>,
    pub asset_sync: AssetSyncState,
}

// ---- AdminHub -------------------------------------------------------------

pub struct AdminHub {
    bridge: Arc<WebBridge>,
    pub logs: Arc<LogBuffer>,
    state: Mutex<AdminState>,
    seq: AtomicU64,
}

struct AdminState {
    webhooks: Vec<WebhookEntry>,
    chatbot: ChatbotConfig,
    settings: SystemSettings,
    asset_sync: AssetSyncState,
}

impl AdminHub {
    pub fn new(bridge: Arc<WebBridge>, logs: Arc<LogBuffer>) -> Self {
        let settings = {
            let cfg = bridge.cfg.read().unwrap_or_else(|e| e.into_inner());
            SystemSettings::from_bridge(&cfg)
        };
        Self {
            bridge,
            logs,
            state: Mutex::new(AdminState {
                webhooks: Vec::new(),
                chatbot: ChatbotConfig::default(),
                settings,
                asset_sync: AssetSyncState::default(),
            }),
            seq: AtomicU64::new(1),
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{n}")
    }

    pub fn snapshot(&self, level: &str, category: &str, query: &str) -> AdminSnapshot {
        let scope = {
            let cfg = self.bridge.cfg.read().unwrap_or_else(|e| e.into_inner());
            ScopeSummary::from_cfg(&cfg)
        };
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        AdminSnapshot {
            webhooks: guard.webhooks.iter().map(WebhookEntry::to_public).collect(),
            chatbot: guard.chatbot.to_public(),
            settings: guard.settings.clone(),
            scope,
            logs: self.logs.list(level, category, query),
            asset_sync: guard.asset_sync.clone(),
        }
    }

    pub fn current_settings(&self) -> SystemSettings {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .clone()
    }

    pub fn upsert_webhook(&self, req: UpsertWebhookRequest) -> Result<WebhookPublicView> {
        let name = req.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 80 {
            bail!("webhook name must be 1..=80 characters");
        }
        let clean_url = req
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(ref u) = clean_url {
            validate_outbound_url(u)?;
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let view = if let Some(ref existing_id) = req.id.filter(|s| !s.trim().is_empty()) {
            let entry = guard
                .webhooks
                .iter_mut()
                .find(|w| &w.id == existing_id)
                .with_context(|| format!("unknown webhook {existing_id}"))?;
            entry.name = name;
            entry.kind = req.kind;
            if let Some(u) = clean_url {
                entry.url = u;
            }
            if let Some(sev) = req.min_severity {
                entry.min_severity = sev;
            }
            entry.enabled = req.enabled;
            entry.to_public()
        } else {
            let u = clean_url.context("webhook URL is required")?;
            let id = self.next_id("wh");
            let entry = WebhookEntry {
                id,
                name,
                kind: req.kind,
                url: u,
                min_severity: req.min_severity.unwrap_or(SeverityLevel::High),
                enabled: req.enabled,
                last_status: None,
                last_error: None,
                last_sent_at: None,
            };
            let v = entry.to_public();
            guard.webhooks.push(entry);
            v
        };
        drop(guard);
        self.logs.push(
            "info",
            "notify",
            &format!("Saved webhook {} ({})", view.name, view.host),
            &format!("kind={:?} enabled={}", view.kind, view.enabled),
        );
        Ok(view)
    }

    pub fn delete_webhook(&self, req: DeleteWebhookRequest) -> Result<Value> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.webhooks.len();
        let removed_name = guard
            .webhooks
            .iter()
            .find(|w| w.id == req.id)
            .map(|w| w.name.clone());
        guard.webhooks.retain(|w| w.id != req.id);
        if guard.webhooks.len() == before {
            bail!("unknown webhook {}", req.id);
        }
        drop(guard);
        self.logs.push(
            "info",
            "notify",
            &format!(
                "Deleted webhook {}",
                removed_name.as_deref().unwrap_or(&req.id)
            ),
            "",
        );
        Ok(json!({ "ok": true, "id": req.id }))
    }

    pub fn send_test_webhooks(&self, req: TargetWebhookRequest) -> Result<Value> {
        let targets: Vec<WebhookEntry> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let list: Vec<WebhookEntry> = match req.id.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(id) => guard
                    .webhooks
                    .iter()
                    .filter(|w| w.id == id)
                    .cloned()
                    .collect(),
                None => guard
                    .webhooks
                    .iter()
                    .filter(|w| w.enabled)
                    .cloned()
                    .collect(),
            };
            if list.is_empty() {
                bail!("no matching enabled webhook configured");
            }
            list
        };

        let host_name = web::hostname();
        let mut sent = 0usize;
        let mut results = Vec::new();
        for wh in targets {
            let payload = format_webhook_test_payload(wh.kind, &host_name);
            let res = post_json_redacted(&wh.url, &payload);
            let (host, _) = mask_url_to_host(&wh.url);
            match res {
                Ok(()) => {
                    sent += 1;
                    self.record_webhook_delivery(&wh.id, "ok", None);
                    self.logs.push(
                        "info",
                        "notify",
                        &format!("Sent test webhook to {} ({host})", wh.name),
                        "status=ok",
                    );
                    results.push(json!({ "id": wh.id, "host": host, "ok": true }));
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    self.record_webhook_delivery(&wh.id, "error", Some(msg.clone()));
                    self.logs.push(
                        "error",
                        "notify",
                        &format!("Test webhook failed for {} ({host})", wh.name),
                        &msg,
                    );
                    results.push(json!({ "id": wh.id, "host": host, "ok": false, "error": msg }));
                }
            }
        }
        Ok(json!({ "ok": sent > 0, "sent": sent, "results": results }))
    }

    pub fn send_summary_webhooks(&self, req: TargetWebhookRequest) -> Result<Value> {
        let targets: Vec<WebhookEntry> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let list: Vec<WebhookEntry> = match req.id.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(id) => guard
                    .webhooks
                    .iter()
                    .filter(|w| w.id == id)
                    .cloned()
                    .collect(),
                None => guard
                    .webhooks
                    .iter()
                    .filter(|w| w.enabled)
                    .cloned()
                    .collect(),
            };
            if list.is_empty() {
                bail!("no matching enabled webhook configured");
            }
            list
        };

        let host_name = web::hostname();
        let mut sent = 0usize;
        let mut results = Vec::new();
        for wh in targets {
            let items = collect_summary_findings(&self.bridge, wh.min_severity);
            let payload =
                format_webhook_summary_payload(wh.kind, &host_name, wh.min_severity, &items);
            let (host, _) = mask_url_to_host(&wh.url);
            match post_json_redacted(&wh.url, &payload) {
                Ok(()) => {
                    sent += 1;
                    self.record_webhook_delivery(&wh.id, "ok", None);
                    self.logs.push(
                        "info",
                        "notify",
                        &format!(
                            "Sent summary ({} findings >= {}) to {} ({host})",
                            items.len(),
                            wh.min_severity.as_str(),
                            wh.name
                        ),
                        "",
                    );
                    results.push(json!({
                        "id": wh.id,
                        "host": host,
                        "ok": true,
                        "findings_sent": items.len(),
                    }));
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    self.record_webhook_delivery(&wh.id, "error", Some(msg.clone()));
                    self.logs.push(
                        "error",
                        "notify",
                        &format!("Summary webhook failed for {} ({host})", wh.name),
                        &msg,
                    );
                    results.push(json!({ "id": wh.id, "host": host, "ok": false, "error": msg }));
                }
            }
        }
        Ok(json!({ "ok": sent > 0, "sent": sent, "results": results }))
    }

    fn record_webhook_delivery(&self, id: &str, status: &str, err: Option<String>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(wh) = guard.webhooks.iter_mut().find(|w| w.id == id) {
            wh.last_status = Some(status.into());
            wh.last_error = err;
            wh.last_sent_at = Some(iso_now());
        }
    }

    pub fn update_chatbot(&self, req: UpdateChatbotRequest) -> Result<ChatbotPublicView> {
        let tg_base = req
            .telegram_api_base
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TELEGRAM_BASE)
            .trim_end_matches('/')
            .to_string();
        validate_outbound_url(&tg_base).context("Telegram API base URL")?;

        let line_base = req
            .line_api_base
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_LINE_BASE)
            .trim_end_matches('/')
            .to_string();
        validate_outbound_url(&line_base).context("LINE API base URL")?;

        let slack_url = req
            .slack_webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(ref u) = slack_url {
            validate_outbound_url(u).context("Slack webhook URL")?;
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.chatbot.telegram_enabled = req.telegram_enabled;
        guard.chatbot.telegram_chat_id = req.telegram_chat_id.trim().to_string();
        guard.chatbot.telegram_api_base = tg_base;
        if let Some(s) = req.telegram_min_severity {
            guard.chatbot.telegram_min_severity = s;
        }
        if req.clear_telegram_token {
            guard.chatbot.telegram_bot_token = None;
        } else if let Some(tok) = req
            .telegram_bot_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            guard.chatbot.telegram_bot_token = Some(tok.to_string());
        }

        guard.chatbot.line_enabled = req.line_enabled;
        guard.chatbot.line_to = req.line_to.trim().to_string();
        guard.chatbot.line_api_base = line_base;
        if let Some(s) = req.line_min_severity {
            guard.chatbot.line_min_severity = s;
        }
        if req.clear_line_token {
            guard.chatbot.line_channel_token = None;
        } else if let Some(tok) = req
            .line_channel_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            guard.chatbot.line_channel_token = Some(tok.to_string());
        }

        guard.chatbot.slack_enabled = req.slack_enabled;
        if let Some(s) = req.slack_min_severity {
            guard.chatbot.slack_min_severity = s;
        }
        if req.clear_slack_webhook {
            guard.chatbot.slack_webhook_url = None;
        } else if let Some(u) = slack_url {
            guard.chatbot.slack_webhook_url = Some(u);
        }

        if guard.chatbot.telegram_enabled
            && (guard.chatbot.telegram_bot_token.is_none()
                || guard.chatbot.telegram_chat_id.is_empty())
        {
            bail!("Telegram requires both bot token and chat_id when enabled");
        }
        if guard.chatbot.line_enabled
            && (guard.chatbot.line_channel_token.is_none() || guard.chatbot.line_to.is_empty())
        {
            bail!(
                "LINE Messaging API requires both channel access token and target ID when enabled"
            );
        }
        if guard.chatbot.slack_enabled && guard.chatbot.slack_webhook_url.is_none() {
            bail!("Slack requires an incoming webhook URL when enabled");
        }

        let view = guard.chatbot.to_public();
        drop(guard);
        self.logs.push(
            "info",
            "chatbot",
            "Updated outbound Chat bot settings",
            &format!(
                "telegram={} line={} slack={}",
                view.telegram_enabled, view.line_enabled, view.slack_enabled
            ),
        );
        Ok(view)
    }

    pub fn test_chatbot(&self, req: TestChatbotRequest) -> Result<Value> {
        let cfg = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .chatbot
            .clone();
        let host = web::hostname();
        let msg = format!(
            "[redguard] Outbound notification test from {host} (outbound-only mode active)"
        );
        self.deliver_chatbot(&cfg, req.channel.as_deref(), &msg, None)
    }

    pub fn send_summary_chatbot(&self, req: TestChatbotRequest) -> Result<Value> {
        let cfg = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .chatbot
            .clone();
        let host = web::hostname();
        self.deliver_chatbot(&cfg, req.channel.as_deref(), "", Some(&host))
    }

    fn deliver_chatbot(
        &self,
        cfg: &ChatbotConfig,
        only_channel: Option<&str>,
        test_msg: &str,
        summary_host: Option<&str>,
    ) -> Result<Value> {
        let ch_filter = only_channel
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let want =
            |name: &str, enabled: bool| enabled && ch_filter.as_deref().is_none_or(|f| f == name);

        let mut results = Vec::new();
        let mut attempted = 0usize;
        let mut succeeded = 0usize;

        if want("telegram", cfg.telegram_enabled) {
            attempted += 1;
            let text = if let Some(host) = summary_host {
                let items = collect_summary_findings(&self.bridge, cfg.telegram_min_severity);
                format_text_summary(host, cfg.telegram_min_severity, &items)
            } else {
                test_msg.to_string()
            };
            let res = send_telegram_outbound(cfg, &text);
            match res {
                Ok(()) => {
                    succeeded += 1;
                    self.logs
                        .push("info", "chatbot", "Telegram outbound message sent", "");
                    results.push(json!({ "channel": "telegram", "ok": true }));
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    self.logs.push(
                        "error",
                        "chatbot",
                        "Telegram outbound delivery failed",
                        &msg,
                    );
                    results.push(json!({ "channel": "telegram", "ok": false, "error": msg }));
                }
            }
        }

        if want("line", cfg.line_enabled) {
            attempted += 1;
            let text = if let Some(host) = summary_host {
                let items = collect_summary_findings(&self.bridge, cfg.line_min_severity);
                format_text_summary(host, cfg.line_min_severity, &items)
            } else {
                test_msg.to_string()
            };
            match send_line_outbound(cfg, &text) {
                Ok(()) => {
                    succeeded += 1;
                    self.logs
                        .push("info", "chatbot", "LINE outbound message sent", "");
                    results.push(json!({ "channel": "line", "ok": true }));
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    self.logs
                        .push("error", "chatbot", "LINE outbound delivery failed", &msg);
                    results.push(json!({ "channel": "line", "ok": false, "error": msg }));
                }
            }
        }

        if want("slack", cfg.slack_enabled) {
            attempted += 1;
            let text = if let Some(host) = summary_host {
                let items = collect_summary_findings(&self.bridge, cfg.slack_min_severity);
                format_text_summary(host, cfg.slack_min_severity, &items)
            } else {
                test_msg.to_string()
            };
            let Some(ref url) = cfg.slack_webhook_url else {
                results
                    .push(json!({ "channel": "slack", "ok": false, "error": "missing webhook" }));
                return Ok(json!({ "ok": false, "results": results }));
            };
            match post_json_redacted(url, &json!({ "text": text })) {
                Ok(()) => {
                    succeeded += 1;
                    self.logs
                        .push("info", "chatbot", "Slack outbound message sent", "");
                    results.push(json!({ "channel": "slack", "ok": true }));
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    self.logs
                        .push("error", "chatbot", "Slack outbound delivery failed", &msg);
                    results.push(json!({ "channel": "slack", "ok": false, "error": msg }));
                }
            }
        }

        if attempted == 0 {
            bail!("no enabled outbound chat bot channel selected");
        }

        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.chatbot.last_sent_at = Some(iso_now());
            if succeeded == attempted {
                guard.chatbot.last_status = Some("ok".into());
                guard.chatbot.last_error = None;
            } else {
                guard.chatbot.last_status = Some("partial_or_error".into());
                let first_err = results
                    .iter()
                    .find_map(|r| r["error"].as_str().map(String::from));
                guard.chatbot.last_error = first_err;
            }
        }

        Ok(json!({
            "ok": succeeded > 0,
            "attempted": attempted,
            "succeeded": succeeded,
            "results": results,
        }))
    }

    /// Sends `text` (a findings summary: titles, severities, locations) to the
    /// channels the operator configured on the Notifications / Chat bot pages.
    /// `channel` is `telegram`, `line`, `slack`, `webhook`, or `None` for every
    /// enabled channel. Never takes a destination URL or token from the caller.
    pub fn deliver_text(
        &self,
        channel: Option<&str>,
        text: &str,
        items: &[SummaryFinding],
    ) -> Result<Value> {
        let channel = channel
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty() && c != "all");
        let mut results = Vec::new();
        let mut sent = 0usize;
        let mut errors = Vec::new();

        if channel.as_deref() != Some("webhook") {
            let cfg = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .chatbot
                .clone();
            match self.deliver_chatbot(&cfg, channel.as_deref(), text, None) {
                Ok(v) => {
                    sent += v["succeeded"].as_u64().unwrap_or(0) as usize;
                    results.extend(v["results"].as_array().cloned().unwrap_or_default());
                }
                Err(e) => errors.push(format!("{e:#}")),
            }
        }

        if matches!(channel.as_deref(), None | Some("webhook")) {
            let hooks: Vec<WebhookEntry> = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .webhooks
                .iter()
                .filter(|w| w.enabled)
                .cloned()
                .collect();
            if hooks.is_empty() {
                errors.push("no enabled webhook configured".into());
            }
            let host_name = web::hostname();
            for wh in hooks {
                let payload = format_webhook_text_payload(wh.kind, &host_name, text, items);
                let (host, _) = mask_url_to_host(&wh.url);
                match post_json_redacted(&wh.url, &payload) {
                    Ok(()) => {
                        sent += 1;
                        self.record_webhook_delivery(&wh.id, "ok", None);
                        self.logs.push(
                            "info",
                            "notify",
                            &format!("Agent summary sent to {} ({host})", wh.name),
                            "",
                        );
                        results.push(json!({ "channel": "webhook", "name": wh.name, "host": host, "ok": true }));
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        self.record_webhook_delivery(&wh.id, "error", Some(msg.clone()));
                        self.logs.push(
                            "error",
                            "notify",
                            &format!("Agent summary failed for {} ({host})", wh.name),
                            &msg,
                        );
                        results.push(json!({ "channel": "webhook", "name": wh.name, "host": host, "ok": false, "error": msg }));
                    }
                }
            }
        }

        if results.is_empty() {
            bail!(
                "no configured outbound channel matched ({}); set one up on the Notifications or Chat bot page",
                errors.join("; ")
            );
        }
        Ok(json!({ "ok": sent > 0, "sent": sent, "results": results }))
    }

    pub fn update_settings(&self, req: UpdateSystemSettingsRequest) -> Result<SystemSettings> {
        let mode = match req.default_check_mode.trim().to_ascii_lowercase().as_str() {
            "strict_ai" => "strict_ai",
            "standard" => "standard",
            other => bail!("invalid default_check_mode '{other}' (expected standard or strict_ai)"),
        };
        let lang = match req.language.trim().to_ascii_lowercase().as_str() {
            "th" => "th",
            "en" => "en",
            other => bail!("invalid language '{other}' (expected en or th)"),
        };
        let theme = match req.theme.trim().to_ascii_lowercase().as_str() {
            "slate" => "slate",
            "light" => "light",
            other => bail!("invalid theme '{other}' (expected light or slate)"),
        };
        let limit = self.logs.set_limit(req.log_retention_limit);
        let ttl = req.overview_ttl_secs.clamp(5, 300);

        let updated = SystemSettings {
            default_check_mode: mode.into(),
            online_lookup_enabled: req.online_lookup_enabled,
            external_tools_enabled: req.external_tools_enabled,
            log_retention_limit: limit,
            overview_ttl_secs: ttl,
            language: lang.into(),
            theme: theme.into(),
        };

        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.settings = updated.clone();
        }
        // Apply non-scope-expanding strict_ai preset in memory if writable; never modifies paths/targets/allowlist.
        if let Ok(mut wcfg) = self.bridge.cfg.write()
            && !wcfg.read_only
        {
            wcfg.strict_ai = mode == "strict_ai";
            self.bridge.overview_dirty.store(true, Ordering::Release);
        }

        self.logs.push(
            "info",
            "settings",
            "Updated System Settings",
            &format!(
                "mode={mode} online={} external={} log_limit={limit} ttl={ttl}s lang={lang} theme={theme}",
                updated.online_lookup_enabled, updated.external_tools_enabled
            ),
        );
        Ok(updated)
    }

    /// Read-only Asset Sync: collects assets strictly from already-authorized local
    /// telemetry & saved reports (never triggers new host/network scans).
    pub fn sync_assets(&self) -> AssetSyncState {
        let (assets, sources) = collect_assets_readonly(&self.bridge);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let prev_map: BTreeMap<String, &AssetEntry> = guard
            .asset_sync
            .assets
            .iter()
            .map(|a| (a.id.clone(), a))
            .collect();
        let next_map: BTreeMap<String, &AssetEntry> =
            assets.iter().map(|a| (a.id.clone(), a)).collect();

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();

        for (id, item) in &next_map {
            match prev_map.get(id) {
                None => added.push(item.name.clone()),
                Some(old)
                    if old.findings_count != item.findings_count
                        || old.severity != item.severity
                        || old.status != item.status =>
                {
                    changed.push(item.name.clone());
                }
                _ => {}
            }
        }
        for (id, old) in &prev_map {
            if !next_map.contains_key(id) {
                removed.push(old.name.clone());
            }
        }

        let sync_state = AssetSyncState {
            last_synced_at: Some(iso_now()),
            total: assets.len(),
            added: added.clone(),
            removed: removed.clone(),
            changed: changed.clone(),
            sources: sources.clone(),
            assets,
        };
        guard.asset_sync = sync_state.clone();
        drop(guard);

        self.logs.push(
            "info",
            "assets",
            &format!(
                "Asset Sync complete: {} assets (+{} / -{} / ~{})",
                sync_state.total,
                added.len(),
                removed.len(),
                changed.len()
            ),
            &format!("sources={}", sources.join(", ")),
        );
        sync_state
    }

    pub fn list_workspace(&self, rel_dir: &str) -> Result<Value> {
        let cfg = self.bridge.cfg.read().unwrap_or_else(|e| e.into_inner());
        let token_file = cfg.token_file.clone();
        drop(cfg);
        list_workspace_dir(&self.bridge.workspace_root, &token_file, rel_dir)
    }

    pub fn read_workspace_file(&self, rel_path: &str) -> Result<Value> {
        let cfg = self.bridge.cfg.read().unwrap_or_else(|e| e.into_inner());
        let token_file = cfg.token_file.clone();
        drop(cfg);
        read_workspace_file_masked(&self.bridge.workspace_root, &token_file, rel_path)
    }
}

// ---- Assets & Workspace Helpers -------------------------------------------

fn collect_assets_readonly(bridge: &WebBridge) -> (Vec<AssetEntry>, Vec<String>) {
    let cfg = bridge.cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mut assets = Vec::new();
    let mut sources = BTreeSet::new();

    // 1. Protected Host & Doctor checks
    let host_name = web::hostname();
    let doc = scan_doctor(&bridge.root, &bridge.runner);
    let doc_high = doc["high"].as_u64().unwrap_or(0) as usize;
    let doc_warn = doc["warn"].as_u64().unwrap_or(0) as usize;
    sources.insert("doctor".to_string());
    assets.push(AssetEntry {
        id: format!("host:{host_name}"),
        name: host_name.clone(),
        kind: "host".into(),
        source: "doctor".into(),
        findings_count: doc_high + doc_warn,
        severity: if doc_high > 0 {
            "high".into()
        } else if doc_warn > 0 {
            "medium".into()
        } else {
            "ok".into()
        },
        status: if doc_high > 0 { "alert" } else { "active" }.into(),
        detail: format!("Doctor: {doc_high} HIGH, {doc_warn} WARN"),
    });

    if let Some(checks) = doc["checks"].as_array() {
        for c in checks {
            let area = c["area"].as_str().unwrap_or("system");
            let lv = c["level"].as_str().unwrap_or("ok");
            if area == "ports" || lv == "high" || lv == "warn" {
                let msg = c["message"].as_str().unwrap_or("");
                assets.push(AssetEntry {
                    id: format!("service:{area}:{}", assets.len()),
                    name: format!("{host_name} ({area})"),
                    kind: "service".into(),
                    source: "doctor".into(),
                    findings_count: usize::from(lv == "high" || lv == "warn"),
                    severity: if lv == "high" {
                        "high".into()
                    } else if lv == "warn" {
                        "medium".into()
                    } else {
                        "ok".into()
                    },
                    status: if lv == "high" { "alert" } else { "active" }.into(),
                    detail: ai_guard::mask_secrets(msg),
                });
            }
        }
    }

    // 2. Web access log & web-watch actors
    let web_v = scan_web_summary(&cfg, 40);
    sources.insert(format!("web-watch:{}", cfg.access_log.display()));
    let web_total = web_v["total"].as_u64().unwrap_or(0) as usize;
    assets.push(AssetEntry {
        id: "log:web".into(),
        name: cfg.access_log.display().to_string(),
        kind: "log".into(),
        source: "web-watch".into(),
        findings_count: web_total,
        severity: if web_total > 0 { "high" } else { "ok" }.into(),
        status: if web_v["ok"].as_bool() == Some(true) {
            "active"
        } else {
            "error"
        }
        .into(),
        detail: if web_v["ok"].as_bool() == Some(true) {
            format!("{web_total} attacking IP(s)")
        } else {
            web_v["error"].as_str().unwrap_or("unreadable").to_string()
        },
    });
    for o in web_v["offenders"].as_array().into_iter().flatten().take(15) {
        let ip = o["ip"].as_str().unwrap_or("unknown");
        let reqs = o["requests"].as_u64().unwrap_or(0) as usize;
        let is_crit = o["webshell"].as_bool() == Some(true)
            || o["kinds"]["honeypot"].as_u64().unwrap_or(0) > 0;
        assets.push(AssetEntry {
            id: format!("actor:web:{ip}"),
            name: ip.to_string(),
            kind: "actor".into(),
            source: "web-watch".into(),
            findings_count: reqs,
            severity: if is_crit { "critical" } else { "high" }.into(),
            status: "alert".into(),
            detail: o["reason"].as_str().unwrap_or("web attack").to_string(),
        });
    }

    // 3. SSH auth log / journald
    let ssh_v = scan_ssh_summary(&cfg, 30);
    let ssh_src = ssh_v["log"].as_str().unwrap_or("ssh").to_string();
    sources.insert(format!("ssh-watch:{ssh_src}"));
    let ssh_total = ssh_v["total"].as_u64().unwrap_or(0) as usize;
    assets.push(AssetEntry {
        id: "log:ssh".into(),
        name: ssh_src,
        kind: "log".into(),
        source: "ssh-watch".into(),
        findings_count: ssh_total,
        severity: if ssh_total > 0 { "high" } else { "ok" }.into(),
        status: if ssh_v["ok"].as_bool() == Some(true) {
            "active"
        } else {
            "error"
        }
        .into(),
        detail: if ssh_v["ok"].as_bool() == Some(true) {
            format!("{ssh_total} SSH brute-force IP(s)")
        } else {
            ssh_v["error"].as_str().unwrap_or("unreadable").to_string()
        },
    });

    // 4. Fail2ban Jails
    {
        let mut runner = bridge.runner.lock().unwrap_or_else(|e| e.into_inner());
        for j in &cfg.jails {
            sources.insert(format!("fail2ban:{j}"));
            match enforce::bans(j, &cfg.audit_log, runner.as_mut()) {
                Ok(b) => assets.push(AssetEntry {
                    id: format!("jail:{j}"),
                    name: format!("fail2ban:{j}"),
                    kind: "jail".into(),
                    source: "fail2ban".into(),
                    findings_count: b.len(),
                    severity: if b.is_empty() { "ok" } else { "medium" }.into(),
                    status: if b.is_empty() { "clean" } else { "banned" }.into(),
                    detail: format!("{} active ban(s)", b.len()),
                }),
                Err(e) => assets.push(AssetEntry {
                    id: format!("jail:{j}"),
                    name: format!("fail2ban:{j}"),
                    kind: "jail".into(),
                    source: "fail2ban".into(),
                    findings_count: 0,
                    severity: "low".into(),
                    status: "error".into(),
                    detail: format!("{e:#}"),
                }),
            }
        }
    }

    // 5. FIM baseline & Web roots
    if let Some(ref baseline) = cfg.fim_baseline {
        sources.insert(format!("fim:{}", baseline.display()));
        match fim::inspect_baseline(baseline) {
            Ok((recorded, changes)) => {
                let ch_count = changes.added.len() + changes.modified.len() + changes.removed.len();
                assets.push(AssetEntry {
                    id: format!("fim:{}", baseline.display()),
                    name: baseline.display().to_string(),
                    kind: "fim".into(),
                    source: "fim".into(),
                    findings_count: ch_count,
                    severity: if ch_count > 0 { "critical" } else { "ok" }.into(),
                    status: if ch_count > 0 { "alert" } else { "clean" }.into(),
                    detail: format!("{recorded} baseline file(s), {ch_count} change(s)"),
                });
            }
            Err(e) => assets.push(AssetEntry {
                id: format!("fim:{}", baseline.display()),
                name: baseline.display().to_string(),
                kind: "fim".into(),
                source: "fim".into(),
                findings_count: 0,
                severity: "medium".into(),
                status: "error".into(),
                detail: format!("{e:#}"),
            }),
        }
    }

    if !cfg.web_roots.is_empty() {
        let dirs: Vec<String> = if cfg.upload_dirs.is_empty() {
            webwatch::DEFAULT_UPLOAD_DIRS
                .iter()
                .map(|s| s.to_string())
                .collect()
        } else {
            cfg.upload_dirs
                .iter()
                .map(|d| webwatch::dir_pattern(d))
                .collect()
        };
        let (found, _) = webshell::scan(&cfg.web_roots, &dirs);
        for root_dir in &cfg.web_roots {
            sources.insert(format!("webshell-scan:{}", root_dir.display()));
            let count = found
                .iter()
                .filter(|f| Path::new(&f.path).starts_with(root_dir))
                .count();
            assets.push(AssetEntry {
                id: format!("webroot:{}", root_dir.display()),
                name: root_dir.display().to_string(),
                kind: "webroot".into(),
                source: "webshell-scan".into(),
                findings_count: count,
                severity: if count > 0 { "critical" } else { "ok" }.into(),
                status: if count > 0 { "alert" } else { "clean" }.into(),
                detail: format!("{count} suspicious script(s)"),
            });
        }
    }

    // 6. Optional saved reddog-report.json / .redguard/reddog-baseline.json inside workspace_root
    for rel in [".redguard/reddog-baseline.json", "reddog-report.json"] {
        let candidate = bridge.workspace_root.join(rel);
        if candidate.is_file()
            && let Ok(text) = fs::read_to_string(&candidate)
            && let Ok(v) = serde_json::from_str::<Value>(&text)
        {
            sources.insert(format!("report:{rel}"));
            let mut counts: BTreeMap<String, (usize, String)> = BTreeMap::new();
            for f in v["findings"].as_array().into_iter().flatten() {
                let loc = &f["location"];
                let name = loc["host"]
                    .as_str()
                    .or_else(|| loc["name"].as_str())
                    .or_else(|| loc["path"].as_str())
                    .or_else(|| loc.as_str())
                    .unwrap_or("workspace");
                let sev = f["severity"]
                    .as_str()
                    .unwrap_or("medium")
                    .to_ascii_lowercase();
                let entry = counts.entry(name.to_string()).or_insert((0, "low".into()));
                entry.0 += 1;
                if SeverityLevel::from_str_lossy(&sev) > SeverityLevel::from_str_lossy(&entry.1) {
                    entry.1 = sev;
                }
            }
            for (name, (cnt, sev)) in counts.into_iter().take(25) {
                assets.push(AssetEntry {
                    id: format!("component:{name}"),
                    name,
                    kind: "component".into(),
                    source: rel.into(),
                    findings_count: cnt,
                    severity: sev,
                    status: "alert".into(),
                    detail: format!("{cnt} finding(s) in saved report"),
                });
            }
        }
    }

    (assets, sources.into_iter().collect())
}

fn safe_workspace_resolve(
    workspace_root: &Path,
    token_file: &Path,
    rel: &str,
) -> Result<(PathBuf, PathBuf)> {
    let trimmed = rel.trim();
    if trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        bail!("invalid control characters in path");
    }
    let root_canon = workspace_root
        .canonicalize()
        .with_context(|| format!("canonicalize workspace {}", workspace_root.display()))?;

    let rel_norm = trimmed.trim_start_matches(['.', '/']);
    let rel_path = Path::new(rel_norm);
    if rel_path.is_absolute()
        || rel_norm.starts_with('\\')
        || rel_path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        bail!("path must stay inside the authorized workspace");
    }

    let mut cur = root_canon.clone();
    for comp in rel_path.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur)
                .with_context(|| format!("path not found: {}", seg.to_string_lossy()))?;
            if meta.file_type().is_symlink() {
                bail!("symlinks are not allowed inside workspace browser");
            }
        }
    }

    let canon = cur.canonicalize().context("resolve workspace path")?;
    if !canon.starts_with(&root_canon) {
        bail!("path escapes authorized workspace");
    }
    if let Ok(tok_canon) = token_file.canonicalize()
        && canon == tok_canon
    {
        bail!("access to dashboard token file is forbidden");
    }
    Ok((root_canon, canon))
}

fn list_workspace_dir(workspace_root: &Path, token_file: &Path, rel_dir: &str) -> Result<Value> {
    let (root_canon, dir_canon) = safe_workspace_resolve(workspace_root, token_file, rel_dir)?;
    if !dir_canon.is_dir() {
        bail!("not a directory");
    }
    let tok_canon = token_file.canonicalize().ok();
    let mut entries = Vec::new();
    for item in fs::read_dir(&dir_canon).context("reading directory")? {
        let Ok(de) = item else { continue };
        let path = de.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if let Some(ref tc) = tok_canon
            && path.canonicalize().ok().as_ref() == Some(tc)
        {
            continue;
        }
        let rel = path
            .strip_prefix(&root_canon)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        entries.push(json!({
            "name": de.file_name().to_string_lossy(),
            "path": rel,
            "kind": if meta.is_dir() { "dir" } else { "file" },
            "size": if meta.is_file() { meta.len() } else { 0 },
        }));
        if entries.len() >= MAX_WORKSPACE_ENTRIES {
            break;
        }
    }
    entries.sort_by(|a, b| {
        let ak = a["kind"].as_str().unwrap_or("");
        let bk = b["kind"].as_str().unwrap_or("");
        ak.cmp(bk).then_with(|| {
            a["name"]
                .as_str()
                .unwrap_or("")
                .cmp(b["name"].as_str().unwrap_or(""))
        })
    });
    let rel_cur = dir_canon
        .strip_prefix(&root_canon)
        .unwrap_or(&dir_canon)
        .to_string_lossy()
        .replace('\\', "/");
    Ok(json!({
        "root": root_canon.display().to_string(),
        "dir": rel_cur,
        "entries": entries,
    }))
}

fn read_workspace_file_masked(
    workspace_root: &Path,
    token_file: &Path,
    rel_path: &str,
) -> Result<Value> {
    if rel_path.trim().is_empty() {
        bail!("file path is required");
    }
    let (_root_canon, file_canon) = safe_workspace_resolve(workspace_root, token_file, rel_path)?;
    let meta = fs::symlink_metadata(&file_canon)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("only regular non-symlink files can be read");
    }
    let total_size = meta.len();
    let f = File::open(&file_canon).context("opening file")?;
    let mut buf = Vec::new();
    f.take((MAX_WORKSPACE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    let truncated = buf.len() > MAX_WORKSPACE_FILE_BYTES;
    if truncated {
        buf.truncate(MAX_WORKSPACE_FILE_BYTES);
    }
    if buf.contains(&0) {
        bail!("binary files cannot be previewed");
    }
    let text = String::from_utf8(buf).context("file is not valid UTF-8 text")?;
    let masked_lines: Vec<String> = text
        .lines()
        .map(|l| redact_urls_in_text(&ai_guard::mask_secrets(l)))
        .collect();
    Ok(json!({
        "path": rel_path.trim(),
        "truncated": truncated,
        "bytes_read": masked_lines.iter().map(|l| l.len() + 1).sum::<usize>(),
        "total_size": total_size,
        "content": masked_lines.join("\n"),
    }))
}

// ---- Outbound Transports & Redaction Helpers ------------------------------

pub fn validate_outbound_url(url: &str) -> Result<()> {
    ai_guard::validate_endpoint_url(ai_guard::AiProvider::OpenAiCompatible, url)
}

/// Masks a URL to `(host, "<scheme>://<host>/***")` so path tokens/secrets are never exposed.
pub fn mask_url_to_host(url: &str) -> (String, String) {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return ("invalid".into(), "[REDACTED_URL]".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, h)| h)
        .to_string();
    if host.is_empty() {
        return ("invalid".into(), "[REDACTED_URL]".into());
    }
    let masked = format!("{scheme}://{host}/***");
    (host, masked)
}

/// Redacts full URLs (`http(s)://host/secret/path`) and Telegram `/bot<token>` sequences in text.
pub fn redact_urls_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while cursor < text.len() {
        let rest = &text[cursor..];
        let next_http = rest.find("http://");
        let next_https = rest.find("https://");
        let rel = match (next_http, next_https) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(pos) = rel else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..pos]);
        let url_start = cursor + pos;
        let url_tail = &text[url_start..];
        let end_rel = url_tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ','))
            .unwrap_or(url_tail.len());
        let full_url = &url_tail[..end_rel];
        let (_, masked) = mask_url_to_host(full_url);
        out.push_str(&masked);
        cursor = url_start + end_rel;
    }
    redact_telegram_bot_segments(&out)
}

fn redact_telegram_bot_segments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = text[cursor..].find("/bot") {
        let idx = cursor + rel;
        out.push_str(&text[cursor..idx]);
        let tail = &text[idx + 4..];
        let end = tail
            .find(|c: char| c == '/' || c.is_whitespace() || matches!(c, '"' | '\''))
            .unwrap_or(tail.len());
        if end >= 6 {
            out.push_str("/bot[REDACTED]");
            cursor = idx + 4 + end;
        } else {
            out.push_str("/bot");
            cursor = idx + 4;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

pub fn redact_error_message(secret_inputs: &[&str], err: &str) -> String {
    let mut s = err.to_string();
    for secret in secret_inputs {
        if !secret.is_empty() {
            let replacement = if secret.starts_with("http://") || secret.starts_with("https://") {
                mask_url_to_host(secret).1
            } else {
                "[REDACTED]".into()
            };
            s = s.replace(secret, &replacement);
        }
    }
    let s = ai_guard::mask_secrets(&s);
    redact_urls_in_text(&s)
}

fn post_json_redacted(url: &str, payload: &Value) -> Result<()> {
    validate_outbound_url(url)?;
    let (host, _) = mask_url_to_host(url);
    let resp = supply::agent().post(url).send_json(payload).map_err(|e| {
        let msg = redact_error_message(&[url], &e.to_string());
        anyhow::anyhow!("delivery to {host} failed: {msg}")
    })?;
    let mut body = resp.into_body();
    let _ = body
        .with_config()
        .limit(MAX_HTTP_RESP_BYTES)
        .read_to_string();
    Ok(())
}

fn send_telegram_outbound(cfg: &ChatbotConfig, text: &str) -> Result<()> {
    let token = cfg
        .telegram_bot_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("Telegram bot token not set")?;
    let chat_id = cfg.telegram_chat_id.trim();
    if chat_id.is_empty() {
        bail!("Telegram chat_id not set");
    }
    let base = cfg.telegram_api_base.trim_end_matches('/');
    validate_outbound_url(base)?;
    let url = format!("{base}/bot{token}/sendMessage");
    let payload = json!({
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": true,
    });
    supply::agent()
        .post(&url)
        .send_json(payload)
        .map_err(|e| {
            let msg = redact_error_message(&[url.as_str(), token], &e.to_string());
            anyhow::anyhow!("Telegram request failed: {msg}")
        })?
        .body_mut()
        .with_config()
        .limit(MAX_HTTP_RESP_BYTES)
        .read_to_string()
        .map_err(|e| {
            let msg = redact_error_message(&[url.as_str(), token], &e.to_string());
            anyhow::anyhow!("Telegram response error: {msg}")
        })?;
    Ok(())
}

fn send_line_outbound(cfg: &ChatbotConfig, text: &str) -> Result<()> {
    let token = cfg
        .line_channel_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("LINE channel access token not set")?;
    let to = cfg.line_to.trim();
    if to.is_empty() {
        bail!("LINE target ID not set");
    }
    let base = cfg.line_api_base.trim_end_matches('/');
    validate_outbound_url(base)?;
    let url = format!("{base}/v2/bot/message/push");
    let payload = json!({
        "to": to,
        "messages": [{ "type": "text", "text": text }],
    });
    supply::agent()
        .post(&url)
        .header("Authorization", format!("Bearer {token}"))
        .send_json(payload)
        .map_err(|e| {
            let msg = redact_error_message(&[url.as_str(), token], &e.to_string());
            anyhow::anyhow!("LINE request failed: {msg}")
        })?
        .body_mut()
        .with_config()
        .limit(MAX_HTTP_RESP_BYTES)
        .read_to_string()
        .map_err(|e| {
            let msg = redact_error_message(&[url.as_str(), token], &e.to_string());
            anyhow::anyhow!("LINE response error: {msg}")
        })?;
    Ok(())
}

fn format_webhook_test_payload(kind: WebhookKind, host: &str) -> Value {
    let line = format!("[redguard] Test notification from {host} (summary-only alerts ready)");
    match kind {
        WebhookKind::Slack => json!({ "text": line }),
        WebhookKind::Teams => json!({
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": "redguard test notification",
            "themeColor": "DC2626",
            "title": format!("redguard · {host}"),
            "text": line,
        }),
        WebhookKind::Generic => {
            notify::payload("web-test", "info", host, "test notification", false)
        }
    }
}

fn format_webhook_summary_payload(
    kind: WebhookKind,
    host: &str,
    min_sev: SeverityLevel,
    items: &[SummaryFinding],
) -> Value {
    let text = format_text_summary(host, min_sev, items);
    match kind {
        WebhookKind::Slack => json!({ "text": text }),
        WebhookKind::Teams => json!({
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": format!("redguard summary ({})", items.len()),
            "themeColor": "DC2626",
            "title": format!("redguard Security Summary · {host} (>= {})", min_sev.as_str()),
            "text": text,
        }),
        WebhookKind::Generic => json!({
            "source": "redguard",
            "host": host,
            "min_severity": min_sev.as_str(),
            "findings_count": items.len(),
            "findings": items,
            "text": text,
        }),
    }
}

fn format_webhook_text_payload(
    kind: WebhookKind,
    host: &str,
    text: &str,
    items: &[SummaryFinding],
) -> Value {
    match kind {
        WebhookKind::Slack => json!({ "text": text }),
        WebhookKind::Teams => json!({
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": format!("redguard agent summary ({})", items.len()),
            "themeColor": "DC2626",
            "title": format!("redguard Agent Summary · {host}"),
            "text": text,
        }),
        WebhookKind::Generic => json!({
            "source": "redguard",
            "host": host,
            "findings_count": items.len(),
            "findings": items,
            "text": text,
        }),
    }
}

pub fn format_text_summary(host: &str, min_sev: SeverityLevel, items: &[SummaryFinding]) -> String {
    if items.is_empty() {
        return format!(
            "[redguard · {host}] No findings >= {} right now.",
            min_sev.as_str()
        );
    }
    let mut lines = vec![format!(
        "[redguard · {host}] Security summary ({} item(s), >= {}):",
        items.len(),
        min_sev.as_str()
    )];
    for f in items {
        lines.push(format!(
            "- [{}] {} @ {}",
            f.severity.to_uppercase(),
            f.title,
            f.location
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::Runner;
    use std::path::Path;

    struct NoopRunner;
    impl Runner for NoopRunner {
        fn run(&mut self, argv: &[String]) -> Result<String> {
            bail!("mocked: {}", argv.join(" "))
        }
    }

    fn test_bridge(dir: &Path) -> Arc<WebBridge> {
        let cfg = web::Config {
            listen: "127.0.0.1:8765".parse().unwrap(),
            allow_remote: false,
            hosts: vec![],
            token_file: dir.join("token"),
            access_log: dir.join("access.log"),
            auth_log: dir.join("auth.log"),
            jails: vec!["redguard".into()],
            audit_log: dir.join("audit.jsonl"),
            allow: vec!["192.0.2.0/24".into()],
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
        Arc::new(WebBridge::new(cfg, dir.to_path_buf(), Box::new(NoopRunner)))
    }

    #[test]
    fn webhook_url_is_masked_to_host_and_requires_https_for_external() {
        let dir = tempfile::tempdir().unwrap();
        let logs = Arc::new(LogBuffer::new(DEFAULT_LOG_LIMIT));
        let hub = AdminHub::new(test_bridge(dir.path()), logs);

        // External http:// must be rejected
        assert!(
            hub.upsert_webhook(UpsertWebhookRequest {
                id: None,
                name: "Bad".into(),
                kind: WebhookKind::Slack,
                url: Some("http://hooks.slack.com/services/T00/B00/SECRET123".into()),
                min_severity: Some(SeverityLevel::High),
                enabled: true,
            })
            .is_err()
        );

        // External https:// succeeds and masks full URL to host only
        let view = hub
            .upsert_webhook(UpsertWebhookRequest {
                id: None,
                name: "SOC Slack".into(),
                kind: WebhookKind::Slack,
                url: Some("https://hooks.slack.com/services/T00/B00/SECRET123".into()),
                min_severity: Some(SeverityLevel::High),
                enabled: true,
            })
            .unwrap();
        assert_eq!(view.host, "hooks.slack.com");
        assert_eq!(view.url_masked, "https://hooks.slack.com/***");

        let snap = hub.snapshot("", "", "");
        let json_str = serde_json::to_string(&snap).unwrap();
        assert!(!json_str.contains("SECRET123"));
        assert!(!json_str.contains("T00/B00"));
    }

    #[test]
    fn error_and_log_redaction_strips_webhook_paths_and_bot_tokens() {
        let raw_hook = "https://hooks.slack.com/services/T123/B456/TOPSECRET";
        let tg_url = "https://api.telegram.org/bot123456:ABC-DEF_secret_token/sendMessage";
        let err = format!("connection refused posting to {raw_hook} and {tg_url}");
        let redacted = redact_error_message(&[raw_hook], &err);
        assert!(!redacted.contains("TOPSECRET"));
        assert!(!redacted.contains("ABC-DEF_secret_token"));
        assert!(redacted.contains("https://hooks.slack.com/***"));
        assert!(redacted.contains("https://api.telegram.org/***"));

        let logs = LogBuffer::new(100);
        logs.push(
            "error",
            "chatbot",
            &format!("Failed calling {tg_url}"),
            "Authorization: Bearer super_secret_line_token password=hunter2",
        );
        let list = logs.list("", "", "");
        assert_eq!(list.len(), 1);
        assert!(!list[0].message.contains("ABC-DEF_secret_token"));
        assert!(!list[0].detail.contains("super_secret_line_token"));
        assert!(!list[0].detail.contains("hunter2"));
    }

    #[test]
    fn chatbot_masks_tokens_and_summary_excludes_source_code() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("www");
        std::fs::create_dir(&watched).unwrap();
        std::fs::write(
            watched.join("shell.php"),
            "<?php $SUPER_SECRET_PAYLOAD = 'dont_leak_source'; eval($_POST['cmd']); ?>",
        )
        .unwrap();

        let bridge = test_bridge(dir.path());
        bridge.cfg.write().unwrap().web_roots = vec![watched];
        let logs = Arc::new(LogBuffer::new(100));
        let hub = AdminHub::new(Arc::clone(&bridge), logs);

        let cb = hub
            .update_chatbot(UpdateChatbotRequest {
                telegram_enabled: true,
                telegram_bot_token: Some("123456:ABCDEF_SECRET_TOKEN".into()),
                clear_telegram_token: false,
                telegram_chat_id: "-100999".into(),
                telegram_api_base: None,
                telegram_min_severity: Some(SeverityLevel::High),
                line_enabled: true,
                line_channel_token: Some("LINE_SECRET_CHANNEL_TOKEN_999".into()),
                clear_line_token: false,
                line_to: "U12345".into(),
                line_api_base: None,
                line_min_severity: Some(SeverityLevel::Medium),
                slack_enabled: false,
                slack_webhook_url: None,
                clear_slack_webhook: false,
                slack_min_severity: None,
            })
            .unwrap();
        assert!(cb.outbound_only);
        assert!(cb.telegram_has_token);
        assert!(!cb.telegram_token_preview.contains("SECRET_TOKEN"));
        assert!(cb.line_has_token);
        assert!(!cb.line_token_preview.contains("CHANNEL_TOKEN"));

        let items = collect_summary_findings(&bridge, SeverityLevel::High);
        let payload = format_webhook_summary_payload(
            WebhookKind::Generic,
            "test-host",
            SeverityLevel::High,
            &items,
        );
        let serialized = payload.to_string();
        assert!(serialized.contains("shell.php"));
        assert!(!serialized.contains("dont_leak_source"));
        assert!(!serialized.contains("eval($_POST"));
    }

    #[test]
    fn ring_buffer_logs_and_settings_reject_scope_expansion() {
        let logs = LogBuffer::new(100);
        for i in 0..150 {
            logs.push("info", "guard", &format!("event {i}"), "");
        }
        assert_eq!(logs.list("", "", "").len(), 100);

        // Settings DTO denies unknown fields such as access_log / web_roots / targets
        let bad = serde_json::from_str::<UpdateSystemSettingsRequest>(
            r#"{"default_check_mode":"standard","online_lookup_enabled":false,"external_tools_enabled":true,"log_retention_limit":200,"overview_ttl_secs":10,"language":"en","theme":"light","access_log":"/etc/shadow"}"#,
        );
        assert!(bad.is_err());
    }

    #[test]
    fn workspace_blocks_path_traversal_symlinks_token_file_and_masks_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = test_bridge(dir.path());
        std::fs::write(
            dir.path().join("token"),
            "super-secret-dashboard-token-012345",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("redguard-sample.env"),
            "API_KEY=sk-1234567890abcdef\npassword=hunter2\nWEBHOOK=https://hooks.slack.com/services/T1/B2/SECRET\n",
        )
        .unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "outside").unwrap();

        let logs = Arc::new(LogBuffer::new(100));
        let hub = AdminHub::new(bridge, logs);

        // Traversal & absolute paths must be rejected
        assert!(hub.read_workspace_file("../secret.txt").is_err());
        assert!(hub.read_workspace_file("..\\secret.txt").is_err());
        assert!(hub.read_workspace_file("/etc/passwd").is_err());
        assert!(hub.read_workspace_file("token").is_err());

        // Listing workspace hides the dashboard token file
        let listing = hub.list_workspace("").unwrap();
        let names: Vec<&str> = listing["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(names.contains(&"redguard-sample.env"));
        assert!(!names.contains(&"token"));

        // Reading a file masks secrets and webhook paths
        let file = hub.read_workspace_file("redguard-sample.env").unwrap();
        let content = file["content"].as_str().unwrap();
        assert!(!content.contains("1234567890abcdef"));
        assert!(!content.contains("hunter2"));
        assert!(!content.contains("T1/B2/SECRET"));
        assert!(content.contains("https://hooks.slack.com/***"));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside.path().join("secret.txt"),
                dir.path().join("escape_link.txt"),
            )
            .unwrap();
            assert!(hub.read_workspace_file("escape_link.txt").is_err());
        }
    }

    #[test]
    fn asset_sync_collects_local_telemetry_without_scanning_network() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("access.log"),
            "203.0.113.7 - - [08/Dec/2026:10:00:00 +0000] \"GET /?id=1%27%20UNION%20SELECT%201 HTTP/1.1\" 200 5 \"-\" \"curl/8.0\"\n".repeat(3),
        )
        .unwrap();
        let bridge = test_bridge(dir.path());
        let logs = Arc::new(LogBuffer::new(100));
        let hub = AdminHub::new(bridge, logs);

        let s1 = hub.sync_assets();
        assert!(s1.total >= 4);
        assert!(s1.assets.iter().any(|a| a.name == "203.0.113.7"));
        assert!(!s1.added.is_empty());

        let s2 = hub.sync_assets();
        assert!(s2.added.is_empty());
        assert!(s2.removed.is_empty());
    }
}
