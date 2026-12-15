use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::{correlate, crs, enforce, proxy};

pub const DEFAULT_LOCAL_CONFIG: &str = "redguard.toml";
pub const DEFAULT_SYSTEM_CONFIG: &str = "/etc/redguard/redguard.toml";

pub const DEFAULT_PROXY_LISTEN: &str = "127.0.0.1:8080";
pub const DEFAULT_HUB_LISTEN: &str = "127.0.0.1:8787";
pub const DEFAULT_HUB_MAX_STATE_BYTES: u64 = 52_428_800;
pub const DEFAULT_HUB_RETENTION_SECS: u64 = 604_800;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RedguardConfig {
    pub enforce: bool,
    pub strict_ai: bool,
    pub allow: Vec<String>,
    pub audit_log: String,
    pub webhook: String,

    pub web_log: String,
    pub honeypot_paths: Vec<String>,
    pub honey_prompts: bool,
    pub upload_dirs: Vec<String>,
    pub login_paths: Vec<String>,

    pub ssh_log: String,
    pub ssh_journal: bool,
    pub ssh_threshold: usize,

    pub fim_baseline: String,
    pub fim_paths: Vec<String>,

    pub web_listen: String,
    pub web_root: String,

    pub proxy_listen: String,
    pub proxy_upstream: String,
    pub proxy_strip_headers: bool,
    pub proxy_anomaly_threshold: u32,
    pub proxy_rate_limit_10s: usize,
    pub proxy_idor_threshold: usize,
    pub proxy_response_guard: bool,
    pub proxy_hub_url: String,
    pub proxy_hub_token: String,
    pub proxy_host_id: String,
    pub proxy_decoy_game: bool,

    pub proc_watch_parents: Vec<String>,
    pub proc_watch_allow_cmd: Vec<String>,
    pub proc_watch_signal: String,

    pub correlate_inputs: Vec<String>,
    pub correlate_window_secs: u64,

    pub kernel_watch_source: String,
    pub kernel_watch_signal: String,

    pub hub_listen: String,
    pub hub_state: String,
    pub hub_window_secs: u64,
    pub hub_max_state_bytes: u64,
    pub hub_retention_secs: u64,
}

impl Default for RedguardConfig {
    fn default() -> Self {
        Self {
            enforce: false,
            strict_ai: true,
            allow: Vec::new(),
            audit_log: "/var/log/redguard-enforce.jsonl".to_string(),
            webhook: String::new(),
            web_log: "/var/log/nginx/access.log".to_string(),
            honeypot_paths: vec!["/admin-backup".to_string(), "/.env.bak".to_string()],
            honey_prompts: true,
            upload_dirs: Vec::new(),
            login_paths: Vec::new(),
            ssh_log: "/var/log/auth.log".to_string(),
            ssh_journal: false,
            ssh_threshold: 5,
            fim_baseline: "/etc/redguard/fim.json".to_string(),
            fim_paths: vec!["/var/www".to_string()],
            web_listen: "127.0.0.1:8765".to_string(),
            web_root: "/var/www".to_string(),
            proxy_listen: DEFAULT_PROXY_LISTEN.to_string(),
            proxy_upstream: String::new(),
            proxy_strip_headers: true,
            proxy_anomaly_threshold: crs::DEFAULT_ANOMALY_THRESHOLD,
            proxy_rate_limit_10s: proxy::DEFAULT_RATE_LIMIT_10S,
            proxy_idor_threshold: proxy::DEFAULT_IDOR_THRESHOLD,
            proxy_response_guard: proxy::DEFAULT_RESPONSE_GUARD,
            proxy_hub_url: String::new(),
            proxy_hub_token: String::new(),
            proxy_host_id: String::new(),
            proxy_decoy_game: false,
            proc_watch_parents: Vec::new(),
            proc_watch_allow_cmd: Vec::new(),
            proc_watch_signal: "stop".to_string(),
            correlate_inputs: Vec::new(),
            correlate_window_secs: correlate::DEFAULT_WINDOW_SECS,
            kernel_watch_source: String::new(),
            kernel_watch_signal: "stop".to_string(),
            hub_listen: DEFAULT_HUB_LISTEN.to_string(),
            hub_state: String::new(),
            hub_window_secs: correlate::DEFAULT_WINDOW_SECS,
            hub_max_state_bytes: DEFAULT_HUB_MAX_STATE_BYTES,
            hub_retention_secs: DEFAULT_HUB_RETENTION_SECS,
        }
    }
}

pub fn parse_signal(s: &str) -> enforce::Signal {
    if s.eq_ignore_ascii_case("kill") {
        enforce::Signal::Kill
    } else {
        enforce::Signal::Stop
    }
}

impl RedguardConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read config file {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parse config file {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("create config directory {}", parent.display()))?;
        }
        fs::write(path, self.to_toml())
            .with_context(|| format!("write config file {}", path.display()))
    }

    pub fn to_toml(&self) -> String {
        let mut out = String::from(
            "# RedGuard central configuration (generated by `redguard init`)\n\n[general]\n",
        );
        out.push_str(&format!("enforce = {}\n", self.enforce));
        out.push_str(&format!("strict_ai = {}\n", self.strict_ai));
        out.push_str(&format!("allow = {}\n", fmt_str_array(&self.allow)));
        out.push_str(&format!("audit_log = {}\n", fmt_str(&self.audit_log)));
        out.push_str(&format!("webhook = {}\n", fmt_str(&self.webhook)));

        out.push_str("\n[web_watch]\n");
        out.push_str(&format!("log = {}\n", fmt_str(&self.web_log)));
        out.push_str(&format!(
            "honeypot_paths = {}\n",
            fmt_str_array(&self.honeypot_paths)
        ));
        out.push_str(&format!("honey_prompts = {}\n", self.honey_prompts));
        out.push_str(&format!(
            "upload_dirs = {}\n",
            fmt_str_array(&self.upload_dirs)
        ));
        out.push_str(&format!(
            "login_paths = {}\n",
            fmt_str_array(&self.login_paths)
        ));

        out.push_str("\n[ssh_watch]\n");
        out.push_str(&format!("log = {}\n", fmt_str(&self.ssh_log)));
        out.push_str(&format!("journal = {}\n", self.ssh_journal));
        out.push_str(&format!("threshold = {}\n", self.ssh_threshold));

        out.push_str("\n[fim]\n");
        out.push_str(&format!("baseline = {}\n", fmt_str(&self.fim_baseline)));
        out.push_str(&format!("paths = {}\n", fmt_str_array(&self.fim_paths)));

        out.push_str("\n[web]\n");
        out.push_str(&format!("listen = {}\n", fmt_str(&self.web_listen)));
        out.push_str(&format!("web_root = {}\n", fmt_str(&self.web_root)));

        out.push_str("\n[proxy]\n");
        out.push_str(&format!("listen = {}\n", fmt_str(&self.proxy_listen)));
        out.push_str(&format!("upstream = {}\n", fmt_str(&self.proxy_upstream)));
        out.push_str(&format!("strip_headers = {}\n", self.proxy_strip_headers));
        out.push_str(&format!(
            "anomaly_threshold = {}\n",
            self.proxy_anomaly_threshold
        ));
        out.push_str(&format!("rate_limit_10s = {}\n", self.proxy_rate_limit_10s));
        out.push_str(&format!("idor_threshold = {}\n", self.proxy_idor_threshold));
        out.push_str(&format!("response_guard = {}\n", self.proxy_response_guard));
        out.push_str(&format!("hub_url = {}\n", fmt_str(&self.proxy_hub_url)));
        out.push_str(&format!("hub_token = {}\n", fmt_str(&self.proxy_hub_token)));
        out.push_str(&format!("host_id = {}\n", fmt_str(&self.proxy_host_id)));
        out.push_str(&format!("decoy_game = {}\n", self.proxy_decoy_game));

        out.push_str("\n[proc_watch]\n");
        out.push_str(&format!(
            "parents = {}\n",
            fmt_str_array(&self.proc_watch_parents)
        ));
        out.push_str(&format!(
            "allow_cmd = {}\n",
            fmt_str_array(&self.proc_watch_allow_cmd)
        ));
        out.push_str(&format!("signal = {}\n", fmt_str(&self.proc_watch_signal)));

        out.push_str("\n[correlate]\n");
        out.push_str(&format!(
            "inputs = {}\n",
            fmt_str_array(&self.correlate_inputs)
        ));
        out.push_str(&format!("window_secs = {}\n", self.correlate_window_secs));

        out.push_str("\n[kernel_watch]\n");
        out.push_str(&format!(
            "source = {}\n",
            fmt_str(&self.kernel_watch_source)
        ));
        out.push_str(&format!(
            "signal = {}\n",
            fmt_str(&self.kernel_watch_signal)
        ));

        out.push_str("\n[hub]\n");
        out.push_str(&format!("listen = {}\n", fmt_str(&self.hub_listen)));
        out.push_str(&format!("state = {}\n", fmt_str(&self.hub_state)));
        out.push_str(&format!("window_secs = {}\n", self.hub_window_secs));
        out.push_str(&format!("max_state_bytes = {}\n", self.hub_max_state_bytes));
        out.push_str(&format!("retention_secs = {}\n", self.hub_retention_secs));
        out
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut cfg = Self::default();
        let mut section = String::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            let Some((key_raw, val_raw)) = line.split_once('=') else {
                bail!("line {}: expected key = value", idx + 1);
            };
            let key = key_raw.trim();
            let val = val_raw.trim();
            match (section.as_str(), key) {
                ("general", "enforce") => cfg.enforce = parse_bool(val, idx + 1)?,
                ("general", "strict_ai") => cfg.strict_ai = parse_bool(val, idx + 1)?,
                ("general", "allow") => cfg.allow = parse_str_array(val, idx + 1)?,
                ("general", "audit_log") => cfg.audit_log = parse_str(val, idx + 1)?,
                ("general", "webhook") => cfg.webhook = parse_str(val, idx + 1)?,

                ("web_watch", "log") => cfg.web_log = parse_str(val, idx + 1)?,
                ("web_watch", "honeypot_paths") => {
                    cfg.honeypot_paths = parse_str_array(val, idx + 1)?
                }
                ("web_watch", "honey_prompts") => cfg.honey_prompts = parse_bool(val, idx + 1)?,
                ("web_watch", "upload_dirs") => cfg.upload_dirs = parse_str_array(val, idx + 1)?,
                ("web_watch", "login_paths") => cfg.login_paths = parse_str_array(val, idx + 1)?,

                ("ssh_watch", "log") => cfg.ssh_log = parse_str(val, idx + 1)?,
                ("ssh_watch", "journal") => cfg.ssh_journal = parse_bool(val, idx + 1)?,
                ("ssh_watch", "threshold") => {
                    cfg.ssh_threshold = val
                        .parse::<usize>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }

                ("fim", "baseline") => cfg.fim_baseline = parse_str(val, idx + 1)?,
                ("fim", "paths") => cfg.fim_paths = parse_str_array(val, idx + 1)?,

                ("web", "listen") => cfg.web_listen = parse_str(val, idx + 1)?,
                ("web", "web_root") => cfg.web_root = parse_str(val, idx + 1)?,

                ("proxy", "listen") => cfg.proxy_listen = parse_str(val, idx + 1)?,
                ("proxy", "upstream") => cfg.proxy_upstream = parse_str(val, idx + 1)?,
                ("proxy", "strip_headers") => cfg.proxy_strip_headers = parse_bool(val, idx + 1)?,
                ("proxy", "anomaly_threshold") => {
                    cfg.proxy_anomaly_threshold = val
                        .parse::<u32>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }
                ("proxy", "rate_limit_10s") => {
                    cfg.proxy_rate_limit_10s = val
                        .parse::<usize>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }
                ("proxy", "idor_threshold") => {
                    cfg.proxy_idor_threshold = val
                        .parse::<usize>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }
                ("proxy", "response_guard") => cfg.proxy_response_guard = parse_bool(val, idx + 1)?,
                ("proxy", "hub_url") => cfg.proxy_hub_url = parse_str(val, idx + 1)?,
                ("proxy", "hub_token") => cfg.proxy_hub_token = parse_str(val, idx + 1)?,
                ("proxy", "host_id") => cfg.proxy_host_id = parse_str(val, idx + 1)?,
                ("proxy", "decoy_game") => cfg.proxy_decoy_game = parse_bool(val, idx + 1)?,

                ("proc_watch", "parents") => {
                    cfg.proc_watch_parents = parse_str_array(val, idx + 1)?
                }
                ("proc_watch", "allow_cmd") => {
                    cfg.proc_watch_allow_cmd = parse_str_array(val, idx + 1)?
                }
                ("proc_watch", "signal") => cfg.proc_watch_signal = parse_signal_str(val, idx + 1)?,

                ("correlate", "inputs") => cfg.correlate_inputs = parse_str_array(val, idx + 1)?,
                ("correlate", "window_secs") => {
                    cfg.correlate_window_secs = val
                        .parse::<u64>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }

                ("kernel_watch", "source") => cfg.kernel_watch_source = parse_str(val, idx + 1)?,
                ("kernel_watch", "signal") => {
                    cfg.kernel_watch_signal = parse_signal_str(val, idx + 1)?
                }

                ("hub", "listen") => cfg.hub_listen = parse_str(val, idx + 1)?,
                ("hub", "state") => cfg.hub_state = parse_str(val, idx + 1)?,
                ("hub", "window_secs") => {
                    cfg.hub_window_secs = val
                        .parse::<u64>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }
                ("hub", "max_state_bytes") => {
                    cfg.hub_max_state_bytes = val
                        .parse::<u64>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }
                ("hub", "retention_secs") => {
                    cfg.hub_retention_secs = val
                        .parse::<u64>()
                        .with_context(|| format!("line {}: invalid integer {val}", idx + 1))?;
                }
                _ => {}
            }
        }
        Ok(cfg)
    }
}

pub fn resolve_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("REDGUARD_CONFIG") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let local = Path::new(DEFAULT_LOCAL_CONFIG);
    if local.exists() {
        return Some(local.to_path_buf());
    }
    let system = Path::new(DEFAULT_SYSTEM_CONFIG);
    if system.exists() {
        return Some(system.to_path_buf());
    }
    None
}

pub fn load_optional(explicit: Option<&Path>) -> Result<Option<(PathBuf, Box<RedguardConfig>)>> {
    if let Some(p) = explicit {
        return Ok(Some((p.to_path_buf(), Box::new(RedguardConfig::load(p)?))));
    }
    if let Some(p) = resolve_config_path(None) {
        return Ok(Some((p.clone(), Box::new(RedguardConfig::load(&p)?))));
    }
    Ok(None)
}

#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    pub path: String,
    pub web_log: String,
    pub web_log_found: bool,
    pub ssh_log: String,
    pub ssh_journal: bool,
    pub web_root: String,
    pub web_root_found: bool,
    pub strict_ai: bool,
    pub enforce: bool,
}

pub fn run_init(
    out_path: &Path,
    strict_ai: bool,
    enforce: bool,
    force: bool,
    webhook: Option<String>,
) -> Result<InitReport> {
    if out_path.exists() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            out_path.display()
        );
    }

    let web_candidates = [
        "/var/log/nginx/access.log",
        "/var/log/apache2/access.log",
        "/var/log/httpd/access_log",
        "/var/log/caddy/access.log",
    ];
    let detected_web_log = web_candidates.iter().find(|p| Path::new(p).exists());
    let web_log = (*detected_web_log.unwrap_or(&"/var/log/nginx/access.log")).to_string();

    let ssh_candidates = ["/var/log/auth.log", "/var/log/secure"];
    let detected_ssh_log = ssh_candidates.iter().find(|p| Path::new(p).exists());
    let ssh_log = (*detected_ssh_log.unwrap_or(&"/var/log/auth.log")).to_string();
    let ssh_journal = detected_ssh_log.is_none() && Path::new("/run/systemd/journal").exists();

    let root_candidates = ["/var/www/html", "/var/www", "/srv/www"];
    let detected_root = root_candidates.iter().find(|p| Path::new(p).exists());
    let web_root = (*detected_root.unwrap_or(&"/var/www")).to_string();

    let cfg = RedguardConfig {
        enforce,
        strict_ai,
        webhook: webhook.unwrap_or_default(),
        web_log: web_log.clone(),
        ssh_log: ssh_log.clone(),
        ssh_journal,
        fim_paths: vec![web_root.clone()],
        web_root: web_root.clone(),
        ..Default::default()
    };
    cfg.save(out_path)?;

    Ok(InitReport {
        path: out_path.display().to_string(),
        web_log,
        web_log_found: detected_web_log.is_some(),
        ssh_log,
        ssh_journal,
        web_root,
        web_root_found: detected_root.is_some(),
        strict_ai,
        enforce,
    })
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..i];
        }
    }
    line
}

fn parse_bool(val: &str, line: usize) -> Result<bool> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("line {line}: expected true or false, got {val}"),
    }
}

fn parse_str(val: &str, line: usize) -> Result<String> {
    let v = val.trim();
    if !(v.starts_with('"') && v.ends_with('"') && v.len() >= 2) {
        bail!("line {line}: expected quoted string, got {val}");
    }
    let inner = &v[1..v.len() - 1];
    Ok(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
}

fn parse_signal_str(val: &str, line: usize) -> Result<String> {
    let s = parse_str(val, line)?.to_ascii_lowercase();
    if matches!(s.as_str(), "stop" | "kill") {
        Ok(s)
    } else {
        bail!("line {line}: expected \"stop\" or \"kill\", got \"{s}\"");
    }
}

fn parse_str_array(val: &str, line: usize) -> Result<Vec<String>> {
    let v = val.trim();
    if !(v.starts_with('[') && v.ends_with(']')) {
        bail!("line {line}: expected array [...], got {val}");
    }
    let inner = v[1..v.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == ',' && !in_quotes {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                items.push(parse_str(trimmed, line)?);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        items.push(parse_str(trimmed, line)?);
    }
    Ok(items)
}

fn fmt_str(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn fmt_str_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| fmt_str(s)).collect();
    format!("[{}]", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_toml_config() {
        let cfg = RedguardConfig {
            enforce: true,
            strict_ai: true,
            allow: vec!["10.0.0.0/8".into(), "192.168.1.5".into()],
            webhook: "https://hooks.example.com/abc".into(),
            honeypot_paths: vec!["/admin-backup".into(), "/.env.bak".into()],
            ssh_journal: true,
            ssh_threshold: 3,
            proxy_listen: "0.0.0.0:8088".into(),
            proxy_upstream: "http://127.0.0.1:3000".into(),
            proxy_strip_headers: false,
            proxy_anomaly_threshold: 7,
            proxy_rate_limit_10s: 120,
            proxy_idor_threshold: 8,
            proxy_response_guard: false,
            proxy_hub_url: "http://127.0.0.1:8787".into(),
            proxy_hub_token: "edge-token-secret-123".into(),
            proxy_host_id: "edge-01".into(),
            proxy_decoy_game: true,
            proc_watch_parents: vec!["ast".into(), "node".into()],
            proc_watch_allow_cmd: vec!["/usr/bin/healthcheck".into()],
            proc_watch_signal: "kill".into(),
            correlate_inputs: vec!["logs/proxy.jsonl".into(), "logs/enforce.jsonl".into()],
            correlate_window_secs: 600,
            kernel_watch_source: "/sys/kernel/tracing/trace_pipe".into(),
            kernel_watch_signal: "kill".into(),
            hub_listen: "127.0.0.1:8788".into(),
            hub_state: "/var/lib/redguard/hub.jsonl".into(),
            hub_window_secs: 450,
            hub_max_state_bytes: 104_857_600,
            hub_retention_secs: 1_209_600,
            ..Default::default()
        };
        let toml = cfg.to_toml();
        let parsed = RedguardConfig::parse(&toml).unwrap();
        assert_eq!(cfg, parsed);
    }

    #[test]
    fn parses_minimal_legacy_ast_toml_with_new_section_defaults() {
        let legacy_toml = r#"
# RedGuard configuration for AST (Attack Surface Testbed)

[general]
enforce = false
strict_ai = true
allow = ["127.0.0.1/8"]
audit_log = "logs/redguard-enforce.jsonl"
webhook = ""

[web_watch]
log = "logs/requests.log"
honeypot_paths = ["/admin-backup", "/.env.bak"]
honey_prompts = true
upload_dirs = ["/uploads/"]
login_paths = ["/login"]

[ssh_watch]
log = "/var/log/auth.log"
journal = false
threshold = 5

[fim]
baseline = "logs/fim.json"
paths = ["public"]

[web]
listen = "127.0.0.1:8765"
web_root = "public"
"#;
        let cfg = RedguardConfig::parse(legacy_toml).unwrap();
        assert_eq!(cfg.audit_log, "logs/redguard-enforce.jsonl");
        assert_eq!(cfg.web_log, "logs/requests.log");
        assert_eq!(cfg.fim_baseline, "logs/fim.json");
        assert_eq!(cfg.fim_paths, vec!["public"]);

        // New optional sections keep sensible defaults.
        assert_eq!(cfg.proxy_listen, "127.0.0.1:8080");
        assert_eq!(cfg.proxy_upstream, "");
        assert!(cfg.proxy_strip_headers);
        assert_eq!(cfg.proxy_anomaly_threshold, 5);
        assert_eq!(cfg.proxy_rate_limit_10s, 60);
        assert_eq!(cfg.proxy_idor_threshold, 5);
        assert!(cfg.proxy_response_guard);
        assert_eq!(cfg.proxy_hub_url, "");
        assert_eq!(cfg.proxy_hub_token, "");
        assert_eq!(cfg.proxy_host_id, "");
        assert!(!cfg.proxy_decoy_game);

        assert!(cfg.proc_watch_parents.is_empty());
        assert!(cfg.proc_watch_allow_cmd.is_empty());
        assert_eq!(cfg.proc_watch_signal, "stop");

        assert!(cfg.correlate_inputs.is_empty());
        assert_eq!(cfg.correlate_window_secs, 300);

        assert_eq!(cfg.kernel_watch_source, "");
        assert_eq!(cfg.kernel_watch_signal, "stop");

        assert_eq!(cfg.hub_listen, "127.0.0.1:8787");
        assert_eq!(cfg.hub_state, "");
        assert_eq!(cfg.hub_window_secs, 300);
        assert_eq!(cfg.hub_max_state_bytes, 52_428_800);
        assert_eq!(cfg.hub_retention_secs, 604_800);
    }

    #[test]
    fn parses_full_toml_with_proxy_and_runtime_sections() {
        let full_toml = r#"
[general]
enforce = true
strict_ai = true
allow = ["10.0.0.0/8"]
audit_log = "/var/log/rg-audit.jsonl"
webhook = "https://hooks.example.com/rg"

[proxy]
listen = "127.0.0.1:9080"
upstream = "http://127.0.0.1:3000"
strip_headers = true
anomaly_threshold = 4
rate_limit_10s = 30
idor_threshold = 3
response_guard = false
hub_url = "http://127.0.0.1:8787"
hub_token = "tok-1234567890"
host_id = "edge-gw-1"
decoy_game = true

[proc_watch]
parents = ["ast", "uvicorn"]
allow_cmd = ["python -m health"]
signal = "kill"

[correlate]
inputs = ["logs/proxy.jsonl", "logs/web.jsonl"]
window_secs = 900

[kernel_watch]
source = "/var/log/audit/audit.log"
signal = "stop"

[hub]
listen = "127.0.0.1:8787"
state = "logs/hub-state.jsonl"
window_secs = 180
max_state_bytes = 52428800
retention_secs = 604800
"#;
        let cfg = RedguardConfig::parse(full_toml).unwrap();
        assert!(cfg.enforce);
        assert_eq!(cfg.proxy_listen, "127.0.0.1:9080");
        assert_eq!(cfg.proxy_upstream, "http://127.0.0.1:3000");
        assert!(cfg.proxy_strip_headers);
        assert_eq!(cfg.proxy_anomaly_threshold, 4);
        assert_eq!(cfg.proxy_rate_limit_10s, 30);
        assert_eq!(cfg.proxy_idor_threshold, 3);
        assert!(!cfg.proxy_response_guard);
        assert_eq!(cfg.proxy_hub_url, "http://127.0.0.1:8787");
        assert_eq!(cfg.proxy_hub_token, "tok-1234567890");
        assert_eq!(cfg.proxy_host_id, "edge-gw-1");
        assert!(cfg.proxy_decoy_game);
        assert_eq!(cfg.proc_watch_parents, vec!["ast", "uvicorn"]);
        assert_eq!(cfg.proc_watch_allow_cmd, vec!["python -m health"]);
        assert_eq!(parse_signal(&cfg.proc_watch_signal), enforce::Signal::Kill);
        assert_eq!(
            cfg.correlate_inputs,
            vec!["logs/proxy.jsonl", "logs/web.jsonl"]
        );
        assert_eq!(cfg.correlate_window_secs, 900);
        assert_eq!(cfg.kernel_watch_source, "/var/log/audit/audit.log");
        assert_eq!(
            parse_signal(&cfg.kernel_watch_signal),
            enforce::Signal::Stop
        );
        assert_eq!(cfg.hub_listen, "127.0.0.1:8787");
        assert_eq!(cfg.hub_state, "logs/hub-state.jsonl");
        assert_eq!(cfg.hub_window_secs, 180);
        assert_eq!(cfg.hub_max_state_bytes, 52_428_800);
        assert_eq!(cfg.hub_retention_secs, 604_800);

        // Invalid signal fails cleanly.
        let bad = "[proc_watch]\nsignal = \"explode\"\n";
        assert!(RedguardConfig::parse(bad).is_err());
    }

    #[test]
    fn init_writes_config_and_refuses_overwrite_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("redguard.toml");
        let rep = run_init(&path, true, false, false, None).unwrap();
        assert!(path.exists());
        assert!(rep.strict_ai);
        assert!(!rep.enforce);

        let err = run_init(&path, true, true, false, None).unwrap_err();
        assert!(err.to_string().contains("--force"));

        let rep2 = run_init(
            &path,
            true,
            true,
            true,
            Some("https://hooks.slack.com/x".into()),
        )
        .unwrap();
        assert!(rep2.enforce);
        let loaded = RedguardConfig::load(&path).unwrap();
        assert_eq!(loaded.webhook, "https://hooks.slack.com/x");
    }
}
