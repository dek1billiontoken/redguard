//! `redguard web`: a dashboard in the browser. It shows who is banned and
//! why, who is attacking the website and SSH right now, what `doctor`
//! finds, and every action in the audit log, and it can ban and unban.
//!
//! The dashboard is a way into the server, so it is locked down:
//! - Listens on loopback unless `--allow-remote`: reach it through an SSH
//!   tunnel or an HTTPS reverse proxy.
//! - Login with a random 256-bit token kept in a mode-600 file (created on
//!   first start). Sessions are in memory, 12 hours, HttpOnly SameSite=Strict
//!   cookies.
//! - Every POST needs the session's CSRF token in a header, and a matching
//!   Origin when the browser sends one.
//! - Only loopback names and `--host` names are served (DNS rebinding).
//! - Strict CSP: scripts and styles from this server only, nothing inline;
//!   attacker-controlled text (request lines, user names) is only ever set
//!   as text by the page.
//! - Bans and unbans go through `enforce`, with its allowlist and audit log;
//!   the address the dashboard is used from is never banned.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::enforce::{self, Runner};
use crate::web_admin::{
    AdminHub, DeleteWebhookRequest, TargetWebhookRequest, TestChatbotRequest, UpdateChatbotRequest,
    UpdateSystemSettingsRequest, UpsertWebhookRequest,
};
use crate::web_agents::{
    AgentHub, CallMcpToolRequest, CancelTaskRequest, ConnectMcpRequest, CreateThreadRequest,
    DecideApprovalRequest, DeleteMcpRequest, GovernancePolicy, LaunchTaskRequest, RunToolRequest,
    SendChatRequest, UpdateAgentRequest, UpdateLlmRequest, UpsertMcpRequest, UpsertSkillRequest,
    WebBridge,
};
use crate::web_autopilot::Ops;
use crate::{config, doctor, fim, self_check, sshwatch, webshell, webwatch};

const INDEX: &str = include_str!("web/index.html");
const LOGIN: &str = include_str!("web/login.html");
const APP_JS: &str = include_str!("web/app.js");
const APP_CSS: &str = include_str!("web/app.css");
const LOGO_PNG: &[u8] = include_bytes!("../assets/redguard.png");

const COOKIE: &str = "redguard_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
/// How long the overview is reused; the page polls every 15 s.
const OVERVIEW_TTL: Duration = Duration::from_secs(10);
/// `doctor` runs commands: reuse its result for 5 minutes unless asked.
const DOCTOR_TTL: Duration = Duration::from_secs(300);
/// Only the end of a big log is read for the dashboard.
pub(crate) const LOG_TAIL: u64 = 32 * 1024 * 1024;
const BODY_MAX: usize = 32 * 1024;
/// Failed logins allowed per minute before logins are refused for a while.
const LOGIN_FAILS: usize = 10;

/// Same defaults as `web-watch` and `ssh-watch`.
const WEB_T: webwatch::Thresholds = webwatch::Thresholds::DEFAULT;
pub(crate) const SSH_THRESHOLD: usize = 5;

#[derive(Args, Debug, Clone)]
pub struct Config {
    /// Address to listen on. Loopback by default: from your computer use
    /// `ssh -L 8765:127.0.0.1:8765 <server>` and open http://127.0.0.1:8765,
    /// or put an HTTPS reverse proxy in front.
    #[arg(long, default_value = "127.0.0.1:8765")]
    pub listen: SocketAddr,
    /// Allow a non-loopback --listen address. The dashboard speaks plain
    /// HTTP, so the token and session would cross the network unencrypted.
    #[arg(long)]
    pub allow_remote: bool,
    /// Name the browser uses for this dashboard besides 127.0.0.1 and
    /// localhost, e.g. a reverse proxy's domain (repeatable). Requests for
    /// any other Host are refused.
    #[arg(long = "host", value_name = "NAME")]
    pub hosts: Vec<String>,
    /// File with the login token; created with a random token (mode 600)
    /// if missing. Read it with `sudo cat`.
    #[arg(long, default_value = "/etc/redguard/web.token")]
    pub token_file: PathBuf,
    /// Web server access log for the attacks panel.
    #[arg(long, default_value = "/var/log/nginx/access.log")]
    pub access_log: PathBuf,
    /// SSH auth log for the SSH panel (RHEL: /var/log/secure).
    #[arg(long, default_value = "/var/log/auth.log")]
    pub auth_log: PathBuf,
    /// fail2ban jail to show and ban into (repeatable); the first is the
    /// default for bans.
    #[arg(long = "jail", default_values = ["redguard", "sshd"])]
    pub jails: Vec<String>,
    /// Audit log of every action (shared with --enforce, ban and unban).
    #[arg(long, default_value = "/var/log/redguard-enforce.jsonl")]
    pub audit_log: PathBuf,
    /// IP or CIDR that may never be banned (repeatable). Loopback, the SSH
    /// session running redguard and the dashboard user's own address are
    /// always allowed.
    #[arg(long = "allow", value_name = "IP/CIDR")]
    pub allow: Vec<String>,
    /// Read SSH failures from systemd-journald instead of --auth-log.
    #[arg(long)]
    pub journal: bool,
    /// Upload directory for web-watch / webshell-scan (repeatable).
    #[arg(long = "upload-dir", value_name = "PATH")]
    pub upload_dirs: Vec<String>,
    /// Login path for web-watch (repeatable).
    #[arg(long = "login-path", value_name = "PATH")]
    pub login_paths: Vec<String>,
    /// Optional FIM baseline file to check and display in the dashboard.
    #[arg(long, value_name = "PATH")]
    pub fim_baseline: Option<PathBuf>,
    /// Optional web root(s) to scan for web shells and display in the dashboard (repeatable).
    #[arg(long = "web-root", value_name = "PATH")]
    pub web_roots: Vec<PathBuf>,
    /// Show only: no ban or unban.
    #[arg(long)]
    pub read_only: bool,
    /// Stricter preset tuned for autonomous AI attack agents (default from redguard.toml).
    #[arg(long)]
    pub strict_ai: bool,
    /// Enable built-in AI-agent decoy/honey-prompt paths.
    #[arg(long)]
    pub honey_prompts: bool,
    /// Decoy/honeypot path that triggers an immediate alert/ban (repeatable).
    #[arg(long = "honeypot-path", value_name = "PATH")]
    pub honeypot_paths: Vec<String>,
    /// Central config file path (populated from --config / redguard.toml).
    #[arg(skip)]
    pub config_path: Option<PathBuf>,
    /// Default enforce flag from redguard.toml.
    #[arg(skip)]
    pub enforce_default: bool,
}

// ------------------------------------------------------------ requests

pub struct Req {
    pub method: String,
    /// Path and query, as sent.
    pub url: String,
    /// Names lower-cased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub peer: Option<IpAddr>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn path(&self) -> &str {
        self.url.split('?').next().unwrap_or("/")
    }

    fn query(&self, key: &str) -> Option<String> {
        form_value(self.url.split_once('?')?.1.as_bytes(), key)
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        self.header("cookie")?
            .split(';')
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
}

/// A value from an `a=1&b=2` form or query string.
fn form_value(body: &[u8], key: &str) -> Option<String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| webwatch::percent_decode(v))
}

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Resp {
        Resp {
            status,
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.into(),
        }
    }

    fn json(status: u16, v: &Value) -> Resp {
        Resp::new(status, "application/json", v.to_string())
    }

    fn error(status: u16, msg: &str) -> Resp {
        Resp::json(status, &json!({ "error": msg }))
    }

    fn redirect(to: &str) -> Resp {
        let mut r = Resp::new(303, "text/plain; charset=utf-8", "");
        r.headers.push(("Location".into(), to.into()));
        r
    }

    fn with(mut self, name: &str, value: String) -> Resp {
        self.headers.push((name.into(), value));
        self
    }
}

/// Headers on every response.
fn harden(mut r: Resp) -> Resp {
    for (k, v) in [
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "same-origin"),
        ("Cache-Control", "no-store"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
    ] {
        r.headers.push((k.into(), v.into()));
    }
    r
}

// --------------------------------------------------------------- state

struct Session {
    csrf: String,
    expires: Instant,
}

pub struct State<'a> {
    cfg: Config,
    token: String,
    sessions: HashMap<String, Session>,
    overview: Option<(Instant, Value)>,
    doctor: Option<(Instant, Value)>,
    fim: Option<(Instant, Value)>,
    webshell: Option<(Instant, Value)>,
    self_check: Option<(Instant, Value)>,
    /// Failed logins in the last minute, per client (see `client`), so one
    /// client's guessing never locks the others out.
    failed_logins: HashMap<IpAddr, Vec<Instant>>,
    runner: &'a mut dyn Runner,
    /// `/` on a real host; a temp dir in tests (for `doctor`).
    root: PathBuf,
    bridge: Arc<WebBridge>,
    agents: Arc<AgentHub>,
    admin: Arc<AdminHub>,
}

fn random_hex() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow!("no random numbers: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Compares without stopping at the first difference.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The last `max` bytes of a file, from the first whole line.
pub(crate) fn read_tail(path: &Path, max: u64) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let len = f.metadata()?.len();
    let mut buf = Vec::new();
    if len > max {
        f.seek(SeekFrom::Start(len - max))?;
        f.read_to_end(&mut buf)?;
        if let Some(i) = buf.iter().position(|&b| b == b'\n') {
            buf.drain(..=i);
        }
    } else {
        f.read_to_end(&mut buf)?;
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub(crate) fn hostname() -> String {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|p| fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "this host".into())
}

/// Printable, one line, at most 200 characters: what a person typed as a
/// ban reason, before it goes into the audit log.
pub(crate) fn clean_reason(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(200)
        .collect()
}

impl<'a> State<'a> {
    pub fn new(cfg: Config, token: String, runner: &'a mut dyn Runner, root: PathBuf) -> State<'a> {
        let bridge = Arc::new(WebBridge::new(
            cfg.clone(),
            root.clone(),
            Box::new(enforce::System),
        ));
        let admin = Arc::new(AdminHub::new(Arc::clone(&bridge), Arc::clone(&bridge.logs)));
        let ops = Arc::new(Ops::new(Arc::clone(&bridge), Arc::clone(&admin)));
        let agents = Arc::new(AgentHub::new(Arc::clone(&bridge), ops));
        State {
            cfg,
            token,
            sessions: HashMap::new(),
            overview: None,
            doctor: None,
            fim: None,
            webshell: None,
            self_check: None,
            failed_logins: HashMap::new(),
            runner,
            root,
            bridge,
            agents,
            admin,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_agent_runner(mut self, agent_runner: Box<dyn Runner + Send>) -> Self {
        let bridge = Arc::new(WebBridge::new(
            self.cfg.clone(),
            self.root.clone(),
            agent_runner,
        ));
        let admin = Arc::new(AdminHub::new(Arc::clone(&bridge), Arc::clone(&bridge.logs)));
        let ops = Arc::new(Ops::new(Arc::clone(&bridge), Arc::clone(&admin)));
        self.agents = Arc::new(AgentHub::new(Arc::clone(&bridge), ops));
        self.admin = admin;
        self.bridge = bridge;
        self
    }

    /// Loopback names and `--host` names, on any port (an SSH tunnel may
    /// use another local port).
    fn host_ok(&self, host: Option<&str>) -> bool {
        let Some(h) = host else { return false };
        let h = h.to_ascii_lowercase();
        let name = if let Some(rest) = h.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            h.rsplit_once(':').map_or(h.as_str(), |(n, port)| {
                if port.bytes().all(|b| b.is_ascii_digit()) {
                    n
                } else {
                    h.as_str()
                }
            })
        };
        ["127.0.0.1", "localhost", "::1"].contains(&name)
            || self.cfg.hosts.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// An Origin header, when sent, must be this dashboard.
    fn origin_ok(req: &Req) -> bool {
        match (req.header("origin"), req.header("host")) {
            (None, _) => true,
            (Some(o), Some(h)) => o
                .strip_prefix("http://")
                .or_else(|| o.strip_prefix("https://"))
                .is_some_and(|rest| rest.eq_ignore_ascii_case(h)),
            (Some(_), None) => false,
        }
    }

    fn session<'s>(&'s self, req: &Req) -> Option<(&'s str, &'s Session)> {
        let sid = req.cookie(COOKIE)?;
        self.sessions
            .iter()
            .find(|(k, _)| ct_eq(k.as_bytes(), sid.as_bytes()))
            .map(|(k, s)| (k.as_str(), s))
    }

    pub fn handle(&mut self, req: &Req) -> Resp {
        harden(self.route(req))
    }

    fn route(&mut self, req: &Req) -> Resp {
        let now = Instant::now();
        self.sessions.retain(|_, s| s.expires > now);
        if !self.host_ok(req.header("host")) {
            return Resp::new(
                421,
                "text/plain; charset=utf-8",
                "unknown Host: start redguard web with --host <the name in your address bar>\n",
            );
        }
        let path = req.path().to_string();
        match (req.method.as_str(), path.as_str()) {
            ("GET", "/static/app.css") => {
                return Resp::new(200, "text/css; charset=utf-8", APP_CSS);
            }
            ("GET", "/static/app.js") => {
                return Resp::new(200, "text/javascript; charset=utf-8", APP_JS);
            }
            ("GET", "/static/redguard.png") => {
                return Resp::new(200, "image/png", LOGO_PNG.to_vec());
            }
            ("GET", "/login") => {
                if self.session(req).is_some() {
                    return Resp::redirect("/");
                }
                // The token is taken only from a POST body, never from a URL
                // that ends up in proxy logs and browser history.
                return self.login_page(200, req.query("failed").is_some());
            }
            ("POST", "/login") => {
                if !Self::origin_ok(req) {
                    return Resp::error(403, "cross-site request refused");
                }
                let t = form_value(&req.body, "token").unwrap_or_default();
                return self.login(req, &t);
            }
            _ => {}
        }
        let Some((sid, csrf)) = self
            .session(req)
            .map(|(k, s)| (k.to_string(), s.csrf.clone()))
        else {
            return match path.as_str() {
                "/" => Resp::redirect("/login"),
                p if p.starts_with("/api/") || p == "/logout" => Resp::error(401, "log in first"),
                _ => Resp::error(404, "not found"),
            };
        };
        self.bridge.update_requester_ips(Self::requester(req));
        if self.bridge.overview_dirty.swap(false, Ordering::AcqRel) {
            self.overview = None;
            if let Ok(latest) = self.bridge.cfg.read() {
                self.cfg = latest.clone();
            }
        }
        match (req.method.as_str(), path.as_str()) {
            ("GET", "/") => Resp::new(200, "text/html; charset=utf-8", INDEX),
            ("GET", "/api/session") => Resp::json(
                200,
                &json!({
                    "csrf": csrf,
                    "read_only": self.cfg.read_only,
                    "jails": self.cfg.jails,
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            ),
            ("GET", "/api/overview") => {
                let v = self.overview(req.query("refresh").is_some());
                Resp::json(200, &v)
            }
            ("GET", "/api/config") => Resp::json(200, &self.config_json()),
            ("GET", "/api/agent/state") => {
                let snap = self.agents.snapshot();
                Resp::json(200, &serde_json::to_value(snap).unwrap_or_default())
            }
            ("GET", "/api/admin/state") => {
                let level = req.query("level").unwrap_or_default();
                let category = req.query("category").unwrap_or_default();
                let query = req.query("q").unwrap_or_default();
                let snap = self.admin.snapshot(&level, &category, &query);
                Resp::json(200, &serde_json::to_value(snap).unwrap_or_default())
            }
            ("GET", "/api/admin/workspace") => {
                let dir = req.query("dir").unwrap_or_default();
                agent_result(self.admin.list_workspace(&dir))
            }
            ("GET", "/api/admin/workspace/file") => {
                let path = req.query("path").unwrap_or_default();
                agent_result(self.admin.read_workspace_file(&path))
            }
            ("POST", p) => {
                let sent = req.header("x-csrf-token").unwrap_or("");
                if !ct_eq(sent.as_bytes(), csrf.as_bytes()) || !Self::origin_ok(req) {
                    self.bridge.logs.push(
                        "warn",
                        "api",
                        &format!("CSRF/Origin rejected on POST {p}"),
                        "",
                    );
                    return Resp::error(403, "missing or wrong CSRF token");
                }
                match p {
                    "/logout" => {
                        self.sessions.remove(&sid);
                        self.bridge
                            .logs
                            .push("info", "api", "Console session logged out", "");
                        Resp::json(200, &json!({"ok": true})).with(
                            "Set-Cookie",
                            format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
                        )
                    }
                    "/api/ban" => self.act(req, true),
                    "/api/unban" => self.act(req, false),
                    "/api/config" => self.update_config(req),
                    "/api/agent/llm" => agent_json_post::<UpdateLlmRequest, _>(&req.body, |r| {
                        self.agents.update_llm(r)
                    }),
                    "/api/agent/llm/test" => agent_result(self.agents.test_llm()),
                    "/api/agent/agents" => {
                        agent_json_post::<UpdateAgentRequest, _>(&req.body, |r| {
                            self.agents.update_agent(r)
                        })
                    }
                    "/api/agent/skills" => {
                        agent_json_post::<UpsertSkillRequest, _>(&req.body, |r| {
                            self.agents.upsert_skill(r)
                        })
                    }
                    "/api/agent/mcp" => agent_json_post::<UpsertMcpRequest, _>(&req.body, |r| {
                        self.agents.upsert_mcp(r)
                    }),
                    "/api/agent/mcp/connect" => {
                        agent_json_post::<ConnectMcpRequest, _>(&req.body, |r| {
                            self.agents.connect_mcp(&r.id)
                        })
                    }
                    "/api/agent/mcp/delete" => {
                        agent_json_post::<DeleteMcpRequest, _>(&req.body, |r| {
                            self.agents.delete_mcp(&r.id)
                        })
                    }
                    "/api/agent/mcp/call" => {
                        agent_json_post::<CallMcpToolRequest, _>(&req.body, |r| {
                            self.agents.call_mcp_tool(r)
                        })
                    }
                    "/api/agent/governance" => {
                        agent_json_post::<GovernancePolicy, _>(&req.body, |r| {
                            Ok(self.agents.update_governance(r))
                        })
                    }
                    "/api/agent/approvals" => {
                        agent_json_post::<DecideApprovalRequest, _>(&req.body, |r| {
                            self.agents.decide_approval(r)
                        })
                    }
                    "/api/agent/threads" => {
                        let body = if req.body.is_empty() {
                            b"{}".as_slice()
                        } else {
                            &req.body
                        };
                        agent_json_post::<CreateThreadRequest, _>(body, |r| {
                            Ok(self.agents.create_thread(r))
                        })
                    }
                    "/api/agent/chat/send" => {
                        agent_json_post::<SendChatRequest, _>(&req.body, |r| {
                            self.agents.send_chat(r)
                        })
                    }
                    "/api/agent/tasks" => agent_json_post::<LaunchTaskRequest, _>(&req.body, |r| {
                        self.agents.launch_task(r)
                    }),
                    "/api/agent/tasks/cancel" => {
                        agent_json_post::<CancelTaskRequest, _>(&req.body, |r| {
                            self.agents.cancel_task(r)
                        })
                    }
                    "/api/agent/tools/run" => {
                        agent_json_post::<RunToolRequest, _>(&req.body, |r| {
                            self.agents.run_tool_direct(r)
                        })
                    }
                    "/api/autopilot/schedules/cancel" => {
                        #[derive(Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct CancelSched {
                            #[serde(default)]
                            id: Option<String>,
                        }
                        let body = if req.body.is_empty() {
                            b"{}".as_slice()
                        } else {
                            &req.body
                        };
                        agent_json_post::<CancelSched, _>(body, |r| {
                            let cancelled = self.agents.cancel_schedule(r.id.as_deref())?;
                            Ok(json!({ "cancelled": cancelled, "count": cancelled.len() }))
                        })
                    }
                    "/api/admin/webhooks" => {
                        agent_json_post::<UpsertWebhookRequest, _>(&req.body, |r| {
                            self.admin.upsert_webhook(r)
                        })
                    }
                    "/api/admin/webhooks/delete" => {
                        agent_json_post::<DeleteWebhookRequest, _>(&req.body, |r| {
                            self.admin.delete_webhook(r)
                        })
                    }
                    "/api/admin/webhooks/test" => {
                        let body = if req.body.is_empty() {
                            b"{}".as_slice()
                        } else {
                            &req.body
                        };
                        agent_json_post::<TargetWebhookRequest, _>(body, |r| {
                            self.admin.send_test_webhooks(r)
                        })
                    }
                    "/api/admin/webhooks/summary" => {
                        let body = if req.body.is_empty() {
                            b"{}".as_slice()
                        } else {
                            &req.body
                        };
                        agent_json_post::<TargetWebhookRequest, _>(body, |r| {
                            self.admin.send_summary_webhooks(r)
                        })
                    }
                    "/api/admin/chatbot" => {
                        agent_json_post::<UpdateChatbotRequest, _>(&req.body, |r| {
                            self.admin.update_chatbot(r)
                        })
                    }
                    "/api/admin/chatbot/test" => {
                        let body = if req.body.is_empty() {
                            b"{}".as_slice()
                        } else {
                            &req.body
                        };
                        agent_json_post::<TestChatbotRequest, _>(body, |r| {
                            self.admin.test_chatbot(r)
                        })
                    }
                    "/api/admin/chatbot/summary" => {
                        let body = if req.body.is_empty() {
                            b"{}".as_slice()
                        } else {
                            &req.body
                        };
                        agent_json_post::<TestChatbotRequest, _>(body, |r| {
                            self.admin.send_summary_chatbot(r)
                        })
                    }
                    "/api/admin/settings" => {
                        agent_json_post::<UpdateSystemSettingsRequest, _>(&req.body, |r| {
                            let res = self.admin.update_settings(r);
                            if res.is_ok() {
                                self.overview = None;
                            }
                            res
                        })
                    }
                    "/api/admin/assets/sync" => Resp::json(
                        200,
                        &serde_json::to_value(self.admin.sync_assets()).unwrap_or_default(),
                    ),
                    _ => Resp::error(404, "not found"),
                }
            }
            _ => Resp::error(404, "not found"),
        }
    }

    fn login_page(&self, status: u16, failed: bool) -> Resp {
        let msg = if failed {
            "<p class=\"err\" role=\"alert\">Wrong token. / โทเค็นไม่ถูกต้อง</p>"
        } else {
            ""
        };
        let file = html_escape(&self.cfg.token_file.display().to_string());
        Resp::new(
            status,
            "text/html; charset=utf-8",
            LOGIN
                .replace("{{error}}", msg)
                .replace("{{token_file}}", &file),
        )
    }

    fn login(&mut self, req: &Req, token: &str) -> Resp {
        let now = Instant::now();
        let minute = Duration::from_secs(60);
        self.failed_logins.retain(|_, ts| {
            ts.retain(|t| now.duration_since(*t) < minute);
            !ts.is_empty()
        });
        if self.failed_logins.len() > 4096 {
            // Many clients at once: forget rather than grow (a 256-bit token
            // can't be guessed anyway; the limit only slows noise).
            self.failed_logins.clear();
        }
        let client = Self::client(req);
        if self.failed_logins.get(&client).map_or(0, Vec::len) >= LOGIN_FAILS {
            self.bridge.logs.push(
                "warn",
                "api",
                &format!("Login rate-limited for {client}"),
                "",
            );
            return Resp::new(
                429,
                "text/plain; charset=utf-8",
                "too many failed logins: wait a minute\n",
            );
        }
        if !ct_eq(token.trim().as_bytes(), self.token.as_bytes()) {
            self.failed_logins.entry(client).or_default().push(now);
            self.bridge.logs.push(
                "warn",
                "api",
                &format!("Failed dashboard login from {client}"),
                "",
            );
            eprintln!(
                "redguard web: failed login from {}",
                req.peer.map_or("?".into(), |p| p.to_string())
            );
            return Resp::redirect("/login?failed=1");
        }
        let (Ok(sid), Ok(csrf)) = (random_hex(), random_hex()) else {
            return Resp::error(500, "no random numbers");
        };
        self.sessions.insert(
            sid.clone(),
            Session {
                csrf,
                expires: now + SESSION_TTL,
            },
        );
        let secure = if req.header("x-forwarded-proto") == Some("https") {
            "; Secure"
        } else {
            ""
        };
        eprintln!(
            "redguard web: login from {}",
            req.peer.map_or("?".into(), |p| p.to_string())
        );
        self.bridge.logs.push(
            "info",
            "api",
            &format!("Dashboard login succeeded from {client}"),
            "",
        );
        Resp::redirect("/").with(
            "Set-Cookie",
            format!(
                "{COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}",
                SESSION_TTL.as_secs()
            ),
        )
    }

    /// The one client a request is counted against: the peer, or behind a
    /// local reverse proxy the address it names (X-Real-IP, else the last
    /// X-Forwarded-For entry, the one the proxy added).
    fn client(req: &Req) -> IpAddr {
        let peer = req.peer.unwrap_or(IpAddr::from([0, 0, 0, 0]));
        if !peer.is_loopback() {
            return peer;
        }
        let real = req.header("x-real-ip").and_then(|v| v.trim().parse().ok());
        let fwd = req
            .header("x-forwarded-for")
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok());
        real.or(fwd).unwrap_or(peer)
    }

    /// The addresses the request comes from, which must never be banned
    /// from it: the peer, and behind a local reverse proxy the client it
    /// names.
    fn requester(req: &Req) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(p) = req.peer {
            out.push(p.to_string());
            if p.is_loopback() {
                for h in ["x-forwarded-for", "x-real-ip"] {
                    for ip in req.header(h).unwrap_or("").split(',') {
                        if ip.trim().parse::<IpAddr>().is_ok() {
                            out.push(ip.trim().to_string());
                        }
                    }
                }
            }
        }
        out
    }

    fn config_json(&self) -> Value {
        json!({
            "strict_ai": self.cfg.strict_ai,
            "honey_prompts": self.cfg.honey_prompts,
            "enforce": self.cfg.enforce_default,
            "honeypot_paths": self.cfg.honeypot_paths,
            "config_path": self.cfg.config_path.as_ref().map(|p| p.display().to_string()),
            "writable": !self.cfg.read_only,
        })
    }

    fn update_config(&mut self, req: &Req) -> Resp {
        #[derive(Deserialize)]
        struct Body {
            strict_ai: bool,
            honey_prompts: bool,
            enforce: bool,
            #[serde(default)]
            honeypot_paths: Vec<String>,
        }
        if self.cfg.read_only {
            return Resp::error(403, "read-only dashboard");
        }
        let b: Body = match serde_json::from_slice(&req.body) {
            Ok(b) => b,
            Err(e) => return Resp::error(400, &format!("bad request: {e}")),
        };
        let clean_honeypots: Vec<String> = b
            .honeypot_paths
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.cfg.strict_ai = b.strict_ai;
        self.cfg.honey_prompts = b.honey_prompts;
        self.cfg.enforce_default = b.enforce;
        self.cfg.honeypot_paths = clean_honeypots.clone();

        let target = self
            .cfg
            .config_path
            .clone()
            .unwrap_or_else(|| PathBuf::from(config::DEFAULT_LOCAL_CONFIG));
        let mut to_save = if target.exists() {
            config::RedguardConfig::load(&target).unwrap_or_default()
        } else {
            config::RedguardConfig {
                web_log: self.cfg.access_log.display().to_string(),
                ssh_log: self.cfg.auth_log.display().to_string(),
                ssh_journal: self.cfg.journal,
                allow: self.cfg.allow.clone(),
                ..Default::default()
            }
        };
        to_save.strict_ai = self.cfg.strict_ai;
        to_save.honey_prompts = self.cfg.honey_prompts;
        to_save.enforce = self.cfg.enforce_default;
        to_save.honeypot_paths = clean_honeypots;
        if let Err(e) = to_save.save(&target) {
            return Resp::error(500, &format!("save config: {e:#}"));
        }
        self.cfg.config_path = Some(target);
        if let Ok(mut bcfg) = self.bridge.cfg.write() {
            *bcfg = self.cfg.clone();
        }
        self.overview = None;
        self.bridge.logs.push(
            "info",
            "api",
            "Updated guard config via API",
            &format!(
                "strict_ai={} honey_prompts={} enforce={}",
                self.cfg.strict_ai, self.cfg.honey_prompts, self.cfg.enforce_default
            ),
        );
        Resp::json(200, &self.config_json())
    }

    fn act(&mut self, req: &Req, ban: bool) -> Resp {
        #[derive(Deserialize)]
        struct Body {
            ip: String,
            #[serde(default)]
            jail: Option<String>,
            #[serde(default)]
            reason: String,
        }
        if self.cfg.read_only {
            return Resp::error(403, "read-only dashboard");
        }
        let b: Body = match serde_json::from_slice(&req.body) {
            Ok(b) => b,
            Err(e) => return Resp::error(400, &format!("bad request: {e}")),
        };
        let ip = b.ip.trim().to_string();
        if ip.parse::<IpAddr>().is_err() {
            return Resp::error(400, &format!("not an IP address: {ip}"));
        }
        let jail = match b.jail {
            None => self.cfg.jails.first().cloned().unwrap_or_default(),
            Some(j) if self.cfg.jails.contains(&j) => j,
            Some(j) => return Resp::error(400, &format!("unknown jail {j}")),
        };
        let mut allow = self.cfg.allow.clone();
        allow.extend(Self::requester(req));
        let opts = enforce::Opts {
            enforce: true,
            dry_run: false,
            allow,
            audit_log: self.cfg.audit_log.clone(),
        };
        let res = if ban {
            let reason = match clean_reason(&b.reason) {
                r if r.is_empty() => "manual ban via dashboard".to_string(),
                r => format!("{r} (via dashboard)"),
            };
            enforce::manual_ban(
                std::slice::from_ref(&ip),
                &reason,
                &jail,
                &opts,
                self.runner,
            )
        } else {
            enforce::unban_ips(std::slice::from_ref(&ip), &jail, &opts, self.runner)
        };
        self.overview = None;
        match res {
            Ok(0) => {
                self.bridge.logs.push(
                    "info",
                    "api",
                    &format!("{} succeeded for {ip}", if ban { "Ban" } else { "Unban" }),
                    &format!("jail={jail}"),
                );
                Resp::json(200, &json!({"ok": true, "ip": ip, "jail": jail}))
            }
            Ok(_) => {
                let why = last_error(&self.cfg.audit_log, &ip)
                    .unwrap_or_else(|| "fail2ban refused it".into());
                self.bridge.logs.push(
                    "error",
                    "api",
                    &format!("{} failed for {ip}", if ban { "Ban" } else { "Unban" }),
                    &format!("jail={jail} error={why}"),
                );
                Resp::error(502, &why)
            }
            Err(e) => {
                let msg = format!("{e:#}");
                let msg = if msg.contains("allowlisted") {
                    format!(
                        "{ip} is allowlisted (loopback, your own address, the SSH session running redguard, or --allow): nothing banned"
                    )
                } else {
                    msg
                };
                self.bridge.logs.push(
                    "warn",
                    "api",
                    &format!("{} blocked for {ip}", if ban { "Ban" } else { "Unban" }),
                    &msg,
                );
                Resp::error(400, &msg)
            }
        }
    }

    fn doctor(&mut self, refresh: bool) -> Value {
        if !refresh
            && let Some((t, v)) = &self.doctor
            && t.elapsed() < DOCTOR_TTL
        {
            return v.clone();
        }
        let mut host = doctor::Host {
            root: self.root.clone(),
            runner: &mut *self.runner,
        };
        let checks = doctor::checks(&mut host);
        let count = |l: doctor::Level| checks.iter().filter(|c| c.level == l).count();
        let v = json!({
            "high": count(doctor::Level::High),
            "warn": count(doctor::Level::Warn),
            "skipped": count(doctor::Level::Skip),
            "checks": checks,
            "time": unix_now(),
        });
        self.doctor = Some((Instant::now(), v.clone()));
        v
    }

    fn fim_status(&mut self, refresh: bool) -> Option<Value> {
        let baseline = self.cfg.fim_baseline.clone()?;
        if !refresh
            && let Some((t, v)) = &self.fim
            && t.elapsed() < DOCTOR_TTL
        {
            return Some(v.clone());
        }
        let v = match fim::inspect_baseline(&baseline) {
            Ok((recorded, changes)) => json!({
                "baseline": baseline,
                "ok": true,
                "recorded": recorded,
                "clean": changes.is_empty(),
                "changes": changes,
                "time": unix_now(),
            }),
            Err(e) => json!({
                "baseline": baseline,
                "ok": false,
                "error": format!("{e:#}"),
                "time": unix_now(),
            }),
        };
        self.fim = Some((Instant::now(), v.clone()));
        Some(v)
    }

    fn webshell_status(&mut self, refresh: bool) -> Option<Value> {
        if self.cfg.web_roots.is_empty() {
            return None;
        }
        if !refresh
            && let Some((t, v)) = &self.webshell
            && t.elapsed() < DOCTOR_TTL
        {
            return Some(v.clone());
        }
        let dirs: Vec<String> = if self.cfg.upload_dirs.is_empty() {
            webwatch::DEFAULT_UPLOAD_DIRS
                .iter()
                .map(|s| s.to_string())
                .collect()
        } else {
            self.cfg
                .upload_dirs
                .iter()
                .map(|d| webwatch::dir_pattern(d))
                .collect()
        };
        let (found, unreadable) = webshell::scan(&self.cfg.web_roots, &dirs);
        let v = json!({
            "roots": self.cfg.web_roots,
            "ok": true,
            "total": found.len(),
            "findings": found.iter().take(100).collect::<Vec<_>>(),
            "unreadable": unreadable.len(),
            "time": unix_now(),
        });
        self.webshell = Some((Instant::now(), v.clone()));
        Some(v)
    }

    fn overview(&mut self, refresh: bool) -> Value {
        let ttl = Duration::from_secs(
            self.admin
                .current_settings()
                .overview_ttl_secs
                .clamp(2, 300)
                .max(OVERVIEW_TTL.as_secs().min(5)),
        );
        if !refresh
            && let Some((t, v)) = &self.overview
            && t.elapsed() < ttl
        {
            return v.clone();
        }
        self.bridge
            .logs
            .push("info", "scan", "Running guard overview refresh", "");
        let doctor = self.doctor(refresh);
        let mut jails = Vec::new();
        for j in self.cfg.jails.clone() {
            jails.push(match enforce::bans(&j, &self.cfg.audit_log, self.runner) {
                Ok(b) => json!({"jail": j, "ok": true, "bans": b}),
                Err(e) => {
                    json!({"jail": j, "ok": false, "error": jail_error(&j, &format!("{e:#}"))})
                }
            });
        }
        let web = match read_tail(&self.cfg.access_log, LOG_TAIL) {
            Ok(text) => {
                let t = if self.cfg.strict_ai {
                    webwatch::Thresholds::STRICT_AI
                } else {
                    WEB_T
                };
                let rules = webwatch::Rules::with_deception(
                    self.cfg.login_paths.clone(),
                    self.cfg.upload_dirs.clone(),
                    self.cfg.honeypot_paths.clone(),
                    self.cfg.honey_prompts,
                );
                let found = webwatch::offenders(&text, t, &rules);
                let list: Vec<Value> = found
                    .iter()
                    .take(100)
                    .map(|o| {
                        let mut v = serde_json::to_value(o).unwrap_or_default();
                        v["reason"] = json!(o.reason(t));
                        v
                    })
                    .collect();
                json!({"log": self.cfg.access_log, "ok": true, "total": found.len(), "offenders": list})
            }
            Err(e) => json!({"log": self.cfg.access_log, "ok": false, "error": format!("{e:#}")}),
        };
        let ssh = if self.cfg.journal {
            match sshwatch::read_journal() {
                Ok(text) => {
                    let found = sshwatch::offenders(&text, SSH_THRESHOLD);
                    json!({
                        "log": "journald (ssh/sshd)", "ok": true, "total": found.len(),
                        "offenders": found.iter().take(100).collect::<Vec<_>>(),
                    })
                }
                Err(e) => {
                    json!({"log": "journald (ssh/sshd)", "ok": false, "error": format!("{e:#}")})
                }
            }
        } else {
            match read_tail(&self.cfg.auth_log, LOG_TAIL) {
                Ok(text) => {
                    let found = sshwatch::offenders(&text, SSH_THRESHOLD);
                    json!({
                        "log": self.cfg.auth_log, "ok": true, "total": found.len(),
                        "offenders": found.iter().take(100).collect::<Vec<_>>(),
                    })
                }
                Err(e) => json!({"log": self.cfg.auth_log, "ok": false, "error": format!("{e:#}")}),
            }
        };
        let fim = self.fim_status(refresh);
        let webshell = self.webshell_status(refresh);
        let self_check = self.self_check_status(refresh);
        let v = json!({
            "host": hostname(),
            "time": unix_now(),
            "read_only": self.cfg.read_only,
            "strict_ai": self.cfg.strict_ai,
            "honey_prompts": self.cfg.honey_prompts,
            "enforce": self.cfg.enforce_default,
            "allow": self.cfg.allow,
            "doctor": doctor,
            "jails": jails,
            "web": web,
            "ssh": ssh,
            "fim": fim,
            "webshell": webshell,
            "self_check": self_check,
            "actions": recent_actions(&self.cfg.audit_log, 50),
        });
        let web_total = v["web"]["total"].as_u64().unwrap_or(0);
        let ssh_total = v["ssh"]["total"].as_u64().unwrap_or(0);
        let doc_high = v["doctor"]["high"].as_u64().unwrap_or(0);
        self.bridge.logs.push(
            "info",
            "scan",
            "Guard scan complete",
            &format!("web={web_total} ssh={ssh_total} doctor_high={doc_high}"),
        );
        self.overview = Some((Instant::now(), v.clone()));
        v
    }

    fn self_check_status(&mut self, refresh: bool) -> Value {
        if !refresh
            && let Some((t, v)) = &self.self_check
            && t.elapsed() < DOCTOR_TTL
        {
            return v.clone();
        }
        let v = match std::env::current_exe() {
            Ok(exe) => {
                let extra: Vec<PathBuf> = self
                    .cfg
                    .config_path
                    .iter()
                    .filter(|p| p.is_file())
                    .cloned()
                    .collect();
                match self_check::build_report(&exe, &extra, None) {
                    Ok(rep) => serde_json::to_value(rep).unwrap_or_default(),
                    Err(e) => json!({ "ok": false, "error": format!("{e:#}") }),
                }
            }
            Err(e) => json!({ "ok": false, "error": format!("{e:#}") }),
        };
        self.self_check = Some((Instant::now(), v.clone()));
        v
    }
}

fn agent_json_post<T: DeserializeOwned, R: serde::Serialize>(
    body: &[u8],
    f: impl FnOnce(T) -> Result<R>,
) -> Resp {
    let parsed: T = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return Resp::error(400, &format!("bad request: {e}")),
    };
    agent_result(f(parsed))
}

fn agent_result<R: serde::Serialize>(res: Result<R>) -> Resp {
    match res {
        Ok(val) => match serde_json::to_value(val) {
            Ok(v) => Resp::json(200, &v),
            Err(e) => Resp::error(500, &format!("encode error: {e}")),
        },
        Err(e) => Resp::error(400, &format!("{e:#}")),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// fail2ban's answer when a jail can't be read, without its log prefix.
fn jail_error(jail: &str, e: &str) -> String {
    if e.contains("does not exist") || e.contains("NOK: ('") {
        format!("fail2ban has no jail \"{jail}\": see \"fail2ban jail\" in redguard's README")
    } else if e.contains("Permission denied") || e.contains("you must be root") {
        "can't talk to fail2ban: run redguard web as root".into()
    } else if e.contains("Is fail2ban running") || e.contains("Failed to access socket") {
        "fail2ban is not running".into()
    } else if e.contains("running fail2ban-client") {
        "fail2ban is not installed".into()
    } else {
        first_line(e)
    }
}

fn first_line(s: &str) -> String {
    s.split(['\n', ';']).next().unwrap_or(s).trim().to_string()
}

/// The newest `n` audit records, newest first.
pub(crate) fn recent_actions(audit_log: &Path, n: usize) -> Vec<Value> {
    let Ok(text) = read_tail(audit_log, 1024 * 1024) else {
        return Vec::new();
    };
    text.lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .take(n)
        .collect()
}

/// The error of the newest failed action on `ip`, from the audit log.
fn last_error(audit_log: &Path, ip: &str) -> Option<String> {
    recent_actions(audit_log, 20)
        .into_iter()
        .find(|v| v["target"] == ip)
        .filter(|v| v["ok"] == false)
        .and_then(|v| v["error"].as_str().map(first_line))
}

// --------------------------------------------------------------- serve

/// The login token: read from `path`, or created there (random, mode 600).
fn load_or_create_token(path: &Path) -> Result<(String, bool)> {
    match fs::read_to_string(path) {
        Ok(t) => {
            let t = t.trim().to_string();
            if t.len() < 32 {
                bail!(
                    "{} holds a token shorter than 32 characters: delete it to get a random one",
                    path.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                    eprintln!(
                        "redguard web: {} can be read by other users: chmod 600 it",
                        path.display()
                    );
                }
            }
            Ok((t, false))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let t = random_hex()?;
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).with_context(|| {
                    format!("creating {} (or pass --token-file)", dir.display())
                })?;
            }
            let mut o = OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o
                .open(path)
                .with_context(|| format!("creating {} (or pass --token-file)", path.display()))?;
            writeln!(f, "{t}")?;
            Ok((t, true))
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn to_req(rq: &mut tiny_http::Request) -> Result<Req, Resp> {
    let mut body = Vec::new();
    rq.as_reader()
        .take(BODY_MAX as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| Resp::error(400, "unreadable body"))?;
    if body.len() > BODY_MAX {
        return Err(Resp::error(413, "request too large"));
    }
    Ok(Req {
        method: rq.method().as_str().to_ascii_uppercase(),
        url: rq.url().to_string(),
        headers: rq
            .headers()
            .iter()
            .map(|h| {
                (
                    h.field.as_str().as_str().to_ascii_lowercase(),
                    h.value.as_str().to_string(),
                )
            })
            .collect(),
        body,
        peer: rq.remote_addr().map(|a| a.ip()),
    })
}

fn respond(rq: tiny_http::Request, r: Resp) {
    let mut out = tiny_http::Response::from_data(r.body).with_status_code(r.status);
    for (k, v) in r.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            out.add_header(h);
        }
    }
    let _ = rq.respond(out);
}

pub fn serve(cfg: Config) -> Result<u8> {
    if !cfg.listen.ip().is_loopback() && !cfg.allow_remote {
        bail!(
            "{} is not a loopback address. The dashboard speaks plain HTTP, so the token would cross the network unencrypted: use an SSH tunnel or an HTTPS reverse proxy, or pass --allow-remote",
            cfg.listen
        );
    }
    enforce::allowlist(&cfg.allow)?;
    if cfg.jails.is_empty() {
        bail!("give at least one --jail");
    }
    let (token, created) = load_or_create_token(&cfg.token_file)?;
    let server = tiny_http::Server::http(cfg.listen)
        .map_err(|e| anyhow!("listening on {}: {e}", cfg.listen))?;
    let addr = cfg.listen;
    eprintln!("redguard web: listening on http://{addr}/");
    eprintln!(
        "  login token: {} ({}read it with `sudo cat {}`)",
        cfg.token_file.display(),
        if created { "just created; " } else { "" },
        cfg.token_file.display()
    );
    if addr.ip().is_loopback() {
        eprintln!(
            "  from your computer: ssh -L {p}:127.0.0.1:{p} <this server>, then open http://127.0.0.1:{p}/",
            p = addr.port()
        );
    } else {
        eprintln!(
            "  WARNING: plain HTTP on {addr}: anyone on the path can read the token. Prefer an SSH tunnel or HTTPS."
        );
    }
    if cfg.read_only {
        eprintln!("  read-only: ban and unban are off");
    }
    // Bodies are read and responses written on their own threads, so a
    // client that stalls mid-request holds up only itself; `State` runs on
    // a dedicated 8 MiB stack thread (safe on Windows 1 MB main-thread default)
    // and handles one complete request at a time.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let req = to_req(&mut rq);
                let _ = tx.send((rq, req));
            });
        }
    });
    let state_handle = std::thread::Builder::new()
        .name("redguard-web-state".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut runner = enforce::System;
            let mut state = State::new(cfg, token, &mut runner, PathBuf::from("/"));
            for (rq, req) in rx {
                let resp = match req {
                    Ok(req) => state.handle(&req),
                    Err(r) => harden(r),
                };
                std::thread::spawn(move || respond(rq, resp));
            }
        })
        .map_err(|e| anyhow!("spawning web state thread: {e}"))?;
    let _ = state_handle.join();
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records commands; `fail2ban-client status <jail>` lists `banned`.
    struct Fake {
        ran: Vec<String>,
        banned: Vec<String>,
    }

    impl Runner for Fake {
        fn run(&mut self, argv: &[String]) -> Result<String> {
            let cmd = argv.join(" ");
            self.ran.push(cmd.clone());
            if cmd.starts_with("fail2ban-client status") {
                return Ok(format!(
                    "Status for the jail\n`- Banned IP list:\t{}\n",
                    self.banned.join(" ")
                ));
            }
            if cmd.starts_with("fail2ban-client set") {
                return Ok("1".into());
            }
            bail!("running {}: No such file or directory", argv[0])
        }
    }

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn cfg(dir: &Path) -> Config {
        Config {
            listen: "127.0.0.1:8765".parse().unwrap(),
            allow_remote: false,
            hosts: vec!["guard.example.com".into()],
            token_file: dir.join("token"),
            access_log: dir.join("access.log"),
            auth_log: dir.join("auth.log"),
            jails: vec!["redguard".into(), "sshd".into()],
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
            config_path: Some(dir.join("redguard.toml")),
            enforce_default: false,
        }
    }

    fn req(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Req {
        let mut h: Vec<(String, String)> = vec![("host".into(), "127.0.0.1:8765".into())];
        for (k, v) in headers {
            h.retain(|(n, _)| n != k);
            h.push((k.to_string(), v.to_string()));
        }
        Req {
            method: method.into(),
            url: url.into(),
            headers: h,
            body: body.as_bytes().to_vec(),
            peer: Some("127.0.0.1".parse().unwrap()),
        }
    }

    fn header<'r>(r: &'r Resp, name: &str) -> Option<&'r str> {
        r.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Logs in; returns the cookie header value and the CSRF token.
    fn login(st: &mut State) -> (String, String) {
        let r = st.handle(&req("POST", "/login", &[], &format!("token={TOKEN}")));
        assert_eq!(r.status, 303);
        assert_eq!(header(&r, "location"), Some("/"));
        let set = header(&r, "set-cookie").unwrap();
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
        let cookie = set.split(';').next().unwrap().to_string();
        let r = st.handle(&req("GET", "/api/session", &[("cookie", &cookie)], ""));
        assert_eq!(r.status, 200);
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        (cookie, v["csrf"].as_str().unwrap().to_string())
    }

    #[test]
    fn needs_login_and_right_host() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into());
        assert_eq!(st.handle(&req("GET", "/", &[], "")).status, 303);
        assert_eq!(st.handle(&req("GET", "/api/overview", &[], "")).status, 401);
        let r = st.handle(&req("GET", "/login", &[], ""));
        assert_eq!(r.status, 200);
        assert!(
            header(&r, "content-security-policy")
                .unwrap()
                .contains("script-src 'self'")
        );
        // DNS rebinding: a foreign Host is refused before anything else.
        let evil = req("GET", "/login", &[("host", "evil.example:8765")], "");
        assert_eq!(st.handle(&evil).status, 421);
        for ok in [
            "localhost:9999",
            "[::1]:8765",
            "guard.example.com",
            "127.0.0.1",
        ] {
            assert_eq!(
                st.handle(&req("GET", "/login", &[("host", ok)], "")).status,
                200,
                "{ok}"
            );
        }
        // Wrong token: back to the login page, and the page says so.
        let r = st.handle(&req("POST", "/login", &[], "token=nope"));
        assert_eq!(header(&r, "location"), Some("/login?failed=1"));
        let r = st.handle(&req("GET", "/login?failed=1", &[], ""));
        assert!(String::from_utf8_lossy(&r.body).contains("Wrong token"));
        // Login from another site, or from an opaque origin, is refused.
        for origin in ["https://evil.example", "null"] {
            let r = st.handle(&req(
                "POST",
                "/login",
                &[("origin", origin)],
                &format!("token={TOKEN}"),
            ));
            assert_eq!(r.status, 403, "{origin}");
        }
        // Browsers send `Origin: null` on POSTs under `no-referrer`: the
        // policy must let our own origin through.
        assert_eq!(header(&r, "referrer-policy"), Some("same-origin"));
    }

    #[test]
    fn login_attempts_are_limited() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into());
        for _ in 0..LOGIN_FAILS {
            st.handle(&req("POST", "/login", &[], "token=x"));
        }
        let r = st.handle(&req("POST", "/login", &[], &format!("token={TOKEN}")));
        assert_eq!(r.status, 429);
        // Another client is not locked out, nor one named by a local proxy.
        let mut other = req("POST", "/login", &[], &format!("token={TOKEN}"));
        other.peer = Some("192.0.2.10".parse().unwrap());
        assert_eq!(st.handle(&other).status, 303);
        let proxied = req(
            "POST",
            "/login",
            &[("x-real-ip", "198.51.100.20")],
            &format!("token={TOKEN}"),
        );
        assert_eq!(st.handle(&proxied).status, 303);
        // The token is never read from a URL.
        let r = st.handle(&req("GET", &format!("/login?token={TOKEN}"), &[], ""));
        assert_eq!(r.status, 200);
        assert!(header(&r, "set-cookie").is_none());
    }

    #[test]
    fn overview_and_ban_flow() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("access.log"),
            "203.0.113.7 - - [08/Dec/2026:10:00:00 +0000] \"GET /?id=1%27%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\" 200 5 \"-\" \"<script>alert(1)</script>\"\n".repeat(3),
        )
        .unwrap();
        fs::write(
            dir.path().join("auth.log"),
            "Dec  8 10:00:00 h sshd[1]: Failed password for root from 198.51.100.4 port 22 ssh2\n"
                .repeat(6),
        )
        .unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec!["198.51.100.9".into()],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into());
        let (cookie, csrf) = login(&mut st);
        let r = st.handle(&req("GET", "/api/overview", &[("cookie", &cookie)], ""));
        assert_eq!(r.status, 200);
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["web"]["offenders"][0]["ip"], "203.0.113.7");
        assert_eq!(v["ssh"]["offenders"][0]["ip"], "198.51.100.4");
        assert_eq!(v["jails"][0]["bans"][0]["ip"], "198.51.100.9");
        assert!(v["doctor"]["checks"].is_array());

        let ban = |ip: &str| {
            format!(
                "{{\"ip\":\"{ip}\",\"jail\":\"redguard\",\"reason\":\"sqli\\u0007 from panel\"}}"
            )
        };
        // No CSRF token, a wrong one, or another site's Origin: refused.
        let r = st.handle(&req(
            "POST",
            "/api/ban",
            &[("cookie", &cookie)],
            &ban("203.0.113.7"),
        ));
        assert_eq!(r.status, 403);
        let r = st.handle(&req(
            "POST",
            "/api/ban",
            &[("cookie", &cookie), ("x-csrf-token", "x")],
            &ban("203.0.113.7"),
        ));
        assert_eq!(r.status, 403);
        let r = st.handle(&req(
            "POST",
            "/api/ban",
            &[
                ("cookie", &cookie),
                ("x-csrf-token", &csrf),
                ("origin", "http://evil.example"),
            ],
            &ban("203.0.113.7"),
        ));
        assert_eq!(r.status, 403);
        // The real thing.
        let ok = [
            ("cookie", cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
            ("origin", "http://127.0.0.1:8765"),
        ];
        let r = st.handle(&req("POST", "/api/ban", &ok, &ban("203.0.113.7")));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(
            audit.contains("\"reason\":\"sqli  from panel (via dashboard)\""),
            "{audit}"
        );
        // Allowlisted (--allow 192.0.2.0/24), own address, unknown jail, junk.
        for (body, status) in [
            (ban("192.0.2.5"), 400),
            (ban("127.0.0.1"), 400),
            (
                "{\"ip\":\"203.0.113.8\",\"jail\":\"other\"}".to_string(),
                400,
            ),
            ("{\"ip\":\"not-an-ip; reboot\"}".to_string(), 400),
        ] {
            assert_eq!(
                st.handle(&req("POST", "/api/ban", &ok, &body)).status,
                status,
                "{body}"
            );
        }
        // Behind a local proxy, the client it names is never banned.
        let mut proxied = ok.to_vec();
        proxied.push(("x-forwarded-for", "203.0.113.50"));
        assert_eq!(
            st.handle(&req("POST", "/api/ban", &proxied, &ban("203.0.113.50")))
                .status,
            400
        );
        let r = st.handle(&req(
            "POST",
            "/api/unban",
            &ok,
            "{\"ip\":\"198.51.100.9\",\"jail\":\"redguard\"}",
        ));
        assert_eq!(r.status, 200);
        drop(st);
        let sets: Vec<&String> = f.ran.iter().filter(|c| c.contains(" set ")).collect();
        assert_eq!(
            sets,
            vec![
                "fail2ban-client set redguard banip 203.0.113.7",
                "fail2ban-client set redguard unbanip 198.51.100.9"
            ]
        );
    }

    #[test]
    fn read_only_and_logout() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg(dir.path());
        c.read_only = true;
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(c, TOKEN.into(), &mut f, dir.path().into());
        let (cookie, csrf) = login(&mut st);
        let ok = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
        let r = st.handle(&req("POST", "/api/ban", &ok, "{\"ip\":\"203.0.113.7\"}"));
        assert_eq!(r.status, 403);
        assert_eq!(st.handle(&req("POST", "/logout", &ok, "")).status, 200);
        let r = st.handle(&req("GET", "/api/overview", &[("cookie", &cookie)], ""));
        assert_eq!(r.status, 401, "the session is gone");
    }

    #[test]
    fn token_file_is_created_private() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/web.token");
        let (t, created) = load_or_create_token(&p).unwrap();
        assert!(created && t.len() == 64);
        assert_eq!(load_or_create_token(&p).unwrap(), (t, false));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::write(&p, "short").unwrap();
        assert!(load_or_create_token(&p).is_err());
    }

    #[test]
    fn jail_errors() {
        let e = "2026-12-08 04:15:58,493 fail2ban [5989]: ERROR NOK: ('sshd',); Sorry but the jail 'sshd' does not exist (exit status: 255)";
        assert!(jail_error("sshd", e).starts_with("fail2ban has no jail \"sshd\""));
        assert_eq!(
            jail_error("x", "running fail2ban-client: No such file or directory"),
            "fail2ban is not installed"
        );
    }

    #[test]
    fn overview_includes_fim_and_webshell_when_configured() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("www");
        fs::create_dir(&watched).unwrap();
        fs::write(watched.join("index.php"), "<?php echo 'hi'; ?>").unwrap();
        let baseline = dir.path().join("fim.json");
        fim::init(&baseline, std::slice::from_ref(&watched)).unwrap();
        // Modify a file and drop a web shell after baseline.
        fs::write(watched.join("index.php"), "<?php echo 'changed'; ?>").unwrap();
        fs::write(watched.join("shell.php"), "<?php eval($_POST['x']); ?>").unwrap();

        let mut c = cfg(dir.path());
        c.fim_baseline = Some(baseline);
        c.web_roots = vec![watched];
        let mut r = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut s = State::new(c, TOKEN.into(), &mut r, dir.path().to_path_buf());
        let (cookie, _csrf) = login(&mut s);

        let ov = s.handle(&req("GET", "/api/overview", &[("cookie", &cookie)], ""));
        assert_eq!(ov.status, 200);
        let body: Value = serde_json::from_slice(&ov.body).unwrap();
        assert_eq!(body["fim"]["ok"], true);
        assert_eq!(body["fim"]["clean"], false);
        assert_eq!(
            body["fim"]["changes"]["modified"].as_array().unwrap().len(),
            1
        );
        assert_eq!(body["fim"]["changes"]["added"].as_array().unwrap().len(), 1);
        assert_eq!(body["webshell"]["ok"], true);
        assert_eq!(body["webshell"]["total"], 1);
    }

    #[test]
    fn helpers() {
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"ab", b"abc"));
        assert_eq!(clean_reason(" a\nb\u{7} "), "a b");
        assert_eq!(clean_reason(&"x".repeat(500)).len(), 200);
        assert_eq!(
            form_value(b"a=1&token=ab%2Bc", "token").as_deref(),
            Some("ab+c")
        );
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("log");
        fs::write(&p, "first line\nsecond\nthird\n").unwrap();
        assert_eq!(read_tail(&p, 12).unwrap(), "third\n");
        assert_eq!(read_tail(&p, 1000).unwrap(), "first line\nsecond\nthird\n");
    }
    #[test]
    fn config_endpoint_updates_and_persists_redguard_toml() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into());
        let (cookie, csrf) = login(&mut st);

        let r = st.handle(&req("GET", "/api/config", &[("cookie", &cookie)], ""));
        assert_eq!(r.status, 200);
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["strict_ai"], false);

        let ok_hdrs = [
            ("cookie", cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
            ("host", "127.0.0.1:8765"),
        ];
        let payload = r#"{"strict_ai":true,"honey_prompts":true,"enforce":true,"honeypot_paths":["/admin-backup","/.env.bak"]}"#;
        let r2 = st.handle(&req("POST", "/api/config", &ok_hdrs, payload));
        assert_eq!(r2.status, 200);
        let saved: Value = serde_json::from_slice(&r2.body).unwrap();
        assert_eq!(saved["strict_ai"], true);
        assert_eq!(saved["enforce"], true);

        let loaded = config::RedguardConfig::load(&dir.path().join("redguard.toml")).unwrap();
        assert!(loaded.strict_ai);
        assert!(loaded.enforce);
        assert_eq!(loaded.honeypot_paths, vec!["/admin-backup", "/.env.bak"]);
    }

    #[test]
    fn agent_endpoints_require_auth_csrf_and_enforce_csp_invariants() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into());
        assert_eq!(
            st.handle(&req("GET", "/api/agent/state", &[], "")).status,
            401
        );
        assert_eq!(
            st.handle(&req("GET", "/static/redguard.png", &[], ""))
                .status,
            200
        );

        let (cookie, csrf) = login(&mut st);
        let r = st.handle(&req("GET", "/api/agent/state", &[("cookie", &cookie)], ""));
        assert_eq!(r.status, 200);
        let snap: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(snap["agents"].as_array().unwrap().len(), 4);
        assert!(snap["tools"].as_array().unwrap().len() >= 10);

        // Missing CSRF must fail with 403
        let r_no_csrf = st.handle(&req(
            "POST",
            "/api/agent/skills",
            &[("cookie", &cookie)],
            r#"{"id":"x","name":"X","description":"d","prompt":"p"}"#,
        ));
        assert_eq!(r_no_csrf.status, 403);

        // Valid CSRF + Origin works for skills, MCP, governance, and tool playground
        let ok = [
            ("cookie", cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
            ("origin", "http://localhost:8765"),
            ("host", "localhost:8765"),
        ];
        let sk = st.handle(&req(
            "POST",
            "/api/agent/skills",
            &ok,
            r#"{"id":"custom-hunt","name":"Custom Hunt","description":"d","prompt":"check logs"}"#,
        ));
        assert_eq!(sk.status, 200);

        let tl = st.handle(&req(
            "POST",
            "/api/agent/tools/run",
            &ok,
            r#"{"tool":"inspect_payload_crs","args":{"target":"/?id=1%27%20UNION%20SELECT%201","ua":"artex"}}"#,
        ));
        assert_eq!(tl.status, 200);
        let tl_val: Value = serde_json::from_slice(&tl.body).unwrap();
        assert_eq!(tl_val["crs"]["exceeded"], true);

        // Security invariant checks on static web assets (no innerHTML / inline JS)
        assert!(!APP_JS.contains("innerHTML") && !APP_JS.contains("outerHTML"));
        assert!(!APP_JS.contains("eval("));
        assert!(!INDEX.contains("<script>") && !LOGIN.contains("<script>"));
    }

    #[test]
    fn agent_chat_approval_flow_executes_or_denies_ban() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into())
            .with_agent_runner(Box::new(Fake {
                ran: vec![],
                banned: vec![],
            }));
        let (cookie, csrf) = login(&mut st);
        let ok = [
            ("cookie", cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
            ("origin", "http://127.0.0.1:8765"),
        ];

        // Switch LLM to built-in deterministic orchestrator
        let llm_r = st.handle(&req(
            "POST",
            "/api/agent/llm",
            &ok,
            r#"{"provider":"builtin","endpoint":"","model":"builtin"}"#,
        ));
        assert_eq!(llm_r.status, 200);

        // Switch to supervised mode to verify human-in-the-loop approval flow
        let gov_r = st.handle(&req(
            "POST",
            "/api/agent/governance",
            &ok,
            r#"{"autonomous_mode":false,"require_approval_ban":true,"require_approval_config":true,"require_approval_notify":false,"mask_secrets_for_llm":true,"allowlist_enforced":true,"max_steps_per_task":8}"#,
        ));
        assert_eq!(gov_r.status, 200);

        // Ask team to ban an external attacker IP -> should pause awaiting human approval
        let send_r = st.handle(&req(
            "POST",
            "/api/agent/chat/send",
            &ok,
            r#"{"message":"please ban 203.0.113.77"}"#,
        ));
        assert_eq!(send_r.status, 200);

        let mut approval_id = None;
        for _ in 0..80 {
            let s_r = st.handle(&req("GET", "/api/agent/state", &[("cookie", &cookie)], ""));
            let snap: Value = serde_json::from_slice(&s_r.body).unwrap();
            if let Some(a) = snap["approvals"]
                .as_array()
                .and_then(|arr| arr.iter().find(|x| x["status"] == "pending"))
            {
                approval_id = a["id"].as_str().map(String::from);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let aid = approval_id.expect("expected pending ban_ip approval");

        // Approve and wait for completion
        let dec = st.handle(&req(
            "POST",
            "/api/agent/approvals",
            &ok,
            &format!(r#"{{"id":"{aid}","decision":"approved"}}"#),
        ));
        assert_eq!(dec.status, 200);

        let mut completed = false;
        for _ in 0..80 {
            let s_r = st.handle(&req("GET", "/api/agent/state", &[("cookie", &cookie)], ""));
            let snap: Value = serde_json::from_slice(&s_r.body).unwrap();
            if snap["tasks"][0]["status"] == "completed" {
                completed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(completed, "agent task should complete after approval");
        let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("203.0.113.77"), "audit log: {audit}");
    }

    #[test]
    fn admin_endpoints_enforce_auth_csrf_masking_scope_and_workspace_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_report = dir.path().join("evidence.json");
        fs::write(
            &workspace_report,
            "{\"secret\":\"sk-proj-secret1234567890\",\"hook\":\"https://hooks.slack.com/services/T1/B2/SECRET\"}\n",
        )
        .unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into());
        // Require auth
        assert_eq!(
            st.handle(&req("GET", "/api/admin/state", &[], "")).status,
            401
        );

        let (cookie, csrf) = login(&mut st);
        let ok = [
            ("cookie", cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
            ("origin", "http://127.0.0.1:8765"),
        ];

        // CSRF required on POST
        assert_eq!(
            st.handle(&req(
                "POST",
                "/api/admin/assets/sync",
                &[("cookie", cookie.as_str())],
                "",
            ))
            .status,
            403
        );

        // External http webhook rejected, https allowed and masked to host
        assert_eq!(
            st.handle(&req(
                "POST",
                "/api/admin/webhooks",
                &ok,
                r#"{"name":"ext","kind":"slack","url":"http://hooks.slack.com/services/A/B/C"}"#,
            ))
            .status,
            400
        );
        let wh_r = st.handle(&req(
            "POST",
            "/api/admin/webhooks",
            &ok,
            r#"{"name":"soc","kind":"slack","url":"https://hooks.slack.com/services/T1/B2/SECRETXYZ","min_severity":"high","enabled":true}"#,
        ));
        assert_eq!(wh_r.status, 200);
        let wh_body = String::from_utf8_lossy(&wh_r.body);
        assert!(wh_body.contains("https://hooks.slack.com/***"));
        assert!(!wh_body.contains("SECRETXYZ"));

        // Chatbot masks bot tokens
        let cb_r = st.handle(&req(
            "POST",
            "/api/admin/chatbot",
            &ok,
            r#"{"telegram_enabled":true,"telegram_bot_token":"123456:AAFakeSecretToken999","telegram_chat_id":"-100999","line_enabled":false,"slack_enabled":true,"slack_webhook_url":"https://hooks.slack.com/services/T1/B2/SLACKTOK"}"#,
        ));
        assert_eq!(cb_r.status, 200);
        let cb_body = String::from_utf8_lossy(&cb_r.body);
        assert!(!cb_body.contains("AAFakeSecretToken999"));
        assert!(!cb_body.contains("SLACKTOK"));

        // System settings rejects scope expansion fields
        assert_eq!(
            st.handle(&req(
                "POST",
                "/api/admin/settings",
                &ok,
                r#"{"default_check_mode":"strict_ai","online_lookup_enabled":false,"external_tools_enabled":false,"log_retention_limit":200,"overview_ttl_secs":15,"language":"th","theme":"slate","access_log":"/etc/shadow"}"#,
            ))
            .status,
            400
        );
        assert_eq!(
            st.handle(&req(
                "POST",
                "/api/admin/settings",
                &ok,
                r#"{"default_check_mode":"strict_ai","online_lookup_enabled":false,"external_tools_enabled":false,"log_retention_limit":200,"overview_ttl_secs":15,"language":"th","theme":"slate"}"#,
            ))
            .status,
            200
        );

        // Workspace traversal and token file blocked; allowed file masks secrets
        assert_eq!(
            st.handle(&req(
                "GET",
                "/api/admin/workspace/file?path=../etc/passwd",
                &[("cookie", cookie.as_str())],
                "",
            ))
            .status,
            400
        );
        assert_eq!(
            st.handle(&req(
                "GET",
                "/api/admin/workspace/file?path=token",
                &[("cookie", cookie.as_str())],
                "",
            ))
            .status,
            400
        );
        let wf = st.handle(&req(
            "GET",
            "/api/admin/workspace/file?path=evidence.json",
            &[("cookie", cookie.as_str())],
            "",
        ));
        assert_eq!(wf.status, 200);
        let wf_body = String::from_utf8_lossy(&wf.body);
        assert!(!wf_body.contains("sk-proj-secret1234567890"));
        assert!(!wf_body.contains("T1/B2/SECRET"));

        // Asset sync succeeds read-only & logs never leak secrets
        let sync_r = st.handle(&req("POST", "/api/admin/assets/sync", &ok, ""));
        assert_eq!(sync_r.status, 200);

        let admin_state = st.handle(&req(
            "GET",
            "/api/admin/state",
            &[("cookie", cookie.as_str())],
            "",
        ));
        assert_eq!(admin_state.status, 200);
        let state_txt = String::from_utf8_lossy(&admin_state.body);
        assert!(!state_txt.contains("SECRETXYZ"));
        assert!(!state_txt.contains("AAFakeSecretToken999"));
        assert!(!state_txt.contains("SLACKTOK"));
    }

    #[test]
    fn autonomous_chat_executes_thai_and_english_plans_schedules_and_guardrails() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into())
            .with_agent_runner(Box::new(Fake {
                ran: vec![],
                banned: vec![],
            }));
        let (cookie, csrf) = login(&mut st);
        let ok = [
            ("cookie", cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
            ("origin", "http://127.0.0.1:8765"),
        ];

        assert_eq!(
            st.handle(&req(
                "POST",
                "/api/agent/llm",
                &ok,
                r#"{"provider":"builtin","endpoint":"","model":"builtin"}"#,
            ))
            .status,
            200
        );

        let wait_idle = |st: &mut State<'_>| -> Value {
            for _ in 0..80 {
                let r = st.handle(&req(
                    "GET",
                    "/api/agent/state",
                    &[("cookie", cookie.as_str())],
                    "",
                ));
                let v: Value = serde_json::from_slice(&r.body).unwrap();
                let busy = v["tasks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|t| t["status"] == "running" || t["status"] == "awaiting_approval");
                if !busy {
                    return v;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            panic!("timed out waiting for autonomous task");
        };

        // 1. Thai: scan code + sync assets
        let r1 = st.handle(&req(
            "POST",
            "/api/agent/chat/send",
            &ok,
            r#"{"message":"สแกนโค้ดแล้วซิงค์ asset"}"#,
        ));
        assert_eq!(r1.status, 200);
        let v1 = wait_idle(&mut st);
        assert_eq!(v1["tasks"][0]["status"], "completed");
        assert!(v1["recent_scans"].as_array().is_some_and(|a| !a.is_empty()));

        // 2. Thai: read error logs
        let r2 = st.handle(&req(
            "POST",
            "/api/agent/chat/send",
            &ok,
            r#"{"message":"ดู log error"}"#,
        ));
        assert_eq!(r2.status, 200);
        let v2 = wait_idle(&mut st);
        assert_eq!(v2["tasks"][0]["status"], "completed");

        // 3. Schedule via chat (quick scan every 6 hours) + cancel via API
        let r3 = st.handle(&req(
            "POST",
            "/api/agent/chat/send",
            &ok,
            r#"{"message":"สแกนทุก 6 ชั่วโมง แจ้ง telegram เมื่อมี critical ใหม่"}"#,
        ));
        assert_eq!(r3.status, 200);
        let v3 = wait_idle(&mut st);
        assert_eq!(v3["tasks"][0]["status"], "completed");
        assert_eq!(v3["schedules"].as_array().map_or(0, Vec::len), 1);

        let cancel_r = st.handle(&req("POST", "/api/autopilot/schedules/cancel", &ok, "{}"));
        assert_eq!(cancel_r.status, 200);

        // 4. Secret in chat is redacted and refused
        let r4 = st.handle(&req(
            "POST",
            "/api/agent/chat/send",
            &ok,
            r#"{"message":"ตั้ง token telegram 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw2"}"#,
        ));
        assert_eq!(r4.status, 200);
        let v4 = wait_idle(&mut st);
        let state_txt = serde_json::to_string(&v4).unwrap();
        assert!(!state_txt.contains("AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw2"));

        // 5. Out-of-scope target is blocked
        let r5 = st.handle(&req(
            "POST",
            "/api/agent/chat/send",
            &ok,
            r#"{"message":"สแกนโฮสต์ 10.0.0.5 แบบออนไลน์"}"#,
        ));
        assert_eq!(r5.status, 200);
        let v5 = wait_idle(&mut st);
        let summary = v5["tasks"][0]["summary"].as_str().unwrap_or("");
        assert!(
            summary.contains("ไม่สำเร็จ")
                || summary.contains("failed")
                || summary.contains("outside")
        );
    }

    #[test]
    fn autonomous_mode_and_external_mcp_execute_end_to_end() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let mut f = Fake {
            ran: vec![],
            banned: vec![],
        };
        let mut st = State::new(cfg(dir.path()), TOKEN.into(), &mut f, dir.path().into())
            .with_agent_runner(Box::new(Fake {
                ran: vec![],
                banned: vec![],
            }));
        let (cookie, csrf) = login(&mut st);
        let ok = [
            ("cookie", cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
            ("origin", "http://127.0.0.1:8765"),
        ];

        // 1. Default governance has autonomous_mode enabled -> ban executes without approval pause
        assert_eq!(
            st.handle(&req(
                "POST",
                "/api/agent/llm",
                &ok,
                r#"{"provider":"builtin","endpoint":"","model":"builtin"}"#,
            ))
            .status,
            200
        );
        let ban_req = st.handle(&req(
            "POST",
            "/api/agent/chat/send",
            &ok,
            r#"{"message":"please ban 203.0.113.88"}"#,
        ));
        assert_eq!(ban_req.status, 200);

        let mut completed = false;
        for _ in 0..80 {
            let s_r = st.handle(&req("GET", "/api/agent/state", &[("cookie", &cookie)], ""));
            let snap: Value = serde_json::from_slice(&s_r.body).unwrap();
            assert_eq!(snap["governance"]["autonomous_mode"], true);
            assert!(
                snap["approvals"].as_array().is_none_or(|a| a.is_empty()),
                "autonomous mode should not block on approval"
            );
            if snap["tasks"][0]["status"] == "completed" {
                completed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(completed, "autonomous ban task should complete immediately");
        let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("203.0.113.88"), "audit log: {audit}");

        // 2. Register, connect, and call a real external HTTP MCP server
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = stream.read(&mut tmp).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let clen = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + clen {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&buf);
                let (_, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let req_v: Value = serde_json::from_str(body).unwrap();
                let resp_body = match req_v["method"].as_str().unwrap_or("") {
                    "initialize" => json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}}).to_string(),
                    "notifications/initialized" => String::new(),
                    "tools/list" => json!({"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ti_check","description":"Threat intel lookup","inputSchema":{"type":"object","properties":{"ip":{"type":"string"}}}}]}}).to_string(),
                    "tools/call" => {
                        let ip = req_v["params"]["arguments"]["ip"].as_str().unwrap_or("");
                        json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":format!("malicious:{ip}")}]}}).to_string()
                    }
                    _ => "{}".into(),
                };
                let status = if resp_body.is_empty() {
                    "202 Accepted"
                } else {
                    "200 OK"
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(reply.as_bytes()).unwrap();
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });

        let add_r = st.handle(&req(
            "POST",
            "/api/agent/mcp",
            &ok,
            &format!(r#"{{"id":"ti","name":"Threat Intel","transport":"http-sse","target":"http://{addr}/mcp","enabled":true}}"#),
        ));
        assert_eq!(add_r.status, 200);

        let conn_r = st.handle(&req(
            "POST",
            "/api/agent/mcp/connect",
            &ok,
            r#"{"id":"ti"}"#,
        ));
        assert_eq!(conn_r.status, 200);
        let conn_v: Value = serde_json::from_slice(&conn_r.body).unwrap();
        assert_eq!(conn_v["tools_count"], 1);
        assert_eq!(conn_v["status"], "connected");

        let call_r = st.handle(&req(
            "POST",
            "/api/agent/mcp/call",
            &ok,
            r#"{"server_id":"ti","tool":"ti_check","args":{"ip":"198.51.100.4"}}"#,
        ));
        assert_eq!(call_r.status, 200);
        let call_v: Value = serde_json::from_slice(&call_r.body).unwrap();
        assert_eq!(call_v["content"][0]["text"], "malicious:198.51.100.4");
        srv.join().unwrap();
    }
}
