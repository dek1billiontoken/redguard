//! redguard: keep vulnerabilities out while developing, notice attacks while
//! running. Runtime checks report by default; `--enforce` (opt-in) bans
//! through fail2ban or stops processes, with the safeguards in `enforce`.

#![forbid(unsafe_code)]

mod ai_guard;
mod ci;
mod config;
mod correlate;
mod crs;
mod decoy;
mod doctor;
mod enforce;
mod evasion;
mod fim;
mod follow;
mod hook;
mod hub;
mod kernel;
mod lockfile;
mod mcp_client;
mod notify;
mod origin_guard;
mod pkg;
mod procwatch;
mod proxy;
mod self_check;
mod sshwatch;
mod supply;
mod web;
mod web_admin;
mod web_agents;
mod web_autopilot;
mod webshell;
mod webwatch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Central config file (defaults to ./redguard.toml or /etc/redguard/redguard.toml if present).
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct InitArgs {
    /// Where to write the config file (default: ./redguard.toml, or /etc/redguard/redguard.toml with --system).
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
    /// Write to /etc/redguard/redguard.toml instead of ./redguard.toml.
    #[arg(long)]
    system: bool,
    /// Enable --strict-ai preset by default (recommended against AI agents).
    #[arg(long, default_value_t = true)]
    strict_ai: bool,
    /// Enable --enforce by default in the generated config.
    #[arg(long)]
    enforce: bool,
    /// Optional webhook URL for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    /// Overwrite an existing config file.
    #[arg(long)]
    force: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ProcWatchArgs {
    /// Extra parent process names to monitor beyond the built-in web/app list (repeatable).
    #[arg(long = "parent", value_name = "NAME")]
    parents: Vec<String>,
    /// Command-line substring to allowlist (repeatable, case-insensitive).
    #[arg(long = "allow-cmd", value_name = "TEXT")]
    allow_cmds: Vec<String>,
    #[arg(long)]
    json: bool,
    /// Watch /proc continuously instead of a single scan.
    #[arg(long)]
    follow: bool,
    /// Poll interval in milliseconds when using --follow.
    #[arg(long, default_value_t = 250)]
    interval_ms: u64,
    /// With --enforce: stop (freeze, reversible) or kill (default: stop).
    #[arg(long, value_enum)]
    signal: Option<enforce::Signal>,
    /// Optional HTTP/HTTPS webhook URL (Slack, Discord, or generic JSON) for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[command(flatten)]
    enforce: enforce::Opts,
}

#[derive(Args)]
struct CheckPkgArgs {
    /// npm, PyPI, crates.io, RubyGems, Go, Maven, NuGet, Packagist
    ecosystem: String,
    name: String,
    /// Version to check vulnerabilities for (default: any).
    #[arg(long)]
    version: Option<String>,
    /// Skip the OSV and registry lookups (look-alike check only).
    #[arg(long)]
    offline: bool,
    /// Block a version published more recently than this (npm, PyPI):
    /// e.g. 72h, 3d; 0 turns it off.
    #[arg(long, default_value = "3d")]
    min_age: String,
}

#[derive(Args)]
struct CheckLockArgs {
    /// Lock files, or directories holding them (default: here).
    /// package-lock.json, yarn.lock, pnpm-lock.yaml, requirements*.txt,
    /// poetry.lock, uv.lock, Pipfile.lock, Cargo.lock, composer.lock,
    /// Gemfile.lock.
    #[arg(default_value = ".")]
    paths: Vec<PathBuf>,
    /// Block versions published more recently than this: e.g. 72h, 3d;
    /// 0 turns it off.
    #[arg(long, default_value = "3d")]
    min_age: String,
    /// Package allowed a version newer than --min-age, e.g. for an
    /// urgent security fix (repeatable).
    #[arg(long = "allow-new", value_name = "NAME")]
    allow_new: Vec<String>,
    /// No network: list install scripts and unpinned entries only.
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct CheckCiArgs {
    /// Repositories or workflow files (default: here).
    #[arg(default_value = ".")]
    paths: Vec<PathBuf>,
    /// Fail (exit 1) on warnings too, not only HIGH findings.
    #[arg(long)]
    strict: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct SshWatchArgs {
    #[arg(long)]
    log: Option<PathBuf>,
    /// Read SSH logs from systemd-journald (`journalctl -u ssh -u sshd`)
    /// instead of --log (for hosts without /var/log/auth.log).
    #[arg(long)]
    journal: bool,
    /// Failures from one IP before it is reported (default: 5).
    #[arg(long)]
    threshold: Option<usize>,
    #[arg(long)]
    json: bool,
    /// Watch the log live and react to new lines within a second.
    #[arg(long)]
    follow: bool,
    /// With --follow: seconds over which failures are counted.
    #[arg(long, default_value_t = 600)]
    window: u64,
    /// fail2ban jail that --enforce bans into (its bantime sets expiry).
    #[arg(long, default_value = "sshd")]
    jail: String,
    /// Optional HTTP/HTTPS webhook URL (Slack, Discord, or generic JSON) for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[command(flatten)]
    enforce: enforce::Opts,
}

#[derive(Args)]
struct WebWatchArgs {
    #[arg(long)]
    log: Option<PathBuf>,
    /// Attack requests (SQLi, XSS, traversal, injection, secret/API probes,
    /// scanners) from one IP before it is reported (default: 3, or 1 with --strict-ai).
    #[arg(long)]
    threshold: Option<usize>,
    /// POSTs to a login path from one IP before it is reported (default: 10, or 5 with --strict-ai).
    #[arg(long)]
    login_threshold: Option<usize>,
    /// 401/403 responses (auth/IDOR/token probing) to one IP before it is reported (default: 20, or 10 with --strict-ai).
    #[arg(long)]
    auth_threshold: Option<usize>,
    /// 400/404 responses to one IP before it is reported (default: 50, or 15 with --strict-ai).
    #[arg(long)]
    error_threshold: Option<usize>,
    /// Non-asset requests from one IP within 10 s before it is reported
    /// (machine-speed attack tools; default: 50, or 20 with --strict-ai).
    #[arg(long)]
    burst_threshold: Option<usize>,
    /// Stricter preset tuned for autonomous AI attack agents such as ARTEX
    /// (sets defaults to attack=1, login=5, auth=10, error=15, burst=20/10s).
    #[arg(long)]
    strict_ai: bool,
    /// Directory users upload into, where a script answering means a web
    /// shell (repeatable; default: /uploads/, /userfiles/,
    /// /sites/default/files/, /tmp/).
    #[arg(long = "upload-dir", value_name = "PATH")]
    upload_dirs: Vec<String>,
    /// Login path to watch (repeatable; default: /login, /signin,
    /// /wp-login.php, /xmlrpc.php, /api/login and similar).
    #[arg(long = "login-path", value_name = "PATH")]
    login_paths: Vec<String>,
    /// Decoy/honeypot path that triggers an immediate alert/ban on the first
    /// request (repeatable, e.g. /swagger-internal.json).
    #[arg(long = "honeypot-path", value_name = "PATH")]
    honeypot_paths: Vec<String>,
    /// Enable built-in AI-agent & scanner decoy/honey-prompt paths.
    #[arg(long)]
    honey_prompts: bool,
    #[arg(long)]
    json: bool,
    /// Watch the log live and react to new lines within a second.
    #[arg(long)]
    follow: bool,
    /// With --follow: seconds over which requests are counted.
    #[arg(long, default_value_t = 600)]
    window: u64,
    /// fail2ban jail that --enforce bans into; it must block all ports
    /// (see "fail2ban jail" in the README).
    #[arg(long, default_value = "redguard")]
    jail: String,
    /// Optional HTTP/HTTPS webhook URL (Slack, Discord, or generic JSON) for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[command(flatten)]
    enforce: enforce::Opts,
}

#[derive(Args)]
struct WebshellScanArgs {
    /// Web roots to scan, e.g. /var/www.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Upload directory (repeatable; default: /uploads/, /userfiles/,
    /// /sites/default/files/, /tmp/).
    #[arg(long = "upload-dir", value_name = "PATH")]
    upload_dirs: Vec<String>,
    /// Optional HTTP/HTTPS webhook URL (Slack, Discord, or generic JSON) for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ProxyArgs {
    /// Local address to listen on (default: 127.0.0.1:8080, or [proxy].listen in redguard.toml).
    #[arg(long)]
    listen: Option<String>,
    /// Upstream application base URL (e.g. http://127.0.0.1:3000, or [proxy].upstream in redguard.toml).
    #[arg(long, value_name = "URL")]
    upstream: Option<String>,
    /// Strip leaky upstream headers (Server, X-Powered-By, X-Debug-Build).
    #[arg(long)]
    strip_headers: bool,
    /// OWASP CRS anomaly score threshold for blocking (default: 5).
    #[arg(long)]
    anomaly_threshold: Option<u32>,
    /// Per-IP request burst limit per 10-second sliding window (default: 60; 0 disables).
    #[arg(long = "rate-limit-10s", value_name = "N")]
    rate_limit_10s: Option<usize>,
    /// Distinct numeric IDs per (IP, path template) within 60s before IDOR block (default: 5; 0 disables).
    #[arg(long = "idor-threshold", value_name = "N")]
    idor_threshold: Option<usize>,
    /// Enable upstream response DLP / leak inspection (default: true).
    #[arg(long, overrides_with = "no_response_guard")]
    response_guard: bool,
    /// Disable upstream response DLP / leak inspection.
    #[arg(long, overrides_with = "response_guard")]
    no_response_guard: bool,
    /// Optional redguard hub base URL for live event streaming (e.g. http://127.0.0.1:8787).
    #[arg(long, value_name = "URL")]
    hub_url: Option<String>,
    /// Optional bearer token for redguard hub ingestion (env fallback: REDGUARD_HUB_TOKEN).
    #[arg(long, value_name = "TOKEN")]
    hub_token: Option<String>,
    /// Host identifier reported to redguard hub (default: hostname or "redguard-proxy").
    #[arg(long, value_name = "NAME")]
    host_id: Option<String>,
    /// Decoy/honeypot path that triggers an immediate block/alert on first hit (repeatable).
    #[arg(long = "honeypot-path", value_name = "PATH")]
    honeypot_paths: Vec<String>,
    /// Enable built-in AI-agent decoy/honey-prompt paths.
    #[arg(long)]
    honey_prompts: bool,
    /// Turn honeypot hits into an interactive AI game tarpit (`/_internal/vault-challenge`) when enforcing.
    #[arg(long)]
    decoy_game: bool,
    /// Upload directories to guard against web shells (repeatable).
    #[arg(long = "upload-dir", value_name = "PATH")]
    upload_dirs: Vec<String>,
    /// Optional HTTP/HTTPS webhook URL for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    enforce: enforce::Opts,
}

#[derive(Args)]
struct CorrelateArgs {
    /// One or more JSONL / audit log files to correlate (or [correlate].inputs in redguard.toml).
    #[arg(value_name = "FILE")]
    inputs: Vec<PathBuf>,
    /// Static reddog-report.json file(s) to correlate with runtime events (repeatable).
    #[arg(long = "reddog-report", value_name = "PATH")]
    reddog_reports: Vec<PathBuf>,
    /// Maximum time window in seconds for correlating signals from the same actor/host (default: 300).
    #[arg(long)]
    window_secs: Option<u64>,
    /// Optional HTTP/HTTPS webhook URL for correlated incident alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct KernelWatchArgs {
    /// Kernel telemetry stream or audit log path (default: /var/log/audit/audit.log).
    #[arg(long)]
    source: Option<PathBuf>,
    #[arg(long)]
    json: bool,
    /// With --enforce: stop (SIGSTOP) or kill (SIGKILL) (default: stop).
    #[arg(long, value_enum)]
    signal: Option<enforce::Signal>,
    /// Optional HTTP/HTTPS webhook URL for kernel alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[command(flatten)]
    enforce: enforce::Opts,
}

#[derive(Args)]
struct HubArgs {
    /// Local address to bind the hub API on (default: 127.0.0.1:8790, or [hub].listen in redguard.toml).
    #[arg(long)]
    listen: Option<String>,
    /// Admin bearer token for read queries and fallback ingestion (or REDGUARD_HUB_TOKEN).
    #[arg(long, value_name = "TOKEN")]
    token: Option<String>,
    /// Per-agent scoped bearer token in HOST=TOKEN format (repeatable; enforces host identity).
    #[arg(long = "agent-token", value_name = "HOST=TOKEN")]
    agent_tokens: Vec<String>,
    /// Optional append-only JSONL state file for persisting ingested events across restarts.
    #[arg(long, value_name = "PATH")]
    state: Option<PathBuf>,
    /// Static reddog-report.json file(s) to load at startup for active-exploitation triage (repeatable).
    #[arg(long = "reddog-report", value_name = "PATH")]
    reddog_reports: Vec<PathBuf>,
    /// Correlation time window in seconds (default: 300).
    #[arg(long)]
    window_secs: Option<u64>,
    /// Maximum state file size in bytes before retention/compaction runs (default: 10 MiB).
    #[arg(long)]
    max_state_bytes: Option<u64>,
    /// Retention window in seconds for compacted state entries (default: 86400).
    #[arg(long)]
    retention_secs: Option<u64>,
}

#[derive(Args)]
struct SelfCheckArgs {
    /// Extra config/rules files to verify permissions and SHA-256 for (repeatable).
    #[arg(long = "config", value_name = "PATH")]
    configs: Vec<PathBuf>,
    /// Expected SHA-256 hex digest of the redguard binary (or REDGUARD_SELF_SHA256).
    #[arg(long, value_name = "HEX")]
    expect_sha256: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct BanArgs {
    #[arg(required = true, value_name = "IP")]
    ips: Vec<String>,
    #[arg(long, default_value = "redguard")]
    jail: String,
    /// Why, kept in the audit log and shown by `bans`.
    #[arg(long, default_value = "manual ban")]
    reason: String,
    #[command(flatten)]
    opts: enforce::ManualOpts,
}

#[derive(Args)]
struct UnbanArgs {
    #[arg(required = true, value_name = "IP")]
    ips: Vec<String>,
    #[arg(long, default_value = "redguard")]
    jail: String,
    #[command(flatten)]
    opts: enforce::ManualOpts,
}

#[derive(Args)]
struct BansArgs {
    #[arg(long, default_value = "redguard")]
    jail: String,
    #[arg(long, default_value = "/var/log/redguard-enforce.jsonl")]
    audit_log: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct AiGuardArgs {
    /// Execution mode: shadow (log only), approve (queue for sign-off), or auto (apply bounded rules).
    #[arg(long, default_value = "shadow")]
    mode: String,
    /// LLM provider: local (loopback only), openai_compatible (HTTPS), or anthropic (HTTPS).
    #[arg(long, default_value = "local")]
    provider: String,
    /// Optional LLM endpoint URL (defaults to local Ollama or provider default).
    #[arg(long, value_name = "URL")]
    endpoint: Option<String>,
    /// Model identifier for Tier-2 analysis.
    #[arg(long, default_value = "qwen2.5:7b")]
    model: String,
    /// JSONL alert file (proxy/correlate/web-watch) to evaluate.
    #[arg(long, value_name = "PATH")]
    input: Option<PathBuf>,
    /// Minimum LLM confidence required before taking action (0.0..=1.0).
    #[arg(long, default_value_t = 0.75)]
    min_confidence: f32,
    /// Maximum TTL in seconds for temporary bans/rules (hard capped at 86400).
    #[arg(long, default_value_t = 3600)]
    max_ban_ttl: u64,
    /// Protected IP/CIDR that AI guardrails will never ban (repeatable).
    #[arg(long = "allow", value_name = "IP_OR_CIDR")]
    allow: Vec<String>,
    /// Offline dry-run: validate config, sanitize events, and preview prompt without calling any LLM.
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Detect local logs/services and generate a central redguard.toml config.
    Init(Box<InitArgs>),
    /// Git pre-commit guard: block commits that add secrets or high findings.
    Hook {
        #[command(subcommand)]
        action: Box<HookAction>,
    },
    /// Detect web/app servers spawning suspicious child processes (sh, bash,
    /// curl, wget, nc, interpreters) from RCE or web shells.
    ProcWatch(Box<ProcWatchArgs>),
    /// Check a package before installing it: known malware (OSV),
    /// look-alike names of popular packages, known vulnerabilities.
    CheckPkg(Box<CheckPkgArgs>),
    /// Check every version in lock files: malware and vulnerabilities (OSV),
    /// versions newer than --min-age (npm, PyPI), install scripts.
    CheckLock(Box<CheckLockArgs>),
    /// Risky GitHub Actions workflows: pull_request_target running PR code,
    /// script injection, unpinned actions, missing permissions.
    CheckCi(Box<CheckCiArgs>),
    /// Host hardening check, read-only: SSH root and password logins,
    /// fail2ban jails, firewall, automatic updates, databases and admin
    /// ports open to the network. Run with sudo for every check.
    Doctor {
        /// Fail (exit 1) on warnings too, not only HIGH findings.
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Dashboard in the browser: bans and why, web and SSH attackers, the
    /// host check and every action taken; ban and unban with a click.
    /// Loopback only by default, login with a token.
    Web(Box<web::Config>),
    /// File integrity monitoring: record hashes, later report changes.
    Fim {
        #[command(subcommand)]
        action: Box<FimAction>,
    },
    /// Report IPs with repeated failed SSH logins in an auth log
    /// (--enforce: ban them through fail2ban).
    SshWatch(Box<SshWatchArgs>),
    /// Report IPs attacking a website, from an nginx/Apache access log
    /// (--enforce: ban them through fail2ban).
    WebWatch(Box<WebWatchArgs>),
    /// Find web shells on disk: request input run as code or commands,
    /// obfuscated eval, reverse shells, scripts in upload directories, PHP in
    /// images. Reports only.
    WebshellScan(Box<WebshellScanArgs>),
    /// Inline HTTP reverse-proxy WAF: inspect and block attacks on the first request before forwarding.
    Proxy(Box<ProxyArgs>),
    /// Correlate JSONL alerts across proxy, web-watch, ssh-watch, proc-watch, fim, and self-check into multi-stage incidents.
    Correlate(Box<CorrelateArgs>),
    /// Linux kernel event sensor: monitor tracefs (sched_process_exec) or auditd EXECVE events.
    KernelWatch(Box<KernelWatchArgs>),
    /// Enterprise central management hub: collect alerts from multiple redguard agents and correlate incidents.
    Hub(Box<HubArgs>),
    /// 2-tier autonomous AI watchdog with fail-closed guardrails (shadow|approve|auto).
    AiGuard(Box<AiGuardArgs>),
    /// Verify redguard's own binary integrity (SHA-256) and file permissions.
    SelfCheck(Box<SelfCheckArgs>),
    /// Ban IPs now, through fail2ban.
    Ban(Box<BanArgs>),
    /// Lift bans, through fail2ban.
    Unban(Box<UnbanArgs>),
    /// List banned IPs in a jail, with the reason redguard banned them.
    Bans(Box<BansArgs>),
}

#[derive(Subcommand)]
enum HookAction {
    /// Install the pre-commit hook in the current repository.
    Install {
        /// Overwrite an existing pre-commit hook.
        #[arg(long)]
        force: bool,
    },
    /// Scan the staged changes (what the hook runs).
    Run {
        /// Block the commit when reddog is not installed.
        #[arg(long)]
        strict: bool,
        /// Lowest severity that blocks: critical, high, medium, low.
        #[arg(long, default_value = "high")]
        fail_on: String,
        /// reddog report whose findings do not block (default:
        /// .redguard/reddog-baseline.json when it exists).
        #[arg(long)]
        baseline: Option<PathBuf>,
    },
    /// Record the repository's current findings so only new ones block.
    Baseline {
        /// Where to write the report (default: .redguard/reddog-baseline.json).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Args)]
struct FimCheckArgs {
    /// Baseline path (default: redguard-fim.json, or [fim].baseline in redguard.toml).
    #[arg(long)]
    baseline: Option<PathBuf>,
    #[arg(long)]
    json: bool,
    /// With --enforce: stop (freeze, reversible) or kill.
    #[arg(long, value_enum, default_value = "stop")]
    signal: enforce::Signal,
    /// Optional HTTP/HTTPS webhook URL (Slack, Discord, or generic JSON) for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[command(flatten)]
    enforce: enforce::Opts,
}

#[derive(Args)]
struct FimWatchArgs {
    /// Baseline path (default: redguard-fim.json, or [fim].baseline in redguard.toml).
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Poll interval in milliseconds.
    #[arg(long, default_value_t = 2000)]
    interval_ms: u64,
    #[arg(long)]
    json: bool,
    /// With --enforce: stop (freeze, reversible) or kill.
    #[arg(long, value_enum, default_value = "stop")]
    signal: enforce::Signal,
    /// Optional HTTP/HTTPS webhook URL (Slack, Discord, or generic JSON) for alerts.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,
    #[command(flatten)]
    enforce: enforce::Opts,
}

#[derive(Subcommand)]
enum FimAction {
    /// Hash the given paths into a baseline file.
    Init {
        /// Baseline output path (default: redguard-fim.json, or [fim].baseline in redguard.toml).
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Paths to hash (or [fim].paths in redguard.toml).
        paths: Vec<PathBuf>,
    },
    /// Compare the paths in the baseline with what is on disk now
    /// (--enforce: stop processes running an added or modified file).
    Check(Box<FimCheckArgs>),
    /// Continuously watch paths in the baseline for changes (--enforce:
    /// freeze or kill processes running an added or modified file).
    Watch(Box<FimWatchArgs>),
}

fn apply_enforce_cfg(enforce: &mut enforce::Opts, cfg: Option<&config::RedguardConfig>) {
    if let Some(c) = cfg {
        if enforce.allow.is_empty() {
            enforce.allow = c.allow.clone();
        }
        if !enforce.enforce {
            enforce.enforce = c.enforce;
        }
        if enforce.audit_log == Path::new("/var/log/redguard-enforce.jsonl")
            && !c.audit_log.trim().is_empty()
        {
            enforce.audit_log = PathBuf::from(&c.audit_log);
        }
    }
}

fn resolve_webhook(
    cli_webhook: Option<String>,
    cfg: Option<&config::RedguardConfig>,
) -> Option<String> {
    cli_webhook.or_else(|| {
        cfg.map(|c| c.webhook.trim().to_string())
            .filter(|s| !s.is_empty())
    })
}

fn resolve_fim_baseline(
    cli_baseline: Option<PathBuf>,
    cfg: Option<&config::RedguardConfig>,
) -> PathBuf {
    cli_baseline.unwrap_or_else(|| {
        cfg.map(|c| c.fim_baseline.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("redguard-fim.json"))
    })
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_init(args: Box<InitArgs>) -> anyhow::Result<u8> {
    let target = args.out.unwrap_or_else(|| {
        if args.system {
            PathBuf::from(config::DEFAULT_SYSTEM_CONFIG)
        } else {
            PathBuf::from(config::DEFAULT_LOCAL_CONFIG)
        }
    });
    let rep = config::run_init(
        &target,
        args.strict_ai,
        args.enforce,
        args.force,
        args.webhook,
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    } else {
        println!("Created {}", rep.path);
        println!(
            "  web_log:   {} ({})",
            rep.web_log,
            if rep.web_log_found {
                "detected"
            } else {
                "default"
            }
        );
        println!(
            "  ssh:       {}",
            if rep.ssh_journal {
                "systemd-journald (detected)".to_string()
            } else {
                rep.ssh_log.clone()
            }
        );
        println!(
            "  web_root:  {} ({})",
            rep.web_root,
            if rep.web_root_found {
                "detected"
            } else {
                "default"
            }
        );
        println!(
            "  strict_ai: {}  |  enforce: {}",
            rep.strict_ai, rep.enforce
        );
        println!("Next: run `redguard web-watch`, `redguard ssh-watch`, or `redguard web`");
    }
    Ok(0)
}

#[inline(never)]
fn run_web(
    mut wcfg: Box<web::Config>,
    cfg_path: Option<PathBuf>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    wcfg.config_path = cfg_path;
    if let Some(c) = cfg_val {
        if wcfg.access_log == Path::new("/var/log/nginx/access.log") {
            wcfg.access_log = PathBuf::from(&c.web_log);
        }
        if wcfg.auth_log == Path::new("/var/log/auth.log") {
            wcfg.auth_log = PathBuf::from(&c.ssh_log);
        }
        if !wcfg.journal {
            wcfg.journal = c.ssh_journal;
        }
        if !wcfg.strict_ai {
            wcfg.strict_ai = c.strict_ai;
        }
        if !wcfg.honey_prompts {
            wcfg.honey_prompts = c.honey_prompts;
        }
        if wcfg.honeypot_paths.is_empty() {
            wcfg.honeypot_paths = c.honeypot_paths.clone();
        }
        if wcfg.upload_dirs.is_empty() {
            wcfg.upload_dirs = c.upload_dirs.clone();
        }
        if wcfg.login_paths.is_empty() {
            wcfg.login_paths = c.login_paths.clone();
        }
        if wcfg.fim_baseline.is_none() && Path::new(&c.fim_baseline).exists() {
            wcfg.fim_baseline = Some(PathBuf::from(&c.fim_baseline));
        }
        if wcfg.web_roots.is_empty() && Path::new(&c.web_root).exists() {
            wcfg.web_roots = vec![PathBuf::from(&c.web_root)];
        }
        if wcfg.listen == "127.0.0.1:8765".parse().unwrap()
            && let Ok(addr) = c.web_listen.parse()
        {
            wcfg.listen = addr;
        }
        if wcfg.audit_log == Path::new("/var/log/redguard-enforce.jsonl")
            && !c.audit_log.trim().is_empty()
        {
            wcfg.audit_log = PathBuf::from(&c.audit_log);
        }
        if wcfg.allow.is_empty() {
            wcfg.allow = c.allow.clone();
        }
        wcfg.enforce_default = c.enforce;
    }
    web::serve(*wcfg)
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_fim(action: Box<FimAction>, cfg_val: Option<&config::RedguardConfig>) -> anyhow::Result<u8> {
    match *action {
        FimAction::Init { baseline, paths } => {
            let baseline = resolve_fim_baseline(baseline, cfg_val);
            let paths = if paths.is_empty() {
                cfg_val
                    .map(|c| c.fim_paths.iter().map(PathBuf::from).collect::<Vec<_>>())
                    .unwrap_or_default()
            } else {
                paths
            };
            if paths.is_empty() {
                Err(anyhow::anyhow!(
                    "at least one path is required (pass PATH or set [fim].paths in redguard.toml)"
                ))
            } else {
                fim::init(&baseline, &paths)
            }
        }
        FimAction::Check(mut args) => {
            let baseline = resolve_fim_baseline(args.baseline, cfg_val);
            let webhook = resolve_webhook(args.webhook, cfg_val);
            apply_enforce_cfg(&mut args.enforce, cfg_val);
            fim::check(
                &baseline,
                args.json,
                args.signal,
                &args.enforce,
                webhook.as_deref(),
            )
        }
        FimAction::Watch(mut args) => {
            let baseline = resolve_fim_baseline(args.baseline, cfg_val);
            let webhook = resolve_webhook(args.webhook, cfg_val);
            apply_enforce_cfg(&mut args.enforce, cfg_val);
            fim::watch(
                &baseline,
                Duration::from_millis(args.interval_ms.max(100)),
                args.json,
                args.signal,
                &args.enforce,
                webhook.as_deref(),
            )
        }
    }
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_proc_watch(
    mut args: Box<ProcWatchArgs>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    let parents = if args.parents.is_empty() {
        cfg_val
            .map(|c| c.proc_watch_parents.clone())
            .unwrap_or_default()
    } else {
        args.parents
    };
    let allow_cmds = if args.allow_cmds.is_empty() {
        cfg_val
            .map(|c| c.proc_watch_allow_cmd.clone())
            .unwrap_or_default()
    } else {
        args.allow_cmds
    };
    let signal = args.signal.unwrap_or_else(|| {
        cfg_val
            .map(|c| config::parse_signal(&c.proc_watch_signal))
            .unwrap_or(enforce::Signal::Stop)
    });
    let webhook = resolve_webhook(args.webhook, cfg_val);
    apply_enforce_cfg(&mut args.enforce, cfg_val);
    let rules = procwatch::Rules::new(parents, allow_cmds);
    if args.follow {
        procwatch::follow(
            &rules,
            Duration::from_millis(args.interval_ms.max(50)),
            args.json,
            signal,
            &args.enforce,
            webhook.as_deref(),
        )
    } else {
        procwatch::run(&rules, args.json, signal, &args.enforce, webhook.as_deref())
    }
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_ssh_watch(
    mut args: Box<SshWatchArgs>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    let log = args.log.unwrap_or_else(|| {
        cfg_val
            .map(|c| PathBuf::from(&c.ssh_log))
            .unwrap_or_else(|| PathBuf::from("/var/log/auth.log"))
    });
    let journal = args.journal || cfg_val.is_some_and(|c| c.ssh_journal);
    let threshold = args
        .threshold
        .unwrap_or_else(|| cfg_val.map(|c| c.ssh_threshold).unwrap_or(5));
    let webhook = resolve_webhook(args.webhook, cfg_val);
    apply_enforce_cfg(&mut args.enforce, cfg_val);
    if args.follow {
        let w = Duration::from_secs(args.window.max(1));
        sshwatch::follow(
            &log,
            journal,
            threshold.max(1),
            w,
            args.json,
            &args.jail,
            &args.enforce,
            webhook.as_deref(),
        )
    } else {
        sshwatch::run(
            &log,
            journal,
            threshold,
            args.json,
            &args.jail,
            &args.enforce,
            webhook.as_deref(),
        )
    }
}

#[inline(never)]
fn run_web_watch(
    mut args: Box<WebWatchArgs>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    let log = args.log.unwrap_or_else(|| {
        cfg_val
            .map(|c| PathBuf::from(&c.web_log))
            .unwrap_or_else(|| PathBuf::from("/var/log/nginx/access.log"))
    });
    let strict_ai = args.strict_ai || cfg_val.is_some_and(|c| c.strict_ai);
    let honey_prompts = args.honey_prompts || cfg_val.is_some_and(|c| c.honey_prompts);
    let honeypot_paths = if args.honeypot_paths.is_empty() {
        cfg_val
            .map(|c| c.honeypot_paths.clone())
            .unwrap_or_default()
    } else {
        args.honeypot_paths
    };
    let upload_dirs = if args.upload_dirs.is_empty() {
        cfg_val.map(|c| c.upload_dirs.clone()).unwrap_or_default()
    } else {
        args.upload_dirs
    };
    let login_paths = if args.login_paths.is_empty() {
        cfg_val.map(|c| c.login_paths.clone()).unwrap_or_default()
    } else {
        args.login_paths
    };
    let webhook = resolve_webhook(args.webhook, cfg_val);
    apply_enforce_cfg(&mut args.enforce, cfg_val);
    let rules =
        webwatch::Rules::with_deception(login_paths, upload_dirs, honeypot_paths, honey_prompts);
    let base = if strict_ai {
        webwatch::Thresholds::STRICT_AI
    } else {
        webwatch::Thresholds::DEFAULT
    };
    let t = webwatch::Thresholds {
        attack: args.threshold.unwrap_or(base.attack),
        login: args.login_threshold.unwrap_or(base.login),
        auth: args.auth_threshold.unwrap_or(base.auth),
        error: args.error_threshold.unwrap_or(base.error),
        burst: args.burst_threshold.unwrap_or(base.burst),
    };
    if args.follow {
        let w = Duration::from_secs(args.window.max(1));
        webwatch::follow(
            &log,
            t,
            &rules,
            w,
            args.json,
            &args.jail,
            &args.enforce,
            webhook.as_deref(),
        )
    } else {
        webwatch::run(
            &log,
            t,
            &rules,
            args.json,
            &args.jail,
            &args.enforce,
            webhook.as_deref(),
        )
    }
}

#[inline(never)]
fn run_proxy(
    mut args: Box<ProxyArgs>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    let listen = args.listen.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.proxy_listen.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| config::DEFAULT_PROXY_LISTEN.to_string())
    });
    let upstream = args
        .upstream
        .or_else(|| {
            cfg_val
                .map(|c| c.proxy_upstream.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let strip_headers = args.strip_headers || cfg_val.is_some_and(|c| c.proxy_strip_headers);
    let anomaly_threshold = args.anomaly_threshold.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.proxy_anomaly_threshold)
            .unwrap_or(crs::DEFAULT_ANOMALY_THRESHOLD)
    });
    let rate_limit_10s = args.rate_limit_10s.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.proxy_rate_limit_10s)
            .unwrap_or(proxy::DEFAULT_RATE_LIMIT_10S)
    });
    let idor_threshold = args.idor_threshold.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.proxy_idor_threshold)
            .unwrap_or(proxy::DEFAULT_IDOR_THRESHOLD)
    });
    let response_guard = if args.no_response_guard {
        false
    } else if args.response_guard {
        true
    } else {
        cfg_val
            .map(|c| c.proxy_response_guard)
            .unwrap_or(proxy::DEFAULT_RESPONSE_GUARD)
    };
    let hub_url = args
        .hub_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg_val
                .map(|c| c.proxy_hub_url.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let hub_token = args
        .hub_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("REDGUARD_HUB_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            cfg_val
                .map(|c| c.proxy_hub_token.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let host_id = args
        .host_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg_val
                .map(|c| c.proxy_host_id.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(proxy::default_host_id);
    let honeypot_paths = if args.honeypot_paths.is_empty() {
        cfg_val
            .map(|c| c.honeypot_paths.clone())
            .unwrap_or_default()
    } else {
        args.honeypot_paths
    };
    let honey_prompts = args.honey_prompts || cfg_val.is_some_and(|c| c.honey_prompts);
    let decoy_game = args.decoy_game || cfg_val.is_some_and(|c| c.proxy_decoy_game);
    let upload_dirs = if args.upload_dirs.is_empty() {
        cfg_val.map(|c| c.upload_dirs.clone()).unwrap_or_default()
    } else {
        args.upload_dirs
    };
    let webhook = resolve_webhook(args.webhook, cfg_val);
    apply_enforce_cfg(&mut args.enforce, cfg_val);
    if upstream.is_empty() {
        Err(anyhow::anyhow!(
            "--upstream is required (or set [proxy].upstream in redguard.toml)"
        ))
    } else {
        let rules =
            webwatch::Rules::with_deception(vec![], upload_dirs, honeypot_paths, honey_prompts);
        let cfg = proxy::Config {
            listen,
            upstream,
            strip_headers,
            anomaly_threshold,
            rate_limit_10s,
            idor_threshold,
            response_guard,
            hub_url,
            hub_token,
            host_id,
            decoy_game,
            json: args.json,
            webhook,
            enforce: args.enforce,
        };
        proxy::serve(cfg, rules)
    }
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_correlate(
    args: Box<CorrelateArgs>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    let inputs = if args.inputs.is_empty() {
        cfg_val
            .map(|c| {
                c.correlate_inputs
                    .iter()
                    .map(PathBuf::from)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        args.inputs
    };
    let window_secs = args.window_secs.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.correlate_window_secs)
            .unwrap_or(correlate::DEFAULT_WINDOW_SECS)
    });
    let webhook = resolve_webhook(args.webhook, cfg_val);
    if inputs.is_empty() {
        Err(anyhow::anyhow!(
            "at least one input file is required (pass FILE or set [correlate].inputs in redguard.toml)"
        ))
    } else {
        correlate::run(
            &inputs,
            &args.reddog_reports,
            window_secs,
            args.json,
            webhook.as_deref(),
        )
    }
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_kernel_watch(
    mut args: Box<KernelWatchArgs>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    let source = args.source.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.kernel_watch_source.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/log/audit/audit.log"))
    });
    let signal = args.signal.unwrap_or_else(|| {
        cfg_val
            .map(|c| config::parse_signal(&c.kernel_watch_signal))
            .unwrap_or(enforce::Signal::Stop)
    });
    let webhook = resolve_webhook(args.webhook, cfg_val);
    apply_enforce_cfg(&mut args.enforce, cfg_val);
    kernel::run(
        &source,
        args.json,
        signal,
        &args.enforce,
        webhook.as_deref(),
    )
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_hub(args: Box<HubArgs>, cfg_val: Option<&config::RedguardConfig>) -> anyhow::Result<u8> {
    let listen = args.listen.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.hub_listen.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "127.0.0.1:8790".to_string())
    });
    let state = args.state.or_else(|| {
        cfg_val
            .map(|c| c.hub_state.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    let window_secs = args.window_secs.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.hub_window_secs)
            .unwrap_or(correlate::DEFAULT_WINDOW_SECS)
    });
    let max_state_bytes = args.max_state_bytes.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.hub_max_state_bytes)
            .unwrap_or(hub::DEFAULT_MAX_STATE_BYTES)
    });
    let retention_secs = args.retention_secs.unwrap_or_else(|| {
        cfg_val
            .map(|c| c.hub_retention_secs)
            .unwrap_or(hub::DEFAULT_RETENTION_SECS)
    });
    let tok = args
        .token
        .or_else(|| std::env::var("REDGUARD_HUB_TOKEN").ok())
        .unwrap_or_default();
    hub::serve(
        &listen,
        &tok,
        &args.agent_tokens,
        state.as_deref(),
        &args.reddog_reports,
        window_secs,
        max_state_bytes,
        retention_secs,
    )
}

#[inline(never)]
#[allow(clippy::boxed_local)]
fn run_ai_guard(
    args: Box<AiGuardArgs>,
    cfg_val: Option<&config::RedguardConfig>,
) -> anyhow::Result<u8> {
    let mode: ai_guard::AiMode = args.mode.parse()?;
    let provider: ai_guard::AiProvider = args.provider.parse()?;
    let endpoint = args.endpoint.unwrap_or_else(|| match provider {
        ai_guard::AiProvider::Local => ai_guard::DEFAULT_LOCAL_ENDPOINT.to_string(),
        ai_guard::AiProvider::OpenAiCompatible => ai_guard::DEFAULT_LOCAL_ENDPOINT.to_string(),
        ai_guard::AiProvider::Anthropic => ai_guard::DEFAULT_ANTHROPIC_ENDPOINT.to_string(),
    });
    let mut allowlist = args.allow;
    if allowlist.is_empty()
        && let Some(c) = cfg_val
    {
        allowlist = c.allow.clone();
    }
    let api_key = match provider {
        ai_guard::AiProvider::Local => std::env::var("REDGUARD_AI_API_KEY").ok(),
        ai_guard::AiProvider::OpenAiCompatible => std::env::var("OPENAI_API_KEY")
            .or_else(|_| std::env::var("REDGUARD_AI_API_KEY"))
            .ok(),
        ai_guard::AiProvider::Anthropic => std::env::var("ANTHROPIC_API_KEY")
            .or_else(|_| std::env::var("REDGUARD_AI_API_KEY"))
            .ok(),
    };
    let guard_cfg = ai_guard::AiGuardConfig {
        mode,
        provider,
        endpoint,
        model: args.model,
        api_key,
        timeout_secs: ai_guard::DEFAULT_TIMEOUT_SECS,
        min_confidence: args.min_confidence,
        max_ban_ttl_secs: args.max_ban_ttl,
        allowlist,
    };
    guard_cfg.validate()?;

    let mut events: Vec<ai_guard::SuspiciousEvent> = Vec::new();
    if let Some(ref path) = args.input {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                let ip = val["client_ip"]
                    .as_str()
                    .or_else(|| val["ip"].as_str())
                    .unwrap_or("0.0.0.0")
                    .to_string();
                let method = val["method"].as_str().unwrap_or("GET").to_string();
                let target = val["target"].as_str().unwrap_or("/").to_string();
                let ua = val["ua"]
                    .as_str()
                    .or_else(|| val["user_agent"].as_str())
                    .unwrap_or("")
                    .to_string();
                let crs_score = val["crs_score"].as_u64().unwrap_or(0) as u32;
                let reasons: Vec<String> = val["reasons"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                events.push(ai_guard::SuspiciousEvent {
                    event_id: format!("ev-{}", idx + 1),
                    source: val["source"].as_str().unwrap_or("proxy").to_string(),
                    ip,
                    method,
                    target,
                    user_agent: ua,
                    crs_score,
                    reasons,
                    static_cwe_matches: Vec::new(),
                    recent_count: 1,
                });
            }
        }
    }

    if args.dry_run {
        let (_sys, user_prompt) = ai_guard::build_watchdog_prompt(&events);
        if args.json {
            println!(
                "{}",
                serde_json::json!({
                    "status": "dry_run",
                    "mode": guard_cfg.mode.to_string(),
                    "provider": guard_cfg.provider.to_string(),
                    "endpoint": guard_cfg.endpoint,
                    "model": guard_cfg.model,
                    "events_parsed": events.len(),
                    "prompt_bytes": user_prompt.len(),
                })
            );
        } else {
            println!(
                "ai-guard dry-run ok (mode={}, provider={}, endpoint={}, events={})",
                guard_cfg.mode,
                guard_cfg.provider,
                guard_cfg.endpoint,
                events.len()
            );
        }
        return Ok(0);
    }

    let overlay = ai_guard::DynamicOverlay::new();
    let watchdog = ai_guard::AiWatchdog::from_config(guard_cfg, overlay)?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = watchdog.evaluate_batch(&events, now_unix);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!(
            "ai-guard mode={} action={:?} confidence={:.2} applied={} reason={}",
            record.mode,
            record.decision.action,
            record.decision.confidence,
            record.applied,
            record.decision.reason
        );
    }
    Ok(0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let loaded_cfg = match config::load_optional(cli.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("redguard: {e:#}");
            return ExitCode::from(1);
        }
    };
    let (cfg_path, cfg_val): (Option<PathBuf>, Option<Box<config::RedguardConfig>>) =
        match loaded_cfg {
            Some((p, c)) => (Some(p), Some(c)),
            None => (None, None),
        };
    let cfg_ref = cfg_val.as_deref();

    let r = match cli.cmd {
        Cmd::Init(args) => run_init(args),
        Cmd::Hook { action } => match *action {
            HookAction::Install { force } => hook::install(force),
            HookAction::Run {
                strict,
                fail_on,
                baseline,
            } => hook::run(strict, &fail_on, baseline.as_deref()),
            HookAction::Baseline { output } => hook::baseline(output.as_deref()),
        },
        Cmd::CheckPkg(args) => supply::parse_duration(&args.min_age).and_then(|a| {
            pkg::check(
                &args.ecosystem,
                &args.name,
                args.version.as_deref(),
                args.offline,
                a,
            )
        }),
        Cmd::CheckCi(args) => ci::run(&args.paths, args.strict, args.json),
        Cmd::Doctor { strict, json } => doctor::run(&mut enforce::System, strict, json),
        Cmd::Web(wcfg) => run_web(wcfg, cfg_path, cfg_ref),
        Cmd::CheckLock(args) => supply::parse_duration(&args.min_age).and_then(|a| {
            supply::check_lock(&args.paths, a, &args.allow_new, args.offline, args.json)
        }),
        Cmd::Fim { action } => run_fim(action, cfg_ref),
        Cmd::ProcWatch(args) => run_proc_watch(args, cfg_ref),
        Cmd::SshWatch(args) => run_ssh_watch(args, cfg_ref),
        Cmd::WebWatch(args) => run_web_watch(args, cfg_ref),
        Cmd::WebshellScan(args) => {
            let upload_dirs = if args.upload_dirs.is_empty() {
                cfg_ref.map(|c| c.upload_dirs.clone()).unwrap_or_default()
            } else {
                args.upload_dirs
            };
            let webhook = resolve_webhook(args.webhook, cfg_ref);
            webshell::run(&args.paths, &upload_dirs, args.json, webhook.as_deref())
        }
        Cmd::Proxy(args) => run_proxy(args, cfg_ref),
        Cmd::Correlate(args) => run_correlate(args, cfg_ref),
        Cmd::KernelWatch(args) => run_kernel_watch(args, cfg_ref),
        Cmd::Hub(args) => run_hub(args, cfg_ref),
        Cmd::AiGuard(args) => run_ai_guard(args, cfg_ref),
        Cmd::SelfCheck(args) => {
            let exp = args
                .expect_sha256
                .or_else(|| std::env::var("REDGUARD_SELF_SHA256").ok());
            self_check::run(&args.configs, exp.as_deref(), args.json)
        }
        Cmd::Ban(args) => enforce::manual_ban(
            &args.ips,
            &args.reason,
            &args.jail,
            &args.opts.opts(),
            &mut enforce::System,
        ),
        Cmd::Unban(args) => enforce::unban_ips(
            &args.ips,
            &args.jail,
            &args.opts.opts(),
            &mut enforce::System,
        ),
        Cmd::Bans(mut args) => {
            if args.audit_log == Path::new("/var/log/redguard-enforce.jsonl")
                && let Some(c) = cfg_ref
                && !c.audit_log.trim().is_empty()
            {
                args.audit_log = PathBuf::from(&c.audit_log);
            }
            enforce::list_bans(&args.jail, &args.audit_log, args.json, &mut enforce::System)
        }
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("redguard: {e:#}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_size_stays_small_for_windows_stack() {
        let cmd_size = std::mem::size_of::<Cmd>();
        assert!(
            cmd_size <= 256,
            "Cmd is {cmd_size} bytes (must be <= 256 to prevent Windows 1MB stack overflow)"
        );
        let cli_size = std::mem::size_of::<Cli>();
        assert!(
            cli_size <= 256,
            "Cli is {cli_size} bytes (must be <= 256 to prevent Windows 1MB stack overflow)"
        );
    }

    #[test]
    fn cli_accepts_config_backed_subcommands_without_required_flags() {
        assert!(Cli::try_parse_from(["redguard", "proxy"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "redguard",
                "proxy",
                "--listen",
                "127.0.0.1:9999",
                "--upstream",
                "http://127.0.0.1:3000",
                "--anomaly-threshold",
                "7",
                "--rate-limit-10s",
                "30",
                "--idor-threshold",
                "4",
                "--no-response-guard",
                "--hub-url",
                "http://127.0.0.1:8787",
                "--hub-token",
                "hub-token-123456",
                "--host-id",
                "edge-1",
                "--strip-headers",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "redguard",
                "proxy",
                "--response-guard",
                "--rate-limit-10s",
                "0",
                "--idor-threshold",
                "0",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["redguard", "correlate"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "redguard",
                "correlate",
                "--reddog-report",
                "reddog-report.json",
                "logs/proxy.jsonl",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["redguard", "fim", "init"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "fim", "check"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "proc-watch"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "kernel-watch"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "hub"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "ai-guard", "--dry-run"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "redguard",
                "proxy",
                "--upstream",
                "http://127.0.0.1:3000",
                "--honey-prompts",
                "--decoy-game",
                "--enforce",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["redguard", "hub", "--reddog-report", "reddog-report.json",])
                .is_ok()
        );
    }

    #[test]
    fn enforce_and_webhook_helpers_respect_cli_override_over_config() {
        let cfg = config::RedguardConfig {
            enforce: true,
            allow: vec!["10.0.0.0/8".into()],
            audit_log: "logs/custom-audit.jsonl".into(),
            webhook: "https://hooks.example.com/cfg".into(),
            fim_baseline: "logs/fim.json".into(),
            ..Default::default()
        };

        // Config fills defaults when CLI leaves them unset.
        let mut opts = enforce::Opts {
            enforce: false,
            dry_run: false,
            allow: vec![],
            audit_log: PathBuf::from("/var/log/redguard-enforce.jsonl"),
        };
        apply_enforce_cfg(&mut opts, Some(&cfg));
        assert!(opts.enforce);
        assert_eq!(opts.allow, vec!["10.0.0.0/8"]);
        assert_eq!(opts.audit_log, PathBuf::from("logs/custom-audit.jsonl"));
        assert_eq!(
            resolve_webhook(None, Some(&cfg)).as_deref(),
            Some("https://hooks.example.com/cfg")
        );
        assert_eq!(
            resolve_fim_baseline(None, Some(&cfg)),
            PathBuf::from("logs/fim.json")
        );

        // Explicit CLI values override config values.
        let mut cli_opts = enforce::Opts {
            enforce: true,
            dry_run: true,
            allow: vec!["192.168.1.0/24".into()],
            audit_log: PathBuf::from("/tmp/cli-audit.jsonl"),
        };
        apply_enforce_cfg(&mut cli_opts, Some(&cfg));
        assert_eq!(cli_opts.allow, vec!["192.168.1.0/24"]);
        assert_eq!(cli_opts.audit_log, PathBuf::from("/tmp/cli-audit.jsonl"));
        assert_eq!(
            resolve_webhook(Some("https://hooks.example.com/cli".into()), Some(&cfg)).as_deref(),
            Some("https://hooks.example.com/cli")
        );
        assert_eq!(
            resolve_fim_baseline(Some(PathBuf::from("/tmp/cli-fim.json")), Some(&cfg)),
            PathBuf::from("/tmp/cli-fim.json")
        );
    }
}
