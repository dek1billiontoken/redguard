//! redguard: keep vulnerabilities out while developing, notice attacks while
//! running. Runtime checks report by default; `--enforce` (opt-in) bans
//! through fail2ban or stops processes, with the safeguards in `enforce`.

#![forbid(unsafe_code)]

mod ci;
mod config;
mod correlate;
mod crs;
mod doctor;
mod enforce;
mod fim;
mod follow;
mod hook;
mod hub;
mod kernel;
mod lockfile;
mod notify;
mod pkg;
mod procwatch;
mod proxy;
mod self_check;
mod sshwatch;
mod supply;
mod web;
mod webshell;
mod webwatch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Central config file (defaults to ./redguard.toml or /etc/redguard/redguard.toml if present).
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Detect local logs/services and generate a central redguard.toml config.
    Init {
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
    },
    /// Git pre-commit guard: block commits that add secrets or high findings.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// Detect web/app servers spawning suspicious child processes (sh, bash,
    /// curl, wget, nc, interpreters) from RCE or web shells.
    ProcWatch {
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
    },
    /// Check a package before installing it: known malware (OSV),
    /// look-alike names of popular packages, known vulnerabilities.
    CheckPkg {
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
    },
    /// Check every version in lock files: malware and vulnerabilities (OSV),
    /// versions newer than --min-age (npm, PyPI), install scripts.
    CheckLock {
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
    },
    /// Risky GitHub Actions workflows: pull_request_target running PR code,
    /// script injection, unpinned actions, missing permissions.
    CheckCi {
        /// Repositories or workflow files (default: here).
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,
        /// Fail (exit 1) on warnings too, not only HIGH findings.
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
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
    Web(web::Config),
    /// File integrity monitoring: record hashes, later report changes.
    Fim {
        #[command(subcommand)]
        action: FimAction,
    },
    /// Report IPs with repeated failed SSH logins in an auth log
    /// (--enforce: ban them through fail2ban).
    SshWatch {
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
    },
    /// Report IPs attacking a website, from an nginx/Apache access log
    /// (--enforce: ban them through fail2ban).
    WebWatch {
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
    },
    /// Find web shells on disk: request input run as code or commands,
    /// obfuscated eval, reverse shells, scripts in upload directories, PHP in
    /// images. Reports only.
    WebshellScan {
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
    },
    /// Inline HTTP reverse-proxy WAF: inspect and block attacks on the first request before forwarding.
    Proxy {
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
        /// Decoy/honeypot path that triggers an immediate block/alert on first hit (repeatable).
        #[arg(long = "honeypot-path", value_name = "PATH")]
        honeypot_paths: Vec<String>,
        /// Enable built-in AI-agent decoy/honey-prompt paths.
        #[arg(long)]
        honey_prompts: bool,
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
    },
    /// Correlate JSONL alerts across proxy, web-watch, ssh-watch, proc-watch, fim, and self-check into multi-stage incidents.
    Correlate {
        /// One or more JSONL / audit log files to correlate (or [correlate].inputs in redguard.toml).
        #[arg(value_name = "FILE")]
        inputs: Vec<PathBuf>,
        /// Maximum time window in seconds for correlating signals from the same actor/host (default: 300).
        #[arg(long)]
        window_secs: Option<u64>,
        /// Optional HTTP/HTTPS webhook URL for correlated incident alerts.
        #[arg(long, value_name = "URL")]
        webhook: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Linux kernel event sensor: monitor tracefs (sched_process_exec) or auditd EXECVE events.
    KernelWatch {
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
    },
    /// Enterprise central management hub: collect alerts from multiple redguard agents and correlate incidents.
    Hub {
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
        /// Correlation time window in seconds (default: 300).
        #[arg(long)]
        window_secs: Option<u64>,
        /// Maximum state file size in bytes before retention/compaction runs (default: 10 MiB).
        #[arg(long)]
        max_state_bytes: Option<u64>,
        /// Retention window in seconds for compacted state entries (default: 86400).
        #[arg(long)]
        retention_secs: Option<u64>,
    },
    /// Verify redguard's own binary integrity (SHA-256) and file permissions.
    SelfCheck {
        /// Extra config/rules files to verify permissions and SHA-256 for (repeatable).
        #[arg(long = "config", value_name = "PATH")]
        configs: Vec<PathBuf>,
        /// Expected SHA-256 hex digest of the redguard binary (or REDGUARD_SELF_SHA256).
        #[arg(long, value_name = "HEX")]
        expect_sha256: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Ban IPs now, through fail2ban.
    Ban {
        #[arg(required = true, value_name = "IP")]
        ips: Vec<String>,
        #[arg(long, default_value = "redguard")]
        jail: String,
        /// Why, kept in the audit log and shown by `bans`.
        #[arg(long, default_value = "manual ban")]
        reason: String,
        #[command(flatten)]
        opts: enforce::ManualOpts,
    },
    /// Lift bans, through fail2ban.
    Unban {
        #[arg(required = true, value_name = "IP")]
        ips: Vec<String>,
        #[arg(long, default_value = "redguard")]
        jail: String,
        #[command(flatten)]
        opts: enforce::ManualOpts,
    },
    /// List banned IPs in a jail, with the reason redguard banned them.
    Bans {
        #[arg(long, default_value = "redguard")]
        jail: String,
        #[arg(long, default_value = "/var/log/redguard-enforce.jsonl")]
        audit_log: PathBuf,
        #[arg(long)]
        json: bool,
    },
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
    Check {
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
    },
    /// Continuously watch paths in the baseline for changes (--enforce:
    /// freeze or kill processes running an added or modified file).
    Watch {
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
    },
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let loaded_cfg = match config::load_optional(cli.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("redguard: {e:#}");
            return ExitCode::from(1);
        }
    };
    let cfg_path = loaded_cfg.as_ref().map(|(p, _)| p.clone());
    let cfg_val = loaded_cfg.as_ref().map(|(_, c)| c.clone());
    let r = match cli.cmd {
        Cmd::Init {
            out,
            system,
            strict_ai,
            enforce,
            webhook,
            force,
            json,
        } => {
            let target = out.unwrap_or_else(|| {
                if system {
                    PathBuf::from(config::DEFAULT_SYSTEM_CONFIG)
                } else {
                    PathBuf::from(config::DEFAULT_LOCAL_CONFIG)
                }
            });
            match config::run_init(&target, strict_ai, enforce, force, webhook) {
                Ok(rep) => {
                    if json {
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
                        println!(
                            "Next: run `redguard web-watch`, `redguard ssh-watch`, or `redguard web`"
                        );
                    }
                    Ok(0)
                }
                Err(e) => Err(e),
            }
        }
        Cmd::Hook {
            action: HookAction::Install { force },
        } => hook::install(force),
        Cmd::Hook {
            action:
                HookAction::Run {
                    strict,
                    fail_on,
                    baseline,
                },
        } => hook::run(strict, &fail_on, baseline.as_deref()),
        Cmd::Hook {
            action: HookAction::Baseline { output },
        } => hook::baseline(output.as_deref()),
        Cmd::CheckPkg {
            ecosystem,
            name,
            version,
            offline,
            min_age,
        } => supply::parse_duration(&min_age)
            .and_then(|a| pkg::check(&ecosystem, &name, version.as_deref(), offline, a)),
        Cmd::CheckCi {
            paths,
            strict,
            json,
        } => ci::run(&paths, strict, json),
        Cmd::Doctor { strict, json } => doctor::run(&mut enforce::System, strict, json),
        Cmd::Web(mut wcfg) => {
            wcfg.config_path = cfg_path.clone();
            if let Some(ref c) = cfg_val {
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
            web::serve(wcfg)
        }
        Cmd::CheckLock {
            paths,
            min_age,
            allow_new,
            offline,
            json,
        } => supply::parse_duration(&min_age)
            .and_then(|a| supply::check_lock(&paths, a, &allow_new, offline, json)),
        Cmd::Fim {
            action: FimAction::Init { baseline, paths },
        } => {
            let baseline = resolve_fim_baseline(baseline, cfg_val.as_ref());
            let paths = if paths.is_empty() {
                cfg_val
                    .as_ref()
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
        Cmd::Fim {
            action:
                FimAction::Check {
                    baseline,
                    json,
                    signal,
                    webhook,
                    mut enforce,
                },
        } => {
            let baseline = resolve_fim_baseline(baseline, cfg_val.as_ref());
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            apply_enforce_cfg(&mut enforce, cfg_val.as_ref());
            fim::check(&baseline, json, signal, &enforce, webhook.as_deref())
        }
        Cmd::Fim {
            action:
                FimAction::Watch {
                    baseline,
                    interval_ms,
                    json,
                    signal,
                    webhook,
                    mut enforce,
                },
        } => {
            let baseline = resolve_fim_baseline(baseline, cfg_val.as_ref());
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            apply_enforce_cfg(&mut enforce, cfg_val.as_ref());
            fim::watch(
                &baseline,
                Duration::from_millis(interval_ms.max(100)),
                json,
                signal,
                &enforce,
                webhook.as_deref(),
            )
        }
        Cmd::ProcWatch {
            parents,
            allow_cmds,
            json,
            follow,
            interval_ms,
            signal,
            webhook,
            mut enforce,
        } => {
            let parents = if parents.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.proc_watch_parents.clone())
                    .unwrap_or_default()
            } else {
                parents
            };
            let allow_cmds = if allow_cmds.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.proc_watch_allow_cmd.clone())
                    .unwrap_or_default()
            } else {
                allow_cmds
            };
            let signal = signal.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| config::parse_signal(&c.proc_watch_signal))
                    .unwrap_or(enforce::Signal::Stop)
            });
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            apply_enforce_cfg(&mut enforce, cfg_val.as_ref());
            let rules = procwatch::Rules::new(parents, allow_cmds);
            if follow {
                procwatch::follow(
                    &rules,
                    Duration::from_millis(interval_ms.max(50)),
                    json,
                    signal,
                    &enforce,
                    webhook.as_deref(),
                )
            } else {
                procwatch::run(&rules, json, signal, &enforce, webhook.as_deref())
            }
        }
        Cmd::SshWatch {
            log,
            journal,
            threshold,
            json,
            follow,
            window,
            jail,
            webhook,
            mut enforce,
        } => {
            let log = log.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| PathBuf::from(&c.ssh_log))
                    .unwrap_or_else(|| PathBuf::from("/var/log/auth.log"))
            });
            let journal = journal || cfg_val.as_ref().is_some_and(|c| c.ssh_journal);
            let threshold =
                threshold.unwrap_or_else(|| cfg_val.as_ref().map(|c| c.ssh_threshold).unwrap_or(5));
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            apply_enforce_cfg(&mut enforce, cfg_val.as_ref());
            if follow {
                let w = Duration::from_secs(window.max(1));
                sshwatch::follow(
                    &log,
                    journal,
                    threshold.max(1),
                    w,
                    json,
                    &jail,
                    &enforce,
                    webhook.as_deref(),
                )
            } else {
                sshwatch::run(
                    &log,
                    journal,
                    threshold,
                    json,
                    &jail,
                    &enforce,
                    webhook.as_deref(),
                )
            }
        }
        Cmd::WebWatch {
            log,
            threshold,
            login_threshold,
            auth_threshold,
            error_threshold,
            burst_threshold,
            strict_ai,
            upload_dirs,
            login_paths,
            honeypot_paths,
            honey_prompts,
            json,
            follow,
            window,
            jail,
            webhook,
            mut enforce,
        } => {
            let log = log.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| PathBuf::from(&c.web_log))
                    .unwrap_or_else(|| PathBuf::from("/var/log/nginx/access.log"))
            });
            let strict_ai = strict_ai || cfg_val.as_ref().is_some_and(|c| c.strict_ai);
            let honey_prompts = honey_prompts || cfg_val.as_ref().is_some_and(|c| c.honey_prompts);
            let honeypot_paths = if honeypot_paths.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.honeypot_paths.clone())
                    .unwrap_or_default()
            } else {
                honeypot_paths
            };
            let upload_dirs = if upload_dirs.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.upload_dirs.clone())
                    .unwrap_or_default()
            } else {
                upload_dirs
            };
            let login_paths = if login_paths.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.login_paths.clone())
                    .unwrap_or_default()
            } else {
                login_paths
            };
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            apply_enforce_cfg(&mut enforce, cfg_val.as_ref());
            let rules = webwatch::Rules::with_deception(
                login_paths,
                upload_dirs,
                honeypot_paths,
                honey_prompts,
            );
            let base = if strict_ai {
                webwatch::Thresholds::STRICT_AI
            } else {
                webwatch::Thresholds::DEFAULT
            };
            let t = webwatch::Thresholds {
                attack: threshold.unwrap_or(base.attack),
                login: login_threshold.unwrap_or(base.login),
                auth: auth_threshold.unwrap_or(base.auth),
                error: error_threshold.unwrap_or(base.error),
                burst: burst_threshold.unwrap_or(base.burst),
            };
            if follow {
                let w = Duration::from_secs(window.max(1));
                webwatch::follow(
                    &log,
                    t,
                    &rules,
                    w,
                    json,
                    &jail,
                    &enforce,
                    webhook.as_deref(),
                )
            } else {
                webwatch::run(&log, t, &rules, json, &jail, &enforce, webhook.as_deref())
            }
        }
        Cmd::WebshellScan {
            paths,
            upload_dirs,
            webhook,
            json,
        } => {
            let upload_dirs = if upload_dirs.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.upload_dirs.clone())
                    .unwrap_or_default()
            } else {
                upload_dirs
            };
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            webshell::run(&paths, &upload_dirs, json, webhook.as_deref())
        }
        Cmd::Proxy {
            listen,
            upstream,
            strip_headers,
            anomaly_threshold,
            honeypot_paths,
            honey_prompts,
            upload_dirs,
            webhook,
            json,
            mut enforce,
        } => {
            let listen = listen.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.proxy_listen.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| config::DEFAULT_PROXY_LISTEN.to_string())
            });
            let upstream = upstream
                .or_else(|| {
                    cfg_val
                        .as_ref()
                        .map(|c| c.proxy_upstream.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_default();
            let strip_headers =
                strip_headers || cfg_val.as_ref().is_some_and(|c| c.proxy_strip_headers);
            let anomaly_threshold = anomaly_threshold.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.proxy_anomaly_threshold)
                    .unwrap_or(crs::DEFAULT_ANOMALY_THRESHOLD)
            });
            let honeypot_paths = if honeypot_paths.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.honeypot_paths.clone())
                    .unwrap_or_default()
            } else {
                honeypot_paths
            };
            let honey_prompts = honey_prompts || cfg_val.as_ref().is_some_and(|c| c.honey_prompts);
            let upload_dirs = if upload_dirs.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| c.upload_dirs.clone())
                    .unwrap_or_default()
            } else {
                upload_dirs
            };
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            apply_enforce_cfg(&mut enforce, cfg_val.as_ref());
            if upstream.is_empty() {
                Err(anyhow::anyhow!(
                    "--upstream is required (or set [proxy].upstream in redguard.toml)"
                ))
            } else {
                let rules = webwatch::Rules::with_deception(
                    vec![],
                    upload_dirs,
                    honeypot_paths,
                    honey_prompts,
                );
                let cfg = proxy::Config {
                    listen,
                    upstream,
                    strip_headers,
                    anomaly_threshold,
                    json,
                    webhook,
                    enforce,
                };
                proxy::serve(cfg, rules)
            }
        }
        Cmd::Correlate {
            inputs,
            window_secs,
            webhook,
            json,
        } => {
            let inputs = if inputs.is_empty() {
                cfg_val
                    .as_ref()
                    .map(|c| {
                        c.correlate_inputs
                            .iter()
                            .map(PathBuf::from)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            } else {
                inputs
            };
            let window_secs = window_secs.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.correlate_window_secs)
                    .unwrap_or(correlate::DEFAULT_WINDOW_SECS)
            });
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            if inputs.is_empty() {
                Err(anyhow::anyhow!(
                    "at least one input file is required (pass FILE or set [correlate].inputs in redguard.toml)"
                ))
            } else {
                correlate::run(&inputs, window_secs, json, webhook.as_deref())
            }
        }
        Cmd::KernelWatch {
            source,
            json,
            signal,
            webhook,
            mut enforce,
        } => {
            let source = source.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.kernel_watch_source.trim())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/var/log/audit/audit.log"))
            });
            let signal = signal.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| config::parse_signal(&c.kernel_watch_signal))
                    .unwrap_or(enforce::Signal::Stop)
            });
            let webhook = resolve_webhook(webhook, cfg_val.as_ref());
            apply_enforce_cfg(&mut enforce, cfg_val.as_ref());
            kernel::run(&source, json, signal, &enforce, webhook.as_deref())
        }
        Cmd::Hub {
            listen,
            token,
            agent_tokens,
            state,
            window_secs,
            max_state_bytes,
            retention_secs,
        } => {
            let listen = listen.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.hub_listen.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "127.0.0.1:8790".to_string())
            });
            let state = state.or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.hub_state.trim())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });
            let window_secs = window_secs.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.hub_window_secs)
                    .unwrap_or(correlate::DEFAULT_WINDOW_SECS)
            });
            let max_state_bytes = max_state_bytes.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.hub_max_state_bytes)
                    .unwrap_or(hub::DEFAULT_MAX_STATE_BYTES)
            });
            let retention_secs = retention_secs.unwrap_or_else(|| {
                cfg_val
                    .as_ref()
                    .map(|c| c.hub_retention_secs)
                    .unwrap_or(hub::DEFAULT_RETENTION_SECS)
            });
            let tok = token
                .or_else(|| std::env::var("REDGUARD_HUB_TOKEN").ok())
                .unwrap_or_default();
            hub::serve(
                &listen,
                &tok,
                &agent_tokens,
                state.as_deref(),
                window_secs,
                max_state_bytes,
                retention_secs,
            )
        }
        Cmd::SelfCheck {
            configs,
            expect_sha256,
            json,
        } => {
            let exp = expect_sha256.or_else(|| std::env::var("REDGUARD_SELF_SHA256").ok());
            self_check::run(&configs, exp.as_deref(), json)
        }
        Cmd::Ban {
            ips,
            jail,
            reason,
            opts,
        } => enforce::manual_ban(&ips, &reason, &jail, &opts.opts(), &mut enforce::System),
        Cmd::Unban { ips, jail, opts } => {
            enforce::unban_ips(&ips, &jail, &opts.opts(), &mut enforce::System)
        }
        Cmd::Bans {
            jail,
            mut audit_log,
            json,
        } => {
            if audit_log == Path::new("/var/log/redguard-enforce.jsonl")
                && let Some(ref c) = cfg_val
                && !c.audit_log.trim().is_empty()
            {
                audit_log = PathBuf::from(&c.audit_log);
            }
            enforce::list_bans(&jail, &audit_log, json, &mut enforce::System)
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
                "--strip-headers",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["redguard", "correlate"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "fim", "init"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "fim", "check"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "proc-watch"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "kernel-watch"]).is_ok());
        assert!(Cli::try_parse_from(["redguard", "hub"]).is_ok());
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
