//! redguard: keep vulnerabilities out while developing, notice attacks while
//! running. Runtime checks report by default; `--enforce` (opt-in) bans
//! through fail2ban or stops processes, with the safeguards in `enforce`.

mod ci;
mod doctor;
mod enforce;
mod fim;
mod follow;
mod hook;
mod lockfile;
mod notify;
mod pkg;
mod sshwatch;
mod supply;
mod web;
mod webshell;
mod webwatch;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Git pre-commit guard: block commits that add secrets or high findings.
    Hook {
        #[command(subcommand)]
        action: HookAction,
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
        #[arg(long, default_value = "/var/log/auth.log")]
        log: PathBuf,
        /// Read SSH logs from systemd-journald (`journalctl -u ssh -u sshd`)
        /// instead of --log (for hosts without /var/log/auth.log).
        #[arg(long)]
        journal: bool,
        /// Failures from one IP before it is reported.
        #[arg(long, default_value_t = 5)]
        threshold: usize,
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
        #[arg(long, default_value = "/var/log/nginx/access.log")]
        log: PathBuf,
        /// Attack requests (SQLi, XSS, traversal, injection, secret probes,
        /// scanners) from one IP before it is reported.
        #[arg(long, default_value_t = 3)]
        threshold: usize,
        /// POSTs to a login path from one IP before it is reported.
        #[arg(long, default_value_t = 10)]
        login_threshold: usize,
        /// 400/404 responses to one IP before it is reported.
        #[arg(long, default_value_t = 50)]
        error_threshold: usize,
        /// Non-asset requests from one IP within 10 s before it is reported
        /// (machine-speed attack tools).
        #[arg(long, default_value_t = 50)]
        burst_threshold: usize,
        /// Directory users upload into, where a script answering means a web
        /// shell (repeatable; default: /uploads/, /userfiles/,
        /// /sites/default/files/, /tmp/).
        #[arg(long = "upload-dir", value_name = "PATH")]
        upload_dirs: Vec<String>,
        /// Login path to watch (repeatable; default: /login, /signin,
        /// /wp-login.php, /xmlrpc.php, /api/login and similar).
        #[arg(long = "login-path", value_name = "PATH")]
        login_paths: Vec<String>,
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
        #[arg(long, default_value = "redguard-fim.json")]
        baseline: PathBuf,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Compare the paths in the baseline with what is on disk now
    /// (--enforce: stop processes running an added or modified file).
    Check {
        #[arg(long, default_value = "redguard-fim.json")]
        baseline: PathBuf,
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.cmd {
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
        Cmd::Web(cfg) => web::serve(cfg),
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
        } => fim::init(&baseline, &paths),
        Cmd::Fim {
            action:
                FimAction::Check {
                    baseline,
                    json,
                    signal,
                    webhook,
                    enforce,
                },
        } => fim::check(&baseline, json, signal, &enforce, webhook.as_deref()),
        Cmd::SshWatch {
            log,
            journal,
            threshold,
            json,
            follow,
            window,
            jail,
            webhook,
            enforce,
        } => {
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
            error_threshold,
            burst_threshold,
            upload_dirs,
            login_paths,
            json,
            follow,
            window,
            jail,
            webhook,
            enforce,
        } => {
            let rules = webwatch::Rules::new(login_paths, upload_dirs);
            let t = webwatch::Thresholds {
                attack: threshold,
                login: login_threshold,
                error: error_threshold,
                burst: burst_threshold,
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
        } => webshell::run(&paths, &upload_dirs, json, webhook.as_deref()),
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
            audit_log,
            json,
        } => enforce::list_bans(&jail, &audit_log, json, &mut enforce::System),
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("redguard: {e:#}");
            ExitCode::from(3)
        }
    }
}
