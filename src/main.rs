//! redguard: keep vulnerabilities out while developing, notice attacks while
//! running. Runtime checks report by default; `--enforce` (opt-in) bans
//! through fail2ban or stops processes, with the safeguards in `enforce`.

mod enforce;
mod fim;
mod hook;
mod pkg;
mod sshwatch;

use std::path::PathBuf;
use std::process::ExitCode;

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
    /// Check a package before installing it: known malware (OSV MAL-*),
    /// look-alike names of popular packages, known vulnerabilities.
    CheckPkg {
        /// npm, PyPI, crates.io, RubyGems, Go, Maven, NuGet, Packagist
        ecosystem: String,
        name: String,
        /// Version to check vulnerabilities for (default: any).
        #[arg(long)]
        version: Option<String>,
        /// Skip the OSV lookup (look-alike check only).
        #[arg(long)]
        offline: bool,
    },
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
        /// Failures from one IP before it is reported.
        #[arg(long, default_value_t = 5)]
        threshold: usize,
        #[arg(long)]
        json: bool,
        /// fail2ban jail that --enforce bans into (its bantime sets expiry).
        #[arg(long, default_value = "sshd")]
        jail: String,
        #[command(flatten)]
        enforce: enforce::Opts,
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
            action: HookAction::Run { strict, fail_on },
        } => hook::run(strict, &fail_on),
        Cmd::CheckPkg {
            ecosystem,
            name,
            version,
            offline,
        } => pkg::check(&ecosystem, &name, version.as_deref(), offline),
        Cmd::Fim {
            action: FimAction::Init { baseline, paths },
        } => fim::init(&baseline, &paths),
        Cmd::Fim {
            action:
                FimAction::Check {
                    baseline,
                    json,
                    signal,
                    enforce,
                },
        } => fim::check(&baseline, json, signal, &enforce),
        Cmd::SshWatch {
            log,
            threshold,
            json,
            jail,
            enforce,
        } => sshwatch::run(&log, threshold, json, &jail, &enforce),
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("redguard: {e:#}");
            ExitCode::from(3)
        }
    }
}
