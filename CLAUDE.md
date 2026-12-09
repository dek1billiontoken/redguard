# redguard — agent notes

Rust CLI that keeps vulnerabilities out while developing and notices attacks while running. Companion to [reddog](https://github.com/dek1billiontoken/reddog) (the scanner); separate repository.

```bash
cargo fmt && cargo clippy --all-targets && cargo test   # must stay warning-free
```

- `src/hook.rs` — git pre-commit guard: exports the staged blobs to a temp dir and runs `reddog scan -m code --no-external --offline --json` on them; blocks on `gate.failed`. Applies the repo's `reddog.toml` and, when present, `.redguard/reddog-baseline.json` as `--baseline` (written by `hook baseline` from all tracked files), so only new findings block. Without reddog it warns and allows (`--strict` blocks).
- `src/pkg.rs` — `check-pkg`: look-alike names of popular packages (edit distance, separators), malware advisories (`supply::is_malware`: `MAL-*`, CWE-506–512, or a GHSA titled as malware) and (npm, PyPI) a release younger than `--min-age` block; other advisories warn. Without `--version`, malware limited to some versions only warns. An OSV or registry failure is never a pass (exit 3).
- `src/lockfile.rs` — lock file parsers (npm v1–v3, yarn classic/berry, pnpm v5–v9, requirements, Pipfile.lock, poetry/uv/Cargo, composer, Gemfile.lock) → `Dep {eco, name, version, install_script}`. Non-registry entries (workspace, link, git, URL) are skipped and counted, never guessed.
- `src/supply.rs` — `check-lock`: OSV querybatch for every dep, then the records of non-`MAL-*` hits to spot GHSA malware (malware blocks, rest warn) and release age straight from the npm/PyPI registries (8 worker threads; npm abbreviated doc first, full doc only when it changed after the cutoff). `--allow-new` takes a name or `prefix*`. Install scripts and unpinned lines warn. `agent()` is the shared HTTP client: honors `SSL_CERT_FILE`.
- `src/ci.rs` — `check-ci`: line-based GitHub Actions workflow check. HIGH: `pull_request_target`/`workflow_run` checking out the PR head, outsider-written `github.event.*` inside `run:`/`script:`. Warn: unpinned `uses:`, no top-level `permissions:`, download piped to a shell.
- `src/doctor.rs` — `doctor`: read-only host check (sshd `-T` or config files with OpenSSH defaults, fail2ban jails, ufw/firewalld/nft/iptables default deny, unattended-upgrades/dnf-automatic, LISTEN sockets from `/proc/net/tcp*` against a list of risky ports). Files are read under `Host.root` and commands go through `Runner`, so tests use a fake host. HIGH exit 1, `skip` (not root) exit 3.
- `src/web.rs` — `web`: dashboard on tiny_http, assets in `src/web/` (`include_str!`). `State::handle(&Req) -> Resp` holds all logic (tests drive it without sockets). Token file (random, mode 600), in-memory sessions, CSRF header + Origin check on POST, Host allowlist (loopback names, `--host`), strict CSP; the page sets server data only as text. Ban/unban call `enforce::manual_ban`/`unban_ips` with the requester's address added to the allowlist.
- `install.sh` — POSIX sh server installer: release binary checked against `SHA256SUMS` (or `--from-source`/`--binary`), the `redguard` fail2ban jail, `/etc/redguard/redguard.env` (`ENFORCE`, `ALLOW` with the installing SSH client added, log paths) and `redguard-web`/`redguard-ssh`/`redguard-dashboard` units. Never touches a file without its marker line; settings are written once, then only the options passed change. `--root DIR` for tests (CI installs into a temp root and runs `systemd-analyze verify`). `.github/workflows/release.yml` builds the static musl binaries and publishes them with `install.sh` and `SHA256SUMS`: on a `v*` tag, a release published on the website (files added to it), or Run workflow (tags the branch head `v` + Cargo.toml's version; a tag that differs from Cargo.toml fails).
- `src/fim.rs` — file integrity baseline (`init`, `check`, and continuous `watch` via `watch_step`; SHA-256, size, mode); symlinks not followed.
- `src/sshwatch.rs` — failed SSH logins per IP from an auth log.
- `src/webwatch.rs` — attacks per IP from an nginx/Apache common/combined access log: attack patterns on the twice-URL-decoded request line and UA (SQLi, XSS, traversal, injection, secret & API recon probes, scanner/AI-agent UAs), configurable `--honeypot-path` decoys (threshold 1), POSTs to login paths, 401/403 auth bursts, 400/404 bursts, live web shells (script under an upload dir, or a known shell name, answering 2xx: threshold 1), bursts of non-asset requests per 10 s, and `--strict-ai` preset. Sample targets printed with secret-looking query values masked.
- `src/procwatch.rs` — `proc-watch`: inspects `/proc` (one-shot or `--follow`) for suspicious child processes (`sh`, `bash`, `curl`, `wget`, `nc`, interpreters) spawned by web/app server parents (`nginx`, `node`, `php-fpm`, `axum`, etc. + `--parent`, with `--allow-cmd` exclusions) and enforces via `enforce::signal_pids`.
- `src/webshell.rs` — `webshell-scan`: code patterns on lower-cased content with whitespace dropped next to punctuation (word-boundary checked), scripts under upload dirs (matched relative to the scanned root), PHP in images, `.htaccess`/`.user.ini` that make files run as PHP. Reports only.
- `src/follow.rs` — `--follow`: `Tail` (starts at end, handles rotation/truncation, holds partial lines) and `Window` (sliding per-IP counts, one action per IP per window).
- `src/enforce.rs` — opt-in active response: `ssh-watch`/`web-watch --enforce` and `ban`/`unban`/`bans` go through `fail2ban-client` (`web-watch`/`ban` default to an all-ports `redguard` jail, see README); `fim check`/`fim watch --enforce` (`signal_processes`) and `proc-watch --enforce` (`signal_pids`) SIGSTOP (or `--signal kill`) offending processes while skipping PID 1, self, and parent. Commands run through the `Runner` trait so tests execute nothing.

## Invariants

- Runtime checks report by default. Acting on a system happens only with `--enforce`, `ban`/`unban` or the dashboard's buttons, and only through `src/enforce.rs`, which keeps these safeguards:
  - IP bans go through fail2ban (expiry is the jail's `bantime`; never write firewall rules directly).
  - Never act on the allowlist: loopback, the SSH client in `SSH_CONNECTION`/`SSH_CLIENT`, every `--allow` IP/CIDR.
  - Never signal PID 1, redguard itself or its parent. Never edit or delete files.
  - Every action is appended to the audit log with its undo command; if the log can't be opened, do nothing.
  - `--dry-run` acts on nothing. A failed action is reported (exit 3), never retried or escalated.
- Exit codes: 0 clean, 1 blocked / found something, 3 error or check incomplete.
- `check-pkg --offline`, `check-lock --offline`, `check-ci`, `doctor` and `hook run` make no network requests. A lookup that fails is exit 3, never a pass.
- Never print a full secret; findings come from reddog, which masks them. The dashboard's token is never printed.
- `web` listens on loopback unless `--allow-remote`; every POST needs the CSRF header; nothing from the server is rendered as HTML.
