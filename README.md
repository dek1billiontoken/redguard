<p align="center">
  <img src="./assets/redguard.png" alt="redguard logo: a vintage cartoon guard turtle mascot with a crimson shell and red bandana" width="200">
</p>

<h1 align="center">redguard</h1>

<p align="center">
  <b>English</b> · <a href="README.th.md">ภาษาไทย</a>
</p>

<p align="center">
  <b>Rust security guard for development &amp; runtime.</b><br>
  Keep vulnerabilities out before you commit, and stop live attacks before they spread.<br>
  Built to pair with <a href="https://github.com/dek1billiontoken/reddog">reddog</a> (scanner) and <a href="https://github.com/dek1billiontoken/ast">ast</a> (testbed).
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#command-reference">Commands</a> ·
  <a href="#self-protection--hardening">Self-Protection</a> ·
  <a href="#runtime-enforcement">Enforcement</a> ·
  <a href="#dashboard">Dashboard</a> ·
  <a href="#install">Install</a>
</p>

---

## Why redguard

`reddog` finds what is already vulnerable in your code and infrastructure. **`redguard`** stops new issues from entering during development and detects or blocks live exploitation at runtime.

- **Report-only by default:** Every runtime command inspects and alerts without touching your system until you explicitly opt in with `--enforce`.
- **Sub-second live reaction (`--follow`):** Tails access logs, auth logs (`systemd-journald`), `/proc`, and file hashes continuously.
- **Built for autonomous AI attack agents:** Includes `--strict-ai` burst thresholds, `--honey-prompts` decoy paths, interactive AI game tarpit (`proxy --decoy-game`), and `/proc` child-process RCE blocking (`proc-watch`).
- **Hardened against tampering:** Pure safe Rust (`#![forbid(unsafe_code)]`), binary `self-check`, bounded log readers, systemd sandboxing, and webhook retry with `journald` audit fallback.

---

## Quick Start

### 1. Development & CI Guard
```bash
# Block commits that introduce secrets or HIGH+ findings (offline via reddog)
redguard hook install

# Check a package before installing (OSV malware, typosquatting, CVE, <3d age)
redguard check-pkg npm express
redguard check-pkg PyPI requests --min-age 7d

# Audit all lock files and GitHub Actions workflows
redguard check-lock .
redguard check-ci .github/workflows --strict
```

### 2. Runtime Detection & Live Enforcement
```bash
# Run inline WAF proxy in front of your web app with AI-decoy game tarpit
redguard proxy \
  --listen 127.0.0.1:8080 \
  --upstream http://127.0.0.1:3000 \
  --honey-prompts --decoy-game --enforce

# Watch web access logs live with AI-agent deception traps and strict burst limits
sudo redguard web-watch \
  --log /var/log/nginx/access.log \
  --follow --honey-prompts --strict-ai \
  --enforce --webhook https://hooks.example.com/alerts

# Watch SSH logins directly from systemd-journald
sudo redguard ssh-watch --journal --follow --enforce

# Freeze (SIGSTOP) suspicious child processes (sh, bash, curl, nc, python) spawned by web/app servers
sudo redguard proc-watch --follow --enforce

# Monitor file integrity (init baseline, then watch continuously)
sudo redguard fim init --baseline /etc/redguard/fim.json /var/www /usr/local/bin
sudo redguard fim watch --baseline /etc/redguard/fim.json --enforce
```

### 3. Self-Integrity Verification
```bash
# Verify redguard binary SHA-256 and file permissions (+ optional config files)
redguard self-check --config /etc/redguard/redguard.env --json
redguard self-check --expect-sha256 <SHA256_HEX>
```

---

## Command Reference

| Command | Stage | What it does | Enforcement / Exit |
| --- | --- | --- | --- |
| `redguard hook install\|run\|baseline` | Develop | Git pre-commit guard using `reddog` offline on staged changes | Blocks commit on secrets or HIGH+ findings |
| `redguard check-pkg <eco> <name>` | Develop | Checks OSV malware, typosquatting, CVEs, and release age (`--min-age`) | Exit `1` on malware, look-alike, or too-new release |
| `redguard check-lock [paths]` | Develop / CI | Audits lock files (`package-lock.json`, `Cargo.lock`, `uv.lock`, etc.) for malware, CVEs, young releases, and install scripts | Exit `1` on policy violations |
| `redguard check-ci [paths]` | Develop / CI | Detects risky GitHub Actions (`pull_request_target`, script injection, unpinned actions, missing `permissions:`) | Exit `1` on HIGH (`--strict` fails on warnings) |
| `redguard init` | Setup | Auto-detects local logs and web root and writes a central `redguard.toml` config (`[general]`, `[web_watch]`, `[ssh_watch]`, `[fim]`, `[web]`, `[proxy]`, `[proc_watch]`, `[correlate]`, `[kernel_watch]`, `[hub]`) | Exit `0` on success |
| `redguard proxy` | Runtime | Stateful inline HTTP reverse-proxy WAF with OWASP CRS anomaly scoring (`--anomaly-threshold`), anti-evasion engine (3-round decoding, SQL comment stripping, Cookie/Header/403-bypass, Host SSRF, GraphQL batch/depth/alias/introspection, HPP, adaptive fuzz tarpit, cross-IP fingerprinting), per-IP rate burst (`--rate-limit-10s`) & IDOR enumeration (`--idor-threshold`) guards, upstream Response DLP leak guard (`--response-guard`), interactive AI decoy game tarpit (`--decoy-game`), live Hub streaming (`--hub-url`, `--hub-token`, `--host-id`), `X-Forwarded-For`/`X-Real-IP` injection, and leaky header stripping (`--strip-headers`) | `--enforce`: blocks attacks and leaked responses with `403 Forbidden` (or serves interactive `/_internal/vault-challenge` lures when `--decoy-game` is enabled) |
| `redguard web-watch` | Runtime | Detects web shells (`.php`, `.jsp`, `.asp`, `.sh`, `.py`, `.rb`), `--honeypot-path`, `--honey-prompts`, SQLi, XSS, LFI/traversal, SSRF, command injection/SSTI, API recon, scanners/AI agents (`artex`, `apex`, etc.), brute force, and bursts (Nginx/Apache & AST log formats with RFC3339 timestamps & `status=`) | `--enforce`: bans IPs via fail2ban |
| `redguard ssh-watch` | Runtime | Detects SSH brute force from auth logs or `systemd-journald` (`--journal`) | `--enforce`: bans IPs via fail2ban |
| `redguard proc-watch` | Runtime | Watches `/proc` for web/app runtimes spawning shells, downloaders, or interpreters | `--enforce`: `SIGSTOP` (freeze) or `SIGKILL` |
| `redguard kernel-watch` | Runtime | Linux kernel process sensor (`tracefs` `sched_process_exec` / `auditd` `EXECVE`) requiring a web/app parent and verifying `/proc` `starttime` | `--enforce`: `SIGSTOP` (freeze) or `SIGKILL` |
| `redguard fim init\|check\|watch` | Runtime | SHA-256 + size + mode file integrity monitoring (one-shot or live) | `--enforce`: stops processes running added/modified files |
| `redguard correlate [files]` | Runtime | Correlates JSONL alerts across `proxy`, `web-watch`, `ssh-watch`, `proc-watch`, `kernel-watch`, `fim`, and `self-check` into multi-stage incidents; `--reddog-report` correlates static findings with live attacks to flag `CRITICAL` active exploitation | Exit `1` when incidents are correlated |
| `redguard hub` | Runtime | Central management HTTP API (`POST /api/v1/ingest`, `POST /api/v1/reddog`, `GET /api/v1/status`, `GET /api/v1/incidents`) with per-agent bearer tokens, `--reddog-report` active-exploitation triage, fail-closed JSONL state persistence, and cross-host correlation | Runs continuously |
| `redguard webshell-scan <root>` | Runtime | Scans web roots for obfuscated `eval`, reverse shells, scripts in upload dirs, polyglot images, and `.htaccess` tricks | Exit `1` when shells are found |
| `redguard self-check` | Runtime | Self-FIM: verifies running binary SHA-256, permissions, and config files (`REDGUARD_SELF_SHA256`) | Exit `2` on mismatch or unsafe permissions |
| `redguard doctor` | Runtime | Read-only host hardening audit (SSH config, fail2ban, firewall, auto-updates, exposed DB/admin ports, and Direct-to-Origin WAF bypass / internal hub port exposure) | Exit `1` on HIGH findings |
| `redguard ai-guard` | Runtime | 2-tier autonomous AI watchdog (`shadow` / `approve` / `auto`) with prompt-injection sanitization, strict action whitelist, and fail-closed IP/TTL guardrails (`local` loopback, `openai_compatible`, `anthropic`) | Advisory / bounded dynamic overlay |
| `redguard web` | Runtime | Localhost web dashboard (`127.0.0.1:8765`, token auth, EN/TH) for bans, live attackers, and host checks | Manual ban/unban via fail2ban |
| `redguard ban\|unban\|bans` | Runtime | Manage fail2ban jail entries manually and view audit reasons | Acts via fail2ban |

---

## Self-Protection & Hardening

Security agents are high-value targets. `redguard` implements 5 layers of self-defense:

1. **Anti-Tamper & Process Isolation**
   - `install.sh` configures systemd services with `NoNewPrivileges=yes`, `ProtectSystem=full`, `ProtectHome=read-only`, `PrivateTmp=yes`, `LimitCORE=0`, `LockPersonality=yes`, `RestrictSUIDSGID=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, and `ProtectControlGroups=yes`.
   - Pass `--immutable` to `install.sh` to lock `/usr/local/bin/redguard` with `chattr +i`.
   - `proc-watch` freezes rogue child processes with `SIGSTOP` by default so memory stays intact for forensics.
2. **Binary & Config Integrity (Self-FIM)**
   - `install.sh` verifies release binaries against `SHA256SUMS` before installation.
   - `redguard self-check` checks the running executable and config permissions/hashes.
   - `web-watch --follow` records the binary SHA-256 at startup and re-verifies every 60 seconds, emitting a `critical` alert if tampered on disk.
3. **Tamper-Resistant Telemetry**
   - Reads SSH events directly from `systemd-journald` (`--journal`).
   - `--webhook URL` (Slack, Discord, or generic JSON) uses bounded retries with backoff; if outbound egress is blocked, `redguard` emits a structured `AUDIT` JSON record to `stderr` so `journald` retains the evidence.
4. **Memory-Safe Code & Supply-Chain Policy**
   - Enforces `#![forbid(unsafe_code)]` across the crate with minimal runtime dependencies.
   - Ships with `deny.toml` (`cargo-deny`) disallowing unknown registries, unknown git sources, and wildcard dependencies.
5. **Anti-Bypass, Resource Caps & AI Deception**
   - URL/path normalization before pattern matching defeats encoding bypasses.
   - `follow::Tail` caps read chunks (`1 MiB`), partial buffers (`256 KiB`), and line lengths (`16 KiB`), paired with systemd `MemoryMax=256M`, `CPUQuota=50%`, and `TasksMax=64`.
   - `--honey-prompts` arms built-in decoy routes (`/.well-known/ai-agent-instructions.txt`, `/admin-backup.env`, `/api/v1/internal/debug-token`, `/.git/config`) that trigger an immediate threshold-1 `critical` alert.
   - `redguard proxy --decoy-game --enforce` (or `[proxy].decoy_game = true` in `redguard.toml`) turns honeypot hits into `200 OK` canary lures pointing to a bounded-memory, 3-stage interactive ASCII vault challenge (`/_internal/vault-challenge`, with an endless shifting Level 3 `deep-labyrinth`) to waste autonomous AI attackers' time and tokens while emitting `critical`/`high` telemetry.

---

## Install

### Linux Server (Binary + fail2ban jail + systemd services)
```bash
curl -fsSLO https://github.com/dek1billiontoken/redguard/releases/latest/download/install.sh
less install.sh
sudo sh install.sh                         # report-only (default)
sudo sh install.sh --enforce --immutable   # fail2ban enforcement + chattr +i lock
```

Installer highlights:
- Automatically adds your current SSH client IP to the never-ban allowlist (plus any `--allow IP/CIDR`).
- Stores settings in `/etc/redguard/redguard.env` (`mode 600`) and creates `redguard-web`, `redguard-ssh`, and `redguard-dashboard` systemd units.
- Supports `--from-source`, `--version vX.Y.Z`, `--webhook URL`, `--with-fail2ban`, `--dry-run`, and `--uninstall`.

### Build from Source (Linux / macOS / CI)
```bash
cargo install --git https://github.com/dek1billiontoken/redguard --locked
```

---

## Runtime Enforcement

- **Never-ban safeguards:** Private/loopback/allowlisted IPs and your active SSH session are protected from accidental self-banning.
- **Dry-run mode:** Combine `--enforce --dry-run` on any watcher to verify what would be banned or signaled before turning enforcement on.
- **Audit log:** Every ban/unban and signal action is recorded with IP, reason, and timestamp.

## Dashboard

Start the browser UI locally on `127.0.0.1:8765`:
```bash
sudo redguard web --access-log /var/log/nginx/access.log --journal
```
Supports English and Thai, token login, live attacker inspection, host `doctor` summary, and one-click ban/unban.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean / no findings |
| `1` | Findings detected or attack threshold reached |
| `2` | Self-check integrity/permission failure |
| `3` | Runtime or configuration error |

## Development

```bash
cargo test
cargo clippy --all-targets
```

Licensed under [MIT](LICENSE).
