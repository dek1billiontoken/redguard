<p align="center">
  <img src="./assets/redguard.jpg" alt="redguard logo: a crimson watchdog emblem inside a dark obsidian shield" width="200">
</p>

<h1 align="center">redguard</h1>

<p align="center">
  <b>English</b> · <a href="README.th.md">ภาษาไทย</a>
</p>

<p align="center">
  Keep vulnerabilities out while you develop. Notice attacks while you run.<br>
  The guard that goes with <a href="https://github.com/dek1billiontoken/reddog">reddog</a>, the scanner.
</p>

---

reddog finds what is already wrong. redguard stops new problems from getting in, and tells you when a running machine looks attacked. Runtime checks **report by default**. Add `--enforce` and they act: `ssh-watch` and `web-watch` ban attacking IPs through fail2ban, `fim check` freezes processes running a dropped or changed binary. Add `--follow` and they watch the log live, banning within a second. redguard never edits or deletes files.

| Command | Stage | What it does | Blocks? |
| --- | --- | --- | --- |
| `redguard hook install` | develop | git pre-commit hook: scans only the staged changes with reddog, offline | the commit, when it adds a secret or a high finding |
| `redguard check-pkg <eco> <name>` | develop | before installing: known malware (OSV), look-alike names of popular packages, known CVEs, a release younger than 3 days | exit 1 on malware, a look-alike or a too-new release |
| `redguard check-lock` | develop, CI | every version pinned in your lock files: known malware, known CVEs, releases younger than 3 days (npm, PyPI), packages that run install scripts | exit 1 on malware or a too-new release |
| `redguard check-ci` | develop, CI | risky GitHub Actions workflows: `pull_request_target` running PR code, script injection from issue/PR text, unpinned actions, no `permissions:` | exit 1 on a HIGH finding (`--strict`: on warnings too) |
| `redguard fim init` / `fim check` / `fim watch` | run | file integrity: SHA-256, size and mode of watched files, one-shot or continuous (`watch`) | with `--enforce`: freezes (or kills) processes running an added/modified file |
| `redguard proc-watch` | run | `/proc` child-process guard: web/app servers spawning `sh`, `bash`, `curl`, `wget`, `nc`, or interpreters | with `--enforce`: freezes (`SIGSTOP`) or kills the spawned child PID |
| `redguard ssh-watch` | run | repeated failed SSH logins per IP from an auth log | with `--enforce`: bans the IPs through fail2ban |
| `redguard web-watch` | run | attacks on a website from an nginx/Apache access log: live web shells, honeypot traps (`--honeypot-path`), SQLi, XSS, traversal, injection, Log4Shell, `.env`/`.git` & API recon probes, scanners/AI agents, login brute force, 401/403 & 404 floods, machine-speed bursts (`--strict-ai`) | with `--enforce`: bans the IPs through fail2ban |
| `redguard webshell-scan <web root>` | run | web shells on disk: request input run as code or commands, obfuscated eval, reverse shells, scripts in upload directories, PHP hidden in images, `.htaccess` that makes files run as PHP | no, exit 1 when found |
| `redguard doctor` | run | the host itself: SSH root and password logins, fail2ban and its jails, a default-deny firewall, automatic security updates, databases and admin ports open to the network | no, exit 1 on a HIGH finding; changes nothing |
| `redguard web` | run | dashboard in the browser: who is banned and why, web and SSH attackers right now, the host check, every action taken; ban and unban with a click, in English or Thai | yes, through fail2ban, with the same safeguards |
| `redguard ban` / `unban` / `bans` | run | ban or lift a ban by hand, list who is banned and why | yes, through fail2ban |

## Install

On a server (Linux, x86_64 or aarch64): the installer puts the binary in `/usr/local/bin`, adds the `redguard` fail2ban jail, and starts three services: `redguard-web` (watches the access log live), `redguard-ssh` (watches the auth log live) and `redguard-dashboard` (the dashboard on `127.0.0.1:8765`).

```bash
curl -fsSLO https://github.com/dek1billiontoken/redguard/releases/latest/download/install.sh
less install.sh                 # read it before running it as root
sudo sh install.sh              # report only: alerts in journalctl -u redguard-web -u redguard-ssh
sudo sh install.sh --enforce    # ban attackers through fail2ban
```

- It downloads the static binary for your CPU from the latest release and checks it against the release's `SHA256SUMS`; nothing is installed on a mismatch. `--from-source` builds with cargo instead, `--version vX.Y.Z` picks a release.
- The address you are connected from over SSH goes on the never-ban list, with every `--allow IP/CIDR` you give. Systemd services don't see your SSH session, so this is what keeps you from banning yourself.
- Settings are in `/etc/redguard/redguard.env` (enforce or report, the allowlist, optional `WEBHOOK`, optional `DASHBOARD_EXTRA`, log paths). Run the installer again to upgrade: it keeps your settings and only changes what you pass (`--enforce`, `--report-only`, `--webhook URL`, more `--allow`).
- A file it didn't write (say a `redguard.local` jail you made from this README) is left alone. `--dry-run` shows what would change; `--uninstall` removes what it installed, keeping the audit log and the dashboard token.
- `--with-fail2ban` installs fail2ban with apt-get or dnf if it is missing. With no web server access log, there's no `redguard-web`; on journald-only hosts (no `/var/log/auth.log` or `/var/log/secure`), `redguard-ssh` and `redguard-dashboard` automatically fall back to `--journal` when `journalctl` is available.

On a developer machine, or anywhere else Rust runs:

```bash
cargo install --git https://github.com/dek1billiontoken/redguard --locked
```

The pre-commit hook runs built-in offline checks (`check-ci` on staged GitHub Actions workflows and offline lockfile warnings) on its own, and runs [reddog](https://github.com/dek1billiontoken/reddog) on `PATH` for code/secret scanning. Without `reddog`, code/secret scanning is skipped with a warning (`--strict` blocks instead), while built-in HIGH workflow findings still block.

## Develop: stop problems at the commit

```bash
cd my-repo
redguard hook install
git commit -m "add config"
# redguard: commit blocked, staged changes add:
#   [high] GitHub token at cfg.py:1 (github-token)
#       fix: Revoke and rotate the credential, ...
```

Adopting it in a repository that already has findings: record them once, commit the file, and only new findings block.

```bash
redguard hook baseline          # writes .redguard/reddog-baseline.json (a reddog report)
git add .redguard/reddog-baseline.json
```

- Only the **staged** version of added or modified files is checked, completely offline: built-in `check-ci` blocks on HIGH workflow risks, staged lockfiles warn on install scripts or unpinned requirements, and `reddog` runs its built-in code/secret scanners.
- The repository's `reddog.toml` applies, so accepted risks (`[[suppress]]` with a reason and expiry) don't block.
- `--fail-on critical|high|medium|low` (default `high`) in `.git/hooks/pre-commit` changes the bar. `git commit --no-verify` bypasses once.

## Develop: check a package before installing it

```bash
redguard check-pkg pip reqeusts
# BLOCK  reqeusts looks like the popular package "requests" (possible typosquat)

redguard check-pkg npm lodash --version 4.17.15
# warn   GHSA-xxxx-xxxx-xxxx: <advisory summary>   (one line per known advisory)
# ok     npm lodash: no malware or look-alike found
```

Ecosystems: `npm`, `pip`/`PyPI`, `cargo`/`crates.io`, `gem`/`RubyGems`, `go`, `maven`, `nuget`, `composer`/`Packagist`. Look-alike detection covers the most installed npm, PyPI, crates.io and RubyGems packages. `--offline` skips OSV and the registry (look-alike check only). If OSV or the registry can't be reached the result is exit 3, never a pass, because malware was not ruled out. Without `--version`, malware published only as some versions of a real package (like chalk 5.6.1 in the September 2025 takeover) is a warning naming those versions; pass `--version` to check the one you install.

For npm and PyPI it also asks the registry when the version (default: the latest) was published, and blocks one younger than `--min-age` (default `3d`; `0` turns it off):

```bash
redguard check-pkg npm some-lib
# BLOCK  some-lib 2.4.1 was published 6h ago, newer than --min-age 3d
# ok     some-lib 2.4.0 older than 3d                  (an older release)
```

## Develop: check every version in your lock files

The worms that hit npm and PyPI in 2025 and 2026 publish a poisoned release of a real, popular package from a stolen maintainer token, and it is pulled in by everyone who installs in the hours before it is found and removed. Most are found and pulled within hours to a day or two. Not installing a version until it is a few days old avoids nearly all of them; it is what pnpm's `minimumReleaseAge`, Yarn's `npmMinimalAgeGate` and uv's `exclude-newer` do for their own installs. `check-lock` applies that rule to every version your lock files pin, transitive ones included, for any package manager:

```bash
redguard check-lock                  # lock files in this directory
# BLOCK  npm chalk 5.6.1: known malicious (MAL-2025-46969)
# BLOCK  PyPI boto3 1.44.20: published 7h ago, newer than --min-age 3d
# BLOCK  npm accepts 1.3.9: published 8h ago, newer than --min-age 3d
# warn   npm lodash 4.17.15: GHSA-..., GHSA-...     (known vulnerabilities)
# warn   1 package(s) run a script on install: esbuild
# warn   not pinned to one version, not checked: flask>=2
```

- Reads `package-lock.json`, `yarn.lock` (classic and berry), `pnpm-lock.yaml`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`. Workspace, linked, git and URL entries are skipped and counted.
- Blocks (exit 1): a version OSV lists as malware in any ecosystem (a `MAL-*` advisory, or a GitHub advisory of the malicious-code CWEs or titled as malware, like crossenv's), or an npm/PyPI version younger than `--min-age` (default `3d`; `0` turns it off).
- Warns: known vulnerabilities, packages that run install scripts (where the lock file records it: npm, pnpm), and `requirements.txt` lines not pinned with `==`.
- An urgent fix can't wait three days: `--allow-new lodash` (repeatable) lets that package through, `--allow-new '@types/*'` a whole scope.
- `--offline` makes no network requests: install scripts and unpinned entries only.
- A lookup that fails is exit 3, never a pass.
- Run it in CI after the lock file changes, and before `npm ci`, so a poisoned version never runs its install script on the build machine.
- Behind a TLS-inspecting proxy, point `SSL_CERT_FILE` at its CA bundle.

## Develop: check GitHub Actions workflows

```bash
redguard check-ci                    # .github/workflows in this repository
# HIGH   .github/workflows/pr.yml:9  a pull_request_target/workflow_run workflow checks out the pull request's code: it runs with this repository's secrets
# HIGH   .github/workflows/pr.yml:10  script injection: `github.event.pull_request.title` is written by outsiders; pass it through `env:` and quote "$VAR"
# warn   .github/workflows/pr.yml:1  no top-level `permissions:`: the token gets the repository default; ...
# warn   .github/workflows/pr.yml:7  `actions/checkout@v4` is not pinned to a commit SHA: a moved tag would run new code
```

- HIGH (exit 1): `pull_request_target` or `workflow_run` that checks out the pull request's head, and text an outsider controls (issue and PR titles and bodies, comments, branch names, commit messages) put into `run:` or `script:` through `${{ }}`.
- Warnings: actions not pinned to a full commit SHA (a moved tag runs someone else's code, as with `tj-actions/changed-files`), no top-level `permissions:`, `curl … | sh`.
- `--strict` fails on warnings too.

## Run: check the host (`doctor`)

Most break-ins don't need an exploit: a Redis or MongoDB open to the internet, root logging in with a guessable password, a server that hasn't installed a security update in a year. `doctor` checks for those, and for what `--enforce` needs to work, and prints how to fix each:

```bash
sudo redguard doctor
# ok     ssh       PermitRootLogin without-password
# warn   ssh       PasswordAuthentication yes: passwords can be guessed by bots, around the clock
#                  fix: once your SSH key works, set `PasswordAuthentication no`: ...
# ok     fail2ban  running, jails: redguard
# warn   fail2ban  no `sshd` jail: `ssh-watch --enforce` has nowhere to ban SSH attackers
# warn   firewall  no default-deny firewall: every listening port can be reached
# warn   updates   security updates are not installed automatically
# HIGH   ports     6379 (Redis) listens on all interfaces [redis-server]
#                  fix: bind it to 127.0.0.1 (or a private address) in its config, ...
# ok     ports     reachable from outside: 22 [sshd], 80 [nginx], 443 [nginx]
# doctor: 1 HIGH, 4 warn
```

| Area | HIGH | warn |
| --- | --- | --- |
| SSH | `PermitRootLogin yes`, `PermitEmptyPasswords yes` | password logins on (OpenSSH's default), keyboard-interactive through PAM |
| fail2ban | | not installed or not running, no `sshd` or `redguard` jail |
| Firewall | | no ufw, firewalld, or nftables/iptables input policy that drops by default |
| Updates | | no unattended-upgrades (Debian, Ubuntu) or dnf-automatic installing updates (RHEL, Fedora) |
| Ports | databases, caches, the Docker API, etcd, kubelet, VNC, telnet listening on a non-loopback address | the same behind a default-deny firewall (check no rule allows it; Docker-published ports skip ufw), and FTP, SMB, NFS, rsync, RabbitMQ, Kafka, Kibana, port 9000 |

- Read-only: it reads `/etc`, `/proc` and the output of `sshd -T`, `fail2ban-client status`, `ufw status`, `firewall-cmd --state`, `nft list ruleset`, `iptables -S INPUT` and `systemctl is-enabled`. It makes no network requests.
- Run it with `sudo`: without root, `sshd -T`, fail2ban and the firewall can't be read. Those checks show as `skip`, and the exit code is 3 (incomplete) unless something HIGH was found.
- Exit 1 on a HIGH finding, so a timer can alert on a database that becomes exposed; `--strict` also fails on warnings. `--json` for scripts.

## Run: notice changes and attacks

```bash
sudo redguard fim init --baseline /var/lib/redguard/fim.json /etc /usr/local/bin
sudo redguard fim check --baseline /var/lib/redguard/fim.json      # cron / systemd timer
# MODIFIED  /etc/ssh/sshd_config
# ADDED     /usr/local/bin/backdoor

sudo redguard ssh-watch --log /var/log/auth.log --threshold 5
# 203.0.113.9      5 failures  users: root, admin, test
```

`fim check` and `ssh-watch` exit 1 when they find something, so a timer can alert on it. Both take `--json`. On RHEL use `--log /var/log/secure`; on systemd-only hosts save `journalctl -u ssh` to a file first.

## Run: stop attacks (`--enforce`)

Automated attack tools move from first probe to admin access in hours, faster than a person reads alerts. `--enforce` lets redguard act on what it finds. Run it from a timer, or with `--follow` as a service (below) to react within a second:

```bash
# Ban IPs attacking the website (needs the all-ports "redguard" jail below)
sudo redguard web-watch --log /var/log/nginx/access.log --enforce --dry-run   # see the plan
sudo redguard web-watch --log /var/log/nginx/access.log --enforce
# 203.0.113.9      3 requests  sqli 3
#     /item?id=1%27%20UNION%20SELECT%20password%20FROM%20users--
# ENFORCED  fail2ban-client set redguard banip 203.0.113.9    # undo: fail2ban-client set redguard unbanip 203.0.113.9

# Ban SSH brute-forcers through fail2ban (its jail's bantime expires the ban)
sudo redguard ssh-watch --log /var/log/auth.log --enforce --dry-run --allow 10.0.0.0/8   # see the plan
sudo redguard ssh-watch --log /var/log/auth.log --enforce --allow 10.0.0.0/8
# ENFORCED  fail2ban-client set sshd banip 203.0.113.9    # undo: fail2ban-client set sshd unbanip 203.0.113.9

# Freeze processes running a dropped or replaced binary or script
sudo redguard fim check --baseline /var/lib/redguard/fim.json --enforce
# ADDED     /usr/local/bin/backdoor
# ENFORCED  kill -STOP 4242    # undo: kill -CONT 4242

# Continuous file integrity watch + web/app child-process guard
sudo redguard fim watch --baseline /var/lib/redguard/fim.json --enforce
sudo redguard proc-watch --follow --enforce
```

Safeguards:

- **Allowlist.** Loopback, the SSH session you run redguard from, and every `--allow IP/CIDR` are never banned. Add your office, VPN and internal ranges.
- **Expiry and undo.** Bans live in fail2ban (`--jail`, default `sshd`), so they expire with the jail's `bantime`. Processes are frozen with SIGSTOP by default: memory stays for investigation and `kill -CONT` resumes them. `--signal kill` ends them instead.
- **Narrow matching.** Only processes whose executable is an added or modified file, or an interpreter (`sh`, `python`, `perl`, `node`, …) running one as a script. Editors and readers of a changed config file are left alone. PID 1, redguard and its parent are never signalled.
- **Audit log.** Every action is appended to `--audit-log` (default `/var/log/redguard-enforce.jsonl`) with its undo command. If the log can't be opened, nothing is done.
- **Failures don't escalate.** A ban or signal that fails is reported (exit 3), not retried.

Needs root and, for bans, fail2ban with the jail enabled.

`web-watch` reports an IP when any of these is reached:

| Signal | Default (`--strict-ai`) | Flag |
| --- | --- | --- |
| a script in an upload directory, or a known shell name, answers 2xx: a **live web shell** | 1 request | `--upload-dir` (default `/uploads/`, `/userfiles/`, `/sites/default/files/`, `/tmp/`) |
| a request to a **honeypot / decoy path** | 1 request | `--honeypot-path /swagger-internal.json` (repeatable) |
| attack requests (patterns, secret/API recon probes, scanner/AI agent user agents) | 3 (`1`) | `--threshold` |
| POSTs to a login path | 10 (`5`) | `--login-threshold`, `--login-path /my/login` |
| 401/403 responses (auth/IDOR/token probing) | 20 (`10`) | `--auth-threshold` |
| 400/404 responses | 50 (`15`) | `--error-threshold` |
| non-asset requests within 10 s (**burst**) | 50 (`20`) | `--burst-threshold` |

Query values named like `token`, `key`, `pass`, `session` are masked in what it prints.

Why bursts: AI-driven attack frameworks such as ARTEX run at machine speed and change their user agent first, so a list of scanner names catches only the careless ones. Bursts ignore static assets (`.js`, `.css`, images, fonts), so a browser loading a page doesn't count. A search engine crawler can be fast: put its published IP ranges in `--allow`, or raise `--burst-threshold`.

### Web shells on disk

The usual way into a web server is uploading a web shell through a file upload, then escalating from there. `web-watch` bans whoever *uses* one; `webshell-scan` finds the file:

```bash
sudo redguard webshell-scan /var/www
# WEBSHELL  /var/www/wp-content/uploads/2026/12/avatar.gif
#     PHP code inside an image file
#     runs request input as a command: system($_
# WEBSHELL  /var/www/wp-content/plugins/hello-cache.php
#     obfuscated eval: eval(gzinflate(
```

It never changes files; it prints `chmod 000` commands to review. Spacing tricks (`eval  ( gzinflate (`) don't hide code. Tested on WordPress 6.4, phpMyAdmin 5.2, Roundcube 1.6, PHPMailer and phpseclib (2,216 PHP files): no false findings, and seven planted shells were all found. Run it from a timer next to `fim check`.

### Ban, unban, list

```bash
sudo redguard ban 203.0.113.9 --reason "seen in threat report"
sudo redguard bans
# 203.0.113.9        2m ago  web: sqli 3
# 198.51.100.4       5m ago  3 failed SSH logins in 600s
sudo redguard unban 198.51.100.4
```

All three use the `redguard` jail unless given `--jail` (`ssh-watch` defaults to `sshd`). `ban` refuses an allowlisted IP; `unban` and `ban` go in the audit log like any other action.

### fail2ban jail

The `sshd` jail most installs ship only blocks port 22. For `web-watch` and `ban`, add a jail that blocks every port and is fed only by redguard. Tested with fail2ban 1.0.2:

```ini
# /etc/fail2ban/filter.d/redguard.conf
[Definition]
failregex =
```

```ini
# /etc/fail2ban/jail.d/redguard.local
[redguard]
enabled   = true
filter    = redguard
backend   = polling
logpath   = /dev/null
banaction = %(banaction_allports)s
bantime   = 1h
# ban repeat offenders longer each time
bantime.increment = true
```

Then `sudo systemctl reload fail2ban` and check with `sudo fail2ban-client status redguard`.

### Live: `--follow` as a service

`--follow` starts at the end of the log, so old lines aren't acted on again, follows log rotation, and counts per IP over `--window` seconds (default 600), acting once per IP per window. In testing, an IP was banned 0.4 s after its third attack request reached the log.

```ini
# /etc/systemd/system/redguard-web.service
[Unit]
Description=redguard web-watch
After=fail2ban.service nginx.service

[Service]
ExecStart=/usr/local/bin/redguard web-watch --log /var/log/nginx/access.log --follow --enforce --allow 10.0.0.0/8
Restart=always

[Install]
WantedBy=multi-user.target
```

Make one for `ssh-watch --follow --enforce` (or `ssh-watch --journal --follow --enforce` on journald-only hosts) too, then `sudo systemctl enable --now redguard-web`. Pass `--webhook URL` (Slack, Discord, or generic JSON) to `web-watch`, `ssh-watch`, `fim check`, or `webshell-scan` to receive alerts immediately; `--dry-run` skips sending. The [installer](#install) writes these services for you, with your SSH address allowlisted.

### Layers

redguard reads logs, so it acts on an attacker *after* their first requests were served. To stop the first request, and to keep data from leaving, add layers in front of and behind it:

| Layer | Use | Stops |
| --- | --- | --- |
| In front | a CDN (e.g. Cloudflare) | DDoS, bots, rate limits before traffic reaches you |
| At the web server | ModSecurity or Coraza with the OWASP Core Rule Set | SQLi, XSS and similar on the first request |
| Ban engine | redguard `--follow --enforce` and `web` to watch and act by hand, or CrowdSec with its community blocklist | repeat attackers, brute force, scanners |
| Host | default-deny firewall, key-only SSH, automatic updates (redguard `doctor` checks all three), redguard `fim --enforce` | open ports, guessed passwords, known exploits, dropped backdoors |
| Data | least-privilege database users, outbound (egress) firewall, MFA | stolen data leaving even after a break-in |
| Development | redguard `hook`, `check-pkg`, `check-lock`, `check-ci` | the vulnerability, a poisoned package or a hijacked workflow never shipping |

## Run: the dashboard (`web`)

```bash
sudo redguard web
# redguard web: listening on http://127.0.0.1:8765/
#   login token: /etc/redguard/web.token (just created; read it with `sudo cat /etc/redguard/web.token`)
#   from your computer: ssh -L 8765:127.0.0.1:8765 <this server>, then open http://127.0.0.1:8765/
```

One page, refreshed every 15 seconds, in English or Thai, light or dark, and usable on a phone:

- **Summary**: IPs banned now, web attackers, SSH attackers, host-check findings.
- **Attacks on the website**: each attacking IP from the end of the access log, worst first, with what it tried (live web shells first) and the requests it sent. **Ban** is one click.
- **SSH login failures**: IPs with 5+ failed logins and the user names they tried. **Ban** goes into the `sshd` jail.
- **Banned IPs** per jail, with redguard's reason and when; **Unban** is one click. **Ban an IP** by hand.
- **Host check**: `doctor`'s findings with their fixes.
- **File integrity (FIM) & Web shell scan** (optional): pass `--fim-baseline PATH` and/or `--web-root PATH` to include cached FIM and disk web-shell status panels.
- **Recent actions**: everything redguard did (`--enforce`, `ban`, `unban`, the dashboard), from the audit log, with its undo command.

**Reaching it.** It listens on `127.0.0.1` only. From your computer, the simplest way is an SSH tunnel: `ssh -L 8765:127.0.0.1:8765 you@server`, then open http://127.0.0.1:8765. For a permanent address, put it behind an HTTPS reverse proxy that only your own IPs can reach, and name the host:

```nginx
server {
    listen 443 ssl;
    server_name guard.example.com;
    # ssl_certificate / ssl_certificate_key ...
    allow 198.51.100.0/24;    # your office or VPN
    deny all;
    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header Host $http_host;   # with the port, so the Origin check matches on any port
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

```bash
sudo redguard web --host guard.example.com
```

As a service, `/etc/systemd/system/redguard-dashboard.service` (run `sudo redguard web` once first, so it creates the token):

```ini
[Unit]
Description=redguard dashboard
After=fail2ban.service

[Service]
ExecStart=/usr/local/bin/redguard web --allow 10.0.0.0/8
Restart=on-failure
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

**How it is locked down.** The dashboard can ban IPs, so it is a way into the server and is treated as one:

- Loopback only unless `--allow-remote`. It speaks plain HTTP: anywhere else, use the tunnel or HTTPS.
- Login with a random 256-bit token kept in a mode-600 file, sent only in the login form's POST (never in a URL). After 10 wrong tokens in a minute from one address, that address is refused for the rest of the minute; others can still log in. Sessions are 12-hour `HttpOnly`, `SameSite=Strict` cookies, kept in memory: a restart logs everyone out.
- Every change needs the session's CSRF token and a same-site `Origin`. Requests for any Host other than `127.0.0.1`, `localhost`, `::1` or a `--host` name are refused, which stops DNS rebinding.
- Strict Content-Security-Policy: no inline script, nothing from other sites. Attacker-written text (request lines, SSH user names) is only ever set as text, never as HTML.
- Ban and unban go through the same code as `redguard ban`: fail2ban only, the allowlist (plus the address you use the dashboard from, and behind a local proxy the client it names), and the audit log with the undo command. Bans are refused for jails not given with `--jail`. `--read-only` turns them off.
- The token is never printed.

Panels read the last 32 MB of `--access-log` (default `/var/log/nginx/access.log`) and `--auth-log` (default `/var/log/auth.log`, or `--journal` for `systemd-journald`). `--jail` (repeatable, default `redguard` and `sshd`) picks the jails shown; `--login-path` and `--upload-dir` match `web-watch`'s custom rules; `--fim-baseline` and `--web-root` (repeatable) enable the FIM and web-shell panels (cached for 5 minutes or refreshed on demand).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | clean |
| 1 | blocked, or something found |
| 3 | error, or a check that could not complete |

## Limits

- The pre-commit hook judges whole staged files, so an old finding in a file you touch also counts; accept it in `reddog.toml` or fix it.
- Look-alike detection compares against a built-in list of popular names; a miss only means no warning.
- Release age is checked for npm and PyPI only; other ecosystems get the malware and vulnerability checks. `check-lock` doesn't read `go.sum`, Maven, Gradle or NuGet lock files yet.
- A poisoned release older than `--min-age` that nobody has reported yet passes: the age rule buys time for it to be found, it doesn't inspect code. OSV knows only what has been reported.
- `web` handles one request at a time (a client that stalls mid-request holds up only its own connection) and doesn't speak HTTPS itself. Keep it on loopback behind an SSH tunnel or a reverse proxy, as above.
- `doctor` looks for known risks, not for everything: a database on an unusual port isn't named (it shows in the "reachable from outside" list), and it reads only TCP sockets. Automatic updates are checked on Debian/Ubuntu and RHEL/Fedora families.
- `check-ci` reads workflow YAML line by line, not as a full parser, and only GitHub Actions. It doesn't follow reusable workflows or composite actions into other repositories.
- File integrity sees changes between two checks, not who made them or when. Keep the baseline where an attacker on the host can't rewrite it.
- `ssh-watch` reads OpenSSH log lines (`Failed password`, `Failed publickey`, `Invalid user`). It sees only SSH on this host, not attacks on web logins or cloud accounts.
- Without `--follow`, `ssh-watch --enforce` and `web-watch --enforce` count the whole log each run, so an IP still in today's log is banned again after its ban expires. `--follow` doesn't.
- `web-watch` matches known payload patterns in the URL-decoded request line; it doesn't see POST bodies and misses heavier obfuscation. A WAF is the layer for that.
- A web shell uploaded under a directory not in `--upload-dir`, with a name of its own, is seen by `web-watch` only through what it is asked to do. `webshell-scan` finds it by its code, unless that code is obfuscated in a way it doesn't know. `fim check --enforce` can't freeze a PHP shell, because it runs inside the PHP worker, not as a process of its own.
- **Behind a CDN or reverse proxy**, the access log shows the proxy's IP unless the web server is told the real one (nginx `set_real_ip_from` and `real_ip_header`). Put the proxy's ranges in `--allow` so they are never banned, and know that a firewall ban on your server can't stop visitors who arrive through the CDN: ban those at the CDN.
- `fim check --enforce` acts at the next check, not the instant a file changes: run it often. It can't tell which process *wrote* a file, only which runs it.

## Development

```bash
cargo fmt && cargo clippy --all-targets && cargo test
```

Releasing: set `version` in `Cargo.toml`, merge, then on GitHub open **Actions → release → Run workflow**. It tags the branch's head `v<version>`, builds the static binaries and publishes them with `install.sh` and `SHA256SUMS`. Pushing a `v*` tag, or publishing a release for a new `v*` tag on the website, does the same.

Agent notes: [CLAUDE.md](CLAUDE.md). License: MIT.
