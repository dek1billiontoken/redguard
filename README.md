<h1 align="center">redguard</h1>

<p align="center">
  <b>English</b> · <a href="README.th.md">ภาษาไทย</a>
</p>

<p align="center">
  Keep vulnerabilities out while you develop. Notice attacks while you run.<br>
  The guard that goes with <a href="https://github.com/dek1billiontoken/reddog">reddog</a>, the scanner.
</p>

---

reddog finds what is already wrong. redguard stops new problems from getting in, and tells you when a running machine looks attacked. Runtime checks **report by default**. Add `--enforce` and they act: `ssh-watch` bans attacking IPs through fail2ban, `fim check` freezes processes running a dropped or changed binary. redguard never edits or deletes files.

| Command | Stage | What it does | Blocks? |
| --- | --- | --- | --- |
| `redguard hook install` | develop | git pre-commit hook: scans only the staged changes with reddog, offline | the commit, when it adds a secret or a high finding |
| `redguard check-pkg <eco> <name>` | develop | before installing: known malware (OSV `MAL-*`), look-alike names of popular packages, known CVEs | exit 1 on malware or a look-alike |
| `redguard fim init` / `fim check` | run | file integrity: SHA-256, size and mode of watched files, then what changed | with `--enforce`: freezes (or kills) processes running an added/modified file |
| `redguard ssh-watch` | run | repeated failed SSH logins per IP from an auth log | with `--enforce`: bans the IPs through fail2ban |

## Install

```bash
cargo install --git https://github.com/dek1billiontoken/redguard --locked
```

The pre-commit hook needs [reddog](https://github.com/dek1billiontoken/reddog) on `PATH`. Without it the hook warns and lets the commit through (`--strict` blocks instead).

## Develop: stop problems at the commit

```bash
cd my-repo
redguard hook install
git commit -m "add config"
# redguard: commit blocked, staged changes add:
#   [high] GitHub token at cfg.py:1 (github-token)
#       fix: Revoke and rotate the credential, ...
```

- Only the **staged** version of added or modified files is scanned, with reddog's built-in scanners and `--offline`: fast, nothing leaves the machine.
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

Ecosystems: `npm`, `pip`/`PyPI`, `cargo`/`crates.io`, `gem`/`RubyGems`, `go`, `maven`, `nuget`, `composer`/`Packagist`. Look-alike detection covers the most installed npm, PyPI, crates.io and RubyGems packages. `--offline` skips OSV (look-alike check only). If OSV can't be reached the result is exit 3, never a pass, because malware was not ruled out.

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

Automated attack tools move from first probe to admin access in hours, faster than a person reads alerts. `--enforce` lets redguard act on what it finds, run from a timer every minute:

```bash
# Ban SSH brute-forcers through fail2ban (its jail's bantime expires the ban)
sudo redguard ssh-watch --log /var/log/auth.log --enforce --dry-run --allow 10.0.0.0/8   # see the plan
sudo redguard ssh-watch --log /var/log/auth.log --enforce --allow 10.0.0.0/8
# ENFORCED  fail2ban-client set sshd banip 203.0.113.9    # undo: fail2ban-client set sshd unbanip 203.0.113.9

# Freeze processes running a dropped or replaced binary or script
sudo redguard fim check --baseline /var/lib/redguard/fim.json --enforce
# ADDED     /usr/local/bin/backdoor
# ENFORCED  kill -STOP 4242    # undo: kill -CONT 4242
```

Safeguards:

- **Allowlist.** Loopback, the SSH session you run redguard from, and every `--allow IP/CIDR` are never banned. Add your office, VPN and internal ranges.
- **Expiry and undo.** Bans live in fail2ban (`--jail`, default `sshd`), so they expire with the jail's `bantime`. Processes are frozen with SIGSTOP by default: memory stays for investigation and `kill -CONT` resumes them. `--signal kill` ends them instead.
- **Narrow matching.** Only processes whose executable is an added or modified file, or an interpreter (`sh`, `python`, `perl`, `node`, …) running one as a script. Editors and readers of a changed config file are left alone. PID 1, redguard and its parent are never signalled.
- **Audit log.** Every action is appended to `--audit-log` (default `/var/log/redguard-enforce.jsonl`) with its undo command. If the log can't be opened, nothing is done.
- **Failures don't escalate.** A ban or signal that fails is reported (exit 3), not retried.

Needs root and, for bans, fail2ban with the jail enabled.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | clean |
| 1 | blocked, or something found |
| 3 | error, or a check that could not complete |

## Limits

- The pre-commit hook judges whole staged files, so an old finding in a file you touch also counts; accept it in `reddog.toml` or fix it.
- Look-alike detection compares against a built-in list of popular names; a miss only means no warning.
- File integrity sees changes between two checks, not who made them or when. Keep the baseline where an attacker on the host can't rewrite it.
- `ssh-watch` reads OpenSSH log lines (`Failed password`, `Failed publickey`, `Invalid user`). It sees only SSH on this host, not attacks on web logins or cloud accounts.
- `ssh-watch --enforce` counts the whole log each run, so an IP still in today's log is banned again after its ban expires.
- `fim check --enforce` acts at the next check, not the instant a file changes: run it often. It can't tell which process *wrote* a file, only which runs it.

## Development

```bash
cargo fmt && cargo clippy --all-targets && cargo test
```

Agent notes: [CLAUDE.md](CLAUDE.md). License: MIT.
