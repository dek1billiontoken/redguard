<h1 align="center">redguard</h1>

<p align="center">
  <b>English</b> · <a href="README.th.md">ภาษาไทย</a>
</p>

<p align="center">
  Keep vulnerabilities out while you develop. Notice attacks while you run.<br>
  The guard that goes with <a href="https://github.com/dek1billiontoken/reddog">reddog</a>, the scanner.
</p>

---

reddog finds what is already wrong. redguard stops new problems from getting in, and tells you when a running machine looks attacked. Runtime checks **only report**: redguard never edits files, changes firewall rules or kills processes. It prints what to do so a person can decide.

| Command | Stage | What it does | Blocks? |
| --- | --- | --- | --- |
| `redguard hook install` | develop | git pre-commit hook: scans only the staged changes with reddog, offline | the commit, when it adds a secret or a high finding |
| `redguard check-pkg <eco> <name>` | develop | before installing: known malware (OSV `MAL-*`), look-alike names of popular packages, known CVEs | exit 1 on malware or a look-alike |
| `redguard fim init` / `fim check` | run | file integrity: SHA-256, size and mode of watched files, then what changed | no, exit 1 when something changed |
| `redguard ssh-watch` | run | repeated failed SSH logins per IP from an auth log, with a block command to review | no |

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

Adopting it in a repository that already has findings: record them once, commit the file, and only new findings block.

```bash
redguard hook baseline          # writes .redguard/reddog-baseline.json (a reddog report)
git add .redguard/reddog-baseline.json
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
# To block after review (not run by redguard), e.g.:
#   sudo ufw deny from 203.0.113.9 to any port 22
```

`fim check` and `ssh-watch` exit 1 when they find something, so a timer can alert on it. Both take `--json`. On RHEL use `--log /var/log/secure`; on systemd-only hosts save `journalctl -u ssh` to a file first.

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
- `ssh-watch` reads OpenSSH log lines (`Failed password`, `Failed publickey`, `Invalid user`).

## Development

```bash
cargo fmt && cargo clippy --all-targets && cargo test
```

Agent notes: [CLAUDE.md](CLAUDE.md). License: MIT.
