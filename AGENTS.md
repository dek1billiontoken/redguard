# redguard — agent notes

Rust CLI that keeps vulnerabilities out while developing and notices attacks while running. Companion to [reddog](https://github.com/dek1billiontoken/reddog) (the scanner); separate repository.

```bash
cargo fmt && cargo clippy --all-targets && cargo test   # must stay warning-free
```

- `src/hook.rs` — git pre-commit guard: exports the staged blobs to a temp dir and runs `reddog scan -m code --no-external --offline --json` on them; blocks on `gate.failed`. Applies the repo's `reddog.toml` and, when present, `.redguard/reddog-baseline.json` as `--baseline` (written by `hook baseline` from all tracked files), so only new findings block. Without reddog it warns and allows (`--strict` blocks).
- `src/pkg.rs` — `check-pkg`: look-alike names of popular packages (edit distance, separators) and OSV `MAL-*` advisories block; other advisories warn. An OSV failure is never a pass (exit 3).
- `src/fim.rs` — file integrity baseline (SHA-256, size, mode); symlinks not followed.
- `src/sshwatch.rs` — failed SSH logins per IP from an auth log.

## Invariants

- Runtime checks only report. Never change a system (no firewall rules, no file edits, no process kills); print commands for a person to review instead.
- Exit codes: 0 clean, 1 blocked / found something, 3 error or check incomplete.
- `check-pkg --offline` and `hook run` make no network requests.
- Never print a full secret; findings come from reddog, which masks them.
