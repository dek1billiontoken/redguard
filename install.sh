#!/bin/sh
# redguard installer: the binary, a fail2ban jail and systemd services that
# watch the web and SSH logs live, plus the dashboard on 127.0.0.1:8765.
#
#   curl -fsSLO https://github.com/dek1billiontoken/redguard/releases/latest/download/install.sh
#   less install.sh                 # read it first
#   sudo sh install.sh              # report only
#   sudo sh install.sh --enforce    # ban attackers through fail2ban
#
# Run it again to upgrade; settings live in /etc/redguard/redguard.env.
# sh install.sh --help lists the options.
set -eu

REPO=dek1billiontoken/redguard
MARK="# installed by redguard install.sh"
ENV_FILE=/etc/redguard/redguard.env
BIN=/usr/local/bin/redguard

VERSION=latest
BINARY=
FROM_SOURCE=0
MODE=
START=1
SERVICES=1
WITH_FAIL2BAN=0
DRY=0
ROOT=
UNINSTALL=0
IMMUTABLE=0
ALLOW_IPS=
ACCESS_LOG=
AUTH_LOG=
WEBHOOK_URL=
ARGS="$*"

usage() {
	cat <<'EOF'
Usage: sudo sh install.sh [options]

  --enforce           services ban attackers through fail2ban (jail "redguard")
  --report-only       services only report (the default for a new install)
  --allow IP/CIDR     never ban this address (repeatable); your SSH client's
                      address is added on its own
  --access-log PATH   web server access log (default: the first of nginx,
                      apache2, httpd that exists)
  --auth-log PATH     SSH auth log (default: /var/log/auth.log or /var/log/secure;
                      falls back to systemd-journald when neither exists)
  --webhook URL       HTTP/HTTPS webhook URL (Slack, Discord, JSON) for live alerts
  --with-fail2ban     install fail2ban with apt-get or dnf when it is missing
  --version vX.Y.Z    release to install (default: the latest)
  --from-source       build with cargo instead of downloading a release
  --binary PATH       install this redguard binary instead of downloading
  --immutable         lock binary with chattr +i (Linux ext4/xfs)
  --no-services       install the binary only
  --no-start          write the services but don't start them
  --dry-run           print what would change, change nothing
  --uninstall         remove what this script installed (keeps the audit log
                      and the dashboard token)
  --root DIR          install under DIR instead of / (for packaging and tests;
                      starts nothing)

Exit codes: 0 done, 3 error.
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'warn   %s\n' "$*" >&2; }
die() {
	printf 'redguard install: %s\n' "$*" >&2
	exit 3
}

while [ $# -gt 0 ]; do
	case $1 in
	--enforce) MODE=enforce ;;
	--report-only) MODE=report ;;
	--allow)
		[ $# -ge 2 ] || die "--allow needs an IP or CIDR"
		ALLOW_IPS="$ALLOW_IPS $2"
		shift
		;;
	--access-log)
		[ $# -ge 2 ] || die "--access-log needs a path"
		ACCESS_LOG=$2
		shift
		;;
	--auth-log)
		[ $# -ge 2 ] || die "--auth-log needs a path"
		AUTH_LOG=$2
		shift
		;;
	--webhook)
		[ $# -ge 2 ] || die "--webhook needs an http(s) URL"
		WEBHOOK_URL=$2
		shift
		;;
	--with-fail2ban) WITH_FAIL2BAN=1 ;;
	--version)
		[ $# -ge 2 ] || die "--version needs a tag, e.g. v0.1.0"
		VERSION=$2
		shift
		;;
	--from-source) FROM_SOURCE=1 ;;
	--binary)
		[ $# -ge 2 ] || die "--binary needs a path"
		BINARY=$2
		shift
		;;
	--immutable) IMMUTABLE=1 ;;
	--no-services) SERVICES=0 ;;
	--no-start) START=0 ;;
	--dry-run) DRY=1 ;;
	--uninstall) UNINSTALL=1 ;;
	--root)
		[ $# -ge 2 ] || die "--root needs a directory"
		ROOT=${2%/}
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown option $1 (see --help)" ;;
	esac
	shift
done

[ "$(uname -s)" = Linux ] || die "Linux only; elsewhere: cargo install --git https://github.com/$REPO --locked"
if [ -z "$ROOT" ] && [ "$DRY" = 0 ] && [ "$(id -u)" != 0 ]; then
	die "run as root: sudo sh install.sh $ARGS"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

# Commands that change the system go through run, so --dry-run prints them.
run() {
	if [ "$DRY" = 1 ]; then
		say "would run: $*"
	else
		"$@"
	fi
}

# put PATH MODE [once] < content: writes PATH under $ROOT. A file this
# script didn't write (no $MARK) is never touched; with "once", neither is
# one it did (settings the admin may have edited).
put() {
	dst=$ROOT$1
	if [ -e "$dst" ]; then
		if ! grep -qF "$MARK" "$dst" 2>/dev/null; then
			say "keep   $1 (already there, not written by this script)"
			cat >/dev/null
			return 0
		fi
		if [ "${3:-}" = once ]; then
			cat >/dev/null
			return 0
		fi
	fi
	if [ "$DRY" = 1 ]; then
		say "would write $1"
		cat >/dev/null
		return 0
	fi
	mkdir -p "$(dirname "$dst")"
	cat >"$dst.tmp.$$"
	chmod "$2" "$dst.tmp.$$"
	mv -f "$dst.tmp.$$" "$dst"
	say "wrote  $1"
}

# A line of the settings file, and setting one (other lines kept).
get_var() {
	sed -n "s/^$1=//p" "$ROOT$ENV_FILE" 2>/dev/null | tail -n 1
}
set_var() {
	f=$ROOT$ENV_FILE
	if [ "$DRY" = 1 ] || ! grep -qF "$MARK" "$f" 2>/dev/null; then
		return 0
	fi
	awk -v n="$1" -v v="$2" '
		index($0, n "=") == 1 { if (!done) print n "=" v; done = 1; next }
		{ print }
		END { if (!done) print n "=" v }' "$f" >"$f.tmp.$$"
	chmod 600 "$f.tmp.$$"
	mv -f "$f.tmp.$$" "$f"
}

first_file() {
	for f in "$@"; do
		if [ -f "$ROOT$f" ]; then
			say "$f"
			return 0
		fi
	done
}

# The address this admin is connected from, so a ban never locks them out.
# sudo drops SSH_CONNECTION, so fall back to this terminal's remote host.
ssh_client() {
	ip=
	for v in "${SSH_CONNECTION:-}" "${SSH_CLIENT:-}"; do
		if [ -n "$v" ]; then
			ip=${v%% *}
			break
		fi
	done
	if [ -z "$ip" ]; then
		ip=$(who -m 2>/dev/null | sed -n 's/.*(\([0-9A-Fa-f:.]*\)).*/\1/p' | head -n 1)
	fi
	case $ip in
	*.*.*.* | *:*:*) say "$ip" ;;
	esac
}

download() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q --https-only -O "$2" "$1"
	else
		die "needs curl or wget"
	fi
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		openssl dgst -sha256 "$1" | awk '{print $NF}'
	fi
}

install_binary() {
	if [ "$FROM_SOURCE" = 1 ]; then
		command -v cargo >/dev/null 2>&1 || die "--from-source needs cargo (https://rustup.rs)"
		if [ "$VERSION" = latest ]; then
			run cargo install --locked --force --git "https://github.com/$REPO" --root "$ROOT/usr/local"
		else
			run cargo install --locked --force --git "https://github.com/$REPO" --tag "$VERSION" --root "$ROOT/usr/local"
		fi
		return 0
	fi
	src=$BINARY
	if [ -z "$src" ]; then
		case $(uname -m) in
		x86_64 | amd64) asset=redguard-x86_64-linux ;;
		aarch64 | arm64) asset=redguard-aarch64-linux ;;
		*) die "no prebuilt binary for $(uname -m): use --from-source" ;;
		esac
		if [ "$VERSION" = latest ]; then
			base=https://github.com/$REPO/releases/latest/download
		else
			base=https://github.com/$REPO/releases/download/$VERSION
		fi
		say "fetch  $base/$asset"
		download "$base/$asset" "$TMP/redguard" ||
			die "no release binary at $base/$asset (none published yet?); try --from-source"
		download "$base/SHA256SUMS" "$TMP/SHA256SUMS" || die "no SHA256SUMS at $base"
		want=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$TMP/SHA256SUMS")
		got=$(sha256 "$TMP/redguard")
		if [ -z "$want" ] || [ "$want" != "$got" ]; then
			die "checksum of $asset doesn't match SHA256SUMS: nothing installed"
		fi
		say "ok     sha256 $got"
		src=$TMP/redguard
		chmod 755 "$src"
	fi
	[ -f "$src" ] || die "no binary at $src"
	"$src" --version >/dev/null 2>&1 || die "$src doesn't run on this machine"
	if [ "$DRY" = 1 ]; then
		say "would install $("$src" --version) as $BIN"
		return 0
	fi
	mkdir -p "$ROOT/usr/local/bin"
	if [ -f "$ROOT$BIN" ] && command -v chattr >/dev/null 2>&1; then
		chattr -i "$ROOT$BIN" 2>/dev/null || true
	fi
	cp "$src" "$ROOT$BIN.new"
	chmod 755 "$ROOT$BIN.new"
	mv -f "$ROOT$BIN.new" "$ROOT$BIN"
	if [ "$IMMUTABLE" = 1 ] && command -v chattr >/dev/null 2>&1; then
		chattr +i "$ROOT$BIN" 2>/dev/null || warn "chattr +i failed on $BIN"
	fi
	say "wrote  $BIN ($("$ROOT$BIN" --version))"
}

systemd_here() {
	[ -z "$ROOT" ] && [ "$DRY" = 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

fail2ban_reload() {
	if [ -z "$ROOT" ] && command -v fail2ban-client >/dev/null 2>&1 &&
		fail2ban-client ping >/dev/null 2>&1; then
		run fail2ban-client reload >/dev/null
	fi
}

UNITS="redguard-web redguard-ssh redguard-dashboard"

uninstall() {
	if systemd_here; then
		for u in $UNITS; do
			if [ -f "/etc/systemd/system/$u.service" ] && grep -qF "$MARK" "/etc/systemd/system/$u.service"; then
				systemctl disable --now "$u" 2>/dev/null || true
			fi
		done
	fi
	jail=0
	for f in /etc/systemd/system/redguard-web.service /etc/systemd/system/redguard-ssh.service \
		/etc/systemd/system/redguard-dashboard.service /etc/fail2ban/jail.d/redguard.local \
		/etc/fail2ban/filter.d/redguard.conf "$ENV_FILE"; do
		if [ -f "$ROOT$f" ] && grep -qF "$MARK" "$ROOT$f"; then
			run rm -f "$ROOT$f"
			say "removed $f"
			case $f in /etc/fail2ban/*) jail=1 ;; esac
		fi
	done
	if [ -f "$ROOT$BIN" ]; then
		run rm -f "$ROOT$BIN"
		say "removed $BIN"
	fi
	if systemd_here; then
		systemctl daemon-reload
	fi
	if [ "$jail" = 1 ]; then
		fail2ban_reload # stopping the jail lifts its bans
	fi
	say "kept   /var/log/redguard-enforce.jsonl (audit log) and /etc/redguard/web.token, if present"
}

if [ "$UNINSTALL" = 1 ]; then
	uninstall
	exit 0
fi

install_binary
[ "$SERVICES" = 1 ] || exit 0

# ------------------------------------------------------------ fail2ban
if ! command -v fail2ban-client >/dev/null 2>&1 && [ "$WITH_FAIL2BAN" = 1 ] && [ -z "$ROOT" ]; then
	if command -v apt-get >/dev/null 2>&1; then
		run apt-get install -y fail2ban
	elif command -v dnf >/dev/null 2>&1; then
		run dnf install -y fail2ban
	else
		warn "no apt-get or dnf: install fail2ban yourself"
	fi
fi
if ! command -v fail2ban-client >/dev/null 2>&1; then
	warn "fail2ban is not installed: bans (--enforce, redguard ban, the dashboard's buttons) need it; rerun with --with-fail2ban"
fi

# A jail that blocks every port and is fed only by redguard (see README).
put /etc/fail2ban/filter.d/redguard.conf 644 <<EOF
$MARK
# Empty: redguard bans with fail2ban-client, it reads no log itself.
[Definition]
failregex =
EOF
put /etc/fail2ban/jail.d/redguard.local 644 <<EOF
$MARK
[redguard]
enabled   = true
filter    = redguard
backend   = polling
logpath   = /dev/null
banaction = %(banaction_allports)s
bantime   = 1h
# ban repeat offenders longer each time
bantime.increment = true
EOF
fail2ban_reload

# ------------------------------------------------------------ settings
[ -n "$ACCESS_LOG" ] || ACCESS_LOG=$(first_file /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log)
[ -n "$AUTH_LOG" ] || AUTH_LOG=$(first_file /var/log/auth.log /var/log/secure)
me=$(ssh_client)
allow=
for ip in $me $ALLOW_IPS; do
	allow="$allow --allow $ip"
done
enforce=
[ "$MODE" = enforce ] && enforce=--enforce
webhook=
[ -n "$WEBHOOK_URL" ] && webhook="--webhook $WEBHOOK_URL"

if [ "$DRY" = 0 ]; then
	mkdir -p "$ROOT/etc/redguard"
	chmod 700 "$ROOT/etc/redguard"
fi
put "$ENV_FILE" 600 once <<EOF
$MARK
# After editing: sudo systemctl restart redguard-web redguard-ssh redguard-dashboard
#
# ENFORCE=--enforce bans attackers through fail2ban (jail "redguard").
# Empty: report only; alerts go to the journal (journalctl -u redguard-web -f).
ENFORCE=$enforce
# Never banned, besides loopback: your own addresses, e.g. --allow 198.51.100.0/24
ALLOW=${allow# }
# Optional webhook for live alerts, e.g. --webhook https://hooks.example.com/...
WEBHOOK=$webhook
# Optional extra flags for the dashboard, e.g. --fim-baseline /etc/redguard/fim.json --web-root /var/www/html
DASHBOARD_EXTRA=
ACCESS_LOG=${ACCESS_LOG:-/var/log/nginx/access.log}
AUTH_LOG=${AUTH_LOG:-/var/log/auth.log}
EOF
# On an upgrade: apply --enforce/--report-only, --webhook and add new --allow entries.
if [ -n "$MODE" ]; then
	set_var ENFORCE "$enforce"
fi
if [ -n "$WEBHOOK_URL" ]; then
	set_var WEBHOOK "$webhook"
fi
cur=$(get_var ALLOW)
for ip in $me $ALLOW_IPS; do
	case " $cur " in
	*" --allow $ip "*) ;;
	*) cur="${cur:+$cur }--allow $ip" ;;
	esac
done
set_var ALLOW "$cur"
if [ -f "$ROOT$ENV_FILE" ]; then
	ACCESS_LOG=$(get_var ACCESS_LOG)
	AUTH_LOG=$(get_var AUTH_LOG)
fi

# ------------------------------------------------------------ services
HARDEN="NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only
PrivateTmp=yes
LimitCORE=0
MemoryMax=256M
CPUQuota=50%
TasksMax=64
LockPersonality=yes
RestrictSUIDSGID=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes"

units=
if [ -n "$ACCESS_LOG" ] && [ -f "$ROOT$ACCESS_LOG" ]; then
	put /etc/systemd/system/redguard-web.service 644 <<EOF
$MARK (settings: $ENV_FILE)
[Unit]
Description=redguard web-watch: attacks on the website, live
After=network.target fail2ban.service nginx.service apache2.service httpd.service

[Service]
EnvironmentFile=$ENV_FILE
ExecStart=$BIN web-watch --log \${ACCESS_LOG} --follow --jail redguard \$ENFORCE \$ALLOW \$WEBHOOK
Restart=always
RestartSec=5
$HARDEN

[Install]
WantedBy=multi-user.target
EOF
	units="$units redguard-web"
else
	say "note   no web server access log found: redguard-web not installed (--access-log PATH)"
fi
SSH_JOURNAL=
if [ -n "$AUTH_LOG" ] && [ -f "$ROOT$AUTH_LOG" ]; then
	put /etc/systemd/system/redguard-ssh.service 644 <<EOF
$MARK (settings: $ENV_FILE)
[Unit]
Description=redguard ssh-watch: SSH password guessing, live
After=network.target fail2ban.service

[Service]
EnvironmentFile=$ENV_FILE
ExecStart=$BIN ssh-watch --log \${AUTH_LOG} --follow --jail redguard \$ENFORCE \$ALLOW \$WEBHOOK
Restart=always
RestartSec=5
$HARDEN

[Install]
WantedBy=multi-user.target
EOF
	units="$units redguard-ssh"
elif command -v journalctl >/dev/null 2>&1; then
	SSH_JOURNAL=--journal
	put /etc/systemd/system/redguard-ssh.service 644 <<EOF
$MARK (settings: $ENV_FILE)
[Unit]
Description=redguard ssh-watch: SSH password guessing, live (journald)
After=network.target fail2ban.service

[Service]
EnvironmentFile=$ENV_FILE
ExecStart=$BIN ssh-watch --journal --follow --jail redguard \$ENFORCE \$ALLOW \$WEBHOOK
Restart=always
RestartSec=5
$HARDEN

[Install]
WantedBy=multi-user.target
EOF
	units="$units redguard-ssh"
else
	say "note   no SSH auth log or journalctl found: redguard-ssh not installed; fail2ban's sshd jail covers SSH"
fi
put /etc/systemd/system/redguard-dashboard.service 644 <<EOF
$MARK (settings: $ENV_FILE)
[Unit]
Description=redguard dashboard on 127.0.0.1:8765
After=network.target fail2ban.service

[Service]
EnvironmentFile=$ENV_FILE
ExecStart=$BIN web --access-log \${ACCESS_LOG} --auth-log \${AUTH_LOG} $SSH_JOURNAL \$ALLOW \$DASHBOARD_EXTRA
Restart=on-failure
RestartSec=5
$HARDEN
ReadWritePaths=/etc/redguard

[Install]
WantedBy=multi-user.target
EOF
units="$units redguard-dashboard"

if systemd_here; then
	systemctl daemon-reload
	if [ "$START" = 1 ]; then
		# shellcheck disable=SC2086 # one word per unit
		systemctl enable $units >/dev/null || warn "systemctl enable failed"
		# shellcheck disable=SC2086
		systemctl restart $units || true
		sleep 2
		for u in $units; do
			if systemctl is-active --quiet "$u"; then
				say "ok     $u running"
			else
				warn "$u did not start: journalctl -u $u"
			fi
		done
	fi
elif [ -z "$ROOT" ] && [ "$DRY" = 0 ]; then
	say "note   systemd isn't running here: start the services yourself:$units"
fi

# ------------------------------------------------------------ summary
# What the services will run with: the settings file, or (--dry-run) this run.
if [ -f "$ROOT$ENV_FILE" ]; then
	enforce=$(get_var ENFORCE)
	cur=$(get_var ALLOW)
fi
mode="report only (alerts in journalctl -u redguard-web -u redguard-ssh)"
[ "$enforce" = --enforce ] && mode="ban attackers through fail2ban (jail redguard)"
say ""
if [ "$DRY" = 1 ]; then
	say "dry run, nothing changed; it would install: $mode"
else
	say "redguard is installed: $mode"
fi
if [ -n "$cur" ]; then
	say "  never banned:  loopback $(say "$cur" | sed 's/--allow //g')"
else
	say "  never banned:  loopback only; add your own address with --allow"
fi
say "  settings:      $ENV_FILE"
say "  dashboard:     ssh -L 8765:127.0.0.1:8765 <this server>, then http://127.0.0.1:8765/"
say "  login token:   sudo cat /etc/redguard/web.token"
say "  undo a ban:    sudo redguard bans; sudo redguard unban <ip>"
if [ "$enforce" != --enforce ]; then
	say "  to ban:        sudo sh install.sh --enforce"
fi
if [ -z "$ROOT" ] && [ "$DRY" = 0 ]; then
	say ""
	say "Host check (redguard doctor):"
	"$BIN" doctor || true
fi
