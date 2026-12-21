#!/usr/bin/env bash
# Advanced Vault Sync Server — one-command installer for Ubuntu Server.
#
#   curl -fsSL https://github.com/freedomcommunications/advanced-vault-sync/releases/latest/download/install.sh | sudo bash
#
# Asks for everything it needs. Run it once; after that every update is done from
# the web page (Updates → Install), which runs this same script unattended.
# Safe to run again by hand too: it upgrades and keeps your settings and data.
set -euo pipefail

REPO="${AVS_REPO:-freedomcommunications/advanced-vault-sync}"
APP_DIR=/opt/advanced-vault-sync
LIB_DIR=/usr/local/lib/advanced-vault-sync
CONF_DIR=/etc/advanced-vault-sync
CONF="$CONF_DIR/config.json"
SERVICE=advanced-vault-sync
SVC_USER=avs
UNATTENDED="${AVS_UNATTENDED:-0}" # set by the web-page updater
WANT_TAG="${AVS_TAG:-}"           # empty = latest release

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
say()  { printf '  %s\n' "$*"; }
die()  { printf 'Error: %s\n' "$*" >&2; exit 1; }

# read from the keyboard even when this script is piped into bash
ask() { # ask VAR "Question" "default"
	local __v __d="${3:-}"
	if [ -n "$__d" ]; then printf '%s [%s]: ' "$2" "$__d" >/dev/tty; else printf '%s: ' "$2" >/dev/tty; fi
	IFS= read -r __v </dev/tty || true
	printf -v "$1" '%s' "${__v:-$__d}"
}
ask_secret() {
	local __v
	printf '%s: ' "$2" >/dev/tty
	IFS= read -rs __v </dev/tty || true
	printf '\n' >/dev/tty
	printf -v "$1" '%s' "$__v"
}

[ "$(id -u)" -eq 0 ] || die "run this with sudo"
command -v systemctl >/dev/null || die "this installer needs systemd (Ubuntu Server has it)"

case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) die "unsupported CPU: $(uname -m)" ;;
esac

UPGRADE=0
[ -f "$CONF" ] && UPGRADE=1
[ "$UNATTENDED" = 1 ] && [ "$UPGRADE" = 0 ] && die "unattended mode is only for upgrades"

bold "Advanced Vault Sync Server installer"

if ! command -v curl >/dev/null || ! command -v jq >/dev/null; then
	say "Installing curl and jq…"
	apt-get update -qq >/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq ca-certificates >/dev/null
fi

# ---------- find the release ----------
TOKEN="${AVS_GITHUB_TOKEN:-}"
if [ -z "$TOKEN" ] && [ "$UPGRADE" = 1 ]; then
	TOKEN="$(jq -r '.github_token // empty' "$CONF" 2>/dev/null || true)"
fi
api() { # api URL [accept]
	local h=(-H "Accept: ${2:-application/vnd.github+json}" -H "User-Agent: avs-installer")
	[ -n "$TOKEN" ] && h+=(-H "Authorization: Bearer $TOKEN")
	curl -fsSL --retry 3 "${h[@]}" "$1"
}
if [ -n "$WANT_TAG" ]; then REL_URL="https://api.github.com/repos/$REPO/releases/tags/$WANT_TAG"
else REL_URL="https://api.github.com/repos/$REPO/releases/latest"; fi
if ! REL="$(api "$REL_URL" 2>/dev/null)"; then
	[ "$UNATTENDED" = 1 ] && die "couldn't read release ${WANT_TAG:-latest} from $REPO"
	say "Couldn't read releases from $REPO. If the repo is private, enter a GitHub token"
	say "with read-only Contents access to it (or press Enter to stop)."
	ask_secret TOKEN "GitHub token"
	[ -n "$TOKEN" ] || die "no release to install"
	REL="$(api "$REL_URL")" || die "couldn't read releases from $REPO with that token"
fi
TAG="$(jq -r .tag_name <<<"$REL")"
say "Release: $TAG"

# ---------- questions (first install only) ----------
port_free() { ! ss -ltnH "( sport = :$1 )" 2>/dev/null | grep -q .; }
if [ "$UPGRADE" = 1 ]; then
	say "Existing install found — upgrading and keeping your settings and data."
	DATA="$(jq -r '.data_dir' "$CONF")"
else
	echo
	DEF_PORT=8790
	while ! port_free "$DEF_PORT"; do DEF_PORT=$((DEF_PORT + 1)); done
	while :; do
		ask PORT "Port for the web page and sync" "$DEF_PORT"
		[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] || { say "Pick a number from 1024 to 65535."; continue; }
		port_free "$PORT" && break
		say "Port $PORT is already in use by something else. Try another."
	done
	DEF_TLS=$((PORT + 1))
	while ! port_free "$DEF_TLS" || [ "$DEF_TLS" = "$PORT" ]; do DEF_TLS=$((DEF_TLS + 1)); done
	while :; do
		ask TLS_PORT "HTTPS port for phones (iPhone needs HTTPS)" "$DEF_TLS"
		[[ "$TLS_PORT" =~ ^[0-9]+$ ]] && [ "$TLS_PORT" -ge 1024 ] && [ "$TLS_PORT" -le 65535 ] && [ "$TLS_PORT" != "$PORT" ] || { say "Pick a different number from 1024 to 65535."; continue; }
		port_free "$TLS_PORT" && break
		say "Port $TLS_PORT is already in use by something else. Try another."
	done
	ask DATA "Folder to store the encrypted vaults" "/var/lib/advanced-vault-sync"
	LAN="$(ip -o -f inet route show scope link 2>/dev/null | awk '!/docker|br-|veth/ {print $1; exit}')"
	ask ALLOW "Allow connections from which network (CIDR, or 'any')" "${LAN:-any}"
fi

# ---------- download and verify ----------
say "Downloading avs-server-linux-$ARCH…"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
asset_url() { jq -r --arg n "$1" '.assets[] | select(.name==$n) | .url' <<<"$REL"; }
BIN_URL="$(asset_url "avs-server-linux-$ARCH")"
SUM_URL="$(asset_url checksums.txt)"
[ -n "$BIN_URL" ] && [ -n "$SUM_URL" ] || die "release $TAG has no build for $ARCH"
api "$BIN_URL" application/octet-stream >"$TMP/avs-server"
api "$SUM_URL" application/octet-stream >"$TMP/checksums.txt"
WANT="$(awk -v n="avs-server-linux-$ARCH" '$2==n || $2=="*"n {print $1}' "$TMP/checksums.txt")"
GOT="$(sha256sum "$TMP/avs-server" | awk '{print $1}')"
[ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || die "the download doesn't match its checksum; nothing was changed"
say "Checksum OK."

# ---------- install ----------
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SVC_USER"
install -d -m 755 -o "$SVC_USER" -g "$SVC_USER" "$APP_DIR"
install -d -m 750 -o root -g "$SVC_USER" "$CONF_DIR"
install -d -m 755 -o root -g root "$LIB_DIR"
if [ "$UPGRADE" = 0 ]; then
	install -d -m 700 -o "$SVC_USER" -g "$SVC_USER" "$DATA"
	jq -n --arg listen ":$PORT" --arg tls ":$TLS_PORT" --arg data "$DATA" --arg tok "$TOKEN" \
		'{listen:$listen, tls_listen:$tls, data_dir:$data} + (if $tok != "" then {github_token:$tok} else {} end)' >"$CONF"
	chown root:"$SVC_USER" "$CONF"
	chmod 640 "$CONF"
fi

systemctl stop "$SERVICE" 2>/dev/null || true
install -m 755 -o "$SVC_USER" -g "$SVC_USER" "$TMP/avs-server" "$APP_DIR/avs-server"
rm -f "$APP_DIR/avs-server.old" "$APP_DIR/avs-server.new"

# command wrapper so admin commands run as the service user
cat >/usr/local/bin/avs-server <<EOF
#!/bin/sh
# Runs Advanced Vault Sync Server commands as the '$SVC_USER' user with the installed config.
cmd="\${1:-help}"; [ \$# -gt 0 ] && shift
exec runuser -u $SVC_USER -- $APP_DIR/avs-server "\$cmd" -config $CONF "\$@"
EOF
chmod 755 /usr/local/bin/avs-server

cat >/etc/systemd/system/$SERVICE.service <<EOF
[Unit]
Description=Advanced Vault Sync Server
After=network-online.target
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
ExecStart=$APP_DIR/avs-server serve -config $CONF
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$APP_DIR $DATA
ReadOnlyPaths=$CONF_DIR $LIB_DIR

[Install]
WantedBy=multi-user.target
EOF

# ---------- updater: lets the web page run this installer for a new release ----------
# The server (running as '$SVC_USER') only drops the wanted version into
# $DATA/update-request. This root-owned script checks the request, downloads that
# release's install.sh, verifies it against the release's checksums.txt and runs it.
install -d -m 750 -o root -g "$SVC_USER" /var/log/advanced-vault-sync
# written to a new file and moved, so a running copy of update.sh is never changed under it
cat >"$LIB_DIR/update.sh.new" <<EOF
#!/usr/bin/env bash
set -uo pipefail
REPO="$REPO"
CONF="$CONF"
REQ="$DATA/update-request"
LOG=/var/log/advanced-vault-sync/update.log
[ -e "\$REQ" ] || [ -L "\$REQ" ] || exit 0
# the request file is written by the service user: accept only a small regular file it owns
if [ -L "\$REQ" ] || [ ! -f "\$REQ" ] || [ "\$(stat -c %U "\$REQ")" != "$SVC_USER" ] || [ "\$(stat -c %s "\$REQ")" -gt 64 ]; then
	rm -f "\$REQ"; exit 1
fi
TAG="\$(head -c 64 "\$REQ" | tr -d '\r\n\t ')"
rm -f "\$REQ"
exec >"\$LOG" 2>&1
chgrp $SVC_USER "\$LOG"; chmod 640 "\$LOG"
if ! [[ "\$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?\$ ]]; then echo "FAILED: refused a badly formed version name"; exit 1; fi
echo "\$(date '+%Y-%m-%d %H:%M:%S') updating to \$TAG"
TOKEN="\$(jq -r '.github_token // empty' "\$CONF" 2>/dev/null || true)"
api() { local h=(-H "Accept: \${2:-application/vnd.github+json}" -H "User-Agent: avs-updater"); [ -n "\$TOKEN" ] && h+=(-H "Authorization: Bearer \$TOKEN"); curl -fsSL --retry 3 "\${h[@]}" "\$1"; }
T="\$(mktemp -d)"; trap 'rm -rf "\$T"' EXIT
REL="\$(api "https://api.github.com/repos/\$REPO/releases/tags/\$TAG")" || { echo "FAILED: release \$TAG not found"; exit 1; }
url() { jq -r --arg n "\$1" '.assets[] | select(.name==\$n) | .url' <<<"\$REL"; }
api "\$(url install.sh)" application/octet-stream >"\$T/install.sh" || { echo "FAILED: couldn't download install.sh"; exit 1; }
api "\$(url checksums.txt)" application/octet-stream >"\$T/checksums.txt" || { echo "FAILED: couldn't download checksums.txt"; exit 1; }
WANT="\$(awk '\$2=="install.sh" || \$2=="*install.sh" {print \$1}' "\$T/checksums.txt")"
GOT="\$(sha256sum "\$T/install.sh" | awk '{print \$1}')"
if [ -z "\$WANT" ] || [ "\$WANT" != "\$GOT" ]; then echo "FAILED: install.sh doesn't match its checksum"; exit 1; fi
if AVS_UNATTENDED=1 AVS_TAG="\$TAG" AVS_REPO="\$REPO" bash "\$T/install.sh"; then
	echo "\$(date '+%Y-%m-%d %H:%M:%S') DONE: now running \$TAG"
else
	echo "FAILED: the installer stopped with an error (see above)"
	systemctl start $SERVICE || true
	exit 1
fi
EOF
chmod 755 "$LIB_DIR/update.sh.new"
mv -f "$LIB_DIR/update.sh.new" "$LIB_DIR/update.sh"

cat >/etc/systemd/system/$SERVICE-updater.path <<EOF
[Unit]
Description=Watch for update requests from the Advanced Vault Sync web page

[Path]
PathExists=$DATA/update-request

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/$SERVICE-updater.service <<EOF
[Unit]
Description=Update Advanced Vault Sync Server to the version requested on its web page

[Service]
Type=oneshot
TimeoutStartSec=15min
ExecStart=$LIB_DIR/update.sh
EOF

systemctl daemon-reload

# ---------- HTTPS for phones on servers installed before it existed ----------
if [ "$UPGRADE" = 1 ] && [ -z "$(jq -r '.tls_listen // empty' "$CONF")" ]; then
	PORT="$(jq -r '.listen' "$CONF" | sed 's/.*://')"
	TLS_PORT=$((PORT + 1))
	while ! port_free "$TLS_PORT"; do TLS_PORT=$((TLS_PORT + 1)); done
	jq --arg tls ":$TLS_PORT" '. + {tls_listen:$tls}' "$CONF" >"$CONF.new" && mv "$CONF.new" "$CONF"
	chown root:"$SVC_USER" "$CONF"; chmod 640 "$CONF"
	say "Turned on HTTPS for phones on port $TLS_PORT."
	# open it to the same networks the main port is open to
	if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
		ufw status | awk -v p="$PORT" '($1==p || $1==p"/tcp") && $2=="ALLOW" {print ($3=="IN" ? $4 : $3)}' | sort -u | while read -r from; do
			if [ "$from" = "Anywhere" ]; then ufw allow "$TLS_PORT/tcp" comment "Advanced Vault Sync HTTPS" >/dev/null
			else ufw allow from "$from" to any port "$TLS_PORT" proto tcp comment "Advanced Vault Sync HTTPS" >/dev/null; fi
		done
	fi
fi

# ---------- firewall ----------
if [ "$UPGRADE" = 0 ] && command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
	for p in "$PORT" "$TLS_PORT"; do
		if [ "$ALLOW" = "any" ]; then ufw allow "$p/tcp" comment "Advanced Vault Sync" >/dev/null
		else ufw allow from "$ALLOW" to any port "$p" proto tcp comment "Advanced Vault Sync" >/dev/null; fi
	done
	say "Firewall: opened ports $PORT and $TLS_PORT for $ALLOW."
elif [ "$UPGRADE" = 0 ]; then
	say "Firewall (ufw) isn't active; nothing to open."
fi

# ---------- first admin ----------
if [ "$UPGRADE" = 0 ]; then
	echo
	bold "Create the first admin account (used to sign in to the web page)"
	avs-server setup </dev/tty
fi

systemctl enable "$SERVICE" "$SERVICE-updater.path" >/dev/null 2>&1
systemctl restart "$SERVICE-updater.path"
systemctl start "$SERVICE"
sleep 1
systemctl is-active --quiet "$SERVICE" || die "the service didn't start; see: journalctl -u $SERVICE -n 50"

PORT_NOW="$(jq -r '.listen' "$CONF" | sed 's/.*://')"
IP="$(hostname -I | awk '{print $1}')"
echo
bold "Done — Advanced Vault Sync Server $TAG is running."
say "Web page:        http://$IP:$PORT_NOW"
TLS_NOW="$(jq -r '.tls_listen // empty' "$CONF" | sed 's/.*://')"
[ -n "$TLS_NOW" ] && say "Phone setup:     open http://$IP:$PORT_NOW/phone on the phone"
say "Key fingerprint: $(avs-server fingerprint)"
if [ "$UPGRADE" = 0 ]; then
	echo
	say "From now on, update from the web page: Updates → Install."
	say "Next: open the web page, create a vault, give your user access,"
	say "then install the plugin in Obsidian (Updates → Download plugin)."
fi
say "Logs: journalctl -u $SERVICE -f"
