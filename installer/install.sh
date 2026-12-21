#!/usr/bin/env bash
# Advanced Vault Sync Server — one-command installer for Ubuntu Server.
# Asks for everything it needs. Safe to run again: it upgrades and keeps your data.
set -euo pipefail

REPO="${AVS_REPO:-freedomcommunications/advanced-vault-sync}"
APP_DIR=/opt/advanced-vault-sync
CONF_DIR=/etc/advanced-vault-sync
CONF="$CONF_DIR/config.json"
SERVICE=advanced-vault-sync
SVC_USER=avs

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
say()  { printf '  %s\n' "$*"; }
die()  { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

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

[ "$(id -u)" -eq 0 ] || die "run this with sudo:  sudo bash install.sh"
command -v systemctl >/dev/null || die "this installer needs systemd (Ubuntu Server has it)"

case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) die "unsupported CPU: $(uname -m)" ;;
esac

bold "Advanced Vault Sync Server installer"
echo

say "Installing the tools the installer needs (curl, jq)…"
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq ca-certificates >/dev/null

UPGRADE=0
[ -f "$CONF" ] && UPGRADE=1

# ---------- GitHub access ----------
TOKEN="${AVS_GITHUB_TOKEN:-}"
api() { # api URL [accept]
	local h=(-H "Accept: ${2:-application/vnd.github+json}" -H "User-Agent: avs-installer")
	[ -n "$TOKEN" ] && h+=(-H "Authorization: Bearer $TOKEN")
	curl -fsSL "${h[@]}" "$1"
}
if [ -z "$TOKEN" ] && [ "$UPGRADE" = 1 ]; then
	TOKEN="$(jq -r '.github_token // empty' "$CONF" 2>/dev/null || true)"
fi
if ! REL="$(api "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null)"; then
	echo
	say "The repo $REPO is private, so the installer needs a GitHub token to download it."
	say "Make one at github.com → Settings → Developer settings → Fine-grained tokens,"
	say "with access to only this repo and the permission Contents: Read-only."
	ask_secret TOKEN "GitHub token"
	REL="$(api "https://api.github.com/repos/$REPO/releases/latest")" || die "couldn't read releases from $REPO with that token"
fi
TAG="$(jq -r .tag_name <<<"$REL")"
say "Latest release: $TAG"

# ---------- questions ----------
port_free() { ! ss -ltnH "( sport = :$1 )" 2>/dev/null | grep -q .; }
if [ "$UPGRADE" = 1 ]; then
	say "Existing install found — upgrading and keeping your settings and data."
	PORT="$(jq -r '.listen' "$CONF" | sed 's/.*://')"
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
	ask DATA "Folder to store the encrypted vaults" "/var/lib/advanced-vault-sync"
	LAN="$(ip -o -f inet route show scope link 2>/dev/null | awk '!/docker|br-|veth/ {print $1; exit}')"
	ask ALLOW "Allow connections from which network (CIDR, or 'any')" "${LAN:-any}"
fi

# ---------- download and verify ----------
echo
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
[ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || die "the download doesn't match its checksum; nothing was installed"
say "Checksum OK."

# ---------- install ----------
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SVC_USER"
install -d -m 755 -o "$SVC_USER" -g "$SVC_USER" "$APP_DIR"
install -d -m 750 -o root -g "$SVC_USER" "$CONF_DIR"
systemctl stop "$SERVICE" 2>/dev/null || true
install -m 755 -o "$SVC_USER" -g "$SVC_USER" "$TMP/avs-server" "$APP_DIR/avs-server"

if [ "$UPGRADE" = 0 ]; then
	install -d -m 700 -o "$SVC_USER" -g "$SVC_USER" "$DATA"
	jq -n --arg listen ":$PORT" --arg data "$DATA" --arg tok "$TOKEN" \
		'{listen:$listen, data_dir:$data} + (if $tok != "" then {github_token:$tok} else {} end)' >"$CONF"
	chown root:"$SVC_USER" "$CONF"
	chmod 640 "$CONF"
fi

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
ReadOnlyPaths=$CONF_DIR

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

# ---------- firewall ----------
if [ "$UPGRADE" = 0 ] && command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
	if [ "$ALLOW" = "any" ]; then ufw allow "$PORT/tcp" comment "Advanced Vault Sync" >/dev/null
	else ufw allow from "$ALLOW" to any port "$PORT" proto tcp comment "Advanced Vault Sync" >/dev/null; fi
	say "Firewall: opened port $PORT for $ALLOW."
elif [ "$UPGRADE" = 0 ]; then
	say "Firewall (ufw) isn't active; nothing to open."
fi

# ---------- first admin ----------
if [ "$UPGRADE" = 0 ]; then
	echo
	bold "Create the first admin account (used to sign in to the web page)"
	avs-server setup </dev/tty
fi

systemctl enable --now "$SERVICE" >/dev/null 2>&1
sleep 1
systemctl is-active --quiet "$SERVICE" || die "the service didn't start; see: journalctl -u $SERVICE -n 50"

IP="$(hostname -I | awk '{print $1}')"
echo
bold "Done — Advanced Vault Sync Server $TAG is running."
say "Web page:       http://$IP:$PORT"
say "Key fingerprint: $(avs-server fingerprint)"
echo
say "Next: open the web page, create a vault, give your user access,"
say "then install the plugin in Obsidian (Updates page → Download plugin)."
say "Logs: journalctl -u $SERVICE -f"
