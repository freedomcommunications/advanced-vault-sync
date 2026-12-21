#!/usr/bin/env bash
# Builds everything a release needs into dist/. Usage: scripts/build-release.sh v1.2.3
# Used by the GitHub Actions Release workflow.
set -euo pipefail
TAG="${1:?usage: build-release.sh vX.Y.Z}"
VERSION="${TAG#v}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
rm -rf "$DIST" && mkdir -p "$DIST"

# plugin, stamped with the release version, then embedded in the server
cd "$ROOT/plugin"
[ -d node_modules ] || npm ci
jq --arg v "$VERSION" '.version=$v' manifest.json >manifest.tmp && mv manifest.tmp manifest.json
npm run build
cp manifest.json main.js styles.css "$ROOT/server/plugin_dist/"

# server for both CPU types
cd "$ROOT/server"
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.Version=$TAG" -o "$DIST/avs-server-linux-$arch" .
done

# release files: installer, plugin zip, and the plugin files on their own (the plugin updates itself from these)
cp "$ROOT/installer/install.sh" "$DIST/"
cp "$ROOT/plugin/manifest.json" "$ROOT/plugin/main.js" "$ROOT/plugin/styles.css" "$DIST/"
STAGE="$(mktemp -d)"
mkdir "$STAGE/advanced-vault-sync"
cp "$DIST/manifest.json" "$DIST/main.js" "$DIST/styles.css" "$STAGE/advanced-vault-sync/"
(cd "$STAGE" && zip -qr "$DIST/advanced-vault-sync-plugin.zip" advanced-vault-sync)
# phone starter: an empty vault with the plugin already in it and turned on
mkdir -p "$STAGE/Vault Sync/.obsidian/plugins/advanced-vault-sync"
cp "$DIST/manifest.json" "$DIST/main.js" "$DIST/styles.css" "$STAGE/Vault Sync/.obsidian/plugins/advanced-vault-sync/"
printf '[\n  "advanced-vault-sync"\n]' >"$STAGE/Vault Sync/.obsidian/community-plugins.json"
(cd "$STAGE" && zip -qr "$DIST/Vault-Sync-starter.zip" "Vault Sync")
rm -rf "$STAGE"

cd "$DIST"
sha256sum avs-server-linux-amd64 avs-server-linux-arm64 install.sh advanced-vault-sync-plugin.zip Vault-Sync-starter.zip manifest.json main.js styles.css >checksums.txt
echo "Built $TAG:"
ls -la "$DIST"
