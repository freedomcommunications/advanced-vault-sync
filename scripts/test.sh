#!/usr/bin/env bash
# Builds the server and plugin and runs the end-to-end test.
# Used by GitHub Actions (CI and Release); you can run it yourself too.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
BIN="$WORK/avs-server"
PORT="${AVS_TEST_PORT:-8790}"

cd "$ROOT/server"
go vet ./...
go build -o "$BIN" .

cd "$ROOT/plugin"
[ -d node_modules ] || npm ci
npm run build

mkdir -p "$WORK/data"
printf '{"listen":"127.0.0.1:%s","data_dir":"%s/data"}\n' "$PORT" "$WORK" >"$WORK/config.json"
printf 'dylan\nadminpassword1\nadminpassword1\n' | "$BIN" setup -config "$WORK/config.json" >/dev/null
setsid "$BIN" serve -config "$WORK/config.json" >"$WORK/server.log" 2>&1 &
trap 'pkill -f "[a]vs-server serve -config $WORK" || true; rm -rf "$WORK"' EXIT
for _ in $(seq 30); do curl -fs "http://127.0.0.1:$PORT/api/v1/info" >/dev/null && break; sleep 0.2; done

npx esbuild test/e2e.ts --bundle --platform=node --format=cjs --outfile="$WORK/e2e.cjs" --log-level=warning
AVS_URL="http://127.0.0.1:$PORT" AVS_DATA="$WORK/data" AVS_BIN="$BIN" AVS_CONFIG="$WORK/config.json" node "$WORK/e2e.cjs"
