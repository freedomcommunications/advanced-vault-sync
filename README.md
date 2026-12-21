# Advanced Vault Sync

Self-hosted, end-to-end encrypted sync for Obsidian. A plugin on each desktop and a sync server on your Ubuntu box. Notes are encrypted on the device, so the server stores only data it can't read.

- **Server:** Advanced Vault Sync Server — one Go binary with the admin web page built in, no outside dependencies.
- **Plugin:** Advanced Vault Sync — Obsidian desktop plugin (Windows, macOS, Linux).
- **Spec:** [SPEC.md](SPEC.md).

## Install the server (Ubuntu Server)

The repo is private, so you need a GitHub token to download it: github.com → Settings → Developer settings → Fine-grained tokens → access to only this repo, permission **Contents: Read-only**.

On the Ubuntu server, paste this and enter the token when asked:

```bash
read -rsp "GitHub token: " T; echo; curl -fsSL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" https://api.github.com/repos/freedomcommunications/advanced-vault-sync/contents/installer/install.sh -o install.sh && sudo AVS_GITHUB_TOKEN="$T" bash install.sh
```

The installer asks for the port, the data folder and which network may connect, downloads the latest release (checking its checksum), sets up the `avs` service user, the systemd service and the ufw firewall rule, then asks you to create the first admin. At the end it prints the web page address and the server's key fingerprint.

Run it again any time to upgrade; your settings and data are kept. Later upgrades can also be done from the web page (**Updates**).

Admin commands on the server:

```bash
avs-server fingerprint                  # show the master key fingerprint
avs-server reset-password -user dylan   # reset a password
journalctl -u advanced-vault-sync -f    # watch the logs
```

## Set up a vault

1. Open the web page and sign in.
2. **Vaults** → create a vault, then give your user access (read/write or read-only).
3. **Users** → add more people if you want. Sync users can register devices but can't sign in to the web page.

## Install the plugin on a computer

1. Web page → **Updates** → **Download plugin (.zip)**.
2. Unzip it into your Obsidian vault's `.obsidian/plugins/` folder, so you have `.obsidian/plugins/advanced-vault-sync/`.
3. In Obsidian: Settings → Community plugins → turn on **Advanced Vault Sync**.
4. Open its settings:
   - Enter the server address (for example `http://10.10.0.5:8790`) and press **Connect**. Check the fingerprint matches the one on the web page's dashboard.
   - Enter your username and password and press **Register**.
5. On the web page → **Devices**, check the fingerprint and press **Approve**.
6. Back in Obsidian, pick the vault and press **Use this vault**.
   - **First computer for a vault:** it sets up the vault key and shows a **recovery key**. Save it somewhere outside the vault (a password manager). The server can't show it again.
   - **Every other computer:** it gets the vault key automatically the next time an already-approved computer syncs. Or press **Enter recovery key**.

After that the plugin updates itself from the server whenever you update the server.

## Release a new version

Releases are built by GitHub Actions — no manual uploads.

1. Commit and push your changes with GitHub Desktop.
2. In GitHub Desktop: **History** → right-click the newest commit → **Create Tag…** → `v1.0.1` (always start with `v`) → **Push origin**.
3. GitHub builds the server for amd64 and arm64, the plugin and the installer, runs the end-to-end test, and publishes the release.
4. On the web page: **Updates** → **Check GitHub for updates** → **Install**.

## Develop

```bash
# server
cd server && go build -o /tmp/avs-server . && go vet ./...

# plugin
cd plugin && npm ci && npm run build

# end-to-end test (real server + simulated devices)
mkdir -p /tmp/avstest && echo '{"listen":"127.0.0.1:8790","data_dir":"/tmp/avstest/data"}' > /tmp/avstest/config.json
printf 'dylan\nadminpassword1\nadminpassword1\n' | /tmp/avs-server setup -config /tmp/avstest/config.json
/tmp/avs-server serve -config /tmp/avstest/config.json &
cd plugin && npx esbuild test/e2e.ts --bundle --platform=node --format=cjs --outfile=test/e2e.cjs && node test/e2e.cjs
```

## Layout

```
server/            Go server (standard library only)
  api.go           device API: registration, keys, sync, blobs
  web.go           admin web page
  store.go         state.json + one append-only change log per vault
  crypto.go        master key, signatures, passwords
  updates.go       update from GitHub releases
  web/             templates and CSS
  plugin_dist/     the plugin build the server hands to devices (filled in by CI)
plugin/            Obsidian plugin (TypeScript)
  src/crypto.ts    all encryption (WebCrypto only)
  src/engine.ts    sync engine: pull, push, merge, conflicts, keys
  src/main.ts      Obsidian UI: settings, status bar, commands, modals
  test/e2e.ts      end-to-end test
installer/         install.sh
.github/workflows  CI and release
```
