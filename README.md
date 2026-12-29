# Advanced Vault Sync

Self-hosted, end-to-end encrypted sync for Obsidian. A plugin on each desktop and a sync server on your Ubuntu box. Notes are encrypted on the device, so the server stores only data it can't read.

- **Server:** Advanced Vault Sync Server — one Go binary with the admin web page built in, no outside dependencies.
- **Plugin:** Advanced Vault Sync — Obsidian desktop plugin (Windows, macOS, Linux).
- **Spec:** [SPEC.md](SPEC.md).

## Install the server (Ubuntu Server)

You run this once. On the Ubuntu server:

```bash
curl -fsSL https://github.com/freedomcommunications/advanced-vault-sync/releases/latest/download/install.sh | sudo bash
```

The installer asks for the port, the data folder and which network may connect. It then:
- downloads the latest release and checks it against its checksum
- sets up the `avs` service user, the systemd service, the updater and the ufw firewall rule
- asks you to create the first admin

At the end it prints the web page address and the server's key fingerprint.

## Updating

Everything after the first install is done from the web page: **Updates → Install**. The server checks GitHub twice a day and shows a **new** badge when a release is out.

When you press Install, the server hands the version to a small updater that runs with full permissions (installed by the first install). The updater downloads that release's `install.sh`, checks it against the release's `checksums.txt`, and runs it unattended. So every update applies the same complete setup as a fresh install: the server program, the service file, the updater itself, and anything a future version needs. The page shows the updater's log afterwards. Devices then pick up the matching plugin version on their own.

Admin commands on the server:

```bash
avs-server fingerprint                  # show the master key fingerprint
avs-server reset-password -user dylan   # reset a password
journalctl -u advanced-vault-sync -f    # watch the logs
cat /var/log/advanced-vault-sync/update.log   # last update
```

## What syncs

Everything in the vault: notes, PDFs, Office documents, images, audio, video, any file type. To see every file type inside Obsidian, turn on Settings → Files and links → **Detect all file extensions**.

- **Size limit:** 5 GB per file by default. The server's limit is on its **Settings** page. Each device has its own limit in the plugin settings.
- **Big files:** files over 8 MB are sent in encrypted 8 MB pieces and written straight to disk, so even a 5 GB file never sits in memory.
- **Phones:** a phone has to hold a whole file in memory, so phones default to 200 MB and skip bigger files with a notice. You can raise it per phone.
- **Server disk:** the server keeps old versions for the history window (30 days by default). A big file that changes often uses that much more space.

## Vault keys on the server

The server keeps a copy of every vault key, locked with the admins' passwords, so a new computer gets its key the moment you approve it. Signing in to the web page unlocks them until the server restarts. After a restart a banner asks you to unlock: new computers wait until you do, and everything else keeps syncing. The keys are never stored unlocked on disk.

## Set up a vault

1. Open the web page and sign in.
2. **Vaults** → create a vault, then give your user access (read/write or read-only).
3. **Users** → add more people if you want. Sync users can register devices but can't sign in to the web page.

## Install the plugin on a computer

**First install** (by hand, once per vault):

1. Download **advanced-vault-sync-plugin.zip** from the latest release on GitHub (or from your server's web page → **Updates** → **Download plugin**).
2. Unzip it into the vault's `.obsidian/plugins/` folder, so you get `.obsidian/plugins/advanced-vault-sync/`. On a Mac, press Cmd+Shift+. in Finder to see the hidden `.obsidian` folder.
3. In Obsidian: Settings → Community plugins → turn on **Advanced Vault Sync**.

After that it updates itself — no other plugin needed.

**Connect it:** open the plugin's settings.
1. Enter the server address (for example `http://10.10.0.5:8790`) and press **Connect**. Check the fingerprint matches the one on the web page's dashboard.
2. Enter your username and password and press **Register**.
3. On the web page → **Devices**, check the fingerprint and press **Approve**.
4. Back in Obsidian, pick the vault and press **Use this vault**.
   - **First computer for a vault:** it sets up the vault key and shows a **recovery key**. Save it somewhere outside the vault (a password manager). The server can't show it again.
   - **Every other computer:** it gets the vault key from the server as soon as you approve it. No other computer has to be on. (If the server was restarted, sign in to the web page once to unlock its copy of the keys.) The recovery key also works.

**Plugin updates:** the plugin checks both your server and the GitHub repo (set under **Plugin update repo** in its settings) when Obsidian starts and every 12 hours. It offers whichever version is newer. Every download is checked against the release's `checksums.txt` before it's installed.

## Phones (iPhone, iPad, Android)

The same plugin runs on phones. The phone has to reach the server, at home or through your VPN / travel router.

On the phone, open **`http://<server>:<port>/phone`** in the browser (Safari on iPhone). That page has everything:

1. **Starter vault:** download it, unzip it in the Files app and open it in Obsidian. It's an empty vault with the plugin already inside, because a phone can't easily reach Obsidian's hidden plugin folder. Turn on community plugins when Obsidian asks.
2. **iPhone/iPad only, trust the server:** Obsidian on iPhone only connects over HTTPS, and only to servers the phone trusts. The server makes its own certificate for this (on the HTTPS port, 8791 by default). Install it from the page, then turn it on under Settings → General → About → Certificate Trust Settings. Android doesn't need this and can use the plain http:// address.
3. **Connect:** in the plugin's settings enter the address the page shows (https:// on iPhone), register, approve the phone on the web page, and pick the vault. The phone gets the vault key from the server and downloads your notes.

Phones pause apps in the background, so the phone syncs while Obsidian is open and catches up as soon as you open it. The sync button in Obsidian's menu syncs right away.

If the phone can't reach the server over the VPN, the firewall may only allow your home network: add the VPN's network too (`sudo ufw allow from <vpn-network> to any port 8790,8791 proto tcp`).

## Release a new version

Releases are built by GitHub Actions — no manual uploads.

1. Commit and push your changes with GitHub Desktop.
2. In GitHub Desktop: **History** → right-click the newest commit → **Create Tag…** → `v1.0.1` (always start with `v`) → **Push origin**.
3. GitHub builds the server for amd64 and arm64, the plugin and the installer, runs the end-to-end test, and publishes the release.
4. On the web page: **Updates** → **Check GitHub for updates** → **Install**.

## Develop

```bash
bash scripts/test.sh                  # build server + plugin and run the end-to-end test
bash scripts/build-release.sh v1.2.3  # build everything a release needs into dist/
```

GitHub Actions runs exactly these two scripts, so build or test changes go in `scripts/`, not in `.github/workflows/`.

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
scripts/           test.sh and build-release.sh (what CI runs)
.github/workflows  thin wrappers that run the scripts
```
