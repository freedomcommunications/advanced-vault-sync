# Advanced Vault Sync v1 spec

Dec 20, 2026 · @dylan

## Overview and v1 decisions

Advanced Vault Sync is a self-hosted Obsidian sync system: a plugin on each desktop and a sync server on the Ubuntu box. Notes are encrypted on the device, so the server stores only data it cannot read.

| Decision | v1 choice |
| --- | --- |
| Platforms | Desktop only: Windows, macOS, Linux. Phone apps come in v2 |
| Web page | Manages the server only: users, vaults, permissions and devices. No access to note contents or file names |
| Encryption | AES-256-GCM, done on the device. One key per vault, one key pair per device, master key on the server |
| Device trust | Every device waits as pending until an admin approves it on the web page, like the time client |
| Hosting | Headless Ubuntu Server, one-command interactive installer, updates pushed from the web page |
| Code and releases | Private GitHub repo, GitHub Actions builds and publishes releases when a version tag is pushed |

Names: server “Advanced Vault Sync Server”, plugin “Advanced Vault Sync”, repo freedomcommunications/advanced-vault-sync, project folder Documents/advanced-vault-sync.

## Architecture

*Diagram: The server relays and stores only data it cannot read (architecture · desktops, sync server, admin browser)*

Plugins talk only to the Sync API, sending encrypted files and signed requests. The admin’s browser reaches only the management page, which has no route to note contents.

## Encryption and keys

The server never holds a key that can open notes. Only approved devices hold vault keys, and the server’s master key protects the trust records around them.

| Key | Where it lives | What it does |
| --- | --- | --- |
| Vault key | Approved devices only, never the server | Random 256-bit AES-GCM key per vault. Encrypts every note, attachment and file path before upload |
| Device key pair | That one device, made at registration | X25519 for receiving vault keys, Ed25519 for signing every request. The device’s own sub key |
| Master key | Server only | Signs device approvals and key rolls, encrypts the server’s own database. Rolled from the web page |
| Vault recovery key | Printed or saved by the user when a vault is created | Lets a new device unlock a vault when no other trusted device is online |

**How files are encrypted**

- Each file is encrypted with AES-256-GCM: a fresh random 96-bit nonce per upload, and vault ID + file ID + version as additional data, so blobs can’t be swapped between files.
- File paths are encrypted too. The server sees an opaque file ID, an HMAC of the path under a key derived from the vault key, so it can track files without knowing their names.
- Folder structure, file names, contents and attachments are all hidden from the server. It can see file count, sizes and timestamps.

**How a device gets a vault key**

The server can’t hand out vault keys because it doesn’t have them. After an admin approves a device, one of these happens:

1. **Automatic:** the next time another trusted device for that vault syncs, it sees the approval (signed by the master key), checks it, and uploads the vault key locked to the new device’s public key.
2. **Recovery key:** the user types the vault recovery key on the new device. Needed for the very first device after a vault is restored, or when no other device is online.

**Revoking and rolling**

- **Revoke a device or remove a user from a vault:** a trusted device makes a new vault key version and sends it to the remaining devices. New changes use the new key, so the removed device can’t read anything written afterward.
- **Re-encrypt all:** an optional button that has a trusted device rewrite every file under the newest key.
- **Roll the master key:** the server signs the new public key with the old one and sends it to every device, the same way the time server does it.

**Storing keys on the device**

- Private keys are stored as non-extractable WebCrypto keys in the plugin’s IndexedDB, so even plugin code can’t export them.
- Keys must never go in the plugin’s `data.json`. That file lives inside the vault’s `.obsidian` folder and would sync along with the notes.

## Device registration and approval

A device syncs nothing until an admin approves it on the web page and it receives the vault key.

1. In the plugin settings, the user enters the server URL, their sync username and password, and a device name (defaults to the computer’s name).
2. The plugin fetches the server’s master public key and shows its fingerprint. The same fingerprint is shown on the web page, so the two can be compared once. The plugin then pins it.
3. The plugin makes the device key pair and sends a registration request with the public keys, signed by the new device key. The password is used for this step only and is not saved.
4. The device appears as **Pending** on the web page, with the user, device name, OS, IP address and key fingerprint.
5. The admin approves it. The server writes an approval record signed by the master key.
6. The plugin lists the vaults that user may use. The user picks which vault this Obsidian vault syncs with.
7. The device gets the vault key automatically from another trusted device, or the user enters the vault recovery key.
8. First sync runs. If the local vault already has notes, the plugin asks whether to merge them in, replace them with the server copy, or upload them as a new vault.

After approval, every request is signed with the device key and carries a timestamp and nonce to stop replays. A device that’s revoked, removed, or hasn’t checked in for a set number of days (configurable) is rejected.

## Sync protocol and conflicts

The server keeps an ordered change log per vault. Devices pull what changed since their last position and push their own edits, and any merging happens on the device.

**Change log and storage**

- Each change entry holds: sequence number, opaque file ID, version, ciphertext hash, size, deleted flag, key version, device ID, and the device’s signature.
- Encrypted blobs are stored on disk by the hash of their ciphertext. Metadata goes in SQLite.
- The server checks signatures and permissions but never looks inside a blob.

**When the plugin syncs**

- On startup: full scan comparing modified time and hash against the last synced state, then pull and push.
- On edit: push about 2 seconds after typing stops.
- Pull: a long-poll or WebSocket connection tells the plugin when another device has pushed, with a periodic check (default 60 seconds) as backup.
- Renames sync as a rename, not a delete plus a new file. Deletes become tombstones so they reach every device.

**Conflicts**

Every push includes the version it was based on. If the server’s latest version is different, it’s a conflict:

1. **Markdown notes:** the plugin does a three-way merge using the last synced copy as the base. If the edits touch different lines, the merged note is pushed and nothing is lost.
2. **Merge fails:** both versions are kept. The other one is saved as `Note name (conflict, Device name, 2026-12-20 22:55).md` and a notice pops up.
3. **Attachments and other files:** newest wins, and the older one stays in version history.

**Version history**

- The server keeps old encrypted versions: 30 days by default, set on the web page.
- Browsing and restoring happens in the plugin (“Version history for this note”), since only devices can decrypt.
- Deleted files can be restored from the plugin the same way until they age out.

**What syncs**

- Everything in the vault by default, including attachments.
- Options: sync `.obsidian` settings, themes, snippets and other plugins (each a separate toggle), excluded folders, and a size limit per file.
- Never synced: the plugin’s own key storage, `workspace.json`, and the `.trash` folder.

## Server and admin web page

The web page manages people, vaults and devices. It can create and delete vaults and set who can use them, but it has no way to open what’s inside.

| Page | What it does |
| --- | --- |
| Dashboard | Server status, storage used per vault, devices online, last sync per device, pending approvals |
| Users | Add, remove, disable, reset password. Role: admin (can sign in to the web page) or sync user (can register devices only) |
| Vaults | Create, delete (removes all its stored data, with a typed confirmation). Assign users with read/write or read-only access |
| Devices | Pending list with approve and deny. Approved list with user, OS, plugin version, last seen, key fingerprint. Revoke, rename |
| Keys | Master key fingerprint, roll master key, key version per vault |
| Updates | Server and plugin versions available from GitHub releases, update the server, publish the new plugin to devices |
| Settings | Port, storage folder, version history retention, max file size, device inactivity timeout |
| Audit log | Sign-ins, approvals, revokes, permission changes, key rolls, vault create and delete |

**What the web page can’t do:** show file names, folder trees or note contents, or restore a note. It can show file count and total size per vault.

**Server details**

- Suggested stack: Go, a single binary with the web page built in, SQLite for metadata, files on disk for blobs. (Or match the time server’s stack if you’d rather keep one language.)
- First run of the installer creates the first admin username and password.
- Web sign-in: password hashed with Argon2id, session cookie, optional TOTP two-factor.
- Runs as a systemd service under its own user.

## Obsidian plugin (desktop)

The plugin is written in TypeScript against the Obsidian plugin API. It does all encryption itself with WebCrypto, so it can be carried over to phones in v2 without a rewrite.

**Settings tab**

- Server URL, device name, Register button, registration status (Pending / Approved / Revoked)
- Server key fingerprint and this device’s fingerprint
- Vault picker, listing only vaults this user may use
- Enter vault recovery key
- Sync toggles: settings, themes, snippets, other plugins; excluded folders; max file size
- Unregister this device

**In the app**

- Status bar icon: synced, syncing, offline, conflict, error
- Commands: Sync now, Pause sync, Show conflicts, Version history for this note, Restore deleted files
- Notices for conflicts and approval changes
- Sync log view for troubleshooting

**Rules for the build**

- Use only WebCrypto and Obsidian’s own APIs (`requestUrl`, vault events). No Node-only modules in the sync or crypto code, so v2 mobile can reuse it.
- Use Obsidian’s vault API for file changes so it plays well with the editor.
- Keys in IndexedDB as non-extractable keys, never in `data.json`.
- The plugin is installed by downloading it from the server’s own web page (no public plugin store, since the repo is private), and it updates itself from the server when the admin publishes a new version.

## Installer, updates and releases

One command installs the server on Ubuntu, and from then on every update is done from the web page.

**Installer** (one command, asks everything interactively, no flags needed)

- Downloads the latest release from GitHub
- Asks for: port (checks it’s free and suggests another if not), storage folder, first admin username and password
- Creates the service user, the master key, the systemd service and the ufw firewall rule
- Ends by printing the web page address and the master key fingerprint

**Connection security**

Note contents are already encrypted and every request is signed, so a plain HTTP connection on the 10.10.0.0/24 LAN can’t expose notes. For reaching it from outside the house, put it behind HTTPS (for example Caddy). Open question: should the installer offer HTTPS setup too?

**Releases (GitHub Actions)**

- Pushing a version tag builds: server binaries for Linux amd64 and arm64, the install script, and the plugin package (`main.js`, `manifest.json`, `styles.css`).
- Everything is published to GitHub Releases automatically, with no manual uploads.
- The server’s Updates page sees new releases, updates itself, and offers the matching plugin version to devices.

## Out of scope for v1

These wait for v2 or later. The v1 crypto and sync code is built so they don’t need a rewrite.

- Phone apps: Obsidian on iPhone and Android running the same plugin
- Live editing of the same note on two devices at once (character-level merging)
- Selective sync: only some folders on some devices
- Sharing one folder between vaults

## Claude Code kickoff prompt

Paste this into Claude Code in an empty project folder, with this spec exported as Markdown and saved as `SPEC.md` in the same folder.

```text
Read SPEC.md. It is the full v1 spec for Advanced Vault Sync: a self-hosted Obsidian sync system with an Obsidian desktop plugin (TypeScript) and a sync server for headless Ubuntu Server.

Non-negotiable rules:
- End-to-end encryption. The server never has any key that can decrypt notes, attachments or file paths. All encryption happens in the plugin with WebCrypto (AES-256-GCM per-vault keys, X25519 + Ed25519 per-device key pairs).
- The admin web page manages users, vaults, vault permissions, device approvals and keys only. It must have no way to view note contents or file names.
- Devices are pending until approved on the web page. Every request after approval is signed by the device key with a timestamp and nonce.
- Private keys live as non-extractable WebCrypto keys in IndexedDB, never in data.json.
- Desktop only for v1, but no Node-only modules in the plugin's sync or crypto code, so it can run on Obsidian mobile in v2.
- Server: single Go binary with the web page built in, SQLite for metadata, encrypted blobs on disk, systemd service.
- One-command interactive installer for Ubuntu (asks for port, storage folder, first admin; checks port conflicts; sets up ufw).
- GitHub Actions builds and publishes releases (server binaries amd64/arm64, installer, plugin zip) when a version tag is pushed. No manual uploads.
- Server and plugin updates are done from the web page.

Start by writing a short build plan in PLAN.md broken into milestones, each one testable on its own:
1. Crypto library + tests (encrypt/decrypt, key wrapping, path IDs, signatures)
2. Server: users, vaults, permissions, device registration and approval, web page
3. Sync: change log, blob storage, push/pull, conflict handling, version history
4. Plugin: settings, registration, vault picker, sync engine, status bar, commands
5. Installer, updates, GitHub Actions release workflow

Show me PLAN.md and wait for my OK before writing code. Ask me if anything in SPEC.md is unclear or contradicts itself.
```

## Big files

- Default limit 5 GB per file (server Settings and each device's plugin settings). Phones default to 200 MB because they hold a whole file in memory.
- Files up to 8 MB go in one encrypted blob, as before. Bigger files are split into 8 MB pieces, each encrypted with AES-256-GCM, with the vault, file, version, piece number and piece count sealed in, so pieces can't be swapped, reordered or dropped. Each piece is uploaded on its own (`PUT /vaults/{id}/chunks/{sha256}`, raw body), then the change names the list of pieces. Its hash is what the device signs.
- On computers the plugin reads and writes big files piece by piece from disk (Node's fs), and downloads into a temporary file inside the plugin's folder that is moved into place when complete. Memory use stays around one piece.
- A big file's fingerprint is the SHA-256 of its pieces' SHA-256s, so it's never read whole to check for changes. Files whose time and size haven't changed aren't read at all.
- Pieces that end up unused (old versions past the history window, uploads that were never finished) are deleted by the server after a day.

## Phones (v2)

- The plugin runs on iPhone, iPad and Android (`isDesktopOnly: false`). It uses only WebCrypto and Obsidian's APIs.
- Obsidian on iPhone refuses plain HTTP and certificates the phone doesn't trust. The server makes its own small certificate authority and serves HTTPS on a second port (`tls_listen`, default 8791) with a certificate for its own names and addresses (renewed automatically, under Apple's 825-day limit). The iPhone installs and trusts that CA once from the server's `/phone` page. Android uses plain HTTP over the LAN/VPN.
- `/phone` is open without signing in, because a phone visits it before it has anything set up. It shows the addresses to use, the CA certificate and its fingerprint, and a starter vault (an empty vault with the plugin already installed and turned on).
- Phones have no status bar, so a ribbon button syncs and shows the status. Phones pause apps in the background; the plugin syncs again whenever Obsidian comes back on screen.

## Implementation notes (v1 as built)

These differ from the plan above, for the reasons given:

- **Key types:** P-256 for everything (ECDSA for signing, ECDH for key exchange) instead of Ed25519/X25519. Every Obsidian version's WebCrypto supports P-256; X25519/Ed25519 support depends on the Electron version.
- **Server storage:** a `state.json` file plus one append-only change log per vault, instead of SQLite. This keeps the server to Go's standard library: one static binary with no outside dependencies.
- **Admin passwords:** PBKDF2-SHA256 with 600,000 rounds instead of Argon2id (Argon2 isn't in Go's standard library).
- **Two-factor sign-in (TOTP):** not in v1.
- **Vault keys on devices** are kept in IndexedDB (outside the vault folder), but not as non-extractable keys, because a device has to re-wrap them for newly approved devices. Device private keys are non-extractable.
- **File IDs** come from vault key version 1, so they stay the same after key rolls.
- **Key escrow (added after v1.0.1):** the server keeps a copy of every vault key so new computers don't need another computer online. Devices wrap each vault key version to the server's escrow key pair. The escrow private key is stored only sealed with each admin's password (PBKDF2 + AES-GCM). Signing in to the web page unseals it into memory until the server restarts; a banner asks an admin to unlock after a restart. While unlocked, the server gives newly approved devices their keys (signed with its master key) and makes a new vault key itself after a revoke.
- **Threat model:** a stolen server disk, a copied backup or someone reading the server's files sees no note contents or names. Someone who takes over the running server while the escrow is unlocked, or who learns an admin password and has the disk, could read vaults. The web page still has no way to show note contents or file names.
- **Recovery key** is an ECDH key pair, shown once as text starting with `AVSR1-`. Every new vault key version is also wrapped to it, so it unlocks all versions.
