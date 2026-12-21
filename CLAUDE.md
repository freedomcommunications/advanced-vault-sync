# Advanced Vault Sync — notes for Claude Code

Read SPEC.md first. README.md has setup, release and test steps.

## Rules that must not break
- Encryption happens on devices (`plugin/src/crypto.ts`). The server stores only ciphertext. It holds vault keys only through the escrow (`server/escrow.go`): wrapped to an escrow key pair whose private half is on disk only sealed with admin passwords, and unsealed into memory at admin sign-in. Never write an unsealed key to disk or log.
- The admin web page manages users, vaults, permissions, devices and keys only. Never add a way for it to show note contents or file names.
- Devices are pending until approved. Every device request is signed (`X-AVS-*` headers); the message format is in `signRequest` (plugin) and `deviceAuth` (server). Change both together.
- Device private keys are non-extractable WebCrypto keys in IndexedDB. Nothing secret goes in the plugin's data.json (it lives inside the vault).
- Plugin sync/crypto code uses only WebCrypto and Obsidian APIs — no Node modules — so v2 can run on Obsidian mobile.
- Server uses only the Go standard library (single static binary).
- Releases come from GitHub Actions on a `v*` tag. Don't add manual upload steps.
- Updates from the web page run that release's `installer/install.sh` unattended (`AVS_UNATTENDED=1`, `AVS_TAG`) through the root updater. Any change to system setup (systemd units, folders, permissions, migrations) goes in install.sh and must be safe to run again on an existing install, without asking questions when unattended.

## Before finishing any change
Run `bash scripts/test.sh`. It must print `all passed`.

## Build and CI
GitHub Actions only runs `scripts/test.sh` and `scripts/build-release.sh`. Put build or test changes in those scripts; leave `.github/workflows/` alone.

## Wire formats (shared by server and plugin)
- Public keys: base64 raw uncompressed P-256 point. Signatures: base64 r||s (ECDSA P-256, SHA-256).
- Signed strings start with `avs-req`, `avs-register`, `avs-approve`, `avs-roll`, `avs-change`, `avs-wrap-sig`.
- File IDs: HMAC-SHA256 of the path under a key derived from vault key version 1.
