# projsync

Sync project context files between devices with client-side encryption.

[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/) [![License](https://img.shields.io/badge/License-MIT-blue.svg)](#license)

## Problem

AI-agent configuration (`.claude/`, `CLAUDE.md`, `.cursor/`, `.serena/`, in-flight specs) doesn't belong in the shared git repo — it's personal, it leaks context, and half of it churns by the minute. But you still need it on every device you work from. Shuffling directories over USB, Dropbox, or chat is fragile, version-less, and leaks secrets the minute you get sloppy. `projsync` is the glue: a manifest says what to carry, a bucket holds the ciphertext, and every device converges on the same tree.

## How it works

- **Manifest-driven** — `.projsync.yaml` at the project root lists include/exclude globs and the public keys of authorised devices. It is safe to commit.
- **Content-addressed** — every tracked file is hashed with BLAKE3 and stored as `objects/<hash>`. Re-pushing the same content is a no-op.
- **Client-side encryption** — every object and snapshot is encrypted with [age](https://filippo.io/age) (X25519 + ChaCha20-Poly1305) for every registered device before it leaves the machine. The bucket is an untrusted blob store.
- **S3-compatible storage** — the default target is Cloudflare R2 (10 GB free, zero egress), but any S3-compatible endpoint works.
- **Handoff pattern** — the model is sequential: `push`/`handoff` when you stop, `pull` when you resume. No live multi-writer story yet (see Limitations).

## Install

```bash
go install github.com/Mathi031/projsync/cmd/projsync@latest
```

Requires Go 1.26+ and a working OS keychain: macOS Keychain, GNOME Keyring (Linux), KDE Wallet, or Windows Credential Manager. WSL users without a desktop session need `dbus` + `gnome-keyring` — see the [WSL setup](#wsl-setup) section.

Build from source:

```bash
git clone https://github.com/Mathi031/projsync
cd projsync && make build
./projsync --version
```

## Quick start — first device

1. **Create an R2 bucket.** In the Cloudflare dashboard: *R2 → Create bucket*. Any name is fine; region defaults are OK. See the [R2 getting-started docs](https://developers.cloudflare.com/r2/get-started/) if this is your first one.

2. **Create an R2 S3 API token** — not a general Cloudflare API token. In the R2 page: *Manage R2 API Tokens → Create API Token*. Pick *Object Read & Write*, scope it to your bucket, and copy the Access Key ID and Secret Access Key that appear **once**. The endpoint URL is `https://<your-account-id>.r2.cloudflarestorage.com`.

3. **Initialize the project.** Run from the project root. You'll be prompted for the R2 credentials you just generated.

   ```bash
   projsync init \
     --name my-project \
     --endpoint https://<account-id>.r2.cloudflarestorage.com \
     --bucket my-projsync-bucket
   ```

   This generates an age keypair for the device, stores the private key and R2 credentials in the OS keychain, writes `.projsync.yaml`, and does a probe write to verify connectivity.

4. **Track the files you care about.**

   ```bash
   projsync add ".claude/**" "CLAUDE.md" ".cursor/**"
   ```

5. **Inspect what would be synced, then push.**

   ```bash
   projsync status
   projsync push
   ```

6. **Commit the manifest.** `.projsync.yaml` is safe to check in — it holds only paths and public keys.

## Setup on a second device

1. **Install projsync** on the second device with `go install ...` as above.

2. **Get `.projsync.yaml` onto the device.** Usually this comes with `git pull`; if not, copy it manually.

3. **Extract the age private key from the first device.** The key lives under service `projsync`, account `<project_id>:age_private_key`.

   **macOS:**

   ```bash
   security find-generic-password -s "projsync" \
     -a "<project_id>:age_private_key" -w
   ```

   If the output starts with `go-keyring-base64:`, strip that prefix and base64-decode the rest:

   ```bash
   security find-generic-password -s projsync \
     -a "<project_id>:age_private_key" -w \
     | sed 's/^go-keyring-base64://' | base64 -d
   ```

   **Linux / WSL (GNOME Keyring):**

   ```bash
   secret-tool lookup service projsync \
     username "<project_id>:age_private_key"
   ```

4. **Import the key on the second device.** You'll be prompted for the R2 credentials.

   ```bash
   projsync import-key \
     --project-id <project_id> \
     --age-key "AGE-SECRET-KEY-1..."
   ```

5. **Pull the current state.**

   ```bash
   projsync pull
   ```

## Daily workflow

```bash
# Device A — when you stop
projsync handoff

# Device B — when you start
projsync pull

# Device B — when you stop
projsync handoff
```

`handoff` is `push` plus a small `HANDOFF.json.age` marker that the next `pull` surfaces, so you can confirm the remote really is what you expected before editing.

## Commands

| Command      | Description                                              | Key flags                          |
| ------------ | -------------------------------------------------------- | ---------------------------------- |
| `init`       | Bootstrap a project: keys, credentials, manifest, probe. | `--name --endpoint --bucket --region --device` |
| `import-key` | Register an existing age key on a new device.            | `--project-id --age-key`           |
| `add`        | Append glob patterns to the manifest's `include` list.   | —                                  |
| `push`       | Scan, encrypt, and upload changed objects + snapshot.    | `--dry-run --allow-secrets --force` |
| `pull`       | Download the latest snapshot and materialize it.         | `--dry-run`                        |
| `status`     | Read-only diff of the working tree vs. the remote.       | —                                  |
| `handoff`    | `push` + publish a handoff marker.                       | `--dry-run --allow-secrets`        |

Global: `--verbose` (debug-level slog), `--version`. Every subcommand also supports `--help`.

## Manifest reference

`.projsync.yaml` lives at the project root and is safe to commit.

```yaml
version: 1
project_id: 7c3a1f8e-9b2d-4e5a-bc11-98a7c4d22f30  # generated by init, do not edit
name: my-project

# Glob patterns (doublestar dialect: ** spans path segments).
# Everything matched here is eligible to sync, subject to exclude + deny-list.
include:
  - ".claude/**"
  - "CLAUDE.md"
  - ".cursor/**"
  - ".serena/**"
  - "specs/**"

# Applied after include. Recommended noise filters:
exclude:
  - "**/.DS_Store"
  - "**/*.log"
  - "**/cache/**"

# Every authorised device's age public key. Add an entry per device.
devices:
  - name: laptop-linux
    pubkey: age1xyz...
  - name: macbook
    pubkey: age1abc...

storage:
  type: s3
  endpoint: https://<account>.r2.cloudflarestorage.com
  bucket: my-projsync-bucket
  region: auto
```

## Security

- **Client-side encryption.** age X25519 + ChaCha20-Poly1305. Every object and snapshot is sealed for every registered device before leaving the machine.
- **Keys and credentials never touch disk.** Age private keys and R2 credentials live in the OS keychain via [`go-keyring`](https://github.com/zalando/go-keyring). The manifest holds only public keys.
- **Hard deny-list.** Even if your `include` would catch them, these never sync: `.env*`, `*.key`, `*.pem`, `id_rsa*`, `*.pfx`, `*.p12`, `node_modules/`, `target/`, `dist/`, `.venv/`, `__pycache__/`, `.next/`, `build/`, `.git/`. `--allow-secrets` overrides with a warning.
- **Pre-push secret scanner.** Regex sweep for AWS access keys (`AKIA...`), GitHub tokens (`gh[ps]_...`), OpenAI / generic `sk-` keys, JWTs, PEM private-key blocks. A hit aborts the push.
- **Divergence check.** A push whose base isn't the current remote head refuses unless `--force`.

Real secrets (API keys, `.env` files) belong in a dedicated manager — [Infisical](https://infisical.com), [1Password CLI](https://developer.1password.com/docs/cli), [Doppler](https://www.doppler.com). `projsync` syncs context, not credentials.

## WSL setup

No desktop session means no keyring daemon by default. Install the pieces and start them from your shell:

```bash
# Arch
sudo pacman -S gnome-keyring libsecret dbus
# or Ubuntu/Debian
sudo apt install gnome-keyring libsecret-tools dbus-x11
```

Add to `~/.bashrc` so the daemon is up whenever you open a shell:

```bash
if [ -z "$DBUS_SESSION_BUS_ADDRESS" ]; then
  eval "$(dbus-launch --sh-syntax)"
fi
if ! pgrep -u "$USER" gnome-keyring-daemon >/dev/null; then
  eval "$(printf '' | gnome-keyring-daemon --unlock --components=secrets)"
  export GNOME_KEYRING_CONTROL
  export SSH_AUTH_SOCK
fi
```

Open a fresh shell and `secret-tool store --label=probe service test username test <<<x` should succeed silently.

## Recommended .gitignore

```gitignore
.projsync/
!.projsync.yaml
```

`.projsync/` holds local state (`state.json`, logs); `.projsync.yaml` is the manifest and should be committed.

## Limitations (MVP)

- No real conflict resolution. Divergent hashes currently resolve remote-wins on pull; three-way merge is not implemented.
- No filesystem watcher. Every sync is explicit — no `fsnotify` background worker.
- No shell hooks or git hooks — you run the commands yourself.
- Single backend. Only S3-compatible storage is implemented; no local, WebDAV, or multi-backend fanout.
- No formal `device add`. Registering a second device is a manual `import-key` step; rotating or revoking keys on a shared project is out of scope.
- Sequential use assumed. Two devices pushing concurrently is not safe — the `--force` flag exists but is a blunt instrument.

## License

MIT.
