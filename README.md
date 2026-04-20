# projsync

Sync your AI-agent project context (`.claude/`, `CLAUDE.md`, `.cursor/`, `.serena/`, specs, memory) across devices with client-side age encryption and S3-compatible object storage.

## Install

```bash
go install github.com/Mathi03/projsync/cmd/projsync@latest
```

The binary lands in `$(go env GOBINPATH)`; make sure that directory is on your `$PATH`.

Building from source:

```bash
git clone https://github.com/Mathi03/projsync
cd projsync
make build
./projsync --version
```

## Quick start

```bash
# 1. Initialize a new project. Generates an age keypair, prompts for R2
#    credentials, writes .projsync.yaml, verifies connectivity.
projsync init \
  --name my-project \
  --endpoint https://<account>.r2.cloudflarestorage.com \
  --bucket projsync-data

# 2. Track additional paths beyond the defaults.
projsync add "notes/**" "docs/**"

# 3. Push the current state of the project to the bucket.
projsync push

# 4. On another device: clone the repo, run init with the SAME project name
#    and bucket, then pull to materialize the files.
projsync pull
```

Commit `.projsync.yaml` to git — it holds no secrets, only paths and public keys. The age private key and R2 credentials live in your OS keychain, never on disk.

## Commands

| Command            | What it does                                                                 |
| ------------------ | ---------------------------------------------------------------------------- |
| `projsync init`    | Bootstrap a new project: generate keys, store creds, write manifest, probe R2. |
| `projsync add`     | Append one or more glob patterns to the manifest's include list.             |
| `projsync push`    | Scan, encrypt and upload any files changed since the last snapshot.          |
| `projsync pull`    | Download the latest remote snapshot and decrypt it into the working tree.    |
| `projsync status`  | Read-only diff of local files vs. the latest remote snapshot.                |
| `projsync handoff` | Run `push`, then publish a marker so the next device can confirm the source. |

Global flags:

- `--verbose` — enable debug-level slog output on stderr.
- `--version` — print the build version and exit.

Per-command flags live in `projsync <cmd> --help`.

## Security

**Client-side encryption.** Every file is hashed with BLAKE3, encrypted with [age](https://filippo.io/age) for every registered device pubkey, and uploaded as `<project_id>/objects/<hash>`. The bucket never sees plaintext — the R2 account is an untrusted blob store.

**Keys and credentials never touch disk.** Age private keys and R2 access/secret keys live only in the OS keychain (`go-keyring`). The manifest on disk contains only public keys and endpoint metadata, so it's safe to commit to git.

**Hard deny-list.** Independent of what the user's `include` glob resolves to, these patterns are never synced:

```
.env*   *.key   *.pem   id_rsa*   *.pfx
node_modules/   target/   dist/   .venv/   __pycache__/   .next/   build/
```

They can only be forced through with `--allow-secrets`, which prints a large warning.

**Pre-push secret scanner.** Before anything is encrypted, each staged file is scanned for common credential shapes (AWS access keys, GitHub PATs, OpenAI keys, JWTs, PEM blocks). A hit aborts the push with a clear error — again, `--allow-secrets` is the only override.

**No clobbering.** If the remote head isn't an ancestor of the local base snapshot, `push` refuses and asks for `pull` or an explicit `--force`.

## Project layout in the bucket

```
<bucket>/
  <project_id>/
    objects/<blake3_hash>          # encrypted, content-addressed file blobs
    snapshots/<ts>-<device>.json.age  # encrypted snapshot manifests
    CURRENT.json.age               # pointer to the most recent snapshot
    HANDOFF.json.age               # last handoff marker (device, time, snapshot)
```

## Development

See [`CLAUDE.md`](./CLAUDE.md) for the development contract (phases, invariants, conventions). Useful targets:

```bash
make check            # fmt + vet + lint + test
make test-integration # hits a real R2 bucket; requires PROJSYNC_TEST_R2_* env vars
```

## License

TBD.
