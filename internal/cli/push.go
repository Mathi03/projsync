package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/keychain"
	"github.com/Mathi03/projsync/internal/manifest"
	"github.com/Mathi03/projsync/internal/scan"
	"github.com/Mathi03/projsync/internal/snapshot"
	"github.com/Mathi03/projsync/internal/storage"
)

// pushFlags groups the push command's tunables.
type pushFlags struct {
	force        bool
	allowSecrets bool
	dryRun       bool
}

// pushResult is what doPush hands back to its caller. Commands like
// handoff need the in-memory snapshot and recipients so they can
// publish additional encrypted markers (HANDOFF.json.age) after the
// core upload succeeds.
type pushResult struct {
	Snapshot      *snapshot.Snapshot
	Recipients    []age.Recipient
	Backend       storage.Backend
	UploadedCount int
	UploadedBytes int64
	DryRun        bool
	DeviceName    string
}

// secretPatterns lists the regex rules applied by scanSecrets. Each
// pattern has a short label that gets surfaced to the user when a hit
// fires, so they know *why* the scan failed.
//
// We keep the set small and conservative for the MVP: false positives
// block uploads, so only patterns with distinctive prefixes that almost
// never appear in real source code belong here.
var secretPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{"AWS access key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"GitHub token", regexp.MustCompile(`gh[ps]_[A-Za-z0-9]{36,}`)},
	{"OpenAI / generic sk- key", regexp.MustCompile(`sk-[A-Za-z0-9]{20,}`)},
	{"PEM private key", regexp.MustCompile(`-----BEGIN[ A-Z]*PRIVATE KEY-----`)},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
}

// secretHit describes one scanner finding, used only inside push to
// build the abort message.
type secretHit struct {
	Path  string
	Label string
}

// pushBackendFactory mirrors pullBackendFactory so a future test can
// swap in a fake backend. Production default returns a real S3
// backend.
var pushBackendFactory = func(m *manifest.Manifest, accessKey, secretKey string) (storage.Backend, error) {
	return storage.NewS3Backend(
		m.Storage.Endpoint, m.Storage.Region, m.Storage.Bucket,
		m.ProjectID, accessKey, secretKey,
	)
}

func newPushCommand() *cobra.Command {
	var f pushFlags
	cmd := &cobra.Command{
		Use:   "push",
		Short: "Encrypt and upload the project's tracked files",
		Long: `Push scans the working tree, uploads new/changed files as content-addressed
encrypted objects, and publishes a fresh snapshot pointing at them.

Files are encrypted with age for every device listed in .projsync.yaml,
then stored under <project_id>/objects/<hash>. The snapshot itself lands
in snapshots/<ts>-<device>.json.age and the CURRENT.json.age pointer is
updated to match.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPush(cmd.Context(), cmd.OutOrStdout(), f)
		},
	}

	cmd.Flags().BoolVar(&f.force, "force", false,
		"skip divergence check against the remote snapshot")
	cmd.Flags().BoolVar(&f.allowSecrets, "allow-secrets", false,
		"skip the pre-push secret scanner (NOT RECOMMENDED)")
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false,
		"scan and diff but do not upload anything")

	return cmd
}

// runPush is the thin wrapper around doPush that drives the `push`
// subcommand. Handoff calls doPush directly so it can publish the
// HANDOFF marker after the core upload.
func runPush(ctx context.Context, stdout io.Writer, f pushFlags) error {
	_, err := doPush(ctx, stdout, f)
	return err
}

// doPush performs the end-to-end push flow and returns enough context
// for callers to chain additional work (handoff marker, future
// verification steps) without re-deriving state.
//
// Errors are returned wrapped with the "push:" prefix so the message
// surface is identical between `projsync push` and `projsync handoff`.
func doPush(ctx context.Context, stdout io.Writer, f pushFlags) (*pushResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	slog.Info("push started", "dry_run", f.dryRun, "allow_secrets", f.allowSecrets)

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("push: get cwd: %w", err)
	}
	manifestPath := filepath.Join(cwd, manifest.FileName)

	// 1. Manifest. A missing file here almost always means the user ran
	//    push from the wrong directory, so the error points at the fix.
	if _, err := os.Stat(manifestPath); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("push: not a projsync project, run projsync init")
	}
	m, err := manifest.Load(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("push: %w", err)
	}

	// 2. Keychain secrets.
	accessKey, secretKey, err := keychain.LoadR2Credentials(m.ProjectID)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return nil, fmt.Errorf("push: credentials not found, run projsync init")
		}
		return nil, fmt.Errorf("push: load credentials: %w", err)
	}
	privKey, err := keychain.LoadAgePrivateKey(m.ProjectID)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return nil, fmt.Errorf("push: age private key not found, run projsync init")
		}
		return nil, fmt.Errorf("push: load age key: %w", err)
	}

	// 3 + 4. Recipients (everyone in the manifest) and our own identity.
	recipients, err := crypto.ParseRecipients(manifest.FindPublicKeys(m))
	if err != nil {
		return nil, fmt.Errorf("push: %w", err)
	}
	identity, err := crypto.ParseIdentity(privKey)
	if err != nil {
		return nil, fmt.Errorf("push: %w", err)
	}

	// 5. Walk the tree. Scan errors are warnings — a single unreadable
	//    file shouldn't abort the whole push.
	files, scanErrs := scan.Walk(cwd, m.Include, m.Exclude, false)
	for _, e := range scanErrs {
		fmt.Fprintf(stdout, "warning: %v\n", e)
		slog.Warn("scan error", "err", e)
	}
	slog.Debug("scan complete", "files", len(files))

	// 6. Storage backend.
	backend, err := pushBackendFactory(m, accessKey, secretKey)
	if err != nil {
		return nil, fmt.Errorf("push: %w", err)
	}

	// 7. Pull the last snapshot for diffing. Missing is fine (first push).
	remote, err := loadRemoteSnapshot(ctx, backend, identity)
	if err != nil {
		return nil, fmt.Errorf("push: load remote snapshot: %w", err)
	}

	// 8. Secret scanner (unless overridden). Runs against the full
	//    candidate set — we want to catch the problem *before* we diff
	//    it away, so a stale secret that already made it into a prior
	//    snapshot still surfaces on subsequent pushes.
	if !f.allowSecrets {
		hits, err := scanSecrets(cwd, files)
		if err != nil {
			return nil, fmt.Errorf("push: secret scan: %w", err)
		}
		if len(hits) > 0 {
			return nil, secretScanError(hits)
		}
	} else {
		fmt.Fprintln(stdout,
			"WARNING: --allow-secrets is set. Pre-push secret scanner is DISABLED.")
	}

	// 9. Compute what needs uploading. A local file is uploaded when it's
	//    new to the remote OR its hash has diverged from the remote's
	//    record. snapshot.Diff intentionally routes divergence to
	//    "download" (remote-wins) which is the wrong policy for push: if
	//    we published a snapshot referencing the new hash without first
	//    uploading the new object, `pull` on another device would 404.
	inputs := toSnapshotInputs(files)
	toUpload := make([]string, 0, len(inputs))
	for _, fi := range inputs {
		if remote == nil {
			toUpload = append(toUpload, fi.RelPath)
			continue
		}
		rentry, ok := remote.Files[fi.RelPath]
		if !ok || rentry.Hash != fi.Hash {
			toUpload = append(toUpload, fi.RelPath)
		}
	}
	sort.Strings(toUpload)

	// 10. Upload new/changed files as content-addressed objects. Dedup
	//     against the remote so we don't re-upload bytes we already have.
	hashByPath := make(map[string]*scan.FileEntry, len(files))
	for i := range files {
		hashByPath[files[i].RelPath] = &files[i]
	}
	var uploadedBytes int64
	var uploadedCount int
	for _, relPath := range toUpload {
		fe, ok := hashByPath[relPath]
		if !ok {
			// Shouldn't happen — Diff only returns paths from inputs.
			continue
		}
		objKey := "objects/" + fe.Hash

		exists, err := backend.Exists(ctx, objKey)
		if err != nil {
			return nil, fmt.Errorf("push: exists %s: %w", objKey, err)
		}

		content, err := os.ReadFile(filepath.Join(cwd, relPath)) //nolint:gosec // path derived from scan.Walk of cwd.
		if err != nil {
			return nil, fmt.Errorf("push: read %s: %w", relPath, err)
		}
		ct, err := crypto.EncryptBytes(content, recipients)
		if err != nil {
			return nil, fmt.Errorf("push: encrypt %s: %w", relPath, err)
		}

		if f.dryRun {
			fmt.Fprintf(stdout, "  [up] %s (%s) [dry-run]\n",
				relPath, humanBytes(len(ct)))
			uploadedBytes += int64(len(ct))
			uploadedCount++
			continue
		}

		if !exists {
			if err := backend.Put(ctx, objKey, bytes.NewReader(ct)); err != nil {
				return nil, fmt.Errorf("push: upload %s: %w", relPath, err)
			}
		}
		fmt.Fprintf(stdout, "  [up] %s (%s)\n",
			relPath, humanBytes(len(ct)))
		slog.Debug("uploaded object", "path", relPath, "hash", fe.Hash,
			"bytes", len(ct), "deduped", exists)
		uploadedBytes += int64(len(ct))
		uploadedCount++
	}

	// 11 + 12 + 13. Build snapshot, encrypt, and publish under both the
	// timestamped key and CURRENT.
	//
	// The snapshot's device name comes from the first device in the
	// manifest — `init` puts the local device there, and rekeying/
	// multi-device additions are out of MVP scope.
	deviceName := m.Devices[0].Name
	snap := snapshot.New(deviceName, inputs)
	snapData, err := snapshot.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("push: marshal snapshot: %w", err)
	}
	snapCT, err := crypto.EncryptBytes(snapData, recipients)
	if err != nil {
		return nil, fmt.Errorf("push: encrypt snapshot: %w", err)
	}

	if f.dryRun {
		fmt.Fprintf(stdout, "\n[dry-run] Would upload snapshot %s (%s)\n",
			snap.ID, humanBytes(len(snapCT)))
		fmt.Fprintln(stdout, "[dry-run] Would publish CURRENT.json.age")
	} else {
		snapKey := snapshot.SnapshotKey(snap)
		if err := backend.Put(ctx, snapKey, bytes.NewReader(snapCT)); err != nil {
			return nil, fmt.Errorf("push: upload snapshot: %w", err)
		}
		if err := backend.Put(ctx, snapshot.CurrentKey, bytes.NewReader(snapCT)); err != nil {
			return nil, fmt.Errorf("push: publish CURRENT: %w", err)
		}

		// 14. Persist the last snapshot id locally so future runs can
		//     detect unexpected remote state.
		stateDir := filepath.Join(cwd, ".projsync")
		if err := os.MkdirAll(stateDir, 0o755); err != nil {
			return nil, fmt.Errorf("push: create state dir: %w", err)
		}
		statePath := filepath.Join(stateDir, "state.json")
		stateJSON := fmt.Sprintf("{\"last_snapshot\":%q}\n", snap.ID)
		if err := os.WriteFile(statePath, []byte(stateJSON), 0o644); err != nil { //nolint:gosec // state file is not sensitive.
			return nil, fmt.Errorf("push: write state.json: %w", err)
		}
	}

	// 15. Summary.
	fmt.Fprintln(stdout)
	if f.dryRun {
		fmt.Fprintf(stdout, "[dry-run] Would upload %d file(s) (%s encrypted)\n",
			uploadedCount, humanBytes(int(uploadedBytes)))
		fmt.Fprintf(stdout, "[dry-run] Snapshot id would be %s\n", snap.ID)
	} else {
		fmt.Fprintf(stdout, "[ok] Uploaded %d file(s) (%s encrypted)\n",
			uploadedCount, humanBytes(int(uploadedBytes)))
		fmt.Fprintf(stdout, "[ok] Snapshot %s created\n", snap.ID)
	}

	// The --force flag is wired through the flag set for future
	// divergence detection; until that lands we simply accept it.
	_ = f.force

	slog.Info("push complete",
		"snapshot", snap.ID, "files", uploadedCount, "bytes", uploadedBytes)

	return &pushResult{
		Snapshot:      snap,
		Recipients:    recipients,
		Backend:       backend,
		UploadedCount: uploadedCount,
		UploadedBytes: uploadedBytes,
		DryRun:        f.dryRun,
		DeviceName:    deviceName,
	}, nil
}

// loadRemoteSnapshot fetches CURRENT.json.age if present and returns
// the decrypted snapshot. A missing CURRENT is treated as "no remote
// state yet" — the caller interprets a nil result as first push.
func loadRemoteSnapshot(ctx context.Context, backend storage.Backend, identity age.Identity) (*snapshot.Snapshot, error) {
	rc, err := backend.Get(ctx, snapshot.CurrentKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil //nolint:nilnil // absent remote state is a valid result.
		}
		return nil, err
	}
	defer rc.Close()

	ciphertext, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read CURRENT: %w", err)
	}
	plaintext, err := crypto.DecryptBytes(ciphertext, identity)
	if err != nil {
		return nil, fmt.Errorf("decrypt CURRENT: %w", err)
	}
	return snapshot.Unmarshal(plaintext)
}

// toSnapshotInputs converts scan.FileEntry -> snapshot.FileInput. The
// two types are intentionally decoupled (snapshot must not import
// scan), so we translate explicitly.
func toSnapshotInputs(files []scan.FileEntry) []snapshot.FileInput {
	out := make([]snapshot.FileInput, len(files))
	for i, f := range files {
		out[i] = snapshot.FileInput{
			RelPath: f.RelPath,
			Hash:    f.Hash,
			Size:    f.Size,
			ModTime: f.ModTime,
		}
	}
	return out
}

// scanSecrets reads every candidate file and returns a hit for each
// regex match found. Files that cannot be read are surfaced as an
// error rather than silently skipped — a file we can't scan is a file
// we can't prove clean.
//
// Files larger than 10 MiB are skipped: the patterns we look for are
// all short (≤ ~80 chars) and the cost of scanning a large binary is
// real.
func scanSecrets(root string, files []scan.FileEntry) ([]secretHit, error) {
	const maxScanBytes = 10 * 1024 * 1024
	var hits []secretHit
	for _, fe := range files {
		if fe.Size > maxScanBytes {
			continue
		}
		abs := filepath.Join(root, fe.RelPath)
		data, err := os.ReadFile(abs) //nolint:gosec // abs is rooted at the caller's project dir.
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", fe.RelPath, err)
		}
		for _, pat := range secretPatterns {
			if pat.re.Match(data) {
				hits = append(hits, secretHit{Path: fe.RelPath, Label: pat.label})
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Path != hits[j].Path {
			return hits[i].Path < hits[j].Path
		}
		return hits[i].Label < hits[j].Label
	})
	return hits, nil
}

// secretScanError builds the abort error returned when the pre-push
// scanner finds something. The message lists every hit so the user can
// act on all of them in one pass rather than fix-and-retry.
func secretScanError(hits []secretHit) error {
	var b bytes.Buffer
	fmt.Fprintln(&b, "push: secret scanner found likely secrets; aborting")
	for _, h := range hits {
		fmt.Fprintf(&b, "  - %s: %s\n", h.Path, h.Label)
	}
	fmt.Fprintln(&b, "Fix the files or re-run with --allow-secrets (not recommended).")
	return errors.New(b.String())
}

// humanBytes formats a byte count as a short, human-friendly string.
// Kept local to this file: it's cosmetic output, not a shared concern.
func humanBytes(n int) string {
	const (
		kb = 1024
		mb = 1024 * 1024
		gb = 1024 * 1024 * 1024
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
