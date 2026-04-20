package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/keychain"
	"github.com/Mathi03/projsync/internal/manifest"
	"github.com/Mathi03/projsync/internal/scan"
	"github.com/Mathi03/projsync/internal/storage"
)

// pullFlags groups the pull command's tunables.
type pullFlags struct {
	dryRun bool
}

// pullBackendFactory constructs the storage backend used by runPull.
// Tests override it with an in-memory fake; production code keeps the
// default that returns a real S3 backend.
var pullBackendFactory = func(m *manifest.Manifest, accessKey, secretKey string) (storage.Backend, error) {
	return storage.NewS3Backend(
		m.Storage.Endpoint, m.Storage.Region, m.Storage.Bucket,
		m.ProjectID, accessKey, secretKey,
	)
}

func newPullCommand() *cobra.Command {
	var f pullFlags
	cmd := &cobra.Command{
		Use:   "pull",
		Short: "Download and apply the latest remote snapshot",
		Long: `Pull fetches the CURRENT snapshot for this project, downloads every
object referenced by it that is new or divergent locally, and writes
the decrypted contents into the working tree.

Local files that do NOT appear in the remote snapshot are kept as-is;
pull never deletes in the MVP.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPull(cmd.Context(), cmd.OutOrStdout(), f)
		},
	}

	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false,
		"compute and print actions but do not write anything to disk")

	return cmd
}

// runPull executes the pull flow. Split out of the cobra glue so the
// backend factory can be swapped in tests.
func runPull(ctx context.Context, stdout io.Writer, f pullFlags) error {
	if ctx == nil {
		ctx = context.Background()
	}
	slog.Info("pull started", "dry_run", f.dryRun)

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("pull: get cwd: %w", err)
	}
	manifestPath := filepath.Join(cwd, manifest.FileName)

	// 1. Manifest + keychain + identity, same shape as push.
	if _, err := os.Stat(manifestPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("pull: not a projsync project, run projsync init")
	}
	m, err := manifest.Load(manifestPath)
	if err != nil {
		return fmt.Errorf("pull: %w", err)
	}

	accessKey, secretKey, err := keychain.LoadR2Credentials(m.ProjectID)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return fmt.Errorf("pull: credentials not found, run projsync init")
		}
		return fmt.Errorf("pull: load credentials: %w", err)
	}
	privKey, err := keychain.LoadAgePrivateKey(m.ProjectID)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return fmt.Errorf("pull: age private key not found, run projsync init")
		}
		return fmt.Errorf("pull: load age key: %w", err)
	}
	identity, err := crypto.ParseIdentity(privKey)
	if err != nil {
		return fmt.Errorf("pull: %w", err)
	}

	// 2. Backend (or a fake when tests swap the factory).
	backend, err := pullBackendFactory(m, accessKey, secretKey)
	if err != nil {
		return fmt.Errorf("pull: %w", err)
	}

	// 3 + 4. Fetch and decrypt CURRENT.json.age.
	remote, err := loadRemoteSnapshot(ctx, backend, identity)
	if err != nil {
		return fmt.Errorf("pull: %w", err)
	}
	if remote == nil {
		fmt.Fprintln(stdout, "No remote snapshot found. Nothing to pull.")
		return nil
	}

	// 5. Summary of the remote state so the user knows what they're
	//    about to apply.
	fmt.Fprintf(stdout, "  [dn] Last push: %s, %s ago\n",
		remote.DeviceName, humanAgo(time.Since(remote.CreatedAt)))

	// 5b. If a handoff marker exists, surface it. This is strictly
	//     informational; a missing or malformed marker must not block
	//     the pull. If the marker was produced by *this* device we
	//     warn the user that the remote likely doesn't carry work
	//     from a different machine.
	if marker, err := loadHandoffMarker(ctx, backend, identity); err != nil {
		fmt.Fprintf(stdout, "warning: read handoff marker: %v\n", err)
		slog.Warn("handoff marker read failed", "err", err)
	} else if marker != nil {
		cleanStr := "clean"
		if !marker.Clean {
			cleanStr = "dirty"
		}
		fmt.Fprintf(stdout, "  [dn] Last handoff: %s, %s ago (%s)\n",
			marker.Device, humanAgo(time.Since(marker.Timestamp)), cleanStr)
		if len(m.Devices) > 0 && marker.Device == m.Devices[0].Name {
			fmt.Fprintf(stdout,
				"  [warn] Last handoff was from this device (%s).\n"+
					"         Remote may not reflect work from another device.\n",
				marker.Device)
			slog.Warn("handoff device matches local", "device", marker.Device)
		}
	}

	// 6. Walk the local tree so we can diff by hash. Scan errors are
	//    warnings — a single unreadable file shouldn't stop the pull.
	localFiles, scanErrs := scan.Walk(cwd, m.Include, m.Exclude, false)
	for _, e := range scanErrs {
		fmt.Fprintf(stdout, "warning: %v\n", e)
		slog.Warn("scan error", "err", e)
	}
	localByPath := make(map[string]scan.FileEntry, len(localFiles))
	for _, fe := range localFiles {
		localByPath[fe.RelPath] = fe
	}

	// 7. Decide what to download: paths in remote that are missing or
	//    diverged locally. Sort so output is stable.
	toDownload := make([]string, 0, len(remote.Files))
	for path, entry := range remote.Files {
		local, ok := localByPath[path]
		if !ok || local.Hash != entry.Hash {
			toDownload = append(toDownload, path)
		}
	}
	sort.Strings(toDownload)

	// 8. Download + decrypt + write. We don't deduplicate across paths
	//    that share a hash: the decrypted plaintext is the same, but
	//    each target path still needs the bytes laid out on disk.
	var downloadedBytes int64
	var downloadedCount int
	for _, relPath := range toDownload {
		entry := remote.Files[relPath]
		objKey := "objects/" + entry.Hash

		rc, err := backend.Get(ctx, objKey)
		if err != nil {
			return fmt.Errorf("pull: get %s (%s): %w", relPath, objKey, err)
		}
		ciphertext, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			return fmt.Errorf("pull: read %s: %w", relPath, readErr)
		}
		plaintext, err := crypto.DecryptBytes(ciphertext, identity)
		if err != nil {
			return fmt.Errorf("pull: decrypt %s: %w", relPath, err)
		}

		if f.dryRun {
			fmt.Fprintf(stdout, "  [dn] %s (%s) [dry-run]\n",
				relPath, humanBytes(len(plaintext)))
			downloadedBytes += int64(len(plaintext))
			downloadedCount++
			continue
		}

		abs := filepath.Join(cwd, relPath)
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			return fmt.Errorf("pull: mkdir for %s: %w", relPath, err)
		}
		if err := os.WriteFile(abs, plaintext, 0o644); err != nil { //nolint:gosec // user files recreated from their own snapshot.
			return fmt.Errorf("pull: write %s: %w", relPath, err)
		}
		fmt.Fprintf(stdout, "  [dn] %s (%s)\n",
			relPath, humanBytes(len(plaintext)))
		slog.Debug("downloaded object", "path", relPath, "hash", entry.Hash,
			"bytes", len(plaintext))
		downloadedBytes += int64(len(plaintext))
		downloadedCount++
	}

	// 9. Local-only files: surface them so the user knows they exist,
	//    but never delete in the MVP.
	var localOnly []string
	for path := range localByPath {
		if _, ok := remote.Files[path]; !ok {
			localOnly = append(localOnly, path)
		}
	}
	sort.Strings(localOnly)
	for _, p := range localOnly {
		fmt.Fprintf(stdout, "  [warn] Local file not in remote snapshot (kept): %s\n", p)
		slog.Warn("local file not in remote snapshot", "path", p)
	}

	// 10. Record the snapshot we just applied so push can detect drift
	//     on the next run.
	if !f.dryRun {
		stateDir := filepath.Join(cwd, ".projsync")
		if err := os.MkdirAll(stateDir, 0o755); err != nil {
			return fmt.Errorf("pull: create state dir: %w", err)
		}
		statePath := filepath.Join(stateDir, "state.json")
		stateJSON := fmt.Sprintf("{\"last_snapshot\":%q}\n", remote.ID)
		if err := os.WriteFile(statePath, []byte(stateJSON), 0o644); err != nil { //nolint:gosec // state file is not sensitive.
			return fmt.Errorf("pull: write state.json: %w", err)
		}
	}

	// 11. Summary.
	fmt.Fprintln(stdout)
	if f.dryRun {
		fmt.Fprintf(stdout, "[dry-run] Would download %d file(s) (%s)\n",
			downloadedCount, humanBytes(int(downloadedBytes)))
		fmt.Fprintf(stdout, "[dry-run] Would apply snapshot %s\n", remote.ID)
	} else {
		fmt.Fprintf(stdout, "[ok] Downloaded %d file(s) (%s)\n",
			downloadedCount, humanBytes(int(downloadedBytes)))
		fmt.Fprintf(stdout, "[ok] Applied snapshot %s\n", remote.ID)
	}

	slog.Info("pull complete",
		"snapshot", remote.ID, "files", downloadedCount, "bytes", downloadedBytes)

	return nil
}

// loadHandoffMarker fetches HANDOFF.json.age if present and returns
// the decoded marker. Absence is a valid result (nil, nil). Any other
// error is returned to the caller so pull can decide whether to warn
// or fail — in the MVP pull always warns and continues.
func loadHandoffMarker(ctx context.Context, backend storage.Backend, identity age.Identity) (*HandoffMarker, error) {
	rc, err := backend.Get(ctx, handoffKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil //nolint:nilnil // absent marker is a valid result.
		}
		return nil, err
	}
	defer rc.Close()

	ciphertext, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read HANDOFF: %w", err)
	}
	plaintext, err := crypto.DecryptBytes(ciphertext, identity)
	if err != nil {
		return nil, fmt.Errorf("decrypt HANDOFF: %w", err)
	}
	var marker HandoffMarker
	if err := json.Unmarshal(plaintext, &marker); err != nil {
		return nil, fmt.Errorf("parse HANDOFF: %w", err)
	}
	return &marker, nil
}

// humanAgo formats a time.Duration as a short, human-friendly string
// like "3m", "2h", or "5d". Precision beyond minutes is pointless for
// a user-facing "time ago" display.
func humanAgo(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
