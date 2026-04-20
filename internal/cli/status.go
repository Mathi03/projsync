package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/keychain"
	"github.com/Mathi03/projsync/internal/manifest"
	"github.com/Mathi03/projsync/internal/scan"
	"github.com/Mathi03/projsync/internal/storage"
)

// statusBackendFactory mirrors pullBackendFactory: tests swap this to
// substitute an in-memory backend. Kept separate so a future change to
// one command's test wiring doesn't silently affect the other.
var statusBackendFactory = func(m *manifest.Manifest, accessKey, secretKey string) (storage.Backend, error) {
	return storage.NewS3Backend(
		m.Storage.Endpoint, m.Storage.Region, m.Storage.Bucket,
		m.ProjectID, accessKey, secretKey,
	)
}

func newStatusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show local vs remote differences for this project",
		Long: `Status compares the working tree against the latest remote snapshot
(CURRENT.json.age) and prints a summary of what would change on the
next push or pull. It never writes anything — remote or local.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runStatus(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
}

// runStatus implements the status flow. Read-only: no disk writes, no
// uploads, no state.json updates.
func runStatus(ctx context.Context, stdout, _ io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	slog.Info("status started")

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("status: get cwd: %w", err)
	}
	manifestPath := filepath.Join(cwd, manifest.FileName)

	// Manifest + keychain + identity, same shape as push/pull.
	if _, err := os.Stat(manifestPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("status: not a projsync project, run projsync init")
	}
	m, err := manifest.Load(manifestPath)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}

	accessKey, secretKey, err := keychain.LoadR2Credentials(m.ProjectID)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return fmt.Errorf("status: credentials not found, run projsync init")
		}
		return fmt.Errorf("status: load credentials: %w", err)
	}
	privKey, err := keychain.LoadAgePrivateKey(m.ProjectID)
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) {
			return fmt.Errorf("status: age private key not found, run projsync init")
		}
		return fmt.Errorf("status: load age key: %w", err)
	}
	identity, err := crypto.ParseIdentity(privKey)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}

	// Walk first so we can always show the project name + local state
	// even when the remote has nothing.
	localFiles, scanErrs := scan.Walk(cwd, m.Include, m.Exclude, false)
	for _, e := range scanErrs {
		fmt.Fprintf(stdout, "warning: %v\n", e)
		slog.Warn("scan error", "err", e)
	}
	localByPath := make(map[string]scan.FileEntry, len(localFiles))
	for _, fe := range localFiles {
		localByPath[fe.RelPath] = fe
	}

	backend, err := statusBackendFactory(m, accessKey, secretKey)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}

	remote, err := loadRemoteSnapshot(ctx, backend, identity)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}

	fmt.Fprintf(stdout, "projsync status — %s\n", m.Name)
	if remote == nil {
		fmt.Fprintln(stdout, "Remote: (no remote state yet)")
		fmt.Fprintln(stdout)
		if len(localFiles) == 0 {
			fmt.Fprintln(stdout, "[ok] Working tree is empty; nothing to push.")
			return nil
		}
		// Every local file would be a fresh upload.
		fmt.Fprintln(stdout, "  New locally (not pushed):")
		paths := make([]string, 0, len(localFiles))
		for p := range localByPath {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			fmt.Fprintf(stdout, "    A %s\n", p)
		}
		return nil
	}

	fmt.Fprintf(stdout, "Remote: %s, %s ago\n",
		remote.DeviceName, humanAgo(time.Since(remote.CreatedAt)))
	fmt.Fprintln(stdout)

	// Classify every path into exactly one bucket.
	var (
		modified   []string // in both sides, hashes differ
		addedLocal []string // in local only
		remoteOnly []string // in remote only
		unchanged  int
	)
	for path, fe := range localByPath {
		rentry, ok := remote.Files[path]
		if !ok {
			addedLocal = append(addedLocal, path)
			continue
		}
		if rentry.Hash != fe.Hash {
			modified = append(modified, path)
			continue
		}
		unchanged++
	}
	for path := range remote.Files {
		if _, ok := localByPath[path]; !ok {
			remoteOnly = append(remoteOnly, path)
		}
	}
	sort.Strings(modified)
	sort.Strings(addedLocal)
	sort.Strings(remoteOnly)

	if len(modified) == 0 && len(addedLocal) == 0 && len(remoteOnly) == 0 {
		fmt.Fprintf(stdout, "[ok] Everything up to date. %d file(s) tracked.\n", unchanged)
		return nil
	}

	if len(modified) > 0 {
		fmt.Fprintln(stdout, "  Modified locally:")
		for _, p := range modified {
			fmt.Fprintf(stdout, "    M %s\n", p)
		}
		fmt.Fprintln(stdout)
	}
	if len(addedLocal) > 0 {
		fmt.Fprintln(stdout, "  New locally (not pushed):")
		for _, p := range addedLocal {
			fmt.Fprintf(stdout, "    A %s\n", p)
		}
		fmt.Fprintln(stdout)
	}
	if len(remoteOnly) > 0 {
		fmt.Fprintln(stdout, "  Only in remote (not pulled):")
		for _, p := range remoteOnly {
			fmt.Fprintf(stdout, "    R %s\n", p)
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "  Unchanged: %d file(s)\n", unchanged)
	slog.Info("status complete",
		"modified", len(modified),
		"added_local", len(addedLocal),
		"remote_only", len(remoteOnly),
		"unchanged", unchanged)

	return nil
}
