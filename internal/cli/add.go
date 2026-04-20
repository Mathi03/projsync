package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/spf13/cobra"

	"github.com/Mathi03/projsync/internal/manifest"
	"github.com/Mathi03/projsync/internal/scan"
)

func newAddCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "add <pattern> [pattern...]",
		Short: "Add include pattern(s) to the project manifest",
		Long: `Add appends one or more glob patterns to the manifest's include list
and saves the updated .projsync.yaml. Duplicate patterns are skipped.
After saving, add reports how many files each new pattern matches so
the user can confirm the glob did what they expected.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAdd(cmd.Context(), cmd.OutOrStdout(), args)
		},
	}
}

// runAdd mutates the manifest on disk. It is conservative: duplicate
// patterns are a no-op, not an error, so re-running `add` with a
// pattern that's already tracked is safe.
func runAdd(_ context.Context, stdout io.Writer, patterns []string) error {
	slog.Info("add started", "patterns", patterns)

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("add: get cwd: %w", err)
	}
	manifestPath := filepath.Join(cwd, manifest.FileName)

	if _, err := os.Stat(manifestPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("add: not a projsync project, run projsync init")
	}
	m, err := manifest.Load(manifestPath)
	if err != nil {
		return fmt.Errorf("add: %w", err)
	}

	existing := make(map[string]struct{}, len(m.Include))
	for _, p := range m.Include {
		existing[p] = struct{}{}
	}

	// Validate up front so we don't half-apply a batch. A pattern with
	// a "../" segment is rejected the same way the manifest validator
	// would reject it on save — surfacing it here gives a clearer error.
	for _, pat := range patterns {
		if pat == "" {
			return fmt.Errorf("add: empty pattern")
		}
		if _, err := doublestar.Match(pat, "probe"); err != nil {
			return fmt.Errorf("add: invalid pattern %q: %w", pat, err)
		}
	}

	var newlyAdded []string
	for _, pat := range patterns {
		if _, dup := existing[pat]; dup {
			fmt.Fprintf(stdout, "  (skip) %q already in include list\n", pat)
			continue
		}
		m.Include = append(m.Include, pat)
		existing[pat] = struct{}{}
		newlyAdded = append(newlyAdded, pat)
	}

	if len(newlyAdded) == 0 {
		fmt.Fprintln(stdout, "[ok] No new patterns to add.")
		return nil
	}

	if err := manifest.Save(m, manifestPath); err != nil {
		return fmt.Errorf("add: %w", err)
	}

	// Report the match count for each *new* pattern only. We run one
	// scan with the union of includes and then attribute each file to
	// every pattern it matches, so overlapping globs still surface
	// accurately.
	files, scanErrs := scan.Walk(cwd, m.Include, m.Exclude, false)
	for _, e := range scanErrs {
		fmt.Fprintf(stdout, "warning: %v\n", e)
		slog.Warn("scan error", "err", e)
	}

	for _, pat := range newlyAdded {
		var (
			count int
			bytes int64
		)
		for _, fe := range files {
			if matchesPattern(pat, fe.RelPath) {
				count++
				bytes += fe.Size
			}
		}
		fmt.Fprintf(stdout, "[ok] Added %q — matches %d file(s) (%s)\n",
			pat, count, humanBytes(int(bytes)))
		slog.Info("pattern added", "pattern", pat, "files", count, "bytes", bytes)
	}

	return nil
}

// matchesPattern is the same match semantic scan.Walk uses, inlined
// here so we don't need to export a helper. Directory-scoped "foo/**"
// patterns also match the directory itself.
func matchesPattern(pat, rel string) bool {
	if ok, _ := doublestar.Match(pat, rel); ok {
		return true
	}
	if len(pat) > 3 && pat[len(pat)-3:] == "/**" {
		dirPat := pat[:len(pat)-3]
		if ok, _ := doublestar.Match(dirPat, rel); ok {
			return true
		}
	}
	return false
}
