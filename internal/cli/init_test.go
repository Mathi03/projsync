package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Mathi03/projsync/internal/manifest"
)

// TestInitCommand_AlreadyInitialized verifies that runInit refuses to
// clobber an existing project. We put a file named .projsync.yaml in the
// working directory and expect init to bail out before touching
// keychain, network, or disk state.
func TestInitCommand_AlreadyInitialized(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	existing := filepath.Join(dir, manifest.FileName)
	require.NoError(t, os.WriteFile(existing, []byte("version: 1\n"), 0o644))

	var out bytes.Buffer
	err := runInit(context.Background(), strings.NewReader(""), &out, initFlags{
		name:     "demo",
		endpoint: "https://example.r2.cloudflarestorage.com",
		bucket:   "demo-bucket",
		region:   "auto",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "already initialized",
		"init must refuse to overwrite an existing manifest")

	// Defense in depth: nothing in .projsync/ should have been created.
	_, statErr := os.Stat(filepath.Join(dir, ".projsync"))
	require.True(t, os.IsNotExist(statErr),
		".projsync/ must not be created when init aborts early")
}

// TestInitCommand_MissingFlags verifies cobra rejects invocations that
// omit required flags (--name, --endpoint, --bucket). We drive the root
// command directly so the required-flag wiring is actually exercised.
func TestInitCommand_MissingFlags(t *testing.T) {
	cmd := newRootCommand("test")
	cmd.SetArgs([]string{"init"}) // no flags at all
	var stderr bytes.Buffer
	cmd.SetOut(&stderr)
	cmd.SetErr(&stderr)

	err := cmd.Execute()
	require.Error(t, err)
	// cobra reports required flags in a single message; we don't care
	// about the exact wording, only that it flagged at least one of them.
	msg := err.Error()
	require.True(t,
		strings.Contains(msg, "name") ||
			strings.Contains(msg, "endpoint") ||
			strings.Contains(msg, "bucket"),
		"expected a required-flag error mentioning name/endpoint/bucket, got %q", msg)
}
