package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/manifest"
)

// TestAddCommand_NoManifest surfaces a clear error when run outside a
// projsync project.
func TestAddCommand_NoManifest(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var out bytes.Buffer
	err := runAdd(context.Background(), &out, []string{"specs/**"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a projsync project")
}

// TestAddCommand_AppendsAndSkipsDuplicates verifies add writes a new
// pattern into the manifest exactly once and reports file counts for
// what it added.
func TestAddCommand_AppendsAndSkipsDuplicates(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	kp, err := crypto.GenerateKeyPair()
	require.NoError(t, err)

	m := manifest.New("demo", "laptop", kp.PublicKey,
		"https://example.r2.cloudflarestorage.com", "demo-bucket")
	manifestPath := filepath.Join(dir, manifest.FileName)
	require.NoError(t, manifest.Save(m, manifestPath))

	// Two files that should match "specs/**".
	specsDir := filepath.Join(dir, "specs")
	require.NoError(t, os.MkdirAll(specsDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(specsDir, "a.md"), []byte("a"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(specsDir, "b.md"), []byte("bb"), 0o644))

	var out bytes.Buffer
	require.NoError(t,
		runAdd(context.Background(), &out, []string{"specs/**", "specs/**"}))

	// The second occurrence should have been reported as a dup.
	got := out.String()
	require.Contains(t, got, `Added "specs/**"`, "first occurrence should be added")
	require.Contains(t, got, `matches 2 file(s)`, "should count the two specs files")
	require.Contains(t, got, "(skip)", "duplicate should be skipped")

	// Reload and ensure the pattern appears exactly once, post-default
	// Include list.
	reloaded, err := manifest.Load(manifestPath)
	require.NoError(t, err)
	var count int
	for _, p := range reloaded.Include {
		if p == "specs/**" {
			count++
		}
	}
	require.Equal(t, 1, count, "specs/** must be recorded exactly once")
}
