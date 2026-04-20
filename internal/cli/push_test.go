package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Mathi03/projsync/internal/scan"
)

// TestPushCommand_NoManifest ensures we fail fast with a message that
// points the user at the fix when push is invoked outside a projsync
// project.
func TestPushCommand_NoManifest(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var out bytes.Buffer
	err := runPush(context.Background(), &out, pushFlags{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a projsync project",
		"missing manifest should surface the init hint")
}

// TestScanSecrets_DetectsAWSKey confirms the AWS access-key pattern
// fires on the canonical AWS docs example value.
func TestScanSecrets_DetectsAWSKey(t *testing.T) {
	root, files := writeScanFile(t, "creds.txt",
		"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")

	hits, err := scanSecrets(root, files)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "creds.txt", hits[0].Path)
	require.Equal(t, "AWS access key", hits[0].Label)
}

// TestScanSecrets_DetectsGitHubToken fires on a personal-access-token
// shape (`ghp_` prefix + 36+ alphanumerics).
func TestScanSecrets_DetectsGitHubToken(t *testing.T) {
	token := "ghp_" + repeat("A", 40)
	root, files := writeScanFile(t, "env-notes.md",
		"GITHUB_TOKEN="+token+"\n")

	hits, err := scanSecrets(root, files)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "env-notes.md", hits[0].Path)
	require.Equal(t, "GitHub token", hits[0].Label)
}

// TestScanSecrets_CleanFile returns zero hits for content that has
// nothing resembling any of the configured secret patterns.
func TestScanSecrets_CleanFile(t *testing.T) {
	root, files := writeScanFile(t, "README.md",
		"# projsync\n\nA CLI for syncing project context between devices.\n")

	hits, err := scanSecrets(root, files)
	require.NoError(t, err)
	require.Empty(t, hits)
}

// writeScanFile writes a single file under a temp root and returns a
// FileEntry slice the way scan.Walk would — minus the hash, which
// scanSecrets never reads.
func writeScanFile(t *testing.T, relPath, content string) (string, []scan.FileEntry) {
	t.Helper()
	root := t.TempDir()
	abs := filepath.Join(root, relPath)
	require.NoError(t, os.MkdirAll(filepath.Dir(abs), 0o755))
	require.NoError(t, os.WriteFile(abs, []byte(content), 0o644))

	info, err := os.Stat(abs)
	require.NoError(t, err)

	return root, []scan.FileEntry{{
		RelPath: relPath,
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}}
}

// repeat is a tiny string.Repeat alias so the test file doesn't pull
// "strings" just for one call.
func repeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}
