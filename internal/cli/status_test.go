package cli

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStatusCommand_NoManifest verifies that status refuses to run
// outside a projsync project and surfaces a pointer at the fix.
func TestStatusCommand_NoManifest(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var out, errBuf bytes.Buffer
	err := runStatus(context.Background(), &out, &errBuf)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a projsync project")
}
