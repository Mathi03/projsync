package snapshot

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func mkInput(path, hash string, size int64) FileInput {
	return FileInput{
		RelPath: path,
		Hash:    hash,
		Size:    size,
		ModTime: time.Date(2026, 4, 19, 12, 0, 0, 0, time.UTC),
	}
}

func TestNew_CreatesValidSnapshot(t *testing.T) {
	files := []FileInput{
		mkInput(".claude/a.md", "aaa", 10),
		mkInput(".claude/b.md", "bbb", 20),
		mkInput("CLAUDE.md", "ccc", 30),
	}
	s := New("laptop-linux", files)

	require.Equal(t, "laptop-linux", s.DeviceName)
	require.Len(t, s.Files, 3)
	require.Equal(t, "aaa", s.Files[".claude/a.md"].Hash)
	require.Equal(t, int64(20), s.Files[".claude/b.md"].Size)
	require.True(t, strings.HasSuffix(s.ID, "-laptop-linux"),
		"ID must end with -<device>, got %q", s.ID)
	require.False(t, s.CreatedAt.IsZero())
	require.Equal(t, time.UTC, s.CreatedAt.Location(),
		"CreatedAt must be UTC for cross-device sort stability")
}

func TestMarshalUnmarshal_RoundTrip(t *testing.T) {
	files := []FileInput{
		mkInput("a.txt", "h1", 1),
		mkInput("nested/b.txt", "h2", 2),
	}
	s := New("dev1", files)

	data, err := Marshal(s)
	require.NoError(t, err)
	require.NotEmpty(t, data)

	got, err := Unmarshal(data)
	require.NoError(t, err)

	require.Equal(t, s.ID, got.ID)
	require.Equal(t, s.DeviceName, got.DeviceName)
	require.True(t, s.CreatedAt.Equal(got.CreatedAt),
		"CreatedAt must round-trip exactly")
	require.Equal(t, s.Files, got.Files)
}

func TestMarshal_IsCompact(t *testing.T) {
	s := New("dev", []FileInput{mkInput("a", "h", 1)})
	data, err := Marshal(s)
	require.NoError(t, err)
	require.NotContains(t, string(data), "\n  ",
		"compact JSON must not contain indentation")
}

func TestUnmarshal_InvalidJSON(t *testing.T) {
	_, err := Unmarshal([]byte("{not: json]"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "snapshot: unmarshal")
}

func TestDiff_AllNew(t *testing.T) {
	local := []FileInput{
		mkInput("a", "1", 1),
		mkInput("b", "2", 1),
		mkInput("c", "3", 1),
	}
	up, down, conf := Diff(local, nil)
	require.Equal(t, []string{"a", "b", "c"}, up)
	require.Empty(t, down)
	require.Empty(t, conf)
}

func TestDiff_AllExisting(t *testing.T) {
	local := []FileInput{
		mkInput("a", "1", 1),
		mkInput("b", "2", 1),
	}
	remote := New("prev", local)

	up, down, conf := Diff(local, remote)
	require.Empty(t, up)
	require.Empty(t, down)
	require.Empty(t, conf)
}

func TestDiff_LocalModified(t *testing.T) {
	base := []FileInput{
		mkInput("a", "1", 1),
		mkInput("b", "2", 1),
	}
	remote := New("prev", base)

	local := []FileInput{
		mkInput("a", "1", 1),
		mkInput("b", "NEW-HASH", 1),
	}
	up, down, conf := Diff(local, remote)
	// MVP rule: divergence prefers remote — file goes to toDownload.
	require.Empty(t, up)
	require.Equal(t, []string{"b"}, down)
	require.Empty(t, conf)
}

func TestDiff_RemoteHasNew(t *testing.T) {
	local := []FileInput{mkInput("a", "1", 1)}

	remoteInputs := []FileInput{
		mkInput("a", "1", 1),
		mkInput("b", "2", 1),
	}
	remote := New("prev", remoteInputs)

	up, down, conf := Diff(local, remote)
	require.Empty(t, up)
	require.Equal(t, []string{"b"}, down)
	require.Empty(t, conf)
}

func TestDiff_RemoteModified(t *testing.T) {
	local := []FileInput{mkInput("a", "LOCAL", 1)}
	remote := New("prev", []FileInput{mkInput("a", "REMOTE", 1)})

	up, down, conf := Diff(local, remote)
	require.Empty(t, up)
	require.Equal(t, []string{"a"}, down,
		"MVP: divergence prefers remote, so modified files go to download")
	require.Empty(t, conf)
}

func TestDiff_MixedChanges(t *testing.T) {
	remote := New("prev", []FileInput{
		mkInput("keep", "K", 1),         // unchanged
		mkInput("only-remote", "OR", 1), // exists only remotely
		mkInput("diverged", "R", 1),     // diverged
	})
	local := []FileInput{
		mkInput("keep", "K", 1),
		mkInput("only-local", "OL", 1),
		mkInput("diverged", "L", 1),
	}

	up, down, conf := Diff(local, remote)
	require.Equal(t, []string{"only-local"}, up)
	require.Equal(t, []string{"diverged", "only-remote"}, down)
	require.Empty(t, conf)
}

func TestDiff_SortsResults(t *testing.T) {
	local := []FileInput{
		mkInput("z", "1", 1),
		mkInput("a", "1", 1),
		mkInput("m", "1", 1),
	}
	up, _, _ := Diff(local, nil)
	require.Equal(t, []string{"a", "m", "z"}, up)
}

func TestSnapshotKey_Format(t *testing.T) {
	s := New("macbook", []FileInput{mkInput("x", "h", 1)})
	key := SnapshotKey(s)

	require.True(t, strings.HasPrefix(key, "snapshots/"),
		"key must live under snapshots/, got %q", key)
	require.True(t, strings.HasSuffix(key, "-macbook.json.age"),
		"key must end with -<device>.json.age, got %q", key)
	// Also confirm the snapshot ID appears verbatim in the key.
	require.Contains(t, key, s.ID)
}

func TestSnapshotKey_NilSafe(t *testing.T) {
	require.Equal(t, "", SnapshotKey(nil))
}

func TestMarshal_NilIsError(t *testing.T) {
	_, err := Marshal(nil)
	require.Error(t, err)
}

func TestCurrentKey_Value(t *testing.T) {
	require.Equal(t, "CURRENT.json.age", CurrentKey)
}
