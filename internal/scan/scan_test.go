package scan

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// writeFile creates path under root with content, making parent dirs.
func writeFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

// relPaths extracts sorted RelPath values from entries for assertions.
func relPaths(entries []FileEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.RelPath)
	}
	sort.Strings(out)
	return out
}

func TestWalk_BasicInclude(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".claude/rules.md", "rules")
	writeFile(t, root, ".cursor/config.json", "{}")
	writeFile(t, root, "src/main.go", "package main")

	entries, errs := Walk(root, []string{".claude/**", ".cursor/**"}, nil, false)
	require.Empty(t, errs)
	require.ElementsMatch(t,
		[]string{".claude/rules.md", ".cursor/config.json"},
		relPaths(entries),
	)
}

func TestWalk_ExcludeOverridesInclude(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".claude/rules.md", "r")
	writeFile(t, root, ".claude/debug.log", "l")

	entries, errs := Walk(root,
		[]string{".claude/**"},
		[]string{"**/*.log"},
		false,
	)
	require.Empty(t, errs)
	require.Equal(t, []string{".claude/rules.md"}, relPaths(entries))
}

func TestWalk_DenyList_BlocksEnvFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".env", "SECRET=1")
	writeFile(t, root, ".env.local", "OTHER=2")
	writeFile(t, root, "config.yaml", "x: 1")

	entries, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Equal(t, []string{"config.yaml"}, relPaths(entries))
}

func TestWalk_DenyList_AllowSecretsOverride(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".env", "SECRET=1")
	writeFile(t, root, ".env.local", "OTHER=2")
	writeFile(t, root, "config.yaml", "x: 1")

	entries, errs := Walk(root, []string{"**"}, nil, true)
	require.Empty(t, errs)
	require.ElementsMatch(t,
		[]string{".env", ".env.local", "config.yaml"},
		relPaths(entries),
	)
}

func TestWalk_DenyList_NodeModules(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "node_modules/pkg/index.js", "module.exports={}")

	entries, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Empty(t, entries)
}

func TestWalk_HashDeterminism(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "file.txt", "deterministic content")

	first, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Len(t, first, 1)

	second, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Len(t, second, 1)

	require.Equal(t, first[0].Hash, second[0].Hash)
	require.NotEmpty(t, first[0].Hash)
	require.Len(t, first[0].Hash, 64, "blake3-256 hex is 64 chars")
}

func TestWalk_HashChanges(t *testing.T) {
	root := t.TempDir()
	path := writeFile(t, root, "file.txt", "content A")

	a, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Len(t, a, 1)

	require.NoError(t, os.WriteFile(path, []byte("content B"), 0o644))

	b, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Len(t, b, 1)

	require.NotEqual(t, a[0].Hash, b[0].Hash)
}

func TestWalk_SymlinkInsideRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows")
	}
	root := t.TempDir()
	target := writeFile(t, root, "real/data.txt", "hello")
	link := filepath.Join(root, "link.txt")
	require.NoError(t, os.Symlink(target, link))

	entries, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	names := relPaths(entries)
	require.Contains(t, names, "link.txt")
	require.Contains(t, names, "real/data.txt")
}

func TestWalk_SymlinkOutsideRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows")
	}
	// Put the target in a completely separate temp dir so it is
	// unambiguously outside the walk root.
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	require.NoError(t, os.WriteFile(outsideFile, []byte("keep out"), 0o644))

	root := t.TempDir()
	link := filepath.Join(root, "escape")
	require.NoError(t, os.Symlink(outsideFile, link))

	entries, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs, "out-of-root symlink must not produce an error")
	require.Empty(t, entries, "out-of-root symlink target must not be included")
}

func TestWalk_UnreadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits don't apply on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses permission bits")
	}
	root := t.TempDir()
	path := writeFile(t, root, "locked.txt", "top secret")
	require.NoError(t, os.Chmod(path, 0o000))
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	entries, errs := Walk(root, []string{"**"}, nil, false)
	// The unreadable file must not appear in results.
	require.Empty(t, entries)
	// But it must be reported in the errors slice (not fatal).
	require.NotEmpty(t, errs, "unreadable file should surface an error entry")
}

func TestWalk_EmptyResult(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "src/main.go", "package main")

	entries, errs := Walk(root, []string{"docs/**"}, nil, false)
	require.Nil(t, errs)
	require.Equal(t, []FileEntry{}, entries)
}

func TestWalk_PathTraversal(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "inside.txt", "in-root")

	entries, errs := Walk(root, []string{"../../etc/passwd"}, nil, false)
	require.Empty(t, errs)
	require.Empty(t, entries,
		"path-traversal include patterns must not match anything in root")
}

// Sanity: ForwardSlashes on Windows-style inputs. The implementation uses
// filepath.ToSlash so cross-platform consumers see a single format.
func TestWalk_ReturnsForwardSlashes(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a/b/c.txt", "x")

	entries, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Len(t, entries, 1)
	require.Equal(t, "a/b/c.txt", entries[0].RelPath)
}

// Broken symlinks are surfaced via errs but don't stop the walk.
func TestWalk_BrokenSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows")
	}
	root := t.TempDir()
	writeFile(t, root, "real.txt", "real")
	require.NoError(t, os.Symlink(
		filepath.Join(root, "does-not-exist"),
		filepath.Join(root, "broken"),
	))

	entries, errs := Walk(root, []string{"**"}, nil, false)
	require.NotEmpty(t, errs, "broken symlink must produce an error entry")
	require.Equal(t, []string{"real.txt"}, relPaths(entries),
		"walk continues past broken symlinks")
}

// Sanity: deny-list pruning must stop the walker from descending into
// blocked directories, so even huge trees under node_modules don't
// slow down the scan.
func TestWalk_PrunesDeniedDirectory(t *testing.T) {
	root := t.TempDir()
	// If Walk descended into node_modules it would try to hash this
	// file; with pruning the directory is skipped wholesale.
	writeFile(t, root, "node_modules/pkg/deep/x.js", "x")
	writeFile(t, root, "src/main.go", "package main")

	entries, errs := Walk(root, []string{"**"}, nil, false)
	require.Empty(t, errs)
	require.Equal(t, []string{"src/main.go"}, relPaths(entries))
}
