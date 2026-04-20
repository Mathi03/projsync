package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/keychain"
	"github.com/Mathi03/projsync/internal/manifest"
	"github.com/Mathi03/projsync/internal/scan"
	"github.com/Mathi03/projsync/internal/storage"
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

// TestPush_ModifiedFileUploadsNewObject is the regression test for the
// handoff/pull 404 we saw during e2e: if a tracked file is modified
// between pushes, its new content-addressed object MUST be uploaded
// before the new snapshot is published. Without that, the snapshot
// references a hash that doesn't exist in the bucket and any pull on
// another device fails.
func TestPush_ModifiedFileUploadsNewObject(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	kp, err := crypto.GenerateKeyPair()
	require.NoError(t, err)

	m := manifest.New("regression", "laptop", kp.PublicKey,
		"https://example.r2.cloudflarestorage.com", "demo-bucket")
	m.Include = []string{"notes.md"}
	require.NoError(t, manifest.Validate(m))
	require.NoError(t, manifest.Save(m, filepath.Join(dir, manifest.FileName)))

	require.NoError(t, keychain.StoreR2Credentials(m.ProjectID, "AK", "SK"))
	require.NoError(t, keychain.StoreAgePrivateKey(m.ProjectID, kp.PrivateKey))
	t.Cleanup(func() {
		_ = keychain.Delete(m.ProjectID + ":r2_access_key")
		_ = keychain.Delete(m.ProjectID + ":r2_secret_key")
		_ = keychain.Delete(m.ProjectID + ":age_private_key")
	})

	// Seed the one tracked file.
	notes := filepath.Join(dir, "notes.md")
	require.NoError(t, os.WriteFile(notes, []byte("version one\n"), 0o644))

	// Compute the hash we expect push to upload initially, and the
	// hash we expect after the edit. Keeping these derived from scan
	// keeps the test honest — if scan ever changes its hashing we'll
	// find out here rather than in production.
	files, errs := scan.Walk(dir, m.Include, m.Exclude, false)
	require.Empty(t, errs)
	require.Len(t, files, 1)
	hashV1 := files[0].Hash

	backend := newFakeBackend()
	prev := pushBackendFactory
	pushBackendFactory = func(_ *manifest.Manifest, _, _ string) (storage.Backend, error) {
		return backend, nil
	}
	t.Cleanup(func() { pushBackendFactory = prev })

	// Push 1: bucket is empty, we expect notes.md hashed as v1 to be
	// uploaded, plus the snapshot + CURRENT pointer.
	var out1 bytes.Buffer
	_, err = doPush(context.Background(), &out1, pushFlags{})
	require.NoError(t, err, "initial push must succeed: %s", out1.String())
	require.True(t, backend.has("objects/"+hashV1),
		"initial push must upload notes.md as objects/%s; bucket keys: %v",
		hashV1, backend.keys())

	// Modify the file. Fresh content yields a fresh BLAKE3 digest.
	require.NoError(t, os.WriteFile(notes, []byte("version two — changed\n"), 0o644))

	files2, errs := scan.Walk(dir, m.Include, m.Exclude, false)
	require.Empty(t, errs)
	hashV2 := files2[0].Hash
	require.NotEqual(t, hashV1, hashV2,
		"modifying notes.md must change its content hash")

	// Push 2: the whole point of this test. The new hash MUST be
	// uploaded before the new snapshot is published, otherwise pull
	// on another device would 404 on objects/<hashV2>.
	var out2 bytes.Buffer
	_, err = doPush(context.Background(), &out2, pushFlags{})
	require.NoError(t, err, "second push must succeed: %s", out2.String())

	require.True(t, backend.has("objects/"+hashV2),
		"modified file must upload as objects/%s; bucket keys: %v\noutput: %s",
		hashV2, backend.keys(), out2.String())
	require.Contains(t, out2.String(), "Uploaded 1 file(s)",
		"second push should report one file uploaded, got: %s", out2.String())
}

// fakeBackend is an in-memory storage.Backend used by the push
// regression test. It records every Put so the test can assert which
// object keys actually made it to the "bucket".
type fakeBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{objects: map[string][]byte{}}
}

func (b *fakeBackend) Put(_ context.Context, key string, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.objects[key] = data
	return nil
}

func (b *fakeBackend) Get(_ context.Context, key string) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.objects[key]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (b *fakeBackend) Exists(_ context.Context, key string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.objects[key]
	return ok, nil
}

func (b *fakeBackend) List(_ context.Context, prefix string) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var keys []string
	for k := range b.objects {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

func (b *fakeBackend) Delete(_ context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.objects, key)
	return nil
}

func (b *fakeBackend) has(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.objects[key]
	return ok
}

func (b *fakeBackend) keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.objects))
	for k := range b.objects {
		out = append(out, k)
	}
	return out
}
