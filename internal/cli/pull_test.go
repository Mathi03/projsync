package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/keychain"
	"github.com/Mathi03/projsync/internal/manifest"
	"github.com/Mathi03/projsync/internal/storage"
)

// TestPullCommand_NoManifest verifies that pull fails fast when run
// outside a projsync project, pointing the user at `projsync init`.
func TestPullCommand_NoManifest(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var out bytes.Buffer
	err := runPull(context.Background(), &out, pullFlags{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a projsync project")
}

// TestPullCommand_NoRemoteSnapshot covers the first-pull case: the
// bucket has no CURRENT.json.age yet. We expect pull to print an
// informative message and exit cleanly, not error.
func TestPullCommand_NoRemoteSnapshot(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	// Real manifest with a real age keypair. The test's backend never
	// answers with ciphertext, so the identity is only consulted if the
	// fake returns anything for CURRENT — which it does not.
	kp, err := crypto.GenerateKeyPair()
	require.NoError(t, err)

	m := manifest.New("demo", "laptop", kp.PublicKey,
		"https://example.r2.cloudflarestorage.com", "demo-bucket")
	require.NoError(t, manifest.Validate(m))
	require.NoError(t, manifest.Save(m, filepath.Join(dir, manifest.FileName)))

	require.NoError(t, keychain.StoreR2Credentials(m.ProjectID, "AK", "SK"))
	require.NoError(t, keychain.StoreAgePrivateKey(m.ProjectID, kp.PrivateKey))
	t.Cleanup(func() {
		_ = keychain.Delete(m.ProjectID + ":r2_access_key")
		_ = keychain.Delete(m.ProjectID + ":r2_secret_key")
		_ = keychain.Delete(m.ProjectID + ":age_private_key")
	})

	// Swap in a fake backend that reports CURRENT as missing.
	prev := pullBackendFactory
	pullBackendFactory = func(_ *manifest.Manifest, _, _ string) (storage.Backend, error) {
		return &missingCurrentBackend{}, nil
	}
	t.Cleanup(func() { pullBackendFactory = prev })

	var out bytes.Buffer
	err = runPull(context.Background(), &out, pullFlags{})
	require.NoError(t, err, "missing CURRENT must not be a fatal error")
	require.Contains(t, out.String(), "No remote snapshot found",
		"expected the first-pull message, got: %q", out.String())
}

// missingCurrentBackend is a storage.Backend that returns ErrNotFound
// for Get of CURRENT.json.age and refuses every other call. The fewer
// methods we fake out, the more obvious it is if pull ever grows a
// new dependency on storage beyond what's allowed in this scenario.
type missingCurrentBackend struct{}

func (b *missingCurrentBackend) Get(_ context.Context, key string) (io.ReadCloser, error) {
	if key == "CURRENT.json.age" {
		return nil, storage.ErrNotFound
	}
	return nil, errors.New("missingCurrentBackend: unexpected Get " + key)
}

func (b *missingCurrentBackend) Put(_ context.Context, key string, _ io.Reader) error {
	return errors.New("missingCurrentBackend: unexpected Put " + key)
}

func (b *missingCurrentBackend) Exists(_ context.Context, key string) (bool, error) {
	return false, errors.New("missingCurrentBackend: unexpected Exists " + key)
}

func (b *missingCurrentBackend) List(_ context.Context, prefix string) ([]string, error) {
	return nil, errors.New("missingCurrentBackend: unexpected List " + prefix)
}

func (b *missingCurrentBackend) Delete(_ context.Context, key string) error {
	return errors.New("missingCurrentBackend: unexpected Delete " + key)
}
