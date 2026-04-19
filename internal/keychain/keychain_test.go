//go:build !ci

package keychain

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
)

// TestMain probes whether a real OS keychain backend is available. If not
// (headless dev boxes, WSL without a secret service), it falls back to
// go-keyring's in-memory mock so the tests still exercise every code path
// in this package. Real-backend runs happen on developer laptops.
func TestMain(m *testing.M) {
	// Attempt a harmless op; if the backend is missing, swap in the mock.
	probeKey := "__projsync_backend_probe__"
	if err := keyring.Set(serviceName, probeKey, "x"); err != nil {
		keyring.MockInit()
	} else {
		_ = keyring.Delete(serviceName, probeKey)
	}
	os.Exit(m.Run())
}

// randomProjectID returns a UUID-shaped string distinct per test invocation
// so parallel/repeated runs cannot collide with real keychain entries.
func randomProjectID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	_, err := rand.Read(b[:])
	require.NoError(t, err)
	// Version 4, variant 10
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" +
		hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" +
		hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:16])
}

// registerCleanup schedules deletion of the given key (ignoring errors)
// when the test ends, so real keychain entries are not left behind.
func registerCleanup(t *testing.T, keys ...string) {
	t.Helper()
	t.Cleanup(func() {
		for _, k := range keys {
			_ = Delete(k)
		}
	})
}

func TestStoreAndLoad(t *testing.T) {
	project := randomProjectID(t)
	key := project + ":sample"
	registerCleanup(t, key)

	require.NoError(t, Store(key, "hunter2"))

	got, err := Load(key)
	require.NoError(t, err)
	require.Equal(t, "hunter2", got)
}

func TestLoad_NotFound(t *testing.T) {
	project := randomProjectID(t)
	key := project + ":never_written"

	_, err := Load(key)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrNotFound),
		"expected ErrNotFound, got %v", err)
}

func TestDelete(t *testing.T) {
	project := randomProjectID(t)
	key := project + ":to_delete"
	registerCleanup(t, key)

	require.NoError(t, Store(key, "value"))
	require.NoError(t, Delete(key))

	_, err := Load(key)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrNotFound))
}

func TestDelete_NonExistent(t *testing.T) {
	project := randomProjectID(t)
	key := project + ":ghost"

	// Deleting a never-stored key must be a no-op.
	require.NoError(t, Delete(key))
}

func TestStoreR2Credentials_RoundTrip(t *testing.T) {
	project := randomProjectID(t)
	registerCleanup(t,
		r2AccessKeyKey(project),
		r2SecretKeyKey(project),
	)

	const (
		access = "AKIAIOSFODNN7EXAMPLE"
		secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)

	require.NoError(t, StoreR2Credentials(project, access, secret))

	gotAccess, gotSecret, err := LoadR2Credentials(project)
	require.NoError(t, err)
	require.Equal(t, access, gotAccess)
	require.Equal(t, secret, gotSecret)
}

func TestStoreAgePrivateKey_RoundTrip(t *testing.T) {
	project := randomProjectID(t)
	registerCleanup(t, ageKeyKey(project))

	const priv = "AGE-SECRET-KEY-1EXAMPLE0000000000000000000000000000000000000000000000"

	require.NoError(t, StoreAgePrivateKey(project, priv))

	got, err := LoadAgePrivateKey(project)
	require.NoError(t, err)
	require.Equal(t, priv, got)
}

// LoadR2Credentials must fail if either half is missing. This locks in the
// "partial credentials are never returned" contract.
func TestLoadR2Credentials_MissingHalfFails(t *testing.T) {
	project := randomProjectID(t)
	registerCleanup(t, r2AccessKeyKey(project), r2SecretKeyKey(project))

	// Only the access key is stored; loading must fail.
	require.NoError(t, Store(r2AccessKeyKey(project), "a"))

	_, _, err := LoadR2Credentials(project)
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrNotFound))
}

// Guard: confirm the error path for Store/Load rejects empty keys
// without ever hitting the backend.
func TestStore_RejectsEmptyKey(t *testing.T) {
	err := Store("", "whatever")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "whatever",
		"value must never appear in error messages")
}

func TestLoad_RejectsEmptyKey(t *testing.T) {
	_, err := Load("")
	require.Error(t, err)
}

// Guard: confirm the wrapper still rejects empty project IDs.
func TestTypedWrappers_RejectEmptyProjectID(t *testing.T) {
	require.Error(t, StoreR2Credentials("", "a", "s"))
	_, _, err := LoadR2Credentials("")
	require.Error(t, err)
	require.Error(t, StoreAgePrivateKey("", "k"))
	_, err = LoadAgePrivateKey("")
	require.Error(t, err)
}

// Sanity: an unrelated error does not satisfy errors.Is(err, ErrNotFound).
func TestErrNotFound_DoesNotMatchArbitraryError(t *testing.T) {
	require.False(t, errors.Is(errors.New("some other error"), ErrNotFound))
}
