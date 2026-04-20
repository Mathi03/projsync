//go:build integration

// Package integration contains tests that hit a real S3-compatible
// backend (R2 or MinIO). They are gated behind the `integration` build
// tag so `go test ./...` never runs them by accident.
//
// Required environment variables:
//
//	PROJSYNC_TEST_R2_ENDPOINT
//	PROJSYNC_TEST_R2_ACCESS_KEY
//	PROJSYNC_TEST_R2_SECRET_KEY
//	PROJSYNC_TEST_R2_BUCKET
//
// If any is missing the test suite skips (per CLAUDE.md).
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Mathi03/projsync/internal/storage"
)

const testKeyPrefix = "projsync-integration-test"

func loadConfig(t *testing.T) storage.Config {
	t.Helper()
	endpoint := os.Getenv("PROJSYNC_TEST_R2_ENDPOINT")
	accessKey := os.Getenv("PROJSYNC_TEST_R2_ACCESS_KEY")
	secretKey := os.Getenv("PROJSYNC_TEST_R2_SECRET_KEY")
	bucket := os.Getenv("PROJSYNC_TEST_R2_BUCKET")

	if endpoint == "" || accessKey == "" || secretKey == "" || bucket == "" {
		t.Skip("PROJSYNC_TEST_R2_* not set; skipping integration tests")
	}
	return storage.Config{
		Endpoint:  endpoint,
		AccessKey: accessKey,
		SecretKey: secretKey,
		Bucket:    bucket,
	}
}

// uniqueKey returns a key scoped to the integration test namespace plus a
// random suffix so parallel/repeated runs don't collide.
func uniqueKey(t *testing.T, suffix string) string {
	t.Helper()
	var buf [8]byte
	_, err := rand.Read(buf[:])
	require.NoError(t, err)
	return testKeyPrefix + "/" + hex.EncodeToString(buf[:]) + "/" + suffix
}

func newBackend(t *testing.T) *storage.S3Backend {
	t.Helper()
	cfg := loadConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, err := storage.NewS3Backend(ctx, cfg)
	require.NoError(t, err)
	return b
}

func TestS3Backend_PutGetRoundTrip(t *testing.T) {
	b := newBackend(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	key := uniqueKey(t, "roundtrip")
	t.Cleanup(func() { _ = b.Delete(context.Background(), key) })

	payload := []byte("projsync integration payload\n")
	require.NoError(t, b.Put(ctx, key, bytes.NewReader(payload)))

	rc, err := b.Get(ctx, key)
	require.NoError(t, err)
	defer rc.Close()

	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestS3Backend_Exists(t *testing.T) {
	b := newBackend(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	key := uniqueKey(t, "exists")
	t.Cleanup(func() { _ = b.Delete(context.Background(), key) })

	ok, err := b.Exists(ctx, key)
	require.NoError(t, err)
	require.False(t, ok)

	require.NoError(t, b.Put(ctx, key, bytes.NewReader([]byte("hi"))))

	ok, err = b.Exists(ctx, key)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestS3Backend_GetMissingReturnsErrNotFound(t *testing.T) {
	b := newBackend(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	key := uniqueKey(t, "does-not-exist")
	_, err := b.Get(ctx, key)
	require.Error(t, err)
	require.True(t, errors.Is(err, storage.ErrNotFound),
		"missing object must surface storage.ErrNotFound, got %v", err)
}

func TestS3Backend_List(t *testing.T) {
	b := newBackend(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Build a private sub-namespace so this test doesn't see other
	// integration-test leftovers.
	var buf [8]byte
	_, err := rand.Read(buf[:])
	require.NoError(t, err)
	prefix := testKeyPrefix + "/list-" + hex.EncodeToString(buf[:])

	keys := []string{
		prefix + "/a",
		prefix + "/b",
		prefix + "/nested/c",
	}
	t.Cleanup(func() {
		for _, k := range keys {
			_ = b.Delete(context.Background(), k)
		}
	})
	for _, k := range keys {
		require.NoError(t, b.Put(ctx, k, bytes.NewReader([]byte(k))))
	}

	got, err := b.List(ctx, prefix)
	require.NoError(t, err)
	require.Len(t, got, len(keys))

	seen := make(map[string]int64, len(got))
	for _, oi := range got {
		seen[oi.Key] = oi.Size
	}
	for _, k := range keys {
		size, ok := seen[k]
		require.True(t, ok, "missing key in list: %s", k)
		require.Equal(t, int64(len(k)), size, "size mismatch for %s", k)
	}
}

func TestS3Backend_DeleteIdempotent(t *testing.T) {
	b := newBackend(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	key := uniqueKey(t, "delete")

	require.NoError(t, b.Put(ctx, key, bytes.NewReader([]byte("x"))))
	require.NoError(t, b.Delete(ctx, key))

	// Deleting a missing key must not error.
	require.NoError(t, b.Delete(ctx, key))

	ok, err := b.Exists(ctx, key)
	require.NoError(t, err)
	require.False(t, ok)
}
