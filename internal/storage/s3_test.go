//go:build integration

// Tests in this file require a real S3-compatible backend (R2, MinIO,
// etc.) and run only when every PROJSYNC_TEST_R2_* env var is set. They
// live behind the `integration` build tag so `go test ./...` never runs
// them accidentally.
package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"sort"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func testBackend(t *testing.T) *S3Backend {
	t.Helper()
	endpoint := os.Getenv("PROJSYNC_TEST_R2_ENDPOINT")
	accessKey := os.Getenv("PROJSYNC_TEST_R2_ACCESS_KEY")
	secretKey := os.Getenv("PROJSYNC_TEST_R2_SECRET_KEY")
	bucket := os.Getenv("PROJSYNC_TEST_R2_BUCKET")
	if endpoint == "" || accessKey == "" || secretKey == "" || bucket == "" {
		t.Skip("R2 credentials not set, skipping integration test")
	}

	prefix := "test-" + uuid.NewString()[:8]
	b, err := NewS3Backend(endpoint, "auto", bucket, prefix, accessKey, secretKey)
	require.NoError(t, err)

	t.Cleanup(func() {
		keys, err := b.List(context.Background(), "")
		if err != nil {
			t.Logf("cleanup list failed: %v", err)
			return
		}
		for _, k := range keys {
			if err := b.Delete(context.Background(), k); err != nil {
				t.Logf("cleanup delete %s failed: %v", k, err)
			}
		}
	})
	return b
}

func TestPutAndGet_RoundTrip(t *testing.T) {
	b := testBackend(t)
	ctx := context.Background()

	payload := make([]byte, 1024)
	_, err := rand.Read(payload)
	require.NoError(t, err)

	require.NoError(t, b.Put(ctx, "roundtrip", bytes.NewReader(payload)))

	rc, err := b.Get(ctx, "roundtrip")
	require.NoError(t, err)
	defer rc.Close()

	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestGet_NotFound(t *testing.T) {
	b := testBackend(t)
	_, err := b.Get(context.Background(), "does-not-exist")
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrNotFound),
		"expected ErrNotFound, got %v", err)
}

func TestExists_True(t *testing.T) {
	b := testBackend(t)
	ctx := context.Background()

	require.NoError(t, b.Put(ctx, "exists", bytes.NewReader([]byte("hi"))))

	ok, err := b.Exists(ctx, "exists")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestExists_False(t *testing.T) {
	b := testBackend(t)
	ok, err := b.Exists(context.Background(), "nope")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestList_WithPrefix(t *testing.T) {
	b := testBackend(t)
	ctx := context.Background()

	keys := []string{"a/1", "a/2", "b/1"}
	for _, k := range keys {
		require.NoError(t, b.Put(ctx, k, bytes.NewReader([]byte(k))))
	}

	got, err := b.List(ctx, "a/")
	require.NoError(t, err)
	sort.Strings(got)
	require.Equal(t, []string{"a/1", "a/2"}, got)
}

func TestList_Empty(t *testing.T) {
	b := testBackend(t)

	got, err := b.List(context.Background(), "nothing-under-here/")
	require.NoError(t, err)
	require.Equal(t, []string{}, got)
}

func TestDelete_Existing(t *testing.T) {
	b := testBackend(t)
	ctx := context.Background()

	require.NoError(t, b.Put(ctx, "goner", bytes.NewReader([]byte("x"))))
	require.NoError(t, b.Delete(ctx, "goner"))

	ok, err := b.Exists(ctx, "goner")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestDelete_NonExistent(t *testing.T) {
	b := testBackend(t)
	require.NoError(t, b.Delete(context.Background(), "never-existed"))
}

func TestPut_Overwrite(t *testing.T) {
	b := testBackend(t)
	ctx := context.Background()

	require.NoError(t, b.Put(ctx, "same-key", bytes.NewReader([]byte("data1"))))
	require.NoError(t, b.Put(ctx, "same-key", bytes.NewReader([]byte("data2"))))

	rc, err := b.Get(ctx, "same-key")
	require.NoError(t, err)
	defer rc.Close()

	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.Equal(t, []byte("data2"), got)
}
