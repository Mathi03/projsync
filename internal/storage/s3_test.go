package storage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigValidate(t *testing.T) {
	base := Config{
		Endpoint:  "https://example.r2.cloudflarestorage.com",
		Region:    "auto",
		Bucket:    "b",
		AccessKey: "a",
		SecretKey: "s",
	}
	require.NoError(t, base.validate())

	cases := []struct {
		name  string
		mut   func(c *Config)
		wants string
	}{
		{"empty", func(c *Config) { *c = Config{} }, "empty"},
		{"no endpoint", func(c *Config) { c.Endpoint = "" }, "endpoint"},
		{"no bucket", func(c *Config) { c.Bucket = "" }, "bucket"},
		{"no access key", func(c *Config) { c.AccessKey = "" }, "access key"},
		{"no secret key", func(c *Config) { c.SecretKey = "" }, "secret key"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mut(&cfg)
			err := cfg.validate()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wants)
		})
	}
}

func TestNewS3Backend_RejectsInvalidConfig(t *testing.T) {
	_, err := NewS3Backend(context.Background(), Config{})
	require.Error(t, err)

	_, err = NewS3Backend(context.Background(), Config{
		Endpoint: "https://x", Bucket: "b", AccessKey: "a", // missing secret
	})
	require.Error(t, err)
}

func TestNewS3Backend_WiringForR2(t *testing.T) {
	b, err := NewS3Backend(context.Background(), Config{
		Endpoint:  "https://acct.r2.cloudflarestorage.com",
		Bucket:    "projsync-data",
		AccessKey: "AK",
		SecretKey: "SK",
		// Region intentionally empty — should default to "auto".
	})
	require.NoError(t, err)
	require.NotNil(t, b)
	require.NotNil(t, b.client)
	require.Equal(t, "projsync-data", b.bucket)

	opts := b.client.Options()
	require.True(t, opts.UsePathStyle, "R2 requires path-style addressing")
	require.NotNil(t, opts.BaseEndpoint)
	require.Equal(t, "https://acct.r2.cloudflarestorage.com", *opts.BaseEndpoint)
	require.Equal(t, "auto", opts.Region, "empty region must default to \"auto\"")
}

func TestNewS3Backend_RespectsExplicitRegion(t *testing.T) {
	b, err := NewS3Backend(context.Background(), Config{
		Endpoint:  "https://s3.us-east-1.amazonaws.com",
		Region:    "us-east-1",
		Bucket:    "b",
		AccessKey: "AK",
		SecretKey: "SK",
	})
	require.NoError(t, err)
	require.Equal(t, "us-east-1", b.client.Options().Region)
}

func TestValidateKey(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		wantErr bool
		msg     string
	}{
		{"ok", "project/objects/abc", false, ""},
		{"empty", "", true, "empty"},
		{"leading slash", "/absolute", true, "'/'"},
		{"dotdot segment", "proj/../secrets", true, ".."},
		{"dotdot at start", "../etc/passwd", true, ".."},
		{"dotdot at end", "proj/..", true, ".."},
		// A literal ".." inside a segment is fine; only whole-segment ".." is
		// a path-escape attempt.
		{"embedded dots ok", "proj/v..1/file", false, ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := validateKey(tc.key)
			if tc.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.msg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidatePrefix(t *testing.T) {
	require.NoError(t, validatePrefix(""), "empty prefix is allowed (whole-bucket list)")
	require.NoError(t, validatePrefix("project/objects/"))
	require.Error(t, validatePrefix("/abs"))
	require.Error(t, validatePrefix("proj/../x"))
}

// Each public method must short-circuit on an invalid key before any
// network call. We exercise them with a nil-client backend: if the
// validation path is skipped the test panics on the nil client, which
// is exactly the regression we want to catch.
func TestPublicMethods_ValidateBeforeNetwork(t *testing.T) {
	b := &S3Backend{client: nil, bucket: "b"}
	ctx := context.Background()

	require.Error(t, b.Put(ctx, "", strings.NewReader("x")))
	require.Error(t, b.Put(ctx, "/abs", strings.NewReader("x")))
	require.Error(t, b.Put(ctx, "ok", nil))

	_, err := b.Get(ctx, "")
	require.Error(t, err)
	_, err = b.Get(ctx, "a/../b")
	require.Error(t, err)

	_, err = b.Exists(ctx, "")
	require.Error(t, err)
	_, err = b.Exists(ctx, "/abs")
	require.Error(t, err)

	_, err = b.List(ctx, "/abs")
	require.Error(t, err)

	require.Error(t, b.Delete(ctx, ""))
	require.Error(t, b.Delete(ctx, "x/../y"))
}

// ErrNotFound is a sentinel the caller must be able to match via errors.Is.
func TestErrNotFound_IsMatchable(t *testing.T) {
	wrapped := errors.Join(errors.New("context"), ErrNotFound)
	require.True(t, errors.Is(wrapped, ErrNotFound))
}
