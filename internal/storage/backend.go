// Package storage abstracts the object store projsync uses to persist
// encrypted objects and snapshots. A single S3-compatible implementation
// (tuned for Cloudflare R2) lives in s3.go; tests against it require a
// real bucket and live under the "integration" build tag.
package storage

import (
	"context"
	"errors"
	"io"
)

// ErrNotFound is returned by Get when the requested key does not exist.
// Callers discriminate via errors.Is(err, ErrNotFound).
var ErrNotFound = errors.New("storage: object not found")

// Backend abstracts object storage operations. Implementations must be
// safe for concurrent use.
type Backend interface {
	// Put uploads data from r under the given key. Overwrites if it
	// already exists.
	Put(ctx context.Context, key string, r io.Reader) error

	// Get returns a ReadCloser for the object. The caller MUST Close it.
	// Returns ErrNotFound if key does not exist.
	Get(ctx context.Context, key string) (io.ReadCloser, error)

	// Exists checks whether a key exists without downloading it. A
	// missing object yields (false, nil), not an error.
	Exists(ctx context.Context, key string) (bool, error)

	// List returns all keys matching the given prefix. Returns an empty
	// slice (not an error) when nothing matches.
	List(ctx context.Context, prefix string) ([]string, error)

	// Delete removes an object. Returns nil if the key did not exist —
	// the end state matches the caller's intent.
	Delete(ctx context.Context, key string) error
}
