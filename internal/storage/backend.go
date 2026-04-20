// Package storage defines the Backend interface projsync uses to persist
// encrypted objects and snapshots, plus an S3-compatible implementation
// intended primarily for Cloudflare R2.
//
// The interface is deliberately minimal: Put, Get, Exists, List, Delete.
// Anything richer (multipart, presigning, copy, ACL juggling) is out of
// MVP scope.
package storage

import (
	"context"
	"errors"
	"io"
)

// ErrNotFound is returned by Get when the requested key does not exist.
// Callers discriminate via errors.Is(err, ErrNotFound).
var ErrNotFound = errors.New("storage: object not found")

// ObjectInfo describes a single object listed from the backend. The MVP
// only needs the key and the size; other S3 metadata (ETag, LastModified,
// StorageClass) is intentionally absent.
type ObjectInfo struct {
	Key  string
	Size int64
}

// Backend is the narrow contract projsync needs from an object store.
// Implementations must be safe for concurrent use.
//
// All methods take a context.Context. Implementations MUST honor
// cancellation and deadlines.
type Backend interface {
	// Put uploads body to key. The caller retains ownership of body and is
	// responsible for closing it if applicable. An existing object at key
	// is overwritten.
	Put(ctx context.Context, key string, body io.Reader) error

	// Get opens the object at key for reading. The caller MUST Close the
	// returned ReadCloser. If key does not exist, Get returns ErrNotFound.
	Get(ctx context.Context, key string) (io.ReadCloser, error)

	// Exists reports whether an object is present at key without
	// downloading it. A missing object yields (false, nil), not an error.
	Exists(ctx context.Context, key string) (bool, error)

	// List enumerates all objects under prefix. Empty prefix lists the
	// whole bucket (rarely useful in projsync). Results are not sorted.
	List(ctx context.Context, prefix string) ([]ObjectInfo, error)

	// Delete removes the object at key. Deleting a non-existent key is
	// not an error — the end state matches the caller's intent.
	Delete(ctx context.Context, key string) error
}
