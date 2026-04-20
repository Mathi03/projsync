// Package snapshot defines the projsync snapshot format and the diff
// logic used to decide what to upload or download during a sync.
//
// A snapshot is a JSON index mapping project-relative paths to content
// hashes and stat metadata. It is the smallest unit exchanged through
// the bucket: encrypted by internal/crypto and uploaded by
// internal/storage. This package intentionally neither encrypts nor
// talks to storage — it is pure data shaping.
package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// CurrentKey is the fixed bucket object that points to the latest
// handoff snapshot for a project.
const CurrentKey = "CURRENT.json.age"

// Snapshot is the index produced by a single sync. It identifies the
// device that produced it and lists every tracked file with its hash.
type Snapshot struct {
	ID         string           `json:"id"`
	DeviceName string           `json:"device_name"`
	CreatedAt  time.Time        `json:"created_at"`
	Files      map[string]Entry `json:"files"`
}

// Entry is the per-file metadata stored in a Snapshot.
type Entry struct {
	Hash    string    `json:"hash"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// FileInput is the caller-supplied form used to build snapshots and to
// diff against an existing one. It deliberately mirrors scan.FileEntry
// without importing that package: snapshot must not depend on scan.
type FileInput struct {
	RelPath string
	Hash    string
	Size    int64
	ModTime time.Time
}

// New constructs a Snapshot from a set of file inputs. The snapshot ID
// embeds an RFC3339-second timestamp plus the device name so it sorts
// chronologically inside the bucket prefix.
//
// CreatedAt is UTC to keep snapshot IDs (and sort order) invariant
// across machines in different timezones.
func New(deviceName string, files []FileInput) *Snapshot {
	now := time.Now().UTC()
	m := make(map[string]Entry, len(files))
	for _, f := range files {
		m[f.RelPath] = Entry{
			Hash:    f.Hash,
			Size:    f.Size,
			ModTime: f.ModTime,
		}
	}
	return &Snapshot{
		ID:         fmt.Sprintf("%s-%s", now.Format("2006-01-02T15:04:05Z"), deviceName),
		DeviceName: deviceName,
		CreatedAt:  now,
		Files:      m,
	}
}

// Marshal serializes to compact JSON (no indentation). Snapshots travel
// encrypted and every byte costs storage, so we skip the cosmetic
// whitespace.
func Marshal(s *Snapshot) ([]byte, error) {
	if s == nil {
		return nil, errors.New("snapshot: marshal: nil snapshot")
	}
	data, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("snapshot: marshal: %w", err)
	}
	return data, nil
}

// Unmarshal deserializes a snapshot from JSON.
func Unmarshal(data []byte) (*Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("snapshot: unmarshal: %w", err)
	}
	return &s, nil
}

// Diff compares the local file set against a remote snapshot and
// returns the paths that need action.
//
//   - toUpload:   in local but missing or different-hash in remote
//   - toDownload: in remote but missing or different-hash in local
//   - conflicts:  reserved for a future three-way merge; empty in MVP
//
// MVP simplification: when the same path exists on both sides with a
// different hash, we prefer remote (it lands in toDownload). Conflict
// detection needs a base snapshot we don't track yet.
//
// Results are sorted alphabetically so callers get a stable output.
func Diff(local []FileInput, remote *Snapshot) (toUpload, toDownload, conflicts []string) {
	toUpload = []string{}
	toDownload = []string{}
	conflicts = []string{}

	localByPath := make(map[string]string, len(local))
	for _, f := range local {
		localByPath[f.RelPath] = f.Hash
	}

	if remote == nil {
		for _, f := range local {
			toUpload = append(toUpload, f.RelPath)
		}
		sort.Strings(toUpload)
		return toUpload, toDownload, conflicts
	}

	// Local-side: new or modified relative to remote.
	for path, localHash := range localByPath {
		remoteEntry, ok := remote.Files[path]
		if !ok {
			toUpload = append(toUpload, path)
			continue
		}
		if remoteEntry.Hash != localHash {
			// Prefer remote in the MVP: the diverged file is enqueued
			// as a download, not an upload.
			toDownload = append(toDownload, path)
		}
	}

	// Remote-side: present in remote but absent locally.
	for path := range remote.Files {
		if _, ok := localByPath[path]; !ok {
			toDownload = append(toDownload, path)
		}
	}

	sort.Strings(toUpload)
	sort.Strings(toDownload)
	return toUpload, toDownload, conflicts
}

// SnapshotKey returns the bucket key under which s should be stored:
// "snapshots/<timestamp>-<device>.json.age". The ID already carries
// that shape, so the function is a thin formatter.
func SnapshotKey(s *Snapshot) string {
	if s == nil {
		return ""
	}
	return fmt.Sprintf("snapshots/%s.json.age", s.ID)
}
