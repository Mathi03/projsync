// Package scan walks a project root, applies include/exclude globs and
// the hard deny-list, and returns content-addressed file entries ready
// for encryption and upload.
//
// The deny-list is a safety net: even if the user's include pattern
// catches a secret-bearing file (.env, *.pem, id_rsa*, etc.) this
// package refuses to return it unless the caller explicitly opts in
// via allowSecrets. Callers that set that flag are expected to print
// a large warning.
package scan

import (
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"lukechampine.com/blake3"
)

// FileEntry represents one file discovered during a walk.
type FileEntry struct {
	// RelPath is the path relative to the walk root, using forward
	// slashes regardless of the host OS.
	RelPath string
	// Size in bytes as reported by the file's stat.
	Size int64
	// ModTime from the file's stat.
	ModTime time.Time
	// Hash is the BLAKE3-256 digest of the file content, hex-encoded.
	Hash string
}

// DenyList contains patterns that are NEVER synchronised regardless of
// the user's include list. The entries cover credentials, build
// artefacts, VCS data and projsync's own state dir.
//
// Overriding requires an explicit allowSecrets=true from the caller,
// which is a conscious decision the CLI surfaces with a warning.
var DenyList = []string{
	".env",
	".env.*",
	"*.key",
	"*.pem",
	"id_rsa*",
	"*.pfx",
	"*.p12",
	"node_modules/**",
	"target/**",
	"dist/**",
	".venv/**",
	"__pycache__/**",
	".next/**",
	"build/**",
	".git/**",
	".projsync/**",
}

// Walk traverses root and returns every regular file that:
//   - is not caught by DenyList (unless allowSecrets is true),
//   - is not caught by any exclude pattern, and
//   - is caught by at least one include pattern.
//
// Directories matching DenyList or exclude are pruned (their contents
// are not descended into), which keeps the walk fast even with large
// node_modules trees.
//
// Patterns use the doublestar dialect — "**" matches any number of path
// segments. Include patterns never escape root: even a pattern like
// "../../etc/passwd" will not match anything outside root because
// candidate paths are always relative to root.
//
// Symlinks that resolve outside root are silently skipped (no error).
// Symlinks to paths inside root are followed for regular files only.
// Per-file errors (permission denied, transient I/O) are collected into
// the returned error slice; the walk continues. A fatal error walking
// the root itself (e.g. root does not exist) is returned as the only
// entry in that slice with no entries.
func Walk(root string, include, exclude []string, allowSecrets bool) ([]FileEntry, []error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, []error{fmt.Errorf("scan: resolve root %s: %w", root, err)}
	}
	absRoot = filepath.Clean(absRoot)

	var (
		entries []FileEntry
		errs    []error
	)

	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			errs = append(errs, fmt.Errorf("scan: walk %s: %w", path, walkErr))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		rel, err := relSlash(absRoot, path)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		if rel == "." {
			return nil
		}

		if d.IsDir() {
			// Prune denied / excluded directories so we don't pay the
			// cost of descending into them.
			if !allowSecrets && matchAny(DenyList, rel) {
				return fs.SkipDir
			}
			if matchAny(exclude, rel) {
				return fs.SkipDir
			}
			return nil
		}

		// Handle symlinks: allow only if they resolve inside root.
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(path)
			if err != nil {
				// Broken or unreadable symlinks are surfaced but not fatal.
				errs = append(errs, fmt.Errorf("scan: eval symlink %s: %w", rel, err))
				return nil
			}
			target = filepath.Clean(target)
			if !isWithin(absRoot, target) {
				return nil
			}
			st, err := os.Stat(target)
			if err != nil {
				errs = append(errs, fmt.Errorf("scan: stat symlink target %s: %w", rel, err))
				return nil
			}
			if !st.Mode().IsRegular() {
				return nil
			}
			entry, ferr := fileEntry(path, rel)
			if ferr != nil {
				errs = append(errs, ferr)
				return nil
			}
			if !passFilters(rel, include, exclude, allowSecrets) {
				return nil
			}
			entries = append(entries, entry)
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}

		if !passFilters(rel, include, exclude, allowSecrets) {
			return nil
		}

		entry, ferr := fileEntry(path, rel)
		if ferr != nil {
			errs = append(errs, ferr)
			return nil
		}
		entries = append(entries, entry)
		return nil
	})
	if walkErr != nil {
		// filepath.WalkDir only returns an error if the walk function
		// returns one other than SkipDir/SkipAll, which we never do —
		// but wrap it defensively.
		errs = append(errs, fmt.Errorf("scan: walk: %w", walkErr))
	}

	if entries == nil {
		entries = []FileEntry{}
	}
	if len(errs) == 0 {
		errs = nil
	}
	return entries, errs
}

// passFilters applies the ordered filtering rules documented on Walk.
func passFilters(rel string, include, exclude []string, allowSecrets bool) bool {
	if !allowSecrets && matchAny(DenyList, rel) {
		return false
	}
	if matchAny(exclude, rel) {
		return false
	}
	if !matchAny(include, rel) {
		return false
	}
	return true
}

// matchAny reports whether rel matches any of the given patterns. A
// pattern that matches rel, or that matches any ancestor directory of
// rel (so that "node_modules/**" prunes on the dir itself), counts as
// a match. doublestar errors on malformed patterns are ignored — bad
// patterns simply don't match anything.
func matchAny(patterns []string, rel string) bool {
	for _, pat := range patterns {
		if ok, _ := doublestar.Match(pat, rel); ok {
			return true
		}
		// Let directory-scoped patterns like "node_modules/**" match
		// the directory itself so WalkDir can prune it.
		if strings.HasSuffix(pat, "/**") {
			dirPat := strings.TrimSuffix(pat, "/**")
			if ok, _ := doublestar.Match(dirPat, rel); ok {
				return true
			}
		}
	}
	return false
}

// fileEntry hashes a regular file and packages its stat info.
func fileEntry(abs, rel string) (FileEntry, error) {
	info, err := os.Stat(abs)
	if err != nil {
		return FileEntry{}, fmt.Errorf("scan: stat %s: %w", rel, err)
	}
	hash, err := hashFile(abs)
	if err != nil {
		return FileEntry{}, fmt.Errorf("scan: hash %s: %w", rel, err)
	}
	return FileEntry{
		RelPath: rel,
		Size:    info.Size(),
		ModTime: info.ModTime(),
		Hash:    hash,
	}, nil
}

// hashFile streams the file through a BLAKE3-256 hasher.
func hashFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // path is walker-produced from caller-supplied root
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := blake3.New(32, nil)
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// relSlash returns path relative to root, normalised to forward slashes.
func relSlash(root, path string) (string, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", fmt.Errorf("scan: rel %s: %w", path, err)
	}
	return filepath.ToSlash(rel), nil
}

// isWithin reports whether target is inside root (or equal to it). Both
// paths must be absolute and cleaned.
func isWithin(root, target string) bool {
	if target == root {
		return true
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	// Any ".." prefix means target escapes root.
	if strings.HasPrefix(rel, "..") {
		return false
	}
	return true
}
