// Package manifest parses, validates and writes the .projsync.yaml file
// that lives at the root of each project and describes project_id,
// device public keys, storage backend, and which local paths are
// in-scope for synchronisation.
//
// The manifest is safe to commit to Git: it contains only UUIDs, public
// keys, endpoint URLs and path globs — never credentials or private
// keys.
package manifest

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// FileName is the canonical name of the manifest file at a project root.
const FileName = ".projsync.yaml"

// Manifest is the on-disk shape of .projsync.yaml.
type Manifest struct {
	Version   int      `yaml:"version"`
	ProjectID string   `yaml:"project_id"`
	Name      string   `yaml:"name"`
	Include   []string `yaml:"include"`
	Exclude   []string `yaml:"exclude,omitempty"`
	Devices   []Device `yaml:"devices"`
	Storage   Storage  `yaml:"storage"`
}

// Device pairs a human-readable device name with its age public key.
// Every device that should be able to decrypt this project's data
// appears here.
type Device struct {
	Name   string `yaml:"name"`
	PubKey string `yaml:"pubkey"`
}

// Storage describes the object-store backend. Currently only "s3" is
// supported; the Type field is present to make future backends additive.
type Storage struct {
	Type     string `yaml:"type"`
	Endpoint string `yaml:"endpoint"`
	Bucket   string `yaml:"bucket"`
	Region   string `yaml:"region"`
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// New returns a manifest populated with sensible defaults: version 1, a
// freshly generated project UUID, storage type "s3", region "auto", and
// the single provided device. Include defaults to the typical projsync
// set (.claude, CLAUDE.md, .cursor, .serena).
//
// The result should pass Validate as long as the caller supplies
// reasonable inputs; New does not itself validate.
func New(name, deviceName, pubkey, endpoint, bucket string) *Manifest {
	return &Manifest{
		Version:   1,
		ProjectID: uuid.NewString(),
		Name:      name,
		Include: []string{
			".claude/**",
			"CLAUDE.md",
			".cursor/**",
			".serena/**",
		},
		Devices: []Device{{Name: deviceName, PubKey: pubkey}},
		Storage: Storage{
			Type:     "s3",
			Endpoint: endpoint,
			Bucket:   bucket,
			Region:   "auto",
		},
	}
}

// Load reads, parses and validates the manifest at path. Any of those
// three steps failing is a Load error.
func Load(path string) (*Manifest, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path is caller-supplied, intentional.
	if err != nil {
		return nil, fmt.Errorf("manifest: load %s: %w", path, err)
	}
	var m Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("manifest: load %s: parse yaml: %w", path, err)
	}
	if err := Validate(&m); err != nil {
		return nil, fmt.Errorf("manifest: load %s: %w", path, err)
	}
	return &m, nil
}

// Save writes the manifest to path in YAML form with 0644 permissions.
// The manifest is validated before writing — saving an invalid
// manifest would produce a file that fails Load on the next run.
func Save(m *Manifest, path string) error {
	if m == nil {
		return errors.New("manifest: save: nil manifest")
	}
	if err := Validate(m); err != nil {
		return fmt.Errorf("manifest: save %s: %w", path, err)
	}
	data, err := yaml.Marshal(m)
	if err != nil {
		return fmt.Errorf("manifest: save %s: marshal: %w", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil { //nolint:gosec // 0644 is intentional: manifest is committed to git.
		return fmt.Errorf("manifest: save %s: %w", path, err)
	}
	return nil
}

// Validate checks every documented invariant and returns a single error
// that enumerates all failures found, not just the first. This lets the
// user fix everything in one pass instead of iterating one message at a
// time.
func Validate(m *Manifest) error {
	if m == nil {
		return errors.New("manifest: nil")
	}
	var problems []string
	add := func(f string, args ...any) { problems = append(problems, fmt.Sprintf(f, args...)) }

	if m.Version != 1 {
		add("version must be 1, got %d", m.Version)
	}
	if err := validateUUIDv4(m.ProjectID); err != nil {
		add("project_id: %v", err)
	}
	switch {
	case m.Name == "":
		add("name is required")
	case !nameRE.MatchString(m.Name):
		add("name %q must match [A-Za-z0-9_-]+", m.Name)
	}

	if len(m.Include) == 0 {
		add("include must contain at least one pattern")
	}
	for i, pat := range m.Include {
		if containsParentSegment(pat) {
			add("include[%d] %q contains '..' (path traversal not allowed)", i, pat)
		}
	}

	if len(m.Devices) == 0 {
		add("devices must contain at least one device")
	}
	for i, d := range m.Devices {
		if d.Name == "" {
			add("devices[%d].name is required", i)
		}
		if d.PubKey == "" {
			add("devices[%d].pubkey is required", i)
		} else if !strings.HasPrefix(d.PubKey, "age1") {
			add("devices[%d].pubkey must start with 'age1'", i)
		}
	}

	if m.Storage.Type != "s3" {
		add("storage.type must be 's3', got %q", m.Storage.Type)
	}
	if !strings.HasPrefix(m.Storage.Endpoint, "https://") {
		add("storage.endpoint must start with 'https://', got %q", m.Storage.Endpoint)
	}
	if m.Storage.Bucket == "" {
		add("storage.bucket is required")
	}

	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("manifest: invalid:\n  - %s", strings.Join(problems, "\n  - "))
}

// FindPublicKeys returns every device public key in declaration order,
// suitable for feeding into crypto.ParseRecipients.
func FindPublicKeys(m *Manifest) []string {
	if m == nil {
		return nil
	}
	out := make([]string, 0, len(m.Devices))
	for _, d := range m.Devices {
		out = append(out, d.PubKey)
	}
	return out
}

// FindDevice returns the device with the given name, or nil if absent.
// The returned pointer aliases into m.Devices and must not be mutated.
func FindDevice(m *Manifest, name string) *Device {
	if m == nil {
		return nil
	}
	for i := range m.Devices {
		if m.Devices[i].Name == name {
			return &m.Devices[i]
		}
	}
	return nil
}

// validateUUIDv4 parses s and requires it to be a v4 UUID. Any other
// version (v1, v5, Nil, etc.) is rejected — v4 is the only format New
// emits and the only one we want to see on disk.
func validateUUIDv4(s string) error {
	if s == "" {
		return errors.New("required")
	}
	id, err := uuid.Parse(s)
	if err != nil {
		return fmt.Errorf("not a valid UUID: %w", err)
	}
	if id.Version() != 4 {
		return fmt.Errorf("must be UUID v4, got v%d", id.Version())
	}
	return nil
}

// containsParentSegment reports whether any slash-separated segment of p
// is exactly "..". Segments like "v..1" are allowed (they are not path
// traversal).
func containsParentSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
