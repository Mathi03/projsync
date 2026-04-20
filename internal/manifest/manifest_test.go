package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	validPubKey  = "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg"
	validPubKey2 = "age1qqpq0j7zjj5z7e8y7f4qjp7h5y8gx3hf79y3zwl5f5xqvxhvlsfsg7nfwp"
	validPubKey3 = "age1d2w0lnzx4mm4nx6a4m6t7v3e8m2vf9t7tyfkx8aq9z3a7xx9w6asl5u7k0"
)

func validManifest() *Manifest {
	return New("my-project", "laptop", validPubKey,
		"https://acct.r2.cloudflarestorage.com", "projsync-data")
}

func TestNew_GeneratesValidManifest(t *testing.T) {
	m := validManifest()
	require.NoError(t, Validate(m))
	require.Equal(t, 1, m.Version)
	require.NotEmpty(t, m.ProjectID)
	require.Equal(t, "auto", m.Storage.Region)
	require.Equal(t, "s3", m.Storage.Type)
	require.NotEmpty(t, m.Include, "New should seed the include list")
}

func TestSaveAndLoad_RoundTrip(t *testing.T) {
	m := validManifest()
	m.Devices = append(m.Devices, Device{Name: "macbook", PubKey: validPubKey2})
	m.Exclude = []string{"**/*.log"}

	path := filepath.Join(t.TempDir(), FileName)
	require.NoError(t, Save(m, path))

	// Saved file must have 0644.
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())

	got, err := Load(path)
	require.NoError(t, err)
	require.Equal(t, m.Version, got.Version)
	require.Equal(t, m.ProjectID, got.ProjectID)
	require.Equal(t, m.Name, got.Name)
	require.Equal(t, m.Include, got.Include)
	require.Equal(t, m.Exclude, got.Exclude)
	require.Equal(t, m.Devices, got.Devices)
	require.Equal(t, m.Storage, got.Storage)
}

func TestLoad_FileNotFound(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "manifest: load")
}

func TestLoad_InvalidYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	require.NoError(t, os.WriteFile(path, []byte(":\n\tnot: [valid yaml"), 0o644))

	_, err := Load(path)
	require.Error(t, err)
	require.Contains(t, err.Error(), "parse yaml")
}

func TestLoad_FailsValidation(t *testing.T) {
	// Well-formed YAML but ProjectID is empty: Validate must reject it.
	body := `version: 1
project_id: ""
name: my-project
include:
  - ".claude/**"
devices:
  - name: laptop
    pubkey: ` + validPubKey + `
storage:
  type: s3
  endpoint: https://x.r2.cloudflarestorage.com
  bucket: b
  region: auto
`
	path := filepath.Join(t.TempDir(), FileName)
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))

	_, err := Load(path)
	require.Error(t, err)
	require.Contains(t, err.Error(), "project_id")
}

func TestValidate_AllErrors(t *testing.T) {
	// Manifest engineered to fail as many invariants as possible in one shot.
	m := &Manifest{
		Version:   2,             // wrong
		ProjectID: "not-a-uuid",  // wrong
		Name:      "bad name!!!", // wrong charset
		Include:   []string{},    // empty
		Devices:   []Device{{}},  // missing name + pubkey
		Storage: Storage{
			Type:     "gcs",                         // wrong
			Endpoint: "http://insecure.example.com", // not https
			Bucket:   "",                            // empty
		},
	}
	err := Validate(m)
	require.Error(t, err)
	msg := err.Error()

	for _, needle := range []string{
		"version must be 1",
		"project_id",
		"name",
		"include must contain at least one pattern",
		"devices[0].name is required",
		"devices[0].pubkey is required",
		"storage.type must be 's3'",
		"storage.endpoint must start with 'https://'",
		"storage.bucket is required",
	} {
		require.Contains(t, msg, needle,
			"expected all problems aggregated; missing %q in:\n%s", needle, msg)
	}
}

func TestValidate_PathTraversal(t *testing.T) {
	m := validManifest()
	m.Include = append(m.Include, "../../etc/passwd")

	err := Validate(m)
	require.Error(t, err)
	require.Contains(t, err.Error(), "..")
	require.Contains(t, err.Error(), "traversal")
}

func TestValidate_InvalidUUID(t *testing.T) {
	m := validManifest()
	m.ProjectID = "not-a-uuid"

	err := Validate(m)
	require.Error(t, err)
	require.Contains(t, err.Error(), "project_id")
}

func TestValidate_InvalidPubKey(t *testing.T) {
	m := validManifest()
	m.Devices[0].PubKey = "ssh-ed25519 AAAA..."

	err := Validate(m)
	require.Error(t, err)
	require.Contains(t, err.Error(), "must start with 'age1'")
}

func TestFindPublicKeys(t *testing.T) {
	m := validManifest()
	m.Devices = []Device{
		{Name: "a", PubKey: validPubKey},
		{Name: "b", PubKey: validPubKey2},
		{Name: "c", PubKey: validPubKey3},
	}
	require.Equal(t,
		[]string{validPubKey, validPubKey2, validPubKey3},
		FindPublicKeys(m),
	)
}

func TestFindDevice_Exists(t *testing.T) {
	m := validManifest()
	m.Devices = []Device{
		{Name: "laptop", PubKey: validPubKey},
		{Name: "macbook", PubKey: validPubKey2},
	}
	got := FindDevice(m, "macbook")
	require.NotNil(t, got)
	require.Equal(t, "macbook", got.Name)
	require.Equal(t, validPubKey2, got.PubKey)
}

func TestFindDevice_NotFound(t *testing.T) {
	m := validManifest()
	require.Nil(t, FindDevice(m, "ghost-device"))
}

// Sanity: Save refuses to write an invalid manifest so we never
// produce a file that will fail Load immediately.
func TestSave_RejectsInvalidManifest(t *testing.T) {
	m := validManifest()
	m.ProjectID = "" // now invalid

	path := filepath.Join(t.TempDir(), FileName)
	err := Save(m, path)
	require.Error(t, err)

	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr),
		"Save must not create a partial file when validation fails; stat: %v",
		statErr)
}

// Sanity: Validate reports the section header even when problems are
// joined — callers rely on the "manifest: invalid" prefix for log
// scanning.
func TestValidate_ErrorHasHeader(t *testing.T) {
	m := &Manifest{}
	err := Validate(m)
	require.Error(t, err)
	require.True(t, strings.HasPrefix(err.Error(), "manifest: invalid"),
		"unexpected error shape: %v", err)
}
