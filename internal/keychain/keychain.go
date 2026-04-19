// Package keychain wraps github.com/zalando/go-keyring to store and retrieve
// projsync secrets (R2 credentials, age private keys) from the OS keychain.
//
// Secrets never touch disk through this package. Keys follow the pattern
// "<projectID>:<name>" and are scoped under the service "projsync".
//
// Error messages include the key name but NEVER the value — stray secrets
// in logs are a common leak path.
package keychain

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

const serviceName = "projsync"

// ErrNotFound is returned by Load (and the typed LoadR2Credentials /
// LoadAgePrivateKey wrappers) when the requested key is absent from the
// keychain.
var ErrNotFound = errors.New("keychain: key not found")

// Store writes value under key in the OS keychain. If a value already
// exists for key it is overwritten.
//
// The returned error includes the key name for diagnostics but never the
// value.
func Store(key, value string) error {
	if key == "" {
		return fmt.Errorf("keychain: store: empty key")
	}
	if err := keyring.Set(serviceName, key, value); err != nil {
		return fmt.Errorf("keychain: store %s: %w", key, err)
	}
	return nil
}

// Load retrieves the value for key. If key does not exist it returns
// ("", ErrNotFound); callers can test with errors.Is(err, ErrNotFound).
func Load(key string) (string, error) {
	if key == "" {
		return "", fmt.Errorf("keychain: load: empty key")
	}
	v, err := keyring.Get(serviceName, key)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return "", fmt.Errorf("keychain: load %s: %w", key, ErrNotFound)
		}
		return "", fmt.Errorf("keychain: load %s: %w", key, err)
	}
	return v, nil
}

// Delete removes key from the keychain. Deleting a key that does not
// exist is not an error — the end state matches the caller's intent.
func Delete(key string) error {
	if key == "" {
		return fmt.Errorf("keychain: delete: empty key")
	}
	if err := keyring.Delete(serviceName, key); err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("keychain: delete %s: %w", key, err)
	}
	return nil
}

// Key naming helpers — kept private so callers use the typed wrappers
// below rather than hand-building key strings.
func r2AccessKeyKey(projectID string) string { return projectID + ":r2_access_key" }
func r2SecretKeyKey(projectID string) string { return projectID + ":r2_secret_key" }
func ageKeyKey(projectID string) string      { return projectID + ":age_private_key" }

// StoreR2Credentials persists the R2 access/secret pair for a project.
// Both values are stored under separate keychain entries so they can be
// rotated independently.
func StoreR2Credentials(projectID, accessKey, secretKey string) error {
	if projectID == "" {
		return fmt.Errorf("keychain: store r2 credentials: empty project id")
	}
	if err := Store(r2AccessKeyKey(projectID), accessKey); err != nil {
		return err
	}
	if err := Store(r2SecretKeyKey(projectID), secretKey); err != nil {
		return err
	}
	return nil
}

// LoadR2Credentials returns the access/secret pair for a project. If
// either value is missing the call fails — partial credentials are never
// useful and returning one half would be a footgun.
func LoadR2Credentials(projectID string) (accessKey, secretKey string, err error) {
	if projectID == "" {
		return "", "", fmt.Errorf("keychain: load r2 credentials: empty project id")
	}
	accessKey, err = Load(r2AccessKeyKey(projectID))
	if err != nil {
		return "", "", err
	}
	secretKey, err = Load(r2SecretKeyKey(projectID))
	if err != nil {
		return "", "", err
	}
	return accessKey, secretKey, nil
}

// StoreAgePrivateKey persists the device's age private key for a project.
func StoreAgePrivateKey(projectID, privateKey string) error {
	if projectID == "" {
		return fmt.Errorf("keychain: store age private key: empty project id")
	}
	return Store(ageKeyKey(projectID), privateKey)
}

// LoadAgePrivateKey retrieves the device's age private key for a project.
func LoadAgePrivateKey(projectID string) (string, error) {
	if projectID == "" {
		return "", fmt.Errorf("keychain: load age private key: empty project id")
	}
	return Load(ageKeyKey(projectID))
}
