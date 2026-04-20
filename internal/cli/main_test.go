package cli

import (
	"os"
	"testing"

	"github.com/zalando/go-keyring"
)

// TestMain probes whether a real OS keychain backend is available and
// falls back to go-keyring's in-memory mock when not. Mirrors the
// pattern used in internal/keychain so pull_test.go can rely on
// keychain.Store/Load working on headless CI boxes and WSL2.
func TestMain(m *testing.M) {
	const probeKey = "__projsync_cli_backend_probe__"
	const probeService = "projsync"
	if err := keyring.Set(probeService, probeKey, "x"); err != nil {
		keyring.MockInit()
	} else {
		_ = keyring.Delete(probeService, probeKey)
	}
	os.Exit(m.Run())
}
