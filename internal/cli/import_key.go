package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/keychain"
)

// importKeyFlags groups the inputs for `projsync import-key`. The age
// private key is a flag rather than an interactive prompt because it
// commonly gets transferred via a password manager paste and fitting it
// into a one-shot command keeps shell history clean (flag values can
// be fed via `--age-key "$(pbpaste)"` without the secret ever landing
// in scrollback the way a copy-paste into a prompt would).
type importKeyFlags struct {
	projectID string
	ageKey    string
}

func newImportKeyCommand() *cobra.Command {
	var f importKeyFlags
	cmd := &cobra.Command{
		Use:   "import-key",
		Short: "Store an existing age key and R2 credentials for a secondary device",
		Long: `Import-key provisions a secondary device against an existing projsync
project without re-running init. It saves the supplied age private key
to the OS keychain under the given project_id, then prompts for R2
credentials and stores those too.

Typical flow:
  1. On device A, copy the age private key and project_id out of the
     keychain / manifest.
  2. On device B, clone the repo (which contains .projsync.yaml) and
     run: projsync import-key --project-id <id> --age-key <AGE-SECRET-KEY-1...>
  3. Paste the R2 Access Key ID and Secret Access Key when prompted.
  4. Run projsync pull.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runImportKey(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), f)
		},
	}

	cmd.Flags().StringVar(&f.projectID, "project-id", "",
		"the project_id from .projsync.yaml (required)")
	cmd.Flags().StringVar(&f.ageKey, "age-key", "",
		"the age private key to register (AGE-SECRET-KEY-1..., required)")

	_ = cmd.MarkFlagRequired("project-id")
	_ = cmd.MarkFlagRequired("age-key")

	return cmd
}

// runImportKey persists the age key first, then prompts for and stores
// R2 credentials. The order matters: we validate the age key shape up
// front so a typo in the most easily mis-copied input fails before we
// ask the user to paste anything else.
func runImportKey(_ context.Context, stdin io.Reader, stdout io.Writer, f importKeyFlags) error {
	slog.Info("import-key started", "project_id", f.projectID)

	projectID := strings.TrimSpace(f.projectID)
	ageKey := strings.TrimSpace(f.ageKey)
	if projectID == "" {
		return fmt.Errorf("import-key: --project-id is required")
	}
	if ageKey == "" {
		return fmt.Errorf("import-key: --age-key is required")
	}

	// Validate the key parses. A malformed key stored now would only
	// surface on the first pull, which is a much worse place to find
	// out. ParseIdentity is cheap and has no side effects.
	if _, err := crypto.ParseIdentity(ageKey); err != nil {
		return fmt.Errorf("import-key: %w", err)
	}

	if err := keychain.StoreAgePrivateKey(projectID, ageKey); err != nil {
		return fmt.Errorf("import-key: store age key: %w", err)
	}
	fmt.Fprintln(stdout, "✓ Age private key stored in keychain")

	accessKey, secretKey, err := promptCredentials(stdin, stdout)
	if err != nil {
		return fmt.Errorf("import-key: read credentials: %w", err)
	}
	if err := keychain.StoreR2Credentials(projectID, accessKey, secretKey); err != nil {
		return fmt.Errorf("import-key: store r2 credentials: %w", err)
	}
	fmt.Fprintln(stdout, "✓ R2 credentials stored in keychain")
	fmt.Fprintln(stdout, "Ready — run projsync pull")

	slog.Info("import-key complete", "project_id", projectID)
	return nil
}
