package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mathi03/projsync/internal/crypto"
	"github.com/Mathi03/projsync/internal/keychain"
	"github.com/Mathi03/projsync/internal/manifest"
	"github.com/Mathi03/projsync/internal/storage"
)

// initFlags groups command-line inputs for the init command so we can
// pass them to the runner cleanly and keep the cobra wiring thin.
type initFlags struct {
	name     string
	device   string
	endpoint string
	bucket   string
	region   string
}

// defaultIncludes is the set of paths a new projsync project tracks out
// of the box. Callers can edit .projsync.yaml afterwards.
var defaultIncludes = []string{
	".claude/**",
	"CLAUDE.md",
	".cursor/**",
	".copilot/**",
	".serena/**",
	".specify/**",
	"specs/**",
}

func newInitCommand() *cobra.Command {
	var f initFlags
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize a new projsync project in the current directory",
		Long: `Initialize a new projsync project.

Generates an age key pair, prompts for R2 credentials, stores the
secrets in the OS keychain, writes .projsync.yaml, and verifies
connectivity to the configured bucket.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInit(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), f)
		},
	}

	cmd.Flags().StringVar(&f.name, "name", "", "project name (required)")
	cmd.Flags().StringVar(&f.device, "device", "", "device name (defaults to hostname)")
	cmd.Flags().StringVar(&f.endpoint, "endpoint", "", "R2/S3 endpoint URL (required)")
	cmd.Flags().StringVar(&f.bucket, "bucket", "", "bucket name (required)")
	cmd.Flags().StringVar(&f.region, "region", "auto", "bucket region")

	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("endpoint")
	_ = cmd.MarkFlagRequired("bucket")

	return cmd
}

// runInit executes the init flow. It is separated from the cobra glue
// so tests can drive it directly with a fake stdin/stdout.
func runInit(ctx context.Context, stdin io.Reader, stdout io.Writer, f initFlags) error {
	if ctx == nil {
		ctx = context.Background()
	}
	slog.Info("init started", "name", f.name, "bucket", f.bucket)

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("init: get cwd: %w", err)
	}
	manifestPath := filepath.Join(cwd, manifest.FileName)

	// 1. Refuse to clobber an existing project.
	if _, err := os.Stat(manifestPath); err == nil {
		return fmt.Errorf("init: project already initialized: %s exists", manifestPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("init: stat %s: %w", manifestPath, err)
	}

	device := f.device
	if device == "" {
		h, err := os.Hostname()
		if err != nil || h == "" {
			return fmt.Errorf("init: no --device and cannot read hostname: %w", err)
		}
		device = h
	}

	// 2. Generate the age key pair for this device.
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}

	// 3. Prompt for R2 credentials on the supplied stdin.
	accessKey, secretKey, err := promptCredentials(stdin, stdout)
	if err != nil {
		return fmt.Errorf("init: read credentials: %w", err)
	}

	// Build the manifest next so we have a stable project_id to scope
	// keychain entries under.
	m := manifest.New(f.name, device, kp.PublicKey, f.endpoint, f.bucket)
	m.Include = append([]string(nil), defaultIncludes...)
	m.Storage.Region = f.region
	if err := manifest.Validate(m); err != nil {
		return fmt.Errorf("init: %w", err)
	}

	// 4. Persist secrets in the OS keychain — never to disk.
	if err := keychain.StoreR2Credentials(m.ProjectID, accessKey, secretKey); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if err := keychain.StoreAgePrivateKey(m.ProjectID, kp.PrivateKey); err != nil {
		return fmt.Errorf("init: %w", err)
	}

	// 5. Write the manifest to disk.
	if err := manifest.Save(m, manifestPath); err != nil {
		return fmt.Errorf("init: %w", err)
	}

	// 6. Connectivity check: put-then-delete a tiny probe object.
	backend, err := storage.NewS3Backend(
		m.Storage.Endpoint, m.Storage.Region, m.Storage.Bucket,
		m.ProjectID, accessKey, secretKey,
	)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	probeKey := fmt.Sprintf("init-probe-%d", time.Now().UnixNano())
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := backend.Put(probeCtx, probeKey, bytes.NewReader([]byte("projsync-init-probe"))); err != nil {
		return fmt.Errorf("init: connectivity check failed: %w", err)
	}
	if err := backend.Delete(probeCtx, probeKey); err != nil {
		// Don't fail init if cleanup fails — the put succeeded so the
		// credentials are good. Surface it as a warning instead.
		fmt.Fprintf(stdout, "warning: could not clean up probe object %q: %v\n", probeKey, err)
		slog.Warn("probe cleanup failed", "key", probeKey, "err", err)
	}

	// 7. Create local .projsync/ state directory.
	stateDir := filepath.Join(cwd, ".projsync")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("init: create state dir: %w", err)
	}
	statePath := filepath.Join(stateDir, "state.json")
	if err := os.WriteFile(statePath, []byte(`{"last_snapshot":""}`+"\n"), 0o644); err != nil {
		return fmt.Errorf("init: write state.json: %w", err)
	}

	// 8. Summary. Plain text, no icons (repo convention).
	fmt.Fprintf(stdout, "[ok] Generated project_id: %s\n", m.ProjectID)
	fmt.Fprintf(stdout, "[ok] Generated age keypair for device %q\n", device)
	fmt.Fprintln(stdout, "[ok] Stored credentials in OS keychain")
	fmt.Fprintf(stdout, "[ok] Connected to %s/%s\n", m.Storage.Endpoint, m.Storage.Bucket)
	fmt.Fprintln(stdout, "[ok] Created .projsync.yaml")
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Next steps:")
	fmt.Fprintln(stdout, "  1. Add .projsync.yaml to git")
	fmt.Fprintln(stdout, "  2. Edit .projsync.yaml to adjust include/exclude")
	fmt.Fprintln(stdout, "  3. Run: projsync push")

	slog.Info("init complete", "project_id", m.ProjectID, "device", device)
	return nil
}

// promptCredentials reads the two credential lines from stdin. We
// bufio.NewReader the stream so piped input (echo "..." | projsync init)
// works and so readers that were already advanced past their prompt
// boundary still function.
//
// The secret access key is NOT echoed when stdin is a terminal — for
// MVP that hardening is out of scope; we read plainly.
func promptCredentials(stdin io.Reader, stdout io.Writer) (accessKey, secretKey string, err error) {
	r := bufio.NewReader(stdin)

	fmt.Fprint(stdout, "R2 Access Key ID: ")
	accessKey, err = readLine(r)
	if err != nil {
		return "", "", err
	}
	if accessKey == "" {
		return "", "", errors.New("access key required")
	}

	fmt.Fprint(stdout, "R2 Secret Access Key: ")
	secretKey, err = readLine(r)
	if err != nil {
		return "", "", err
	}
	if secretKey == "" {
		return "", "", errors.New("secret key required")
	}

	return accessKey, secretKey, nil
}

// readLine pulls one newline-terminated line and trims whitespace.
// A bare EOF with no data is reported as io.EOF so callers can tell an
// empty line apart from a closed stream.
func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	line = strings.TrimSpace(line)
	if err != nil {
		if errors.Is(err, io.EOF) && line != "" {
			return line, nil
		}
		return "", err
	}
	return line, nil
}
