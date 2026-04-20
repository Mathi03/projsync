package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mathi03/projsync/internal/crypto"
)

// handoffKey is the bucket object that records the most recent clean
// handoff. It lives alongside CURRENT.json.age but is deliberately a
// separate pointer so `pull` can display "last handoff" context
// without having to fetch or parse the larger snapshot blob twice.
const handoffKey = "HANDOFF.json.age"

// HandoffMarker is the JSON shape serialized into HANDOFF.json.age.
// The struct is exported so the round-trip test in handoff_test.go
// can construct one directly.
type HandoffMarker struct {
	Device     string    `json:"device"`
	Timestamp  time.Time `json:"timestamp"`
	SnapshotID string    `json:"snapshot_id"`
	Clean      bool      `json:"clean"`
}

// handoffFlags mirrors the pushFlags the inner push accepts so handoff
// can forward the same affordances (--dry-run, --allow-secrets).
type handoffFlags struct {
	allowSecrets bool
	dryRun       bool
}

func newHandoffCommand() *cobra.Command {
	var f handoffFlags
	cmd := &cobra.Command{
		Use:   "handoff",
		Short: "Push and publish a handoff marker for switching devices",
		Long: `Handoff runs the full push flow and then writes a small HANDOFF.json.age
marker into the bucket that records which device produced the upload
and when. Pulling on another device surfaces this marker so the user
can confirm the remote state is the expected one before editing.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHandoff(cmd.Context(), cmd.OutOrStdout(), f)
		},
	}

	cmd.Flags().BoolVar(&f.allowSecrets, "allow-secrets", false,
		"skip the pre-push secret scanner (NOT RECOMMENDED)")
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false,
		"scan and diff but do not upload anything")

	return cmd
}

// runHandoff chains a full push and, on success, publishes the
// HANDOFF marker. It intentionally does not duplicate any of push's
// logic — the shared path lives in doPush.
func runHandoff(ctx context.Context, stdout io.Writer, f handoffFlags) error {
	slog.Info("handoff started", "dry_run", f.dryRun, "allow_secrets", f.allowSecrets)
	res, err := doPush(ctx, stdout, pushFlags{
		allowSecrets: f.allowSecrets,
		dryRun:       f.dryRun,
	})
	if err != nil {
		return err
	}

	marker := HandoffMarker{
		Device:     res.DeviceName,
		Timestamp:  time.Now().UTC(),
		SnapshotID: res.Snapshot.ID,
		Clean:      true,
	}
	data, err := json.Marshal(marker)
	if err != nil {
		return fmt.Errorf("handoff: marshal marker: %w", err)
	}
	ciphertext, err := crypto.EncryptBytes(data, res.Recipients)
	if err != nil {
		return fmt.Errorf("handoff: encrypt marker: %w", err)
	}

	if res.DryRun {
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "[dry-run] Would publish %s (%s)\n",
			handoffKey, humanBytes(len(ciphertext)))
		return nil
	}

	if err := res.Backend.Put(ctx, handoffKey, bytes.NewReader(ciphertext)); err != nil {
		return fmt.Errorf("handoff: publish %s: %w", handoffKey, err)
	}

	fmt.Fprintln(stdout, "[ok] Handoff complete — safe to switch devices")
	slog.Info("handoff complete",
		"device", marker.Device, "snapshot", marker.SnapshotID, "clean", marker.Clean)
	return nil
}
