// Package cli wires the projsync command-line interface on top of
// cobra. Each subcommand lives in its own file (init.go, push.go, ...)
// and is mounted onto the root command via newRootCommand.
package cli

import (
	"log/slog"
	"os"

	"github.com/spf13/cobra"
)

// verbose is set from the --verbose persistent flag and consulted
// during command setup to pick the slog level.
var verbose bool

// Execute builds the root command and runs it. The version string is
// surfaced through `projsync --version`.
func Execute(version string) error {
	cmd := newRootCommand(version)
	return cmd.Execute()
}

// newRootCommand constructs the root cobra.Command and wires every
// subcommand onto it. Factoring this out makes the command tree
// exercisable from tests without process-level side effects.
func newRootCommand(version string) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "projsync",
		Short:         "Sync project context files between devices",
		Version:       version,
		SilenceUsage:  true, // errors don't print the usage dump
		SilenceErrors: true, // main prints the error; cobra should not
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			configureLogger(verbose)
		},
	}
	cmd.PersistentFlags().BoolVar(&verbose, "verbose", false,
		"enable debug-level logging")

	cmd.AddCommand(newInitCommand())
	cmd.AddCommand(newImportKeyCommand())
	cmd.AddCommand(newAddCommand())
	cmd.AddCommand(newPushCommand())
	cmd.AddCommand(newPullCommand())
	cmd.AddCommand(newStatusCommand())
	cmd.AddCommand(newHandoffCommand())

	return cmd
}

// configureLogger installs a slog handler on stderr at the level
// appropriate for the --verbose flag. Kept separate so tests can call
// it directly.
func configureLogger(verbose bool) {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	h := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(h))
}
