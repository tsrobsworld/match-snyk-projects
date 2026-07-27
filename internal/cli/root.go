package cli

import (
	"log/slog"
	"os"

	"github.com/spf13/cobra"
)

// Version is set at build time via -ldflags.
var Version = "dev"

func Execute() error {
	return NewRootCommand().Execute()
}

func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "snyk-match-projects",
		Short: "Find duplicate Snyk targets within CLI or across SCM integrations",
		Long: `Discover duplicate Snyk targets in two modes:

  CLI (--integration cli): duplicate imports within cli, matched by display_name.

  SCM (--source-integration + --destination-integration): repos present on both
  SCM integrations, matched by url, fetched in one targets API call via source_types.

Run at group level (--scope group) or org level (--scope org). Includes open SCA
and SAST issue counts per project. Delete or deactivate duplicates after review.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().String("log-format", "text", "Log format: text or json")

	root.AddCommand(newDiscoverCommand())
	root.AddCommand(newApplyCommand())
	root.AddCommand(newVersionCommand())

	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		format, err := cmd.Flags().GetString("log-format")
		if err != nil {
			return err
		}
		setupLogger(format)
		return nil
	}

	return root
}

func setupLogger(format string) {
	var handler slog.Handler
	switch format {
	case "json":
		handler = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	default:
		handler = slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	}
	slog.SetDefault(slog.New(handler))
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := cmd.OutOrStdout().Write([]byte(Version + "\n"))
			return err
		},
	}
}
