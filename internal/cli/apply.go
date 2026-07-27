package cli

import (
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/apply"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
	"github.com/spf13/cobra"
)

func newApplyCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Delete, deactivate, or activate duplicate targets from a discover report",
		RunE:  runApply,
	}

	cmd.Flags().String("input", "", "Report from discover (required)")
	cmd.Flags().String("action", "", "Action to perform: delete, deactivate, or activate (required)")
	cmd.Flags().Bool("confirm", false, "Perform the action; default is dry-run only")
	cmd.Flags().Bool("resume", false, "Retry failed targets; skip completed entries")
	cmd.Flags().Bool("fail-fast", false, "Stop on first error")
	cmd.Flags().String("snyk-tenant", config.DefaultSnykTenant, "Snyk API host or region code")
	cmd.Flags().String("snyk-api-version", config.DefaultSnykAPIVersion, "Snyk REST API version")

	return cmd
}

func runApply(cmd *cobra.Command, _ []string) error {
	cfg, err := config.LoadApply(cmd)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	httpClient := httpx.NewClient(httpx.NewLimiter(60, 5))
	snykClient, err := newSnykClient(cfg.SnykTenant, cfg.SnykAPIVersion, "", "", cfg.SnykAuth, httpClient)
	if err != nil {
		return err
	}

	return apply.Run(cmd.Context(), apply.Options{
		Config: cfg,
		Snyk:   snykClient,
		Stdout: cmd.OutOrStdout(),
	})
}
