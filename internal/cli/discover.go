package cli

import (
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/discover"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
	"github.com/spf13/cobra"
)

func newDiscoverCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Find duplicate targets within CLI or across SCM integrations",
		Long: `Find duplicate Snyk targets in two modes:

  CLI: --integration cli
    Finds duplicate CLI imports for the same repo (by display_name) within cli.

  SCM: --source-integration + --destination-integration
    Finds repos present on both SCM integrations (by url) in a single targets
    API call using source_types. Source targets are marked for removal;
    destination targets are kept.`,
		RunE: runDiscover,
	}

	cmd.Flags().String("scope", "", "Scan scope: group (all orgs in group) or org (specific orgs)")
	cmd.Flags().String("snyk-group-id", "", "Snyk group ID (required when --scope=group)")
	cmd.Flags().StringArray("org-id", nil, "Snyk org ID (required when --scope=org, repeatable)")
	cmd.Flags().String("snyk-tenant", config.DefaultSnykTenant, "Snyk API host or region code")
	cmd.Flags().String("snyk-api-version", config.DefaultSnykAPIVersion, "Snyk REST API version")
	cmd.Flags().String("snyk-issues-api-version", config.DefaultIssuesAPIVersion, "Snyk REST Issues API version")
	cmd.Flags().String("snyk-code-issue-detail-api-version", config.DefaultCodeIssueDetailAPIVersion, "Snyk REST Code issue detail API version")
	cmd.Flags().String("integration", "", "CLI mode: integration type (only cli is supported)")
	cmd.Flags().String("source-integration", "", "SCM mode: integration to remove duplicates from (e.g. github-enterprise)")
	cmd.Flags().String("destination-integration", "", "SCM mode: integration to keep (e.g. github-cloud-app)")
	cmd.Flags().Bool("skip-issues", false, "Skip fetching open issue counts (faster)")
	cmd.Flags().String("output", "report.json", "Report output path")

	return cmd
}

func runDiscover(cmd *cobra.Command, _ []string) error {
	cfg, err := config.LoadDiscover(cmd)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	httpClient := httpx.NewClient(httpx.NewLimiter(60, 5))
	snykClient, err := newSnykClient(cfg.SnykTenant, cfg.SnykAPIVersion, cfg.IssuesAPIVersion, cfg.CodeIssueDetailAPIVersion, cfg.SnykAuth, httpClient)
	if err != nil {
		return err
	}

	return discover.Run(cmd.Context(), discover.Options{
		Config: cfg,
		Snyk:   snykClient,
		Stderr: cmd.ErrOrStderr(),
	})
}
