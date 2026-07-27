package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/match"
	"github.com/spf13/cobra"
)

const (
	EnvSnykAPI        = "SNYK_API"
	DefaultSnykTenant = "api.snyk.io"
	ActionDelete      = "delete"
	ActionDeactivate  = "deactivate"
	ActionActivate    = "activate"

	ScopeGroup = "group"
	ScopeOrg   = "org"

	DefaultIssuesAPIVersion          = "2024-05-08"
	DefaultCodeIssueDetailAPIVersion = "2024-10-14~experimental"
)

// ResolveSnykTenant returns the API base to use.
func ResolveSnykTenant(flagValue string, flagChanged bool) string {
	if flagChanged {
		if v := strings.TrimSpace(flagValue); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(os.Getenv(EnvSnykAPI)); v != "" {
		return v
	}
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	return DefaultSnykTenant
}

// LoadDiscover reads discover flags into Discover config.
func LoadDiscover(cmd *cobra.Command) (Discover, error) {
	scope, _ := cmd.Flags().GetString("scope")
	groupID, _ := cmd.Flags().GetString("snyk-group-id")
	orgIDs, _ := cmd.Flags().GetStringArray("org-id")
	tenant, _ := cmd.Flags().GetString("snyk-tenant")
	apiVersion, _ := cmd.Flags().GetString("snyk-api-version")
	integration, _ := cmd.Flags().GetString("integration")
	sourceIntegration, _ := cmd.Flags().GetString("source-integration")
	destinationIntegration, _ := cmd.Flags().GetString("destination-integration")
	issuesAPIVersion, _ := cmd.Flags().GetString("snyk-issues-api-version")
	codeIssueDetailAPIVersion, _ := cmd.Flags().GetString("snyk-code-issue-detail-api-version")
	skipIssues, _ := cmd.Flags().GetBool("skip-issues")
	output, _ := cmd.Flags().GetString("output")

	tenantChanged := cmd.Flags().Changed("snyk-tenant")
	resolvedTenant := ResolveSnykTenant(tenant, tenantChanged)
	snykAuth, err := LoadSnykAuth(resolvedTenant)
	if err != nil {
		return Discover{}, err
	}

	if strings.TrimSpace(issuesAPIVersion) == "" {
		issuesAPIVersion = DefaultIssuesAPIVersion
	}
	if strings.TrimSpace(codeIssueDetailAPIVersion) == "" {
		codeIssueDetailAPIVersion = DefaultCodeIssueDetailAPIVersion
	}

	return Discover{
		SnykAuth:                  snykAuth,
		Scope:                     strings.TrimSpace(scope),
		SnykGroupID:               strings.TrimSpace(groupID),
		OrgIDs:                    trimNonEmpty(orgIDs),
		SnykTenant:                resolvedTenant,
		SnykAPIVersion:            strings.TrimSpace(apiVersion),
		Integration:               strings.TrimSpace(integration),
		SourceIntegration:         strings.TrimSpace(sourceIntegration),
		DestinationIntegration:    strings.TrimSpace(destinationIntegration),
		IssuesAPIVersion:          strings.TrimSpace(issuesAPIVersion),
		CodeIssueDetailAPIVersion: strings.TrimSpace(codeIssueDetailAPIVersion),
		SkipIssues:                skipIssues,
		Output:                    strings.TrimSpace(output),
	}, nil
}

func (c Discover) Validate() error {
	if err := c.SnykAuth.Validate(c.SnykTenant); err != nil {
		return err
	}
	if c.Output == "" {
		return errors.New("--output is required")
	}
	if c.SnykAPIVersion == "" {
		return errors.New("--snyk-api-version is required")
	}
	if err := c.validateIntegrationMode(); err != nil {
		return err
	}
	switch c.Scope {
	case ScopeGroup:
		if c.SnykGroupID == "" {
			return errors.New("--snyk-group-id is required when --scope=group")
		}
	case ScopeOrg:
		if len(c.OrgIDs) == 0 {
			return errors.New("at least one --org-id is required when --scope=org")
		}
	default:
		return fmt.Errorf("unsupported --scope %q (use %s or %s)", c.Scope, ScopeGroup, ScopeOrg)
	}
	return nil
}

func (c Discover) validateIntegrationMode() error {
	hasCLI := c.Integration != ""
	hasSCM := c.SourceIntegration != "" || c.DestinationIntegration != ""

	switch {
	case hasCLI && hasSCM:
		return errors.New("use either --integration cli or --source-integration with --destination-integration, not both")
	case hasCLI:
		if !match.IsCLIIntegration(c.Integration) {
			return errors.New("--integration only supports cli; for SCM use --source-integration and --destination-integration")
		}
	case hasSCM:
		if c.SourceIntegration == "" || c.DestinationIntegration == "" {
			return errors.New("both --source-integration and --destination-integration are required for SCM matching")
		}
		if c.SourceIntegration == c.DestinationIntegration {
			return errors.New("--source-integration and --destination-integration must differ")
		}
		if match.IsCLIIntegration(c.SourceIntegration) || match.IsCLIIntegration(c.DestinationIntegration) {
			return errors.New("cli cannot be used with SCM source/destination matching")
		}
	default:
		return errors.New("specify --integration cli or --source-integration with --destination-integration")
	}
	return nil
}

// IsCLIMode reports whether discover runs intra-integration CLI duplicate matching.
func (c Discover) IsCLIMode() bool {
	return c.Integration != ""
}

// SourceTypes returns comma-separated source_types for the targets API.
func (c Discover) SourceTypes() string {
	if c.IsCLIMode() {
		return c.Integration
	}
	return c.SourceIntegration + "," + c.DestinationIntegration
}

// LoadApply reads apply flags into Apply config.
func LoadApply(cmd *cobra.Command) (Apply, error) {
	input, _ := cmd.Flags().GetString("input")
	action, _ := cmd.Flags().GetString("action")
	confirm, _ := cmd.Flags().GetBool("confirm")
	resume, _ := cmd.Flags().GetBool("resume")
	failFast, _ := cmd.Flags().GetBool("fail-fast")
	tenant, _ := cmd.Flags().GetString("snyk-tenant")
	apiVersion, _ := cmd.Flags().GetString("snyk-api-version")

	tenantChanged := cmd.Flags().Changed("snyk-tenant")
	resolvedTenant := ResolveSnykTenant(tenant, tenantChanged)
	snykAuth, err := LoadSnykAuth(resolvedTenant)
	if err != nil {
		return Apply{}, err
	}

	action = strings.TrimSpace(action)

	return Apply{
		SnykAuth:       snykAuth,
		Input:          strings.TrimSpace(input),
		Action:         action,
		Confirm:        confirm,
		Resume:         resume,
		FailFast:       failFast,
		SnykTenant:     resolvedTenant,
		SnykAPIVersion: strings.TrimSpace(apiVersion),
	}, nil
}

func (c Apply) Validate() error {
	if err := c.SnykAuth.Validate(c.SnykTenant); err != nil {
		return err
	}
	if c.Input == "" {
		return errors.New("--input is required")
	}
	if c.SnykAPIVersion == "" {
		return errors.New("--snyk-api-version is required")
	}
	if c.Action == "" {
		return errors.New("--action is required (delete, deactivate, or activate)")
	}
	switch c.Action {
	case ActionDelete, ActionDeactivate, ActionActivate:
	default:
		return fmt.Errorf("unsupported --action %q (use %s, %s, or %s)", c.Action, ActionDelete, ActionDeactivate, ActionActivate)
	}
	return nil
}

func trimNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
