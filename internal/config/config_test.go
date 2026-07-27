package config_test

import (
	"testing"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/spf13/cobra"
)

func TestApplyValidate_requiresAction(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cfg := config.Apply{
		Input:          "report.json",
		SnykAPIVersion: config.DefaultSnykAPIVersion,
		SnykTenant:     config.DefaultSnykTenant,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when action is missing")
	}
}

func TestLoadApply_requiresActionFlag(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cmd := &cobra.Command{}
	cmd.Flags().String("input", "report.json", "")
	cmd.Flags().String("action", "", "")
	cmd.Flags().String("snyk-api-version", config.DefaultSnykAPIVersion, "")
	cmd.Flags().String("snyk-tenant", config.DefaultSnykTenant, "")

	cfg, err := config.LoadApply(cmd)
	if err != nil {
		t.Fatalf("LoadApply: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error when --action omitted")
	}
}

func TestDiscoverValidate_CLIMode(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cfg := config.Discover{
		SnykAuth:       config.SnykAuth{APIToken: "test-token"},
		Scope:          config.ScopeOrg,
		OrgIDs:         []string{"org-1"},
		SnykAPIVersion: config.DefaultSnykAPIVersion,
		Integration:    "cli",
		Output:         "report.json",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !cfg.IsCLIMode() {
		t.Fatal("expected CLI mode")
	}
	if cfg.SourceTypes() != "cli" {
		t.Errorf("SourceTypes = %q, want cli", cfg.SourceTypes())
	}
}

func TestDiscoverValidate_SCMMode(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cfg := config.Discover{
		SnykAuth:               config.SnykAuth{APIToken: "test-token"},
		Scope:                  config.ScopeGroup,
		SnykGroupID:            "g1",
		SnykAPIVersion:         config.DefaultSnykAPIVersion,
		SourceIntegration:      "github-enterprise",
		DestinationIntegration: "github-cloud-app",
		Output:                 "report.json",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.IsCLIMode() {
		t.Fatal("expected SCM mode")
	}
	if cfg.SourceTypes() != "github-enterprise,github-cloud-app" {
		t.Errorf("SourceTypes = %q", cfg.SourceTypes())
	}
}

func TestDiscoverValidate_rejectsMixedModes(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cfg := config.Discover{
		SnykAuth:               config.SnykAuth{APIToken: "test-token"},
		Scope:                  config.ScopeOrg,
		OrgIDs:                 []string{"org-1"},
		SnykAPIVersion:         config.DefaultSnykAPIVersion,
		Integration:            "cli",
		SourceIntegration:      "github-enterprise",
		DestinationIntegration: "github-cloud-app",
		Output:                 "report.json",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when CLI and SCM flags are combined")
	}
}

func TestDiscoverValidate_rejectsCLIInSCMMode(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cfg := config.Discover{
		SnykAuth:               config.SnykAuth{APIToken: "test-token"},
		Scope:                  config.ScopeOrg,
		OrgIDs:                 []string{"org-1"},
		SnykAPIVersion:         config.DefaultSnykAPIVersion,
		SourceIntegration:      "cli",
		DestinationIntegration: "github-cloud-app",
		Output:                 "report.json",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when cli is used in SCM mode")
	}
}
