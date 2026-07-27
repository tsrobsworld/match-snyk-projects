package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	EnvSnykToken             = "SNYK_TOKEN"
	EnvSnykOAuthToken        = "SNYK_OAUTH_TOKEN"
	EnvSnykOAuthClientID     = "SNYK_OAUTH_CLIENT_ID"
	EnvSnykOAuthClientSecret = "SNYK_OAUTH_CLIENT_SECRET"
	EnvSnykOAuthTokenURL     = "SNYK_OAUTH_TOKEN_URL"
	DefaultSnykAPIVersion    = "2024-10-15"
)

// SnykAuth holds resolved Snyk API credentials.
type SnykAuth struct {
	APIToken          string
	BearerToken       string
	OAuthClientID     string
	OAuthClientSecret string
	OAuthTokenURL     string
}

// Discover holds discover command configuration.
type Discover struct {
	SnykAuth                  SnykAuth
	Scope                     string
	SnykGroupID               string
	OrgIDs                    []string
	SnykTenant                string
	SnykAPIVersion            string
	Integration               string
	SourceIntegration         string
	DestinationIntegration    string
	IssuesAPIVersion          string
	CodeIssueDetailAPIVersion string
	SkipIssues                bool
	Output                    string
}

// Apply holds apply command configuration.
type Apply struct {
	SnykAuth       SnykAuth
	Input          string
	Action         string
	Confirm        bool
	Resume         bool
	FailFast       bool
	SnykTenant     string
	SnykAPIVersion string
}

// LoadSnykAuth resolves credentials from environment variables.
func LoadSnykAuth(_ string) (SnykAuth, error) {
	return SnykAuth{
		APIToken:          strings.TrimSpace(os.Getenv(EnvSnykToken)),
		BearerToken:       strings.TrimSpace(os.Getenv(EnvSnykOAuthToken)),
		OAuthClientID:     strings.TrimSpace(os.Getenv(EnvSnykOAuthClientID)),
		OAuthClientSecret: strings.TrimSpace(os.Getenv(EnvSnykOAuthClientSecret)),
		OAuthTokenURL:     strings.TrimSpace(os.Getenv(EnvSnykOAuthTokenURL)),
	}, nil
}

// Validate checks credentials and Gov tenant rules.
func (a SnykAuth) Validate(tenant string) error {
	if a.hasOAuthClient() || a.BearerToken != "" || a.APIToken != "" {
		if isGovTenant(tenant) && a.APIToken != "" && !a.hasOAuthClient() && a.BearerToken == "" {
			return errors.New(
				"snyk for Government does not support SNYK_TOKEN alone; " +
					"use SNYK_OAUTH_CLIENT_ID and SNYK_OAUTH_CLIENT_SECRET, or SNYK_OAUTH_TOKEN",
			)
		}
		if a.hasOAuthClient() && (a.OAuthClientID == "" || a.OAuthClientSecret == "") {
			return fmt.Errorf("both %s and %s are required for OAuth client credentials",
				EnvSnykOAuthClientID, EnvSnykOAuthClientSecret)
		}
		return nil
	}
	return fmt.Errorf(
		"snyk credentials required: set %s, or %s, or %s + %s",
		EnvSnykToken,
		EnvSnykOAuthToken,
		EnvSnykOAuthClientID,
		EnvSnykOAuthClientSecret,
	)
}

func (a SnykAuth) hasOAuthClient() bool {
	return a.OAuthClientID != "" || a.OAuthClientSecret != ""
}

func isGovTenant(tenant string) bool {
	t := strings.ToUpper(strings.TrimSpace(tenant))
	if t == "SNYK-GOV-01" {
		return true
	}
	return strings.Contains(strings.ToLower(tenant), "snykgov.io")
}
