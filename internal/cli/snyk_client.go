package cli

import (
	"strings"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

func newSnykClient(tenant, apiVersion, issuesAPIVersion, codeIssueDetailAPIVersion string, authCfg config.SnykAuth, httpClient *httpx.Client) (*snyk.Client, error) {
	if authCfg.OAuthTokenURL == "" && authCfg.OAuthClientID != "" && authCfg.OAuthClientSecret != "" {
		base, err := snyk.NormalizeAPIBase(tenant)
		if err != nil {
			return nil, err
		}
		authCfg.OAuthTokenURL = snyk.OAuthTokenURL(base)
	}

	auth, err := snyk.NewAuthenticator(authCfg, httpClient)
	if err != nil {
		return nil, err
	}
	client, err := snyk.NewClientWithAuth(tenant, apiVersion, httpClient, auth)
	if err != nil {
		return nil, err
	}
	client.IssuesAPIVersion = strings.TrimSpace(issuesAPIVersion)
	client.CodeIssueDetailAPIVersion = strings.TrimSpace(codeIssueDetailAPIVersion)
	return client, nil
}
