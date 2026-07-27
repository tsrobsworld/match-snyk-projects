package snyk

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

const DefaultCodeIssueDetailAPIVersion = "2024-10-14~experimental"

// GetCodeIssueFingerprint returns the Snyk Code fingerprint for an issue.
// codeIssueKey is attributes.key from the Issues list API, not the issue instance id.
func (c *Client) GetCodeIssueFingerprint(ctx context.Context, orgID, projectID, codeIssueKey string) (string, error) {
	if c == nil {
		return "", fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	projectID = strings.TrimSpace(projectID)
	codeIssueKey = strings.TrimSpace(codeIssueKey)
	if orgID == "" || projectID == "" || codeIssueKey == "" {
		return "", fmt.Errorf("snyk: org id, project id, and code issue key are required")
	}

	path := fmt.Sprintf("/rest/orgs/%s/issues/detail/code/%s", orgID, codeIssueKey)
	query := versionQuery(c.codeIssueDetailAPIVersion())
	query.Set("project_id", projectID)

	var resp codeIssueDetailResponse
	if err := c.getJSON(ctx, path, query, &resp); err != nil {
		return "", err
	}

	fp := strings.TrimSpace(resp.Data.Attributes.Fingerprint)
	if fp == "" {
		return "", fmt.Errorf("snyk: code issue %s returned empty fingerprint", codeIssueKey)
	}
	return fp, nil
}

func (c *Client) enrichSASTIssuesWithFingerprints(
	ctx context.Context,
	orgID, projectID string,
	records []IssueRecord,
) ([]IssueRecord, error) {
	out := make([]IssueRecord, 0, len(records))
	for _, record := range records {
		codeIssueKey := strings.TrimSpace(record.Key)
		if codeIssueKey == "" {
			codeIssueKey = strings.TrimSpace(record.ID)
		}
		fp, err := c.GetCodeIssueFingerprint(ctx, orgID, projectID, codeIssueKey)
		if err != nil {
			if IsNotFound(err) {
				slog.Warn("snyk: skipping code issue without detail endpoint",
					"issue_id", record.ID,
					"code_issue_key", codeIssueKey,
					"project_id", projectID,
					"org_id", orgID,
				)
				continue
			}
			return nil, fmt.Errorf("code issue detail for %s: %w", codeIssueKey, err)
		}
		record.Fingerprint = fp
		out = append(out, record)
	}
	return out, nil
}

func (c *Client) codeIssueDetailAPIVersion() string {
	if c != nil && strings.TrimSpace(c.CodeIssueDetailAPIVersion) != "" {
		return strings.TrimSpace(c.CodeIssueDetailAPIVersion)
	}
	return DefaultCodeIssueDetailAPIVersion
}

type codeIssueDetailResponse struct {
	Data codeIssueDetail `json:"data"`
}

type codeIssueDetail struct {
	ID         string               `json:"id"`
	Type       string               `json:"type"`
	Attributes codeIssueDetailAttrs `json:"attributes"`
}

type codeIssueDetailAttrs struct {
	Fingerprint        string `json:"fingerprint"`
	FingerprintVersion string `json:"fingerprintVersion"`
}
