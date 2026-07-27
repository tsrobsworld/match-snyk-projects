package snyk

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// ListTargets returns targets for an organization, optionally filtered by source_types.
func (c *Client) ListTargets(ctx context.Context, orgID string, sourceTypes ...string) ([]Target, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, fmt.Errorf("snyk: org id is required")
	}

	path := fmt.Sprintf("/rest/orgs/%s/targets", orgID)
	query := versionQuery(c.APIVersion)
	query.Set("limit", defaultListLimit)
	query.Set("exclude_empty", "false")
	if len(sourceTypes) > 0 {
		types := make([]string, 0, len(sourceTypes))
		for _, t := range sourceTypes {
			t = strings.TrimSpace(t)
			if t != "" {
				types = append(types, t)
			}
		}
		if len(types) > 0 {
			query.Set("source_types", strings.Join(types, ","))
		}
	}

	return c.collectTargetPages(ctx, path, query)
}

// DeleteTarget removes a target and its projects from an organization.
func (c *Client) DeleteTarget(ctx context.Context, orgID, targetID string) error {
	if c == nil {
		return fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	targetID = strings.TrimSpace(targetID)
	if orgID == "" || targetID == "" {
		return fmt.Errorf("snyk: org id and target id are required")
	}

	path := fmt.Sprintf("/rest/orgs/%s/targets/%s", orgID, targetID)
	req, err := c.newRequest(ctx, http.MethodDelete, path, versionQuery(c.APIVersion))
	if err != nil {
		return err
	}
	return c.doNoContent(ctx, req)
}

// TargetIntegrationID returns the integration id linked to a target.
func TargetIntegrationID(t Target) string {
	if t.Relationships == nil || t.Relationships.Integration == nil ||
		t.Relationships.Integration.Data == nil {
		return ""
	}
	return strings.TrimSpace(t.Relationships.Integration.Data.ID)
}

// TargetIntegrationType returns the integration type from target relationships.
func TargetIntegrationType(t Target) string {
	if t.Relationships == nil || t.Relationships.Integration == nil ||
		t.Relationships.Integration.Data == nil {
		return ""
	}
	typ := strings.TrimSpace(t.Relationships.Integration.Data.Attributes.IntegrationType)
	if typ != "" {
		return typ
	}
	return ""
}
