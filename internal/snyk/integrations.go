package snyk

import (
	"context"
	"fmt"
	"strings"
)

// ListOrgIntegrations returns integrations for an organization.
func (c *Client) ListOrgIntegrations(ctx context.Context, orgID string) ([]Integration, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, fmt.Errorf("snyk: org id is required")
	}

	integrations, err := c.listOrgIntegrationsREST(ctx, orgID)
	if err == nil {
		return integrations, nil
	}
	if !IsNotFound(err) {
		return nil, err
	}
	return c.listOrgIntegrationsV1(ctx, orgID)
}

// IntegrationTypeToID maps integration type keys to ids for an org.
func IntegrationTypeToID(integrations []Integration) map[string]string {
	out := make(map[string]string, len(integrations))
	for _, i := range integrations {
		typ := strings.TrimSpace(i.Attributes.IntegrationType)
		id := strings.TrimSpace(i.ID)
		if typ != "" && id != "" {
			out[typ] = id
		}
	}
	return out
}

func (c *Client) listOrgIntegrationsREST(ctx context.Context, orgID string) ([]Integration, error) {
	path := fmt.Sprintf("/rest/orgs/%s/integrations", orgID)
	query := versionQuery(c.APIVersion)
	query.Set("limit", defaultListLimit)
	return c.collectIntegrationPages(ctx, path, query)
}

func (c *Client) listOrgIntegrationsV1(ctx context.Context, orgID string) ([]Integration, error) {
	path := fmt.Sprintf("/v1/org/%s/integrations", orgID)
	var raw map[string]string
	if err := c.getV1JSON(ctx, path, &raw); err != nil {
		return nil, err
	}
	return integrationsFromV1Map(raw), nil
}

func integrationsFromV1Map(raw map[string]string) []Integration {
	out := make([]Integration, 0, len(raw))
	for typ, id := range raw {
		id = strings.TrimSpace(id)
		typ = strings.TrimSpace(typ)
		if id == "" || typ == "" {
			continue
		}
		out = append(out, Integration{
			ID:   id,
			Type: "integration",
			Attributes: IntegrationAttributes{
				IntegrationType: typ,
			},
		})
	}
	return out
}
