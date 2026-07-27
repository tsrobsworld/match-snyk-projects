package snyk

import (
	"context"
	"fmt"
	"strings"
)

// ListGroupOrgs returns all organizations in a Snyk group.
func (c *Client) ListGroupOrgs(ctx context.Context, groupID string) ([]Org, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return nil, fmt.Errorf("snyk: group id is required")
	}

	path := fmt.Sprintf("/rest/groups/%s/orgs", groupID)
	query := versionQuery(c.APIVersion)
	query.Set("limit", defaultListLimit)
	return c.collectOrgPages(ctx, path, query)
}
