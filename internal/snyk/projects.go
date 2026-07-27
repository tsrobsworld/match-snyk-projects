package snyk

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// ListProjectsByTarget returns projects belonging to a target.
func (c *Client) ListProjectsByTarget(ctx context.Context, orgID, targetID string) ([]Project, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	targetID = strings.TrimSpace(targetID)
	if orgID == "" || targetID == "" {
		return nil, fmt.Errorf("snyk: org id and target id are required")
	}

	path := fmt.Sprintf("/rest/orgs/%s/projects", orgID)
	query := versionQuery(c.APIVersion)
	query.Set("limit", defaultListLimit)
	query.Add("target_id", targetID)

	return c.collectProjectPages(ctx, path, query)
}

// DeactivateProject disables monitoring for a project via the v1 API.
func (c *Client) DeactivateProject(ctx context.Context, orgID, projectID string) error {
	if c == nil {
		return fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	projectID = strings.TrimSpace(projectID)
	if orgID == "" || projectID == "" {
		return fmt.Errorf("snyk: org id and project id are required")
	}

	path := fmt.Sprintf("/v1/org/%s/project/%s/deactivate", orgID, projectID)
	return c.postV1NoContent(ctx, path)
}

// ActivateProject re-enables monitoring for a project via the v1 API.
func (c *Client) ActivateProject(ctx context.Context, orgID, projectID string) error {
	if c == nil {
		return fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	projectID = strings.TrimSpace(projectID)
	if orgID == "" || projectID == "" {
		return fmt.Errorf("snyk: org id and project id are required")
	}

	path := fmt.Sprintf("/v1/org/%s/project/%s/activate", orgID, projectID)
	return c.postV1NoContent(ctx, path)
}

func (c *Client) collectProjectPages(ctx context.Context, firstPath string, firstQuery url.Values) ([]Project, error) {
	var all []Project
	path := firstPath
	query := cloneValues(firstQuery)

	for {
		var page projectListPage
		if err := c.getJSON(ctx, path, query, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)

		var done bool
		var err error
		path, query, done, err = c.nextPageRequest(firstQuery, page.Links.Next)
		if err != nil {
			return nil, err
		}
		if done {
			return all, nil
		}
	}
}
