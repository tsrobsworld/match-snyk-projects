package snyk

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	IssueTypePackageVulnerability = "package_vulnerability"
	IssueTypeCode                 = "code"
	DefaultIssuesAPIVersion       = "2024-05-08"
	maxIssuePages                 = 50
)

// IssueRecord holds migration-relevant fields from a Snyk REST issue.
type IssueRecord struct {
	ID               string     `json:"id"`
	Key              string     `json:"key"`
	Fingerprint      string     `json:"fingerprint,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	LastIntroducedAt *time.Time `json:"last_introduced_at,omitempty"`
	OrgID            string     `json:"org_id"`
	ProjectID        string     `json:"project_id"`
}

// MatchKey returns the cross-project issue match key (fingerprint for SAST, attributes.key for SCA).
func (r IssueRecord) MatchKey() string {
	if fp := strings.TrimSpace(r.Fingerprint); fp != "" {
		return fp
	}
	return strings.TrimSpace(r.Key)
}

// ListOpenIssuesByProject returns open issues for the project's product (SCA or SAST only).
func (c *Client) ListOpenIssuesByProject(ctx context.Context, orgID, projectID, product string) ([]IssueRecord, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	projectID = strings.TrimSpace(projectID)
	if orgID == "" || projectID == "" {
		return nil, fmt.Errorf("snyk: org id and project id are required")
	}

	issueType := IssueTypePackageVulnerability
	if strings.EqualFold(strings.TrimSpace(product), "sast") {
		issueType = IssueTypeCode
	}
	records, err := c.listOpenIssuesByProjectAndType(ctx, orgID, projectID, issueType)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(product), "sast") {
		return records, nil
	}
	return c.enrichSASTIssuesWithFingerprints(ctx, orgID, projectID, records)
}

func (c *Client) issuesAPIVersion() string {
	if c != nil && strings.TrimSpace(c.IssuesAPIVersion) != "" {
		return strings.TrimSpace(c.IssuesAPIVersion)
	}
	return DefaultIssuesAPIVersion
}

func (c *Client) listOpenIssuesByProjectAndType(
	ctx context.Context,
	orgID, projectID, issueType string,
) ([]IssueRecord, error) {
	path := fmt.Sprintf("/rest/orgs/%s/issues", orgID)
	firstQuery := versionQuery(c.issuesAPIVersion())
	firstQuery.Set("limit", defaultListLimit)
	firstQuery.Set("status", "open")
	firstQuery.Set("type", issueType)
	firstQuery.Set("scan_item.id", projectID)
	firstQuery.Set("scan_item.type", "project")
	query := cloneValues(firstQuery)

	var records []IssueRecord
	for page := 0; ; page++ {
		if page >= maxIssuePages {
			return records, fmt.Errorf("snyk: issue pagination exceeded %d pages for project %s", maxIssuePages, projectID)
		}

		var page issueListPage
		if err := c.getJSON(ctx, path, query, &page); err != nil {
			return nil, err
		}

		for _, issue := range page.Data {
			records = append(records, issue.toRecord())
		}

		var done bool
		var err error
		path, query, done, err = c.nextPageRequest(firstQuery, page.Links.Next)
		if err != nil {
			return nil, err
		}
		if done {
			return records, nil
		}
	}
}

func (i Issue) toRecord() IssueRecord {
	return IssueRecord{
		ID:               i.ID,
		Key:              strings.TrimSpace(i.Attributes.Key),
		CreatedAt:        i.Attributes.CreatedAt,
		LastIntroducedAt: i.Attributes.lastIntroducedAt(),
		OrgID:            i.Relationships.Organization.Data.ID,
		ProjectID:        i.Relationships.ScanItem.Data.ID,
	}
}

func (a IssueAttributes) lastIntroducedAt() *time.Time {
	var latest *time.Time
	for _, coord := range a.Coordinates {
		if coord.LastIntroducedAt == nil {
			continue
		}
		if latest == nil || coord.LastIntroducedAt.After(*latest) {
			t := *coord.LastIntroducedAt
			latest = &t
		}
	}
	return latest
}

type issueListPage struct {
	Data  []Issue   `json:"data"`
	Links pageLinks `json:"links"`
}

// Issue is a Snyk REST issue record.
type Issue struct {
	ID            string             `json:"id"`
	Type          string             `json:"type"`
	Attributes    IssueAttributes    `json:"attributes"`
	Relationships IssueRelationships `json:"relationships"`
}

// IssueAttributes holds issue metadata from the REST API.
type IssueAttributes struct {
	Key         string            `json:"key"`
	CreatedAt   time.Time         `json:"created_at"`
	Coordinates []IssueCoordinate `json:"coordinates"`
	Status      string            `json:"status"`
	Type        string            `json:"type"`
}

// IssueCoordinate holds coordinate-level issue metadata.
type IssueCoordinate struct {
	LastIntroducedAt *time.Time `json:"last_introduced_at,omitempty"`
	State            string     `json:"state"`
}

// IssueRelationships holds issue relationship links.
type IssueRelationships struct {
	Organization IssueRelationship `json:"organization"`
	ScanItem     IssueRelationship `json:"scan_item"`
}

// IssueRelationship is a JSON:API relationship object.
type IssueRelationship struct {
	Data IssueRelationshipRef `json:"data"`
}

// IssueRelationshipRef is a JSON:API relationship resource identifier.
type IssueRelationshipRef struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}
