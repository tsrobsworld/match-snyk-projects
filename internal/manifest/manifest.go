package manifest

import (
	"time"
)

// CurrentVersion is the only supported manifest schema version.
const CurrentVersion = 2

// Status is the lifecycle state of a manifest target entry.
type Status string

const (
	StatusPending     Status = "pending"
	StatusDeleted     Status = "deleted"
	StatusDeactivated Status = "deactivated"
	StatusFailed      Status = "failed"
	StatusSkipped     Status = "skipped"
)

// Valid reports whether s is a known status value.
func (s Status) Valid() bool {
	switch s {
	case StatusPending, StatusDeleted, StatusDeactivated, StatusFailed, StatusSkipped:
		return true
	default:
		return false
	}
}

// Manifest is the discover → apply contract (schema v2).
type Manifest struct {
	Version                int       `json:"version"`
	GeneratedAt            time.Time `json:"generated_at"`
	SnykTenant             string    `json:"snyk_tenant"`
	Scope                  string    `json:"scope"`
	SnykGroupID            string    `json:"snyk_group_id,omitempty"`
	Integration            string    `json:"integration,omitempty"`
	SourceIntegration      string    `json:"source_integration,omitempty"`
	DestinationIntegration string    `json:"destination_integration,omitempty"`
	Targets                []Target  `json:"targets"`
	Summary                Summary   `json:"summary"`
}

// Target is one duplicate target to remove, paired with the keeper for the same repo key.
type Target struct {
	SnykOrgID             string              `json:"snyk_org_id"`
	SnykOrgName           string              `json:"snyk_org_name,omitempty"`
	RepoKey               string              `json:"repo_key"`
	RemoveTargetID        string              `json:"remove_target_id"`
	RemoveIntegrationID   string              `json:"remove_integration_id"`
	RemoveIntegrationType string              `json:"remove_integration_type"`
	RemoveDisplayName     string              `json:"remove_display_name,omitempty"`
	RemoveURL             string              `json:"remove_url,omitempty"`
	RemoveProjects        []ProjectEntry      `json:"remove_projects,omitempty"`
	KeepTargetID          string              `json:"keep_target_id"`
	KeepIntegrationID     string              `json:"keep_integration_id"`
	KeepIntegrationType   string              `json:"keep_integration_type"`
	KeepDisplayName       string              `json:"keep_display_name,omitempty"`
	KeepURL               string              `json:"keep_url,omitempty"`
	KeepProjects          []ProjectEntry      `json:"keep_projects,omitempty"`
	ProjectComparisons    []ProjectComparison `json:"project_comparisons,omitempty"`
	URL                   string              `json:"url"`
	DisplayName           string              `json:"display_name,omitempty"`
	Status                Status              `json:"status"`
	Error                 *string             `json:"error"`
	AppliedAt             *time.Time          `json:"applied_at"`
}

// ProjectEntry summarizes a Snyk project on a target.
type ProjectEntry struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Product string `json:"product"`
}

// ProjectComparison pairs matching projects and their matched open issues.
type ProjectComparison struct {
	ProjectMatchKey   string            `json:"project_match_key"`
	Product           string            `json:"product"`
	RemoveProjectID   string            `json:"remove_project_id"`
	RemoveProjectName string            `json:"remove_project_name"`
	KeepProjectID     string            `json:"keep_project_id"`
	KeepProjectName   string            `json:"keep_project_name"`
	MatchedIssues     []IssueComparison `json:"matched_issues"`
}

// IssueComparison pairs issues from remove and keep projects.
// key is attributes.key for SCA and fingerprint for SAST.
type IssueComparison struct {
	Key         string       `json:"key"`
	RemoveIssue *IssueDetail `json:"remove_issue,omitempty"`
	KeepIssue   *IssueDetail `json:"keep_issue,omitempty"`
}

// IssueDetail holds migration-relevant issue fields from the REST API.
type IssueDetail struct {
	ID               string     `json:"id"`
	Key              string     `json:"key"`
	Fingerprint      string     `json:"fingerprint,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	LastIntroducedAt *time.Time `json:"last_introduced_at,omitempty"`
	OrgID            string     `json:"org_id"`
	ProjectID        string     `json:"project_id"`
}

// Summary holds aggregate counts for reporting.
type Summary struct {
	OrgsScanned                   int `json:"orgs_scanned"`
	OrgsSkippedMissingIntegration int `json:"orgs_skipped_missing_integration"`
	TargetsScanned                int `json:"targets_scanned"`
	TargetsSkippedNoMatchKey      int `json:"targets_skipped_no_match_key"`
	DuplicateMatches              int `json:"duplicate_matches"`
	TargetsDeactivated            int `json:"targets_deactivated,omitempty"`
	TargetsDeleted                int `json:"targets_deleted"`
	TargetsFailed                 int `json:"targets_failed"`
	TargetsSkipped                int `json:"targets_skipped,omitempty"`
}

// Validate checks manifest version and target statuses.
func (m *Manifest) Validate() error {
	if m == nil {
		return ErrNilManifest
	}
	if m.Version != CurrentVersion {
		return ErrUnsupportedVersion
	}
	for i := range m.Targets {
		if !m.Targets[i].Status.Valid() {
			return ErrInvalidStatus
		}
	}
	return nil
}

// RecomputeSummary updates summary counts from target statuses.
func (m *Manifest) RecomputeSummary() {
	if m == nil {
		return
	}
	var deleted, deactivated, failed, skipped int
	for _, t := range m.Targets {
		switch t.Status {
		case StatusDeleted:
			deleted++
		case StatusDeactivated:
			deactivated++
		case StatusFailed:
			failed++
		case StatusSkipped:
			skipped++
		}
	}
	m.Summary.DuplicateMatches = len(m.Targets)
	m.Summary.TargetsDeleted = deleted
	m.Summary.TargetsDeactivated = deactivated
	m.Summary.TargetsFailed = failed
	m.Summary.TargetsSkipped = skipped
}
