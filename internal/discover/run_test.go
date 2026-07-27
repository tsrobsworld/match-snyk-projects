package discover_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/discover"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/manifest"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

const testAPIVersion = "2024-10-15"

func TestRun_findsCLIDuplicatesWithinIntegration(t *testing.T) {
	runDiscoverTest(t, discoverTestCase{
		integration:     "cli",
		scope:           config.ScopeGroup,
		groupID:         "g1",
		wantMatches:     1,
		wantScanned:     3,
		wantSkippedKey:  1,
		wantRemoveID:    "cli-target-dup",
		wantKeepID:      "cli-target-keep",
		wantRepoKey:     "acme/service-b",
		wantSourceTypes: "cli",
		wantRemoveType:  "cli",
		wantKeepType:    "cli",
	})
}

func TestRun_findsSCMCrossIntegrationMatches(t *testing.T) {
	runDiscoverTest(t, discoverTestCase{
		sourceIntegration:      "github-enterprise",
		destinationIntegration: "github-cloud-app",
		scope:                  config.ScopeGroup,
		groupID:                "g1",
		wantMatches:            1,
		wantScanned:            2,
		wantSkippedKey:         0,
		wantRemoveID:           "scm-source-target",
		wantKeepID:             "scm-dest-target",
		wantRepoKey:            "acme/service-a",
		wantSourceTypes:        "github-enterprise,github-cloud-app",
		wantRemoveType:         "github-enterprise",
		wantKeepType:           "github-cloud-app",
	})
}

func TestRun_orgScope(t *testing.T) {
	runDiscoverTest(t, discoverTestCase{
		integration:     "cli",
		scope:           config.ScopeOrg,
		orgIDs:          []string{"org-1"},
		wantMatches:     1,
		wantScanned:     3,
		wantSkippedKey:  1,
		wantRemoveID:    "cli-target-dup",
		wantKeepID:      "cli-target-keep",
		wantRepoKey:     "acme/service-b",
		wantSourceTypes: "cli",
		wantRemoveType:  "cli",
		wantKeepType:    "cli",
	})
}

func TestRun_skipsOrgMissingIntegration(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/groups/g1/orgs", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(readFixture(t, "orgs.json"))
	})
	mux.HandleFunc("/v1/org/org-1/integrations", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"github": "github-int-id"}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	snykClient := newTestClient(t, srv)
	out := filepath.Join(t.TempDir(), "report.json")
	cfg := config.Discover{
		Scope:                  config.ScopeGroup,
		SnykGroupID:            "g1",
		SnykTenant:             srv.URL,
		SnykAPIVersion:         testAPIVersion,
		SourceIntegration:      "github-enterprise",
		DestinationIntegration: "github-cloud-app",
		SkipIssues:             true,
		Output:                 out,
	}

	if err := discover.Run(context.Background(), discover.Options{
		Config: cfg,
		Snyk:   snykClient,
		Stderr: io.Discard,
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	m, err := manifest.Read(out)
	if err != nil {
		t.Fatal(err)
	}
	if m.Summary.OrgsSkippedMissingIntegration != 1 {
		t.Errorf("orgs_skipped = %d, want 1", m.Summary.OrgsSkippedMissingIntegration)
	}
	if len(m.Targets) != 0 {
		t.Errorf("targets = %d, want 0", len(m.Targets))
	}
}

type discoverTestCase struct {
	integration            string
	sourceIntegration      string
	destinationIntegration string
	scope                  string
	groupID                string
	orgIDs                 []string
	wantMatches            int
	wantScanned            int
	wantSkippedKey         int
	wantRemoveID           string
	wantKeepID             string
	wantRepoKey            string
	wantSourceTypes        string
	wantRemoveType         string
	wantKeepType           string
}

func runDiscoverTest(t *testing.T, tc discoverTestCase) {
	t.Helper()

	targetsFixture := readFixture(t, "targets.json")
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/groups/g1/orgs", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(readFixture(t, "orgs.json"))
	})
	mux.HandleFunc("/v1/org/org-1/integrations", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"cli": "cli-int-id",
			"github-cloud-app": "gca-int-id",
			"github-enterprise": "ghe-int-id"
		}`))
	})
	mux.HandleFunc("/rest/orgs/org-1/targets", func(w http.ResponseWriter, r *http.Request) {
		got := r.URL.Query().Get("source_types")
		if !sourceTypesEqual(got, tc.wantSourceTypes) {
			t.Errorf("source_types = %q, want %q", got, tc.wantSourceTypes)
		}
		_, _ = w.Write(targetsFixture)
	})
	mux.HandleFunc("/rest/orgs/org-1/projects", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[],"links":{}}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	snykClient := newTestClient(t, srv)
	out := filepath.Join(t.TempDir(), "report.json")
	cfg := config.Discover{
		Scope:                  tc.scope,
		SnykGroupID:            tc.groupID,
		OrgIDs:                 tc.orgIDs,
		SnykTenant:             srv.URL,
		SnykAPIVersion:         testAPIVersion,
		Integration:            tc.integration,
		SourceIntegration:      tc.sourceIntegration,
		DestinationIntegration: tc.destinationIntegration,
		SkipIssues:             true,
		Output:                 out,
	}

	if err := discover.Run(context.Background(), discover.Options{
		Config: cfg,
		Snyk:   snykClient,
		Stderr: io.Discard,
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	m, err := manifest.Read(out)
	if err != nil {
		t.Fatal(err)
	}

	if m.Scope != tc.scope {
		t.Errorf("scope = %q, want %q", m.Scope, tc.scope)
	}
	if m.Summary.TargetsScanned != tc.wantScanned {
		t.Errorf("targets_scanned = %d, want %d", m.Summary.TargetsScanned, tc.wantScanned)
	}
	if m.Summary.TargetsSkippedNoMatchKey != tc.wantSkippedKey {
		t.Errorf("targets_skipped_no_match_key = %d, want %d", m.Summary.TargetsSkippedNoMatchKey, tc.wantSkippedKey)
	}
	if m.Summary.DuplicateMatches != tc.wantMatches {
		t.Fatalf("duplicate_matches = %d, want %d", m.Summary.DuplicateMatches, tc.wantMatches)
	}

	match := m.Targets[0]
	if match.RepoKey != tc.wantRepoKey {
		t.Errorf("repo_key = %q, want %q", match.RepoKey, tc.wantRepoKey)
	}
	if match.RemoveTargetID != tc.wantRemoveID {
		t.Errorf("remove_target_id = %q, want %q", match.RemoveTargetID, tc.wantRemoveID)
	}
	if match.KeepTargetID != tc.wantKeepID {
		t.Errorf("keep_target_id = %q, want %q", match.KeepTargetID, tc.wantKeepID)
	}
	if match.RemoveIntegrationType != tc.wantRemoveType {
		t.Errorf("remove_integration_type = %q, want %q", match.RemoveIntegrationType, tc.wantRemoveType)
	}
	if match.KeepIntegrationType != tc.wantKeepType {
		t.Errorf("keep_integration_type = %q, want %q", match.KeepIntegrationType, tc.wantKeepType)
	}
}

func sourceTypesEqual(got, want string) bool {
	gotSet := splitTypes(got)
	wantSet := splitTypes(want)
	if len(gotSet) != len(wantSet) {
		return false
	}
	for k := range wantSet {
		if !gotSet[k] {
			return false
		}
	}
	return true
}

func splitTypes(raw string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out[part] = true
		}
	}
	return out
}

func newTestClient(t *testing.T, srv *httptest.Server) *snyk.Client {
	t.Helper()
	httpClient := httpx.NewClient(nil)
	httpClient.HTTP = srv.Client()
	client, err := snyk.NewClientWithAuth(srv.URL, testAPIVersion, httpClient, &testToken{token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

type testToken struct {
	token string
}

func (t *testToken) Authorize(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "token "+t.token)
	return nil
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "fixtures", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
