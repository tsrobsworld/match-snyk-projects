package snyk_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

func TestListOpenIssuesByProject_preservesFiltersAcrossPages(t *testing.T) {
	var pageNum int
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/issues", func(w http.ResponseWriter, r *http.Request) {
		pageNum++
		if got := r.URL.Query().Get("scan_item.id"); got != "proj-1" {
			t.Errorf("page %d scan_item.id = %q, want proj-1", pageNum, got)
		}
		if got := r.URL.Query().Get("type"); got != snyk.IssueTypePackageVulnerability {
			t.Errorf("page %d type = %q, want package_vulnerability", pageNum, got)
		}

		next := ""
		if pageNum == 1 {
			next = "/rest/orgs/org-1/issues?version=2024-05-08&starting_after=cursor-1"
		}
		_, _ = fmt.Fprintf(w, `{
			"data": [{
				"id": "issue-%d",
				"type": "issue",
				"attributes": {
					"key": "key-%d",
					"created_at": "2024-01-01T00:00:00.000Z",
					"coordinates": [{"last_introduced_at": "2024-02-01T00:00:00.000Z", "state": "open"}]
				},
				"relationships": {
					"organization": {"data": {"id": "org-1", "type": "organization"}},
					"scan_item": {"data": {"id": "proj-1", "type": "project"}}
				}
			}],
			"links": {"next": %q}
		}`, pageNum, pageNum, next)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	httpClient := httpx.NewClient(nil)
	httpClient.HTTP = srv.Client()

	client, err := snyk.NewClientWithAuth(srv.URL, "2024-10-15", httpClient, &issuesTestToken{token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	client.IssuesAPIVersion = snyk.DefaultIssuesAPIVersion

	got, err := client.ListOpenIssuesByProject(context.Background(), "org-1", "proj-1", "sca")
	if err != nil {
		t.Fatalf("ListOpenIssuesByProject: %v", err)
	}
	if pageNum != 2 {
		t.Fatalf("pages fetched = %d, want 2", pageNum)
	}
	if len(got) != 2 || got[0].Key != "key-1" || got[1].Key != "key-2" {
		t.Fatalf("issues = %+v", got)
	}
}

func TestListOpenIssuesByProject_filtersByType(t *testing.T) {
	var calls []string
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/issues", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Query().Get("type"))
		_, _ = w.Write([]byte(`{
			"data": [{
				"id": "issue-1",
				"type": "issue",
				"attributes": {
					"key": "sca-key",
					"created_at": "2024-01-01T00:00:00.000Z",
					"coordinates": [{"last_introduced_at": "2024-03-01T00:00:00.000Z", "state": "open"}]
				},
				"relationships": {
					"organization": {"data": {"id": "org-1", "type": "organization"}},
					"scan_item": {"data": {"id": "proj-1", "type": "project"}}
				}
			}],
			"links": {}
		}`))
	})
	mux.HandleFunc("/rest/orgs/org-1/issues/detail/code/sca-key", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"data": {
				"id": "issue-1",
				"type": "code_issue",
				"attributes": {"fingerprint": "fp-sast", "fingerprintVersion": "1"}
			}
		}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	httpClient := httpx.NewClient(nil)
	httpClient.HTTP = srv.Client()

	client, err := snyk.NewClientWithAuth(srv.URL, "2024-10-15", httpClient, &issuesTestToken{token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	client.IssuesAPIVersion = snyk.DefaultIssuesAPIVersion
	client.CodeIssueDetailAPIVersion = snyk.DefaultCodeIssueDetailAPIVersion

	got, err := client.ListOpenIssuesByProject(context.Background(), "org-1", "proj-1", "sca")
	if err != nil {
		t.Fatalf("ListOpenIssuesByProject: %v", err)
	}

	if len(calls) != 1 {
		t.Fatalf("issue API calls = %d, want 1", len(calls))
	}
	if calls[0] != snyk.IssueTypePackageVulnerability {
		t.Fatalf("calls = %v", calls)
	}
	if len(got) != 1 {
		t.Fatalf("issues = %+v", got)
	}
	if got[0].OrgID != "org-1" || got[0].ProjectID != "proj-1" {
		t.Fatalf("relationships = %+v", got[0])
	}
	wantIntroduced := time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)
	if got[0].LastIntroducedAt == nil || !got[0].LastIntroducedAt.Equal(wantIntroduced) {
		t.Fatalf("last_introduced_at = %+v, want %v", got[0].LastIntroducedAt, wantIntroduced)
	}

	_, err = client.ListOpenIssuesByProject(context.Background(), "org-1", "proj-2", "sast")
	if err != nil {
		t.Fatalf("ListOpenIssuesByProject sast: %v", err)
	}
	if len(calls) != 2 || calls[1] != snyk.IssueTypeCode {
		t.Fatalf("calls after sast = %v", calls)
	}
}

type issuesTestToken struct {
	token string
}

func (t *issuesTestToken) Authorize(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "token "+t.token)
	return nil
}
