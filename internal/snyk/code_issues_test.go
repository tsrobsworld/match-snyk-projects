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

func TestListOpenIssuesByProject_SAST_enrichesFingerprints(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/issues", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("type") != snyk.IssueTypeCode {
			t.Fatalf("type = %q", r.URL.Query().Get("type"))
		}
		_, _ = w.Write([]byte(`{
			"data": [{
				"id": "issue-1",
				"type": "issue",
				"attributes": {
					"key": "project-scoped-key",
					"created_at": "2024-01-01T00:00:00.000Z",
					"coordinates": [{"last_introduced_at": "2024-02-01T00:00:00.000Z", "state": "open"}]
				},
				"relationships": {
					"organization": {"data": {"id": "org-1", "type": "organization"}},
					"scan_item": {"data": {"id": "proj-1", "type": "project"}}
				}
			}],
			"links": {}
		}`))
	})
	mux.HandleFunc("/rest/orgs/org-1/issues/detail/code/project-scoped-key", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("project_id"); got != "proj-1" {
			t.Fatalf("project_id = %q", got)
		}
		if got := r.URL.Query().Get("version"); got != snyk.DefaultCodeIssueDetailAPIVersion {
			t.Fatalf("version = %q", got)
		}
		_, _ = w.Write([]byte(`{
			"data": {
				"id": "issue-1",
				"type": "code_issue",
				"attributes": {
					"fingerprint": "fp-abc.def",
					"fingerprintVersion": "1"
				}
			}
		}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newIssuesTestClient(t, srv)
	got, err := client.ListOpenIssuesByProject(context.Background(), "org-1", "proj-1", "sast")
	if err != nil {
		t.Fatalf("ListOpenIssuesByProject: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("issues = %+v", got)
	}
	if got[0].Key != "project-scoped-key" {
		t.Fatalf("key = %q", got[0].Key)
	}
	if got[0].Fingerprint != "fp-abc.def" {
		t.Fatalf("fingerprint = %q", got[0].Fingerprint)
	}
	if got[0].MatchKey() != "fp-abc.def" {
		t.Fatalf("MatchKey() = %q", got[0].MatchKey())
	}
	wantIntroduced := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)
	if got[0].LastIntroducedAt == nil || !got[0].LastIntroducedAt.Equal(wantIntroduced) {
		t.Fatalf("last_introduced_at = %+v", got[0].LastIntroducedAt)
	}
}

func TestListOpenIssuesByProject_SAST_skipsMissingDetail(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/issues", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("type") != snyk.IssueTypeCode {
			t.Fatalf("type = %q", r.URL.Query().Get("type"))
		}
		_, _ = w.Write([]byte(`{
			"data": [
				{
					"id": "issue-missing",
					"type": "issue",
					"attributes": {
						"key": "missing-key",
						"created_at": "2024-01-01T00:00:00.000Z",
						"coordinates": [{"last_introduced_at": "2024-02-01T00:00:00.000Z", "state": "open"}]
					},
					"relationships": {
						"organization": {"data": {"id": "org-1", "type": "organization"}},
						"scan_item": {"data": {"id": "proj-1", "type": "project"}}
					}
				},
				{
					"id": "issue-ok",
					"type": "issue",
					"attributes": {
						"key": "ok-key",
						"created_at": "2024-01-02T00:00:00.000Z",
						"coordinates": [{"last_introduced_at": "2024-02-02T00:00:00.000Z", "state": "open"}]
					},
					"relationships": {
						"organization": {"data": {"id": "org-1", "type": "organization"}},
						"scan_item": {"data": {"id": "proj-1", "type": "project"}}
					}
				}
			],
			"links": {}
		}`))
	})
	mux.HandleFunc("/rest/orgs/org-1/issues/detail/code/missing-key", func(w http.ResponseWriter, _ *http.Request) {
		http.NotFound(w, nil)
	})
	mux.HandleFunc("/rest/orgs/org-1/issues/detail/code/ok-key", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"data":{"id":"issue-ok","type":"code_issue","attributes":{"fingerprint":"fp-ok","fingerprintVersion":"1"}}}`)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newIssuesTestClient(t, srv)
	got, err := client.ListOpenIssuesByProject(context.Background(), "org-1", "proj-1", "sast")
	if err != nil {
		t.Fatalf("ListOpenIssuesByProject: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("issues = %+v, want 1 after skipping missing detail", got)
	}
	if got[0].ID != "issue-ok" || got[0].Fingerprint != "fp-ok" {
		t.Fatalf("issue = %+v", got[0])
	}
}

func TestGetCodeIssueFingerprint(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/issues/detail/code/code-key-1", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"data":{"id":"issue-1","type":"code_issue","attributes":{"fingerprint":"fp-1","fingerprintVersion":"1"}}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newIssuesTestClient(t, srv)
	got, err := client.GetCodeIssueFingerprint(context.Background(), "org-1", "proj-1", "code-key-1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "fp-1" {
		t.Fatalf("fingerprint = %q", got)
	}
}

func newIssuesTestClient(t *testing.T, srv *httptest.Server) *snyk.Client {
	t.Helper()
	httpClient := httpx.NewClient(nil)
	httpClient.HTTP = srv.Client()
	client, err := snyk.NewClientWithAuth(srv.URL, "2024-10-15", httpClient, &issuesTestToken{token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	client.IssuesAPIVersion = snyk.DefaultIssuesAPIVersion
	client.CodeIssueDetailAPIVersion = snyk.DefaultCodeIssueDetailAPIVersion
	return client
}
