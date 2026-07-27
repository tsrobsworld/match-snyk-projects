package snyk_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

const testAPIVersion = "2024-10-15"

func TestListProjectsByTarget_andDeactivate(t *testing.T) {
	var deactivateCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/projects", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("target_id") != "target-1" {
			t.Errorf("target_id = %q", r.URL.Query().Get("target_id"))
		}
		_, _ = w.Write([]byte(`{
			"jsonapi":{"version":"1.0"},
			"data":[
				{"type":"project","id":"proj-1"},
				{"type":"project","id":"proj-2"}
			],
			"links":{}
		}`))
	})
	mux.HandleFunc("/v1/org/org-1/project/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/deactivate"):
			deactivateCalls++
		case strings.HasSuffix(r.URL.Path, "/activate"):
			// not used in this test
		default:
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newTestClient(t, srv)
	projects, err := client.ListProjectsByTarget(context.Background(), "org-1", "target-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 2 {
		t.Fatalf("projects = %d, want 2", len(projects))
	}

	for _, p := range projects {
		if err := client.DeactivateProject(context.Background(), "org-1", p.ID); err != nil {
			t.Fatalf("DeactivateProject(%s): %v", p.ID, err)
		}
	}
	if deactivateCalls != 2 {
		t.Errorf("deactivate calls = %d, want 2", deactivateCalls)
	}
}

func TestActivateProject(t *testing.T) {
	var activateCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/org/org-1/project/proj-1/activate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			activateCalls++
			w.WriteHeader(http.StatusOK)
		}
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newTestClient(t, srv)
	if err := client.ActivateProject(context.Background(), "org-1", "proj-1"); err != nil {
		t.Fatal(err)
	}
	if activateCalls != 1 {
		t.Errorf("activate calls = %d, want 1", activateCalls)
	}
}

type testToken struct {
	token string
}

func (t *testToken) Authorize(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "token "+t.token)
	return nil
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
