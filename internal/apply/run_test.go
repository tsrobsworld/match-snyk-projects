package apply_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/apply"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/manifest"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

const testAPIVersion = "2024-10-15"

func TestRun_dryRun(t *testing.T) {
	in := writeManifest(t)

	var deleteCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/targets/src-1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls++
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newTestClient(t, srv)
	var out strings.Builder
	if err := apply.Run(context.Background(), apply.Options{
		Config: config.Apply{
			Input:          in,
			Action:         config.ActionDelete,
			SnykTenant:     srv.URL,
			SnykAPIVersion: testAPIVersion,
		},
		Snyk:   client,
		Stdout: &out,
	}); err != nil {
		t.Fatal(err)
	}

	if deleteCalls != 0 {
		t.Errorf("DELETE calls = %d, want 0", deleteCalls)
	}
	if !strings.Contains(out.String(), "would delete") {
		t.Errorf("output = %q", out.String())
	}
}

func TestRun_confirmDeletes(t *testing.T) {
	in := writeManifest(t)

	var deleteCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/targets/src-1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls++
			w.WriteHeader(http.StatusNoContent)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newTestClient(t, srv)
	if err := apply.Run(context.Background(), apply.Options{
		Config: config.Apply{
			Input:          in,
			Action:         config.ActionDelete,
			Confirm:        true,
			SnykTenant:     srv.URL,
			SnykAPIVersion: testAPIVersion,
		},
		Snyk:   client,
		Stdout: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}

	if deleteCalls != 1 {
		t.Errorf("DELETE calls = %d, want 1", deleteCalls)
	}

	m, err := manifest.Read(in)
	if err != nil {
		t.Fatal(err)
	}
	if m.Targets[0].Status != manifest.StatusDeleted {
		t.Errorf("status = %q, want deleted", m.Targets[0].Status)
	}
}

func TestRun_confirmDeactivates(t *testing.T) {
	in := writeManifest(t)

	var deactivateCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/projects", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"jsonapi":{"version":"1.0"},
			"data":[{"type":"project","id":"proj-1"}],
			"links":{}
		}`))
	})
	mux.HandleFunc("/v1/org/org-1/project/proj-1/deactivate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			deactivateCalls++
			w.WriteHeader(http.StatusOK)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newTestClient(t, srv)
	if err := apply.Run(context.Background(), apply.Options{
		Config: config.Apply{
			Input:          in,
			Action:         config.ActionDeactivate,
			Confirm:        true,
			SnykTenant:     srv.URL,
			SnykAPIVersion: testAPIVersion,
		},
		Snyk:   client,
		Stdout: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}

	if deactivateCalls != 1 {
		t.Errorf("deactivate calls = %d, want 1", deactivateCalls)
	}

	m, err := manifest.Read(in)
	if err != nil {
		t.Fatal(err)
	}
	if m.Targets[0].Status != manifest.StatusDeactivated {
		t.Errorf("status = %q, want deactivated", m.Targets[0].Status)
	}
}

func TestRun_deactivateDryRun(t *testing.T) {
	in := writeManifest(t)

	var deactivateCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/projects", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"jsonapi":{"version":"1.0"},
			"data":[{"type":"project","id":"proj-1"}],
			"links":{}
		}`))
	})
	mux.HandleFunc("/v1/org/org-1/project/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			deactivateCalls++
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newTestClient(t, srv)
	var out strings.Builder
	if err := apply.Run(context.Background(), apply.Options{
		Config: config.Apply{
			Input:          in,
			Action:         config.ActionDeactivate,
			SnykTenant:     srv.URL,
			SnykAPIVersion: testAPIVersion,
		},
		Snyk:   client,
		Stdout: &out,
	}); err != nil {
		t.Fatal(err)
	}

	if deactivateCalls != 0 {
		t.Errorf("deactivate calls = %d, want 0", deactivateCalls)
	}
	if !strings.Contains(out.String(), "would deactivate") {
		t.Errorf("output = %q", out.String())
	}
}

func TestRun_confirmActivates(t *testing.T) {
	in := writeDeactivatedManifest(t)

	var activateCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/orgs/org-1/projects", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"jsonapi":{"version":"1.0"},
			"data":[{"type":"project","id":"proj-1"}],
			"links":{}
		}`))
	})
	mux.HandleFunc("/v1/org/org-1/project/proj-1/activate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			activateCalls++
			w.WriteHeader(http.StatusOK)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newTestClient(t, srv)
	if err := apply.Run(context.Background(), apply.Options{
		Config: config.Apply{
			Input:          in,
			Action:         config.ActionActivate,
			Confirm:        true,
			SnykTenant:     srv.URL,
			SnykAPIVersion: testAPIVersion,
		},
		Snyk:   client,
		Stdout: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}

	if activateCalls != 1 {
		t.Errorf("activate calls = %d, want 1", activateCalls)
	}

	m, err := manifest.Read(in)
	if err != nil {
		t.Fatal(err)
	}
	if m.Targets[0].Status != manifest.StatusPending {
		t.Errorf("status = %q, want pending", m.Targets[0].Status)
	}
}

func writeDeactivatedManifest(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	m := &manifest.Manifest{
		Version:     manifest.CurrentVersion,
		GeneratedAt: time.Now().UTC(),
		SnykTenant:  "api.snyk.io",
		Scope:       config.ScopeOrg,
		Integration: "github-cloud-app",
		Targets: []manifest.Target{
			{
				SnykOrgID:      "org-1",
				RemoveTargetID: "src-1",
				KeepTargetID:   "dest-1",
				URL:            "https://github.com/acme/repo",
				Status:         manifest.StatusDeactivated,
			},
		},
	}
	if err := manifest.Write(path, m); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeManifest(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	m := &manifest.Manifest{
		Version:     manifest.CurrentVersion,
		GeneratedAt: time.Now().UTC(),
		SnykTenant:  "api.snyk.io",
		Scope:       config.ScopeOrg,
		Integration: "github-cloud-app",
		Targets: []manifest.Target{
			{
				SnykOrgID:      "org-1",
				RemoveTargetID: "src-1",
				KeepTargetID:   "dest-1",
				URL:            "https://github.com/acme/repo",
				Status:         manifest.StatusPending,
			},
		},
	}
	if err := manifest.Write(path, m); err != nil {
		t.Fatal(err)
	}
	return path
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
