package match_test

import (
	"testing"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/match"
)

func TestRepoKeyFromSCMURL(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"https://github.com/tsrobsworld/terraform-provider-acme", "tsrobsworld/terraform-provider-acme", true},
		{"http://github.com/snyk/goof.git", "snyk/goof", true},
		{"https://github.com/Acme/Repo/", "acme/repo", true},
		{"", "", false},
		{"not-a-url", "", false},
	}

	for _, tc := range tests {
		got, ok := match.RepoKeyFromSCMURL(tc.in)
		if ok != tc.ok {
			t.Errorf("RepoKeyFromSCMURL(%q) ok = %v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if got != tc.want {
			t.Errorf("RepoKeyFromSCMURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRepoKeyFromCLI(t *testing.T) {
	tests := []struct {
		displayName string
		targetURL   string
		want        string
		ok          bool
	}{
		{"robthreefold/goofs", "", "robthreefold/goofs", true},
		{"snyk/goof", "http://github.com/snyk/goof.git", "snyk/goof", true},
		{"", "http://github.com/rhicksiii91/goof.git", "rhicksiii91/goof", true},
		{"airflow-snyk-fix-cf056d53970aade890f505c92db9182d-SnykCode", "", "", false},
		{"testproject", "testproject", "", false},
	}

	for _, tc := range tests {
		got, ok := match.RepoKeyFromCLI(tc.displayName, tc.targetURL)
		if ok != tc.ok {
			t.Errorf("RepoKeyFromCLI(%q, %q) ok = %v, want %v", tc.displayName, tc.targetURL, ok, tc.ok)
			continue
		}
		if got != tc.want {
			t.Errorf("RepoKeyFromCLI(%q, %q) = %q, want %q", tc.displayName, tc.targetURL, got, tc.want)
		}
	}
}
