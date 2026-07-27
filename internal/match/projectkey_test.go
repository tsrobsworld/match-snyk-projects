package match_test

import (
	"testing"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/match"
)

func TestProjectMatchKey(t *testing.T) {
	tests := []struct {
		name    string
		repoKey string
		want    string
	}{
		{
			name:    "tsrobsworld/collect-snyk-csv-report(main):requirements.txt",
			repoKey: "tsrobsworld/collect-snyk-csv-report",
			want:    "(main):requirements.txt",
		},
		{
			name:    "tsrobsworld/collect-snyk-csv-report(main)",
			repoKey: "tsrobsworld/collect-snyk-csv-report",
			want:    "(main)",
		},
	}

	for _, tc := range tests {
		got := match.ProjectMatchKey(tc.name, tc.repoKey)
		if got != tc.want {
			t.Errorf("ProjectMatchKey(%q, %q) = %q, want %q", tc.name, tc.repoKey, got, tc.want)
		}
	}
}
