package manifest_test

import (
	"testing"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/manifest"
)

func TestNormalizeURL(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{
			in:   "https://github.com/Acme/Repo.git",
			want: "https://github.com/acme/repo",
		},
		{
			in:   "http://github.com/acme/repo/",
			want: "https://github.com/acme/repo",
		},
	}

	for _, tc := range tests {
		got, err := manifest.NormalizeURL(tc.in)
		if err != nil {
			t.Fatalf("NormalizeURL(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("NormalizeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeURL_empty(t *testing.T) {
	_, err := manifest.NormalizeURL("")
	if err != manifest.ErrEmptyURL {
		t.Fatalf("err = %v, want ErrEmptyURL", err)
	}
}
