package snyk

import (
	"net/url"
	"testing"
)

func TestMergeValues_keepsBaseFiltersAndCursor(t *testing.T) {
	base := url.Values{}
	base.Set("version", "2024-10-15")
	base.Set("source_types", "github,github-enterprise")
	base.Set("limit", defaultListLimit)

	page := url.Values{}
	page.Set("starting_after", "v1.abc")
	page.Set("source_types[0]", "github")
	page.Set("source_types[1]", "github-enterprise")

	merged := mergeValues(base, page)

	if got := merged.Get("source_types"); got != "github,github-enterprise" {
		t.Errorf("source_types = %q", got)
	}
	if got := merged.Get("starting_after"); got != "v1.abc" {
		t.Errorf("starting_after = %q", got)
	}
	if merged.Get("source_types[0]") != "" {
		t.Errorf("unexpected source_types[0] in merged query")
	}
}
