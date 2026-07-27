package snyk

import (
	"fmt"
	"net/url"
	"strings"
)

var regionCodeToHost = map[string]string{
	"SNYK-US-01":  "api.snyk.io",
	"SNYK-US-02":  "api.us.snyk.io",
	"SNYK-EU-01":  "api.eu.snyk.io",
	"SNYK-AU-01":  "api.au.snyk.io",
	"SNYK-GOV-01": "api.snykgov.io",
}

// NormalizeAPIBase parses a regional Snyk API base from CLI flags or SNYK_API.
func NormalizeAPIBase(input string) (*url.URL, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, fmt.Errorf("snyk: API base is required")
	}

	if host, ok := regionCodeToHost[strings.ToUpper(input)]; ok {
		input = host
	}

	if !strings.HasPrefix(input, "http://") && !strings.HasPrefix(input, "https://") {
		input = "https://" + strings.TrimPrefix(strings.TrimPrefix(input, "https://"), "http://")
	}

	u, err := url.Parse(input)
	if err != nil {
		return nil, fmt.Errorf("snyk: parse API base: %w", err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("snyk: API base %q has no hostname", input)
	}

	u.Path = strings.TrimSuffix(u.Path, "/")
	switch {
	case strings.HasSuffix(u.Path, "/rest"):
		u.Path = strings.TrimSuffix(u.Path, "/rest")
	case strings.HasSuffix(u.Path, "/v1"):
		u.Path = strings.TrimSuffix(u.Path, "/v1")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.Fragment = ""
	u.RawQuery = ""

	if u.Scheme == "" {
		u.Scheme = "https"
	}

	return u, nil
}

// APIHost returns the hostname for a normalized API base.
func APIHost(base *url.URL) string {
	if base == nil {
		return ""
	}
	return base.Host
}

// OAuthTokenURL returns the OAuth2 token endpoint for a regional API host.
func OAuthTokenURL(apiBase *url.URL) string {
	if apiBase == nil || apiBase.Host == "" {
		return ""
	}
	return apiBase.Scheme + "://" + apiBase.Host + "/oauth2/token"
}

// IsGovTenant reports whether tenant resolves to api.snykgov.io.
func IsGovTenant(tenant string) bool {
	base, err := NormalizeAPIBase(tenant)
	if err != nil {
		return false
	}
	return strings.EqualFold(APIHost(base), "api.snykgov.io")
}
