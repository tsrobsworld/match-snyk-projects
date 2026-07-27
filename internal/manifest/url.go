package manifest

import (
	"net/url"
	"strings"
)

// NormalizeURL canonicalizes SCM repo URLs for matching.
func NormalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrEmptyURL
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", ErrEmptyURL
	}

	u.Host = strings.ToLower(u.Host)
	u.Scheme = "https"
	u.Fragment = ""
	u.RawQuery = ""

	path := strings.TrimSuffix(u.Path, "/")
	path = strings.TrimSuffix(path, ".git")
	if path == "" {
		path = "/"
	}
	u.Path = strings.ToLower(path)

	return u.String(), nil
}
