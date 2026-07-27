package match

import (
	"net/url"
	"strings"
)

const integrationCLI = "cli"

// RepoKeyFromSCMURL derives org/repo from an SCM target URL.
func RepoKeyFromSCMURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}

	path := strings.TrimSuffix(u.Path, "/")
	path = strings.TrimSuffix(path, ".git")
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return "", false
	}

	return normalizeRepoKey(path)
}

// RepoKeyFromCLI derives org/repo from a CLI target display name or fallback URL.
func RepoKeyFromCLI(displayName, targetURL string) (string, bool) {
	if key, ok := repoKeyFromDisplayName(displayName); ok {
		return key, true
	}
	if key, ok := RepoKeyFromSCMURL(targetURL); ok {
		return key, true
	}
	return "", false
}

func repoKeyFromDisplayName(displayName string) (string, bool) {
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return "", false
	}

	if strings.Contains(displayName, "://") {
		return RepoKeyFromSCMURL(displayName)
	}

	return normalizeRepoKey(displayName)
}

func normalizeRepoKey(key string) (string, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.TrimSuffix(key, ".git")
	key = strings.Trim(key, "/")
	if key == "" {
		return "", false
	}

	parts := strings.Split(key, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}

	if strings.Contains(parts[0], ".") || strings.Contains(parts[1], " ") {
		return "", false
	}

	return parts[0] + "/" + parts[1], true
}

// IsCLIIntegration reports whether typ is the CLI integration.
func IsCLIIntegration(typ string) bool {
	return strings.EqualFold(strings.TrimSpace(typ), integrationCLI)
}
