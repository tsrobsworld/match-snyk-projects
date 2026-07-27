package match

import "strings"

// ProjectMatchKey returns the manifest suffix used to pair projects on both targets.
func ProjectMatchKey(projectName, repoKey string) string {
	projectName = strings.TrimSpace(projectName)
	repoKey = strings.TrimSpace(repoKey)
	if projectName == "" {
		return ""
	}
	if repoKey != "" && strings.HasPrefix(projectName, repoKey) {
		return strings.TrimSpace(strings.TrimPrefix(projectName, repoKey))
	}
	if idx := strings.Index(projectName, "("); idx >= 0 {
		return projectName[idx:]
	}
	if idx := strings.LastIndex(projectName, ":"); idx >= 0 {
		return projectName[idx:]
	}
	return projectName
}
