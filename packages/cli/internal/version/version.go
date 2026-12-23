// Package version holds the CLI version (ADR-0006 condition 8).
// The CLI's major version equals the API major version, checked by version_test.go.
package version

import "strconv"

// Version is the CLI version. Major must match the API major (currently 1).
const Version = "1.0.0"

// APIVersion is the API version the CLI targets (from docs/api/openapi.json).
const APIVersion = "1.0.1"

// Major returns the major version component.
func Major(v string) int {
	parts := splitVersion(v)
	if len(parts) == 0 {
		return 0
	}
	m, _ := strconv.Atoi(parts[0])
	return m
}

// MajorMatches returns true if the CLI major equals the API major.
func MajorMatches() bool {
	return Major(Version) == Major(APIVersion)
}

func splitVersion(v string) []string {
	var parts []string
	current := ""
	for _, c := range v {
		if c == '.' {
			parts = append(parts, current)
			current = ""
		} else {
			current += string(c)
		}
	}
	if current != "" {
		parts = append(parts, current)
	}
	return parts
}
