package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMajorMatchesAPI(t *testing.T) {
	// Condition 8: the CLI's major version equals the API major version.
	if !MajorMatches() {
		t.Errorf("CLI major %d does not match API major %d", Major(Version), Major(APIVersion))
	}
}

func TestMajorIsOne(t *testing.T) {
	// The API is currently v1, so the CLI major must be 1.
	if Major(Version) != 1 {
		t.Errorf("expected CLI major 1, got %d", Major(Version))
	}
}

func TestMajorParsesVersion(t *testing.T) {
	tests := []struct {
		input string
		want  int
	}{
		{"1.0.0", 1},
		{"2.3.4", 2},
		{"10.0.0", 10},
		{"", 0},
		{"invalid", 0},
	}
	for _, tt := range tests {
		got := Major(tt.input)
		if got != tt.want {
			t.Errorf("Major(%q) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

func TestVersionFileMatchesConst(t *testing.T) {
	// The release preflight (scripts/release.py) reads packages/cli/version.txt; it must carry
	// exactly the version compiled into the binary, or a release would ship a stale manifest.
	data, err := os.ReadFile(filepath.Join("..", "..", "version.txt"))
	if err != nil {
		t.Fatalf("version.txt is missing: %v", err)
	}
	if got := strings.TrimSpace(string(data)); got != Version {
		t.Errorf("version.txt holds %q but the binary reports %q", got, Version)
	}
}
