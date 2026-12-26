// Package upload implements streaming artifact upload with SHA-256 on the stream
// (ADR-0006 condition 7). The artifact is never parsed; bytes are tee'd through a
// SHA-256 hasher and sent to the API in constant memory.
//
// The request goes through the generated client to the route the contract publishes:
// POST /v1/projects/{project_id}/artifacts with the x-rex-artifact-id and
// x-rex-filename headers (issue #269 — the old PUT /v1/artifacts never existed).
package upload

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/affan80/rex/packages/cli/internal/client"
)

// Result is the outcome of an upload: the local streaming SHA-256, the byte count,
// and the SHA-256 the API computed on its side of the same stream.
type Result struct {
	SHA256       string
	Size         int64
	ServerSHA256 string
}

// headerSafe reports whether s can travel in a request header value: printable
// ASCII only. Control characters (CR, LF, tab, other C0/C1, DEL) are refused
// here instead of failing late at the transport with an opaque
// "invalid header field value" — caller input never reaches the header parser
// (issue #428). Non-ASCII names travel fine and are the API's metadata anyway
// (the filename is ignored for type detection, service-kit ingestion.py).
func headerSafe(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Stream uploads a file to the API's published artifact route, computing SHA-256 on
// the stream in bounded memory. The file is never fully loaded into memory; it is
// read in chunks and tee'd through the hasher. CGO_ENABLED=0 and the standard
// library's crypto/sha256 are used (condition 5).
func Stream(apiClient *client.Client, projectID, artifactID, filename, filePath string) (*Result, error) {
	if !headerSafe(artifactID) {
		return nil, fmt.Errorf("invalid artifact id: control characters are not allowed (header-safe value required)")
	}
	if !headerSafe(filename) {
		return nil, fmt.Errorf("invalid filename: control characters are not allowed (header-safe value required)")
	}
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("cannot open file: %w", err)
	}
	defer file.Close()

	// Get file size for the Content-Length header
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot stat file: %w", err)
	}

	// Tee the file through a SHA-256 hasher
	hasher := sha256.New()
	teeReader := io.TeeReader(file, hasher)

	body, err := apiClient.UploadArtifact(projectID, teeReader, info.Size(), artifactID, filename)
	if err != nil {
		return nil, fmt.Errorf("upload rejected: %w", err)
	}

	var uploaded struct {
		ArtifactID string `json:"artifact_id"`
		ProjectID  string `json:"project_id"`
		SHA256     string `json:"sha256"`
		Size       int64  `json:"size"`
		StorageKey string `json:"storage_key"`
	}
	if err := json.Unmarshal(body, &uploaded); err != nil {
		return nil, fmt.Errorf("cannot parse the upload response: %w", err)
	}

	return &Result{
		SHA256:       hex.EncodeToString(hasher.Sum(nil)),
		Size:         info.Size(),
		ServerSHA256: uploaded.SHA256,
	}, nil
}

// HashFile computes SHA-256 of a file without uploading it, in bounded memory.
// Used by tests to verify the streaming hash matches a direct hash.
func HashFile(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}
