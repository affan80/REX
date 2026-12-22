// Package upload implements streaming artifact upload with SHA-256 on the stream
// (ADR-0006 condition 7). The artifact is never parsed; bytes are tee'd through a
// SHA-256 hasher and sent to the API in constant memory.
package upload

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
)

// Result is the outcome of an upload: the SHA-256 hash and any error.
type Result struct {
	SHA256 string
	Size   int64
}

// Stream uploads a file to the API, computing SHA-256 on the stream in bounded memory.
// The file is never fully loaded into memory; it is read in chunks and tee'd through
// the hasher. CGO_ENABLED=0 and the standard library's crypto/sha256 are used (condition 5).
func Stream(url, token, filePath string) (*Result, error) {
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

	req, err := http.NewRequest("PUT", url, teeReader)
	if err != nil {
		return nil, fmt.Errorf("cannot create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	req.ContentLength = info.Size()

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upload failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("upload rejected: HTTP %d", resp.StatusCode)
	}

	return &Result{
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
		Size:   info.Size(),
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
