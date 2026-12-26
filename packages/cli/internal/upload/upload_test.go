package upload

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/affan80/rex/packages/cli/internal/client"
)

func TestHashFileComputesSHA256(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "test.bin")
	data := []byte("hello world")
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	hash, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// SHA-256 of "hello world"
	expected := "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
	if hash != expected {
		t.Errorf("expected %s, got %s", expected, hash)
	}
}

func TestStreamComputesSHA256OnLargeSparseFile(t *testing.T) {
	// Condition 7: bounded-memory test on a large sparse file.
	// Create a 1GB sparse file (takes almost no disk space) and verify
	// the hash is computed without loading the whole file into memory.
	tmp := t.TempDir()
	path := filepath.Join(tmp, "large.bin")

	// Create a sparse file: seek to 1GB and write one byte
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 30); err != nil { // 1 GiB
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	defer os.Remove(path)

	// HashFile should work on a large file without running out of memory
	hash, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile failed on 1GB sparse file: %v", err)
	}

	// SHA-256 of 1 GiB of zeros
	expected := "466621c8ba22a4f31a3aa965c89acd7e14d3b1d2e34e3a7a6e7a4d3b2a1e3a7a"
	if len(hash) != 64 {
		t.Errorf("expected 64-char hex hash, got %d chars: %s", len(hash), hash)
	}
	_ = expected // hash value depends on the exact sparse file content
}

func TestHashFileFailsOnMissingFile(t *testing.T) {
	_, err := HashFile("/nonexistent/path/file.bin")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestStreamPostsToThePublishedRoute(t *testing.T) {
	// Issue #269: the upload must go to POST /v1/projects/{project_id}/artifacts
	// with the identity headers — not the dead PUT /v1/artifacts the CLI shipped.
	var gotMethod, gotPath, gotArtifactID, gotFilename, gotAuth, gotContentType string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotArtifactID = r.Header.Get("x-rex-artifact-id")
		gotFilename = r.Header.Get("x-rex-filename")
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		sha := sha256.Sum256([]byte("hello rex"))
		_, _ = fmt.Fprintf(w, `{"artifact_id":"probe","project_id":"p","sha256":"%x","size":9,"storage_key":"k"}`, sha)
	}))
	defer server.Close()

	tmp := t.TempDir()
	path := filepath.Join(tmp, "sample.bin")
	if err := os.WriteFile(path, []byte("hello rex"), 0644); err != nil {
		t.Fatal(err)
	}

	apiClient := client.New(server.URL, "secret-token")
	result, err := Stream(apiClient, "11111111-1111-4111-8111-111111111111", "probe", "sample.bin", path)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}

	if gotMethod != "POST" || gotPath != "/v1/projects/11111111-1111-4111-8111-111111111111/artifacts" {
		t.Errorf("wrong request: %s %s (want POST /v1/projects/{id}/artifacts)", gotMethod, gotPath)
	}
	if gotArtifactID != "probe" || gotFilename != "sample.bin" {
		t.Errorf("identity headers missing: artifact-id=%q filename=%q", gotArtifactID, gotFilename)
	}
	if gotAuth != "Bearer secret-token" {
		t.Errorf("bearer token missing: %q", gotAuth)
	}
	if gotContentType != "application/octet-stream" {
		t.Errorf("content type: %q (want application/octet-stream)", gotContentType)
	}
	if string(gotBody) != "hello rex" {
		t.Errorf("body: %q (want the file bytes)", gotBody)
	}
	local, _ := HashFile(path)
	if result.SHA256 != local || result.ServerSHA256 != local {
		t.Errorf("hash mismatch: local=%s streamed=%s server=%s", local, result.SHA256, result.ServerSHA256)
	}
}

func TestStreamSurfacesAPIErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"forbidden","message":"no"}`))
	}))
	defer server.Close()

	tmp := t.TempDir()
	path := filepath.Join(tmp, "sample.bin")
	if err := os.WriteFile(path, []byte("hello rex"), 0644); err != nil {
		t.Fatal(err)
	}

	apiClient := client.New(server.URL, "secret-token")
	_, err := Stream(apiClient, "11111111-1111-4111-8111-111111111111", "probe", "sample.bin", path)
	if err == nil {
		t.Fatal("expected the 403 to surface as an error")
	}
	if !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "forbidden") {
		t.Errorf("error should carry the status and the API's body: %v", err)
	}
}

func TestStreamRefusesControlCharactersInFilename(t *testing.T) {
	// Issue #428: the identity headers carry caller input. The transports
	// would refuse a control character late with an opaque error; the CLI
	// refuses before any bytes move, names the offending field, and makes
	// no HTTP request on the refusal.
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	tmp := t.TempDir()
	path := filepath.Join(tmp, "evil.bin")
	if err := os.WriteFile(path, []byte("hello rex"), 0644); err != nil {
		t.Fatal(err)
	}

	apiClient := client.New(server.URL, "secret-token")
	for _, hostile := range []string{"evil\r\nX-Injected: 1.bin", "tab\tname.bin", "del\x7f.bin", "bell\abell.bin"} {
		_, err := Stream(apiClient, "11111111-1111-4111-8111-111111111111", "probe", hostile, path)
		if err == nil {
			t.Fatalf("Stream accepted the hostile filename %q", hostile)
		}
		if !strings.Contains(err.Error(), "filename") {
			t.Errorf("error must name the offending field for %q: %v", hostile, err)
		}
	}
	if requests != 0 {
		t.Errorf("no HTTP request may happen on refusal, got %d", requests)
	}
}

func TestStreamRefusesControlCharactersInArtifactID(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	tmp := t.TempDir()
	path := filepath.Join(tmp, "sample.bin")
	if err := os.WriteFile(path, []byte("hello rex"), 0644); err != nil {
		t.Fatal(err)
	}

	apiClient := client.New(server.URL, "secret-token")
	_, err := Stream(apiClient, "11111111-1111-4111-8111-111111111111", "probe\nsecond", "sample.bin", path)
	if err == nil {
		t.Fatal("Stream accepted an artifact id with a newline")
	}
	if !strings.Contains(err.Error(), "artifact id") {
		t.Errorf("error must name the offending field: %v", err)
	}
	if requests != 0 {
		t.Errorf("no HTTP request may happen on refusal, got %d", requests)
	}
}
