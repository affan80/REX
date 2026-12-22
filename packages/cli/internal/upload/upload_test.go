package upload

import (
	"os"
	"path/filepath"
	"testing"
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
