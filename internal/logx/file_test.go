package logx

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreOrRemoveFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, ".domain")

	// Restore writes the old value plus a trailing newline.
	if err := RestoreOrRemoveFile("dns.example.com", target); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "dns.example.com\n" {
		t.Fatalf("content = %q", data)
	}

	// An empty old value removes the file.
	if err := RestoreOrRemoveFile("", target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("target still exists: %v", err)
	}

	// Removing a missing file is fine (rm -f).
	if err := RestoreOrRemoveFile("", target); err != nil {
		t.Fatal(err)
	}

	// An empty target is a no-op.
	if err := RestoreOrRemoveFile("x", ""); err != nil {
		t.Fatal(err)
	}
}
