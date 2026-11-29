package install

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestDefaultGoBuilderAtomic (M11): a failed build must leave the
// live binary intact (never truncated in place), a successful
// build lands the new binary, and no build temp files remain.
func TestDefaultGoBuilderAtomic(t *testing.T) {
	goBinary := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBinary); err != nil {
		t.Skipf("go toolchain not found at %s: %v", goBinary, err)
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module example.com/buildtest\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	goodMain := "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"built\") }\n"
	destDir := t.TempDir()
	dest := filepath.Join(destDir, "5gpn-go")
	if err := os.WriteFile(dest, []byte("old-binary\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// A broken package must fail AND leave the live binary intact.
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n\nfunc main() { syntax error }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := DefaultGoBuilder(ctx, goBinary, src, ".", dest); err == nil {
		t.Fatal("building a broken package should fail")
	}
	if got, _ := os.ReadFile(dest); string(got) != "old-binary\n" {
		t.Errorf("failed build truncated the live binary: %q", got)
	}
	// A good package builds and replaces the live binary.
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(goodMain), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := DefaultGoBuilder(ctx, goBinary, src, ".", dest); err != nil {
		t.Fatalf("DefaultGoBuilder: %v", err)
	}
	out, err := exec.Command(dest).Output()
	if err != nil {
		t.Fatalf("built binary does not run: %v", err)
	}
	if strings.TrimSpace(string(out)) != "built" {
		t.Errorf("built binary output = %q", out)
	}
	entries, err := os.ReadDir(destDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".build-") {
			t.Errorf("build temp file left in dest dir: %s", e.Name())
		}
	}
}
