package install

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateBackupContents(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "etc")
	writeFile(t, filepath.Join(conf, "5gpn.yaml"), "domain: example.com\n")
	writeFile(t, filepath.Join(conf, "current-exit"), "tokyo\n")
	bin := filepath.Join(root, "bin")
	writeFile(t, filepath.Join(bin, "5gpn-go"), "ELF-stub\n")
	backupDir := filepath.Join(root, "backups")
	archive, err := CreateBackup(backupDir, []string{conf, bin, filepath.Join(root, "missing")})
	if err != nil {
		t.Fatal(err)
	}
	// Missing roots are skipped, not fatal.
	if _, err := os.Stat(archive); err != nil {
		t.Fatalf("archive missing: %v", err)
	}
	if info, err := os.Stat(archive); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("archive mode = %v, want 0600", info.Mode())
	}
	if info, err := os.Stat(backupDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("backup dir mode = %v, want 0700", info.Mode())
	}
	names, err := TarList(archive)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(names, "\n")
	for _, want := range []string{"etc/5gpn.yaml", "etc/current-exit", "bin/5gpn-go"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tar missing %s; entries:\n%s", want, joined)
		}
	}
	// Contents round-trip.
	got, err := tarReadFile(archive, "etc/5gpn.yaml")
	if err != nil || got != "domain: example.com\n" {
		t.Errorf("tar etc/5gpn.yaml = %q, %v", got, err)
	}
}

func tarReadFile(archive, suffix string) (string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return "", os.ErrNotExist
		}
		if err != nil {
			return "", err
		}
		// Entries are stored with the full path minus the leading
		// slash, so match by suffix.
		if strings.HasSuffix(hdr.Name, suffix) {
			data, err := io.ReadAll(tr)
			return string(data), err
		}
	}
}
