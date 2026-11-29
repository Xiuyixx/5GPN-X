package install

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CreateBackup archives every existing path in roots (given as
// absolute paths) into backupDir/config-code.tar.gz, mirroring
// main_upgrade's `tar -C / -czf $backup/config-code.tar.gz <paths>`.
// Missing paths are skipped, as the shell's existence check did.
// The archive stores paths relative to "/" (no leading slash) and
// preserves file modes; the backup directory is created 0700, as
// the shell's umask 077 mktemp -d did.
func CreateBackup(backupDir string, roots []string) (string, error) {
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", err
	}
	outPath := filepath.Join(backupDir, "config-code.tar.gz")
	out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	// Close in reverse order, reporting the first failure.
	closeErr := func() error {
		if err := tw.Close(); err != nil {
			_ = gz.Close()
			_ = out.Close()
			return err
		}
		if err := gz.Close(); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	}
	for _, root := range roots {
		root = filepath.Clean(root)
		if _, err := os.Lstat(root); err != nil {
			continue
		}
		if err := addToTar(tw, root); err != nil {
			_ = closeErr()
			// A failed backup must not leave a half-written tar
			// behind: a later upgrade (or an operator) would
			// mistake it for a usable restore point.
			_ = os.Remove(outPath)
			return "", fmt.Errorf("backup %s: %w", root, err)
		}
	}
	if err := closeErr(); err != nil {
		// The archive failed to close cleanly (disk full,
		// truncated gzip): it is not a restorable backup.
		_ = os.Remove(outPath)
		return "", err
	}
	return outPath, nil
}

func addToTar(tw *tar.Writer, root string) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(path, string(os.PathSeparator))
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = rel
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			hdr.Linkname = target
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, cpErr := io.Copy(tw, f)
			_ = f.Close()
			return cpErr
		}
		return nil
	})
}

// TarList returns the entry names of a .tar.gz archive (test helper
// for backup verification; also handy for operators inspecting a
// backup without extracting it).
func TarList(archive string) ([]string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		names = append(names, hdr.Name)
	}
}
