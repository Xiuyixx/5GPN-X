// Package process manages one loopback mihomo SOCKS5 bridge per exit.
// Go owns takeover, sniffing and routing; mihomo handles the exit protocol.
package process

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// Version is the locked mihomo release.
const Version = MihomoVersion

// Default paths, mirroring the project's production layout
// (/opt/5gpn/bin, /opt/5gpn/etc; see internal/service and
// internal/manage). The per-instance config is
// <ConfigDir>/<name>.yaml, the log <LogDir>/mihomo-<name>.log.
const (
	// DefaultBinaryPath is where the mihomo binary is installed.
	DefaultBinaryPath = "/opt/5gpn/bin/mihomo"
	// DefaultConfigDir holds one <name>.yaml bridge config per exit.
	DefaultConfigDir = "/opt/5gpn/etc/mihomo"
	// DefaultLogDir holds one mihomo-<name>.log per instance.
	DefaultLogDir = "/var/log/5gpn"
	// DefaultSocksPortBase is the first SOCKS5 bridge port
	// (5gpn-next's first node is 7891; NEXT_ALIGNMENT.md §2.2).
	DefaultSocksPortBase = 7891
)

// ConfigPathFor returns the bridge config path for an instance.
func ConfigPathFor(configDir, name string) string {
	if configDir == "" {
		configDir = DefaultConfigDir
	}
	return filepath.Join(configDir, InstanceID(name)+".yaml")
}

// LogPathFor returns the log path for an instance.
func LogPathFor(logDir, name string) string {
	if logDir == "" {
		logDir = DefaultLogDir
	}
	return filepath.Join(logDir, "mihomo-"+name+".log")
}

// InstanceID maps Unicode display names to safe, collision-free systemd stems.
// A dot cannot occur in a validated user name.
func InstanceID(name string) string {
	for _, r := range name {
		if r > 127 {
			return "u." + hex.EncodeToString([]byte(name))
		}
	}
	return name
}
func InstanceName(id string) (string, bool) {
	name := id
	if strings.HasPrefix(id, "u.") {
		b, err := hex.DecodeString(id[2:])
		if err != nil {
			return "", false
		}
		name = string(b)
	}
	return name, ValidateInstanceName(name) == nil && InstanceID(name) == id
}

// ValidateInstanceName rejects names that cannot be a file stem or a
// mihomo tag: empty, over 64 bytes, or containing anything but
// letters, digits, '-' and '_'. (Exit names are stricter — 1-16
// chars, see internal/egress — but an instance name here is also
// used for the "smart" bridge, so this package only enforces what
// the filesystem and mihomo need.)
func ValidateInstanceName(name string) error {
	if name == "" {
		return fmt.Errorf("instance name is required")
	}
	if len(name) > 64 {
		return fmt.Errorf("instance name %q is too long (max 64)", name)
	}
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			continue
		}
		return fmt.Errorf("instance name %q contains invalid character %q", name, r)
	}
	return nil
}

// writeFileAtomic writes data to path (0600) via a temp file in the
// same directory + fsync + rename, mirroring internal/config.Save:
// a failed write never leaves a partial file and never clobbers the
// previous contents.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// truncateOutput caps diagnostic output kept in errors so a chatty
// mihomo cannot blow up an error string.
func truncateOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... (truncated)"
}
