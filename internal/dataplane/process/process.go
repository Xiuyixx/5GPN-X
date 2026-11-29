// Package process manages sing-box subprocesses under the M13 route
// decided 2026-11-28 (NEXT_ALIGNMENT.md §1.6, path (ii)): Go owns
// TCP/QUIC takeover, sniffing and routing, and sing-box is only a
// SOCKS5 protocol bridge. There is no TUN inbound and no sniff rule
// in any sing-box configuration this package manages.
//
// Model: one sing-box subprocess per exit (mirroring 5gpn-next's one
// mihomo process per exit), each listening for SOCKS5 on
// 127.0.0.1:<port>. Ports are allocated by PortAllocator: the maximum
// port already in use + 1, then probed for actual idleness, so
// deleting an exit and re-adding it cannot collide with a surviving
// instance (NEXT_ALIGNMENT.md §2.4).
//
// What lives here:
//   - binary.go: sing-box 1.14.5 download (SHA256 pinned in code —
//     upstream ships no checksum file, DATAPLANE_SPIKE.md §5),
//     extraction, install and `sing-box version` verification.
//   - process.go: one Instance's lifecycle (start / graceful stop /
//     restart, crash detection with bounded backoff restarts, stdout
//     / stderr capture with rotation).
//   - config.go: the SOCKS5 bridge config envelope (socks inbound +
//     mapped outbounds, via internal/dataplane/outbounds) and the
//     per-instance atomic config update with rollback.
//   - health.go: end-to-end SOCKS5 health: a real GET /generate_204
//     through the instance (a SOCKS CONNECT reply alone is a false
//     positive — the upstream may optimistically accept and then hang)
//     and a real TLS handshake to IPv6 literals to prove IPv6
//     capability (NEXT_ALIGNMENT.md §2.4).
//   - ports.go: per-instance SOCKS5 port allocation.
//   - memory.go: RSS sampling, the LOWMEM (<=1GB) measurement hook.
//   - manager.go: the registry of instances (add with end-to-end
//     validation and rollback, remove, per-instance config updates).
//
// What deliberately does NOT live here: TUN / route / rule-set
// configuration generation (the Go layer owns routing), and the
// TCP/QUIC takeover itself (internal/ingress, internal/quic).
// Configuration bytes are supplied by the caller (config generation
// lives with internal/dataplane/outbounds); this package renders
// only the bridge envelope around a mapped outbound.
package process

import (
	"fmt"
	"os"
	"path/filepath"
)

// Version is the locked sing-box version (DATAPLANE_SPIKE.md §5).
const Version = "1.14.5"

// Default paths, mirroring the project's production layout
// (/opt/5gpn/bin, /opt/5gpn/etc; see internal/service and
// internal/manage). The per-instance config is
// <ConfigDir>/<name>.json, the log <LogDir>/sing-box-<name>.log.
const (
	// DefaultBinaryPath is where the sing-box binary is installed.
	DefaultBinaryPath = "/opt/5gpn/bin/sing-box"
	// DefaultConfigDir holds one <name>.json bridge config per exit.
	DefaultConfigDir = "/opt/5gpn/etc/sing-box"
	// DefaultLogDir holds one sing-box-<name>.log per instance.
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
	return filepath.Join(configDir, name+".json")
}

// LogPathFor returns the log path for an instance.
func LogPathFor(logDir, name string) string {
	if logDir == "" {
		logDir = DefaultLogDir
	}
	return filepath.Join(logDir, "sing-box-"+name+".log")
}

// ValidateInstanceName rejects names that cannot be a file stem or a
// sing-box tag: empty, over 64 bytes, or containing anything but
// letters, digits, '-' and '_'. (Exit names are stricter — 1-16
// chars, see internal/egress — but an instance name here is also
// used for the "smart" bridge, so this package only enforces what
// the filesystem and sing-box need.)
func ValidateInstanceName(name string) error {
	if name == "" {
		return fmt.Errorf("instance name is required")
	}
	if len(name) > 64 {
		return fmt.Errorf("instance name %q is too long (max 64)", name)
	}
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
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
// sing-box cannot blow up an error string.
func truncateOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... (truncated)"
}
