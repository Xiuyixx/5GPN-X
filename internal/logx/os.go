package logx

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// OSInfo is the result of detect_os: the OS id and version from
// /etc/os-release plus the package manager the installer must use.
type OSInfo struct {
	// ID is $ID from /etc/os-release (ubuntu, debian, rhel, fedora, ...).
	ID string
	// VersionID is $VERSION_ID from /etc/os-release.
	VersionID string
	// PackageManager is "apt-get" for Debian-family, "dnf" or "yum" for
	// RHEL-family (dnf when the dnf binary exists, yum otherwise).
	PackageManager string
}

// OSReleasePath is the file detect_os reads, /etc/os-release.
const OSReleasePath = "/etc/os-release"

// ParseOSRelease parses /etc/os-release content and resolves the package
// manager, exactly like detect_os. hasDNF reports whether the dnf binary
// exists (the Shell version checks `command -v dnf`). Values may be quoted,
// as in VERSION_ID="22.04". An unknown or missing ID is an error, matching
// the Shell version's "Unsupported OS" exit.
func ParseOSRelease(r io.Reader, hasDNF bool) (OSInfo, error) {
	var id, ver string
	sc := bufio.NewScanner(r)
	// os-release lines are short; a 64 KiB token cap is ample.
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		// Strip a matching pair of single or double quotes, like sourcing
		// the file in Shell does.
		if len(value) >= 2 {
			if (value[0] == '"' && value[len(value)-1] == '"') ||
				(value[0] == '\'' && value[len(value)-1] == '\'') {
				value = value[1 : len(value)-1]
			}
		}
		switch key {
		case "ID":
			id = value
		case "VERSION_ID":
			ver = value
		}
	}
	if err := sc.Err(); err != nil {
		return OSInfo{}, fmt.Errorf("read os-release: %w", err)
	}
	var pm string
	switch id {
	case "ubuntu", "debian":
		pm = "apt-get"
	case "centos", "rhel", "rocky", "almalinux", "fedora":
		if hasDNF {
			pm = "dnf"
		} else {
			pm = "yum"
		}
	default:
		return OSInfo{}, fmt.Errorf("Unsupported OS: %s", id)
	}
	return OSInfo{ID: id, VersionID: ver, PackageManager: pm}, nil
}

// DetectOS reads /etc/os-release, resolves the package manager and logs
// "Detected OS: <id> <ver> (package manager: <pm>)", like detect_os. A
// missing file or an unsupported OS logs the Shell version's error message
// and returns an error (the Shell version exits 1 there).
func DetectOS(logger *Logger) (OSInfo, error) {
	log := orDefault(logger)
	f, err := os.Open(OSReleasePath)
	if err != nil {
		msg := "Cannot detect OS. /etc/os-release not found."
		log.Error(msg)
		return OSInfo{}, fmt.Errorf("%s: %w", msg, err)
	}
	defer f.Close()
	_, dnfErr := exec.LookPath("dnf")
	info, err := ParseOSRelease(f, dnfErr == nil)
	if err != nil {
		log.Error(err.Error())
		return OSInfo{}, err
	}
	log.Infof("Detected OS: %s %s (package manager: %s)", info.ID, info.VersionID, info.PackageManager)
	return info, nil
}
