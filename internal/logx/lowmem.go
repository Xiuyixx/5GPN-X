package logx

import (
	"os"
	"os/exec"
	"path/filepath"
)

// Low-memory Go runtime limits from apply_lowmem_go_limits in common.sh.
const (
	// LowMemDropInName is the systemd drop-in file name.
	LowMemDropInName = "lowmem.conf"
	// LowMemDropInContent is the drop-in file content, verbatim (including
	// the trailing newline the Shell heredoc produces).
	LowMemDropInContent = "[Service]\nEnvironment=GOGC=50 GOMEMLIMIT=64MiB\n"
	// SystemdUnitDir is the directory holding the service drop-in dirs.
	SystemdUnitDir = "/etc/systemd/system"
)

// LowMemGoServices are the services apply_lowmem_go_limits tunes:
// the single Go runtime (5gpn-go.service) that now hosts the
// gateway, the in-process QUIC server, DNS and the Bot. The old
// entries (quic-proxy, mosdns) were retired with their services
// (P3/M12): a drop-in for a nonexistent unit is inert, so tuning
// them would leave the live process untuned.
var LowMemGoServices = []string{"5gpn-go"}

// DropInStore abstracts the systemd drop-in directories and daemon-reload
// so tests can substitute a fake.
type DropInStore interface {
	// WriteDropIn creates <service>.service.d/<name> with content
	// (creating the directory when needed).
	WriteDropIn(service, name string, content []byte) error
	// RemoveDropIn deletes <service>.service.d/<name>, ignoring a missing file.
	RemoveDropIn(service, name string) error
	// DaemonReload runs `systemctl daemon-reload`.
	DaemonReload() error
}

// OSDropInStore is the production DropInStore rooted at SystemdUnitDir
// (or BaseDir when set).
type OSDropInStore struct {
	BaseDir string
}

func (s OSDropInStore) base() string {
	if s.BaseDir != "" {
		return s.BaseDir
	}
	return SystemdUnitDir
}

func (s OSDropInStore) dir(service string) string {
	return filepath.Join(s.base(), service+".service.d")
}

// WriteDropIn implements DropInStore.
func (s OSDropInStore) WriteDropIn(service, name string, content []byte) error {
	if err := os.MkdirAll(s.dir(service), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.dir(service), name), content, 0o644)
}

// RemoveDropIn implements DropInStore.
func (s OSDropInStore) RemoveDropIn(service, name string) error {
	err := os.Remove(filepath.Join(s.dir(service), name))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// DaemonReload implements DropInStore.
func (OSDropInStore) DaemonReload() error {
	return exec.Command("systemctl", "daemon-reload").Run()
}

// ApplyLowMemGoLimits mirrors apply_lowmem_go_limits: in low-memory mode it
// writes the GOGC=50 / GOMEMLIMIT=64MiB drop-in for the Go runtime
// (5gpn-go.service); otherwise it removes that drop-in. It always runs
// systemctl daemon-reload afterwards, and returns an error when any step
// fails (the Shell version runs under set -e and aborts there).
func ApplyLowMemGoLimits(lowMem bool, store DropInStore) error {
	for _, svc := range LowMemGoServices {
		var err error
		if lowMem {
			err = store.WriteDropIn(svc, LowMemDropInName, []byte(LowMemDropInContent))
		} else {
			err = store.RemoveDropIn(svc, LowMemDropInName)
		}
		if err != nil {
			return err
		}
	}
	return store.DaemonReload()
}
