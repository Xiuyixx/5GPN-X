// Package host ports lib/host-setup.sh: kernel tuning (sysctl profiles),
// the egress nftables marking table, the three firewall modes
// (preserve/auto/managed), SSH port detection, the certificate HTTP-01
// port helpers (delegated to internal/cert, M8) and the uninstall-time
// firewall cleanup.
//
// Behaviour that must stay identical to the shell original:
//   - sysctl profile names and values (essential/performance, PGW_TUNING),
//   - the pgw_exit nftables ruleset (mark 0x1 for the pxout user),
//   - the preserve/auto/managed firewall semantics (FIREWALL_MODE),
//   - SSH ports are detected, never assumed to be 22,
//   - environment variable names (PGW_TUNING, FIREWALL_MODE, LOWMEM and
//     the PGW_* path overrides the shell honours).
//
// Nothing in this package touches the live host unless the caller wires in
// the real executor/filesystem: every subprocess goes through Executor and
// every file operation through Filesystem, so tests inject fakes.
package host

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
)

// Paths kept identical to the shell originals.
const (
	// DefaultSysctlFile is /etc/sysctl.d/99-5gpn.conf (PGW_SYSCTL_FILE
	// overrides it in the shell; Config.SysctlFile does the same here).
	DefaultSysctlFile = "/etc/sysctl.d/99-5gpn.conf"
	// DefaultSysctlConf is the host-wide sysctl.conf the performance
	// profile comments a conflicting vm.swappiness out of.
	DefaultSysctlConf = "/etc/sysctl.conf"
	// DefaultModulesLoadFile makes nf_conntrack load at boot in the
	// performance profile.
	DefaultModulesLoadFile = "/etc/modules-load.d/5gpn-net.conf"
	// DefaultLimitsFile is /etc/security/limits.conf.
	DefaultLimitsFile = "/etc/security/limits.conf"
	// DefaultTHPUnitFile disables transparent huge pages at boot.
	DefaultTHPUnitFile = "/etc/systemd/system/disable-transparent-huge-pages.service"
	// DefaultJournaldFile caps journald usage.
	DefaultJournaldFile = "/etc/systemd/journald.conf.d/99-5gpn.conf"
	// DefaultExitNFTFile is PGW_EXIT_NFT in host-setup.sh.
	DefaultExitNFTFile = "/etc/5gpn/pgw-exit.nft"
	// DefaultNFTConf is the nftables ruleset managed mode writes.
	DefaultNFTConf = "/etc/nftables.conf"
	// DefaultIPTRules is the iptables ruleset managed mode writes.
	DefaultIPTRules = "/etc/iptables.rules"
	// DefaultFirewallMarkFile records that the host has project-managed
	// firewall state (PGW_FW_MARK in host-setup.sh). It never opts a
	// later install into managed mode.
	DefaultFirewallMarkFile = "/etc/5gpn/.firewall-managed"
	// DefaultAutoAllowScript is the idempotent replay script auto mode
	// persists (PGW_AUTO_ALLOW_SCRIPT in host-setup.sh).
	DefaultAutoAllowScript = "/usr/local/bin/5gpn-fw-allow.sh"
	// DefaultAutoAllowUnit is the oneshot unit replaying it at boot
	// (PGW_AUTO_ALLOW_UNIT in host-setup.sh).
	DefaultAutoAllowUnit = "/etc/systemd/system/5gpn-firewall-allow.service"
	// DefaultGoBinary is the 5gpn-go binary the auto-allow unit
	// and the disable-THP unit invoke (U3/U4): no generated
	// script, no /bin/sh -c — the units exec the Go binary
	// directly with a subcommand.
	DefaultGoBinary = "/opt/5gpn/bin/5gpn-go"
	// DefaultBBRControlFile lists the available congestion controls.
	DefaultBBRControlFile = "/proc/sys/net/ipv4/tcp_available_congestion_control"
	// DefaultMemInfoFile is read for the performance tcp_mem values.
	DefaultMemInfoFile = "/proc/meminfo"

	// DefaultExitUser is EXIT_USER in install.sh.
	DefaultExitUser = "pxout"
	// DefaultExitMark is EXIT_MARK in install.sh.
	DefaultExitMark = "0x1"
	// DefaultClientNet is the transparent-proxy client network that
	// auto/managed mode whitelists for TCP 80/443 and UDP 443.
	DefaultClientNet = "172.22.0.0/16"

	// ConntrackEstablishedKey is the key migrate_push_conntrack_timeout
	// repairs from 30s to a day.
	ConntrackEstablishedKey = "net.netfilter.nf_conntrack_tcp_timeout_established"
)

// Config holds the host settings for one Manager.
//
// These fields live in this package (not internal/config) because the
// sysctl/nft/firewall paths and the tuning/firewall mode are host-specific;
// the shared runtime config in internal/config is intentionally untouched.
// New configuration fields for this package are defined here; see the
// module report for the full list.
type Config struct {
	// Tuning is the raw PGW_TUNING value ("" = unset). Valid values are
	// "essential" and "performance"; anything else warns and falls back
	// to essential, exactly as resolve_tuning_profile does.
	Tuning string
	// FirewallMode is the raw FIREWALL_MODE value ("" = unset). Valid
	// values are "preserve", "auto" and "managed".
	FirewallMode string
	// LowMem selects the low-memory scaled performance values
	// (LOWMEM=1 in the shell; common.sh normalises 1/yes/true/on).
	LowMem bool
	// ExitUser is the egress user whose traffic gets marked
	// (EXIT_USER, default "pxout").
	ExitUser string
	// ExitMark is the fwmark set on that user's traffic
	// (EXIT_MARK, default "0x1").
	ExitMark string
	// ClientNet is the whitelisted client network (default
	// "172.22.0.0/16"). Space-separated when overridden.
	ClientNet string

	// SysctlFile holds the generated sysctl profile. Default
	// /etc/sysctl.d/99-5gpn.conf (PGW_SYSCTL_FILE override).
	SysctlFile string
	// SysctlConf is the host sysctl.conf. Default /etc/sysctl.conf.
	SysctlConf string
	// ModulesLoadFile loads nf_conntrack at boot. Default
	// /etc/modules-load.d/5gpn-net.conf.
	ModulesLoadFile string
	// LimitsFile is /etc/security/limits.conf.
	LimitsFile string
	// THPUnitFile is the disable-THP unit. Default
	// /etc/systemd/system/disable-transparent-huge-pages.service.
	THPUnitFile string
	// JournaldFile is the journald drop-in. Default
	// /etc/systemd/journald.conf.d/99-5gpn.conf.
	JournaldFile string
	// ExitNFTFile is the generated pgw_exit ruleset. Default
	// /etc/5gpn/pgw-exit.nft (PGW_EXIT_NFT override).
	ExitNFTFile string
	// NFTConf is the nftables ruleset. Default /etc/nftables.conf
	// (PGW_NFT_CONF override).
	NFTConf string
	// IPTRules is the iptables ruleset. Default /etc/iptables.rules
	// (PGW_IPT_RULES override).
	IPTRules string
	// FirewallMarkFile is the managed-mode marker. Default
	// /etc/5gpn/.firewall-managed (PGW_FW_MARK override).
	FirewallMarkFile string
	// AutoAllowScript is the legacy auto-mode replay script path.
	// No script is written there any more (U3): the replay unit
	// execs the Go binary, and WriteAutoAllowPersistence removes
	// a stale file at this path. Default
	// /usr/local/bin/5gpn-fw-allow.sh (PGW_AUTO_ALLOW_SCRIPT override).
	AutoAllowScript string
	// AutoAllowUnit is the auto-mode replay unit. Default
	// /etc/systemd/system/5gpn-firewall-allow.service
	// (PGW_AUTO_ALLOW_UNIT override).
	AutoAllowUnit string
	// BBRControlFile lists available congestion controls. Default
	// /proc/sys/net/ipv4/tcp_available_congestion_control.
	BBRControlFile string
	// MemInfoFile is read for tcp_mem. Default /proc/meminfo.
	MemInfoFile string
	// GoBinary is the 5gpn-go binary the generated units invoke
	// (auto-allow replay, disable-THP). Default
	// /opt/5gpn/bin/5gpn-go.
	GoBinary string
}

func (c Config) withDefaults() Config {
	if c.ExitUser == "" {
		c.ExitUser = DefaultExitUser
	}
	if c.ExitMark == "" {
		c.ExitMark = DefaultExitMark
	}
	if c.ClientNet == "" {
		c.ClientNet = DefaultClientNet
	}
	if c.SysctlFile == "" {
		c.SysctlFile = DefaultSysctlFile
	}
	if c.SysctlConf == "" {
		c.SysctlConf = DefaultSysctlConf
	}
	if c.ModulesLoadFile == "" {
		c.ModulesLoadFile = DefaultModulesLoadFile
	}
	if c.LimitsFile == "" {
		c.LimitsFile = DefaultLimitsFile
	}
	if c.THPUnitFile == "" {
		c.THPUnitFile = DefaultTHPUnitFile
	}
	if c.JournaldFile == "" {
		c.JournaldFile = DefaultJournaldFile
	}
	if c.ExitNFTFile == "" {
		c.ExitNFTFile = DefaultExitNFTFile
	}
	if c.NFTConf == "" {
		c.NFTConf = DefaultNFTConf
	}
	if c.IPTRules == "" {
		c.IPTRules = DefaultIPTRules
	}
	if c.FirewallMarkFile == "" {
		c.FirewallMarkFile = DefaultFirewallMarkFile
	}
	if c.AutoAllowScript == "" {
		c.AutoAllowScript = DefaultAutoAllowScript
	}
	if c.AutoAllowUnit == "" {
		c.AutoAllowUnit = DefaultAutoAllowUnit
	}
	if c.BBRControlFile == "" {
		c.BBRControlFile = DefaultBBRControlFile
	}
	if c.MemInfoFile == "" {
		c.MemInfoFile = DefaultMemInfoFile
	}
	if c.GoBinary == "" {
		c.GoBinary = DefaultGoBinary
	}
	return c
}

// Executor runs subprocesses and reports combined stdout+stderr output.
// It mirrors internal/cert's Executor, plus RunStdin, which
// CleanupOnUninstall needs to feed the restored ruleset to
// iptables-restore (the shell does `iptables-restore < file`).
type Executor interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	RunStdin(ctx context.Context, name string, stdin io.Reader, args ...string) (string, error)
	LookPath(name string) (string, error)
}

// RealExecutor is the production Executor backed by os/exec.
type RealExecutor struct{}

func (RealExecutor) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func (RealExecutor) RunStdin(ctx context.Context, name string, stdin io.Reader, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (RealExecutor) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// Filesystem abstracts the file operations this package performs so tests
// can substitute an in-memory fake and no test ever writes /etc or /proc.
// WriteFile sets the file mode on write (the shell's `install -m` calls).
type Filesystem interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte, perm os.FileMode) error
	AppendFile(name string, data []byte, perm os.FileMode) error
	MkdirAll(path string, perm os.FileMode) error
	Stat(name string) (os.FileInfo, error)
	Lstat(name string) (os.FileInfo, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
	// TempFile creates an empty file in dir (pattern with a '*' for the
	// random part, as in os.CreateTemp) and returns its path.
	TempFile(dir, pattern string) (string, error)
}

// osFS is the production Filesystem backed by the os package.
type osFS struct{}

func (osFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

func (osFS) WriteFile(name string, data []byte, perm os.FileMode) error {
	if err := os.WriteFile(name, data, perm); err != nil {
		return err
	}
	return os.Chmod(name, perm)
}

func (osFS) AppendFile(name string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}

func (osFS) MkdirAll(path string, perm os.FileMode) error { return os.MkdirAll(path, perm) }
func (osFS) Stat(name string) (os.FileInfo, error)        { return os.Stat(name) }
func (osFS) Lstat(name string) (os.FileInfo, error)       { return os.Lstat(name) }
func (osFS) Rename(oldpath, newpath string) error         { return os.Rename(oldpath, newpath) }
func (osFS) Remove(name string) error                     { return os.Remove(name) }

func (osFS) TempFile(dir, pattern string) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		return "", err
	}
	return name, nil
}

// Logger receives the messages the shell originals emit via the
// info/warn/err/ok helpers in common.sh. It is method-identical to
// internal/cert's Logger so a host logger can be handed to a cert Manager.
type Logger interface {
	Info(msg string)
	OK(msg string)
	Warn(msg string)
	Error(msg string)
}

// NopLogger discards all messages.
type NopLogger struct{}

func (NopLogger) Info(string)  {}
func (NopLogger) OK(string)    {}
func (NopLogger) Warn(string)  {}
func (NopLogger) Error(string) {}

// StdLogger writes each message verbatim plus a newline.
type StdLogger struct {
	Writer io.Writer
}

func (l *StdLogger) write(msg string) {
	if l.Writer == nil {
		return
	}
	fmt.Fprintln(l.Writer, msg)
}

func (l *StdLogger) Info(msg string)  { l.write(msg) }
func (l *StdLogger) OK(msg string)    { l.write(msg) }
func (l *StdLogger) Warn(msg string)  { l.write(msg) }
func (l *StdLogger) Error(msg string) { l.write(msg) }

// CertHTTPFirewall opens and closes the temporary TCP/80 rule for the
// Let's Encrypt HTTP-01 challenge. internal/cert's Manager satisfies it;
// host reuses that implementation instead of keeping a second copy.
type CertHTTPFirewall interface {
	OpenCertHTTPPort(ctx context.Context) error
	CloseCertHTTPPort(ctx context.Context)
}

// Manager runs the host setup workflows. All subprocesses go through Exec,
// all file operations through FS, so tests can inject fakes and no test
// ever runs nft, sysctl, iptables or systemctl, or writes /etc or /proc.
type Manager struct {
	Config Config
	// Exec runs subprocesses. Nil selects RealExecutor.
	Exec Executor
	// FS performs file operations. Nil selects the real filesystem.
	FS Filesystem
	// Log receives info/warn/error messages. Nil means discard.
	Log Logger
	// LookupEnv reads environment variables. Nil selects os.LookupEnv.
	// Tests inject a fixed map instead of mutating process env.
	LookupEnv func(string) (string, bool)
	// CertHTTP opens/closes the temporary TCP/80 rule. Nil selects a
	// cert.Manager sharing this Manager's executor and logger.
	CertHTTP CertHTTPFirewall

	// pushSysctlRestore / pushSysctlOldRuntime are the Go form of the
	// push_sysctl_restore / push_sysctl_old_runtime shell globals set by
	// MigratePushConntrackTimeout and honoured by
	// RollbackPushConntrackTimeout.
	pushSysctlRestore    bool
	pushSysctlOldRuntime string
}

// New builds a Manager with the real executor, filesystem and a stderr
// logger, reading nothing from the environment (use NewFromEnv for that).
func New(cfg Config) *Manager {
	return &Manager{
		Config: cfg.withDefaults(),
		Exec:   &RealExecutor{},
		FS:     osFS{},
		Log:    &StdLogger{Writer: os.Stderr},
	}
}

// NewFromEnv builds a Manager from the environment, mirroring how the
// installer picks the values up: PGW_TUNING, FIREWALL_MODE, LOWMEM and
// the PGW_* path overrides. LOWMEM follows common.sh's normalisation
// (1/yes/true/on); when unset it stays false here — the memory-based
// auto-detection lives in internal/logx (detect_memory_profile), not in
// host-setup.sh.
func NewFromEnv() *Manager {
	m := New(Config{})
	m.Config.Tuning = os.Getenv("PGW_TUNING")
	m.Config.FirewallMode = os.Getenv("FIREWALL_MODE")
	switch strings.ToLower(strings.TrimSpace(os.Getenv("LOWMEM"))) {
	case "1", "yes", "true", "on":
		m.Config.LowMem = true
	}
	if v := os.Getenv("PGW_SYSCTL_FILE"); v != "" {
		m.Config.SysctlFile = v
	}
	if v := os.Getenv("PGW_EXIT_NFT"); v != "" {
		m.Config.ExitNFTFile = v
	}
	if v := os.Getenv("PGW_AUTO_ALLOW_SCRIPT"); v != "" {
		m.Config.AutoAllowScript = v
	}
	if v := os.Getenv("PGW_AUTO_ALLOW_UNIT"); v != "" {
		m.Config.AutoAllowUnit = v
	}
	if v := os.Getenv("PGW_FW_MARK"); v != "" {
		m.Config.FirewallMarkFile = v
	}
	if v := os.Getenv("PGW_NFT_CONF"); v != "" {
		m.Config.NFTConf = v
	}
	if v := os.Getenv("PGW_IPT_RULES"); v != "" {
		m.Config.IPTRules = v
	}
	return m
}

func (m *Manager) exec() Executor {
	if m.Exec == nil {
		return RealExecutor{}
	}
	return m.Exec
}

func (m *Manager) fs() Filesystem {
	if m.FS == nil {
		return osFS{}
	}
	return m.FS
}

func (m *Manager) log() Logger {
	if m.Log == nil {
		return NopLogger{}
	}
	return m.Log
}

func (m *Manager) lookupEnv(name string) (string, bool) {
	if m.LookupEnv != nil {
		return m.LookupEnv(name)
	}
	return os.LookupEnv(name)
}

func (m *Manager) cfg() Config { return m.Config.withDefaults() }

// dirOf returns the parent directory of p ("" becomes ".", as in the
// shell's $(dirname ...) on a bare filename).
func dirOf(p string) string {
	d := filepath.Dir(p)
	if d == "" {
		return "."
	}
	return d
}

// EnsureProxyUser mirrors ensure_proxy_user in common.sh (called by
// setup_firewall): create the egress user when missing. A still-missing
// user only warns — the shell version never fails here. Note
// internal/logx already ports the same helper against real commands
// (logx.EnsureProxyUser); this version goes through the injectable
// Executor so SetupFirewall stays fully fake-testable.
func (m *Manager) EnsureProxyUser(ctx context.Context) {
	cfg := m.cfg()
	if _, err := m.exec().Run(ctx, "id", "-u", cfg.ExitUser); err == nil {
		return
	}
	if _, err := m.exec().Run(ctx, "useradd", "--system", "--no-create-home",
		"--shell", "/usr/sbin/nologin", cfg.ExitUser); err != nil {
		_, _ = m.exec().Run(ctx, "useradd", "-r", "-s", "/sbin/nologin", cfg.ExitUser)
	}
	if _, err := m.exec().Run(ctx, "id", "-u", cfg.ExitUser); err != nil {
		m.log().Warn(fmt.Sprintf("Could not create egress user %s", cfg.ExitUser))
	}
}

// certHTTP returns the CertHTTPFirewall to use: the injected one, or a
// cert.Manager sharing this Manager's executor and logger.
func (m *Manager) certHTTP() CertHTTPFirewall {
	if m.CertHTTP != nil {
		return m.CertHTTP
	}
	return &cert.Manager{Exec: m.exec(), Log: m.log()}
}

// OpenCertHTTPPort mirrors open_cert_http_port in lib/host-setup.sh. It
// delegates to internal/cert (M8): exactly the same logic, no second copy.
func (m *Manager) OpenCertHTTPPort(ctx context.Context) error {
	return m.certHTTP().OpenCertHTTPPort(ctx)
}

// CloseCertHTTPPort mirrors close_cert_http_port in lib/host-setup.sh. It
// delegates to internal/cert (M8): exactly the same logic, no second copy.
func (m *Manager) CloseCertHTTPPort(ctx context.Context) {
	m.certHTTP().CloseCertHTTPPort(ctx)
}

// RestoreReverseProxyFirewall mirrors restore_reverse_proxy_firewall in
// lib/host-setup.sh (the certbot post-hook path): remove the temporary
// TCP/80 rule, then re-run the firewall setup. Setup failures are ignored
// here, exactly as `setup_firewall >/dev/null 2>&1 || true` does.
func (m *Manager) RestoreReverseProxyFirewall(ctx context.Context) error {
	m.CloseCertHTTPPort(ctx)
	_ = m.SetupFirewall(ctx)
	return nil
}
