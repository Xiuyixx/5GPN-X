package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyTuningEssential(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	fs.put("/proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic bbr\n", 0o644)
	fs.put("/etc/security/limits.conf", "# existing\n", 0o644)
	if err := m.ApplyTuning(ctx); err != nil {
		t.Fatalf("ApplyTuning: %v", err)
	}
	if got := fs.read(t, "/etc/sysctl.d/99-5gpn.conf"); got != wantEssentialSysctlBBR {
		t.Errorf("sysctl file differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantEssentialSysctlBBR)
	}
	if !exec.called("modprobe", "tcp_bbr") {
		t.Error("modprobe tcp_bbr not called")
	}
	if !exec.called("sysctl", "--system") {
		t.Error("sysctl --system not called")
	}
	if got := fs.read(t, "/etc/security/limits.conf"); !strings.Contains(got, "# 5gpn-limits\n* soft nofile 1048576\n") {
		t.Errorf("limits.conf missing appended block:\n%s", got)
	}
	if got := fs.read(t, "/etc/systemd/system/disable-transparent-huge-pages.service"); got != thpUnitContent("/opt/5gpn/bin/5gpn-go") {
		t.Errorf("THP unit differs:\n--- got ---\n%s\n--- want ---\n%s", got, thpUnitContent("/opt/5gpn/bin/5gpn-go"))
	}
	if got := fs.read(t, "/etc/systemd/journald.conf.d/99-5gpn.conf"); got != journaldContent {
		t.Errorf("journald drop-in differs:\n--- got ---\n%s\n--- want ---\n%s", got, journaldContent)
	}
	for _, want := range []string{
		"systemctl daemon-reload",
		"systemctl enable --now disable-transparent-huge-pages.service",
		"systemctl restart systemd-journald",
	} {
		found := false
		for _, got := range exec.argvList() {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing call %q; calls: %v", want, exec.argvList())
		}
	}
	if !log.has("System tuning applied") {
		t.Errorf("missing ok log; logs: %v", log.all())
	}
}

func TestApplyTuningEssentialNoBBR(t *testing.T) {
	ctx := context.Background()
	m, _, fs, _ := testManager(t)
	fs.put("/proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic\n", 0o644)
	if err := m.ApplyTuning(ctx); err != nil {
		t.Fatalf("ApplyTuning: %v", err)
	}
	if got := fs.read(t, "/etc/sysctl.d/99-5gpn.conf"); got != wantEssentialSysctl {
		t.Errorf("sysctl file differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantEssentialSysctl)
	}
}

func TestApplyTuningFailureRestoresBackup(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	fs.put("/etc/sysctl.d/99-5gpn.conf", "# previous tuning\n", 0o644)
	fs.put("/etc/security/limits.conf", "# existing\n", 0o644)
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "sysctl" {
			return "", errFakeExit1
		}
		return "", nil
	}
	if err := m.ApplyTuning(ctx); err == nil {
		t.Fatal("ApplyTuning should fail when sysctl --system fails")
	}
	if got := fs.read(t, "/etc/sysctl.d/99-5gpn.conf"); got != "# previous tuning\n" {
		t.Errorf("backup not restored, got:\n%s", got)
	}
	if got := fs.read(t, "/etc/security/limits.conf"); strings.Contains(got, "5gpn-limits") {
		t.Error("limits must not be touched after a sysctl failure")
	}
	if !log.has("sysctl apply failed; previous tuning restored") {
		t.Errorf("missing failure log; logs: %v", log.all())
	}
}

func TestApplyTuningPerformanceLowMem(t *testing.T) {
	ctx := context.Background()
	m, _, fs, _ := testManager(t)
	m.Config.Tuning = "performance"
	m.Config.LowMem = true
	fs.put("/proc/meminfo", "MemTotal:       1048576 kB\n", 0o644)
	fs.put("/etc/sysctl.conf", "vm.swappiness=60\nnet.ipv4.ip_forward=1\n", 0o644)
	if err := m.ApplyTuning(ctx); err != nil {
		t.Fatalf("ApplyTuning: %v", err)
	}
	if got := fs.read(t, "/etc/modules-load.d/5gpn-net.conf"); got != "nf_conntrack\n" {
		t.Errorf("modules-load file = %q, want %q", got, "nf_conntrack\n")
	}
	got := fs.read(t, "/etc/sysctl.d/99-5gpn.conf")
	for _, line := range []string{
		"(profile: performance, low-memory scaled)",
		"fs.file-max=1048576",
		"vm.swappiness=60",
		"net.ipv4.tcp_mem=31457 131072 183500",
	} {
		if !strings.Contains(got, line) {
			t.Errorf("performance file missing %q:\n%s", line, got)
		}
	}
	if got := fs.read(t, "/etc/sysctl.conf"); got != "# disabled by 5gpn (see 99-5gpn.conf): vm.swappiness=60\nnet.ipv4.ip_forward=1\n" {
		t.Errorf("sysctl.conf differs:\n%s", got)
	}
}

// sysctlStateFake answers sysctl -n/-w against a mutable value, like a
// live kernel key.
func sysctlStateFake(initial string) (func(string, ...string) (string, error), *string) {
	current := initial
	fn := func(name string, args ...string) (string, error) {
		if name != "sysctl" {
			return "", nil
		}
		if len(args) >= 2 && args[0] == "-n" {
			return current + "\n", nil
		}
		if len(args) >= 2 && args[0] == "-w" {
			parts := strings.SplitN(args[1], "=", 2)
			if len(parts) == 2 {
				current = parts[1]
			}
			return "", nil
		}
		return "", nil
	}
	return fn, &current
}

const legacyPerfSysctl = `# Proxy Gateway Optimizations (profile: performance)
net.netfilter.nf_conntrack_tcp_timeout_established=30
`

func TestMigratePushConntrackTimeout(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, _ := testManager(t)
	fs.put("/etc/sysctl.d/99-5gpn.conf", legacyPerfSysctl, 0o644)
	fn, current := sysctlStateFake("30")
	exec.runFunc = fn
	if err := m.MigratePushConntrackTimeout(ctx); err != nil {
		t.Fatalf("MigratePushConntrackTimeout: %v", err)
	}
	if got := fs.read(t, "/etc/sysctl.d/99-5gpn.conf"); !strings.Contains(got, "net.netfilter.nf_conntrack_tcp_timeout_established=86400") {
		t.Errorf("file not migrated:\n%s", got)
	}
	if *current != "86400" {
		t.Errorf("live value = %q, want 86400", *current)
	}
	if !exec.called("sysctl", "-w", "net.netfilter.nf_conntrack_tcp_timeout_established=86400") {
		t.Errorf("sysctl -w not called; calls: %v", exec.argvList())
	}
	if err := m.RollbackPushConntrackTimeout(ctx); err != nil {
		t.Fatalf("RollbackPushConntrackTimeout: %v", err)
	}
	if *current != "30" {
		t.Errorf("live value after rollback = %q, want 30", *current)
	}
}

func TestMigratePushConntrackTimeoutSkipped(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		tuning  string
		content string
		runtime string
	}{
		{"essential profile run", "essential", legacyPerfSysctl, "30"},
		{"custom live value", "", legacyPerfSysctl, "60"},
		{"custom file value", "", "# Proxy Gateway Optimizations (profile: performance)\nnet.netfilter.nf_conntrack_tcp_timeout_established=120\n", "30"},
		{"non-project header", "", "net.netfilter.nf_conntrack_tcp_timeout_established=30\n", "30"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, exec, fs, _ := testManager(t)
			m.Config.Tuning = c.tuning
			fs.put("/etc/sysctl.d/99-5gpn.conf", c.content, 0o644)
			fn, _ := sysctlStateFake(c.runtime)
			exec.runFunc = fn
			if err := m.MigratePushConntrackTimeout(ctx); err != nil {
				t.Fatalf("MigratePushConntrackTimeout: %v", err)
			}
			if got := fs.read(t, "/etc/sysctl.d/99-5gpn.conf"); got != c.content {
				t.Errorf("file changed:\n%s", got)
			}
			for _, call := range exec.argvList() {
				if strings.HasPrefix(call, "sysctl -w") {
					t.Errorf("sysctl -w must not run; calls: %v", exec.argvList())
				}
			}
			if err := m.RollbackPushConntrackTimeout(ctx); err != nil {
				t.Fatalf("rollback without migration: %v", err)
			}
		})
	}
}

// TestDisableTHPPaths pins U4: the Go replacement for the retired
// `/bin/sh -c 'test -w ... && echo never > ...'` unit lines writes
// "never" to both sysfs knobs when they are writable, and silently
// skips knobs that are not writable (no THP in the kernel).
func TestDisableTHPPaths(t *testing.T) {
	dir := t.TempDir()
	enabled := filepath.Join(dir, "enabled")
	defrag := filepath.Join(dir, "defrag")
	if err := os.WriteFile(enabled, []byte("always [madvise] never\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defrag, []byte("always [madvise] never\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	DisableTHPPaths(enabled, defrag)
	for _, p := range []string{enabled, defrag} {
		if got, _ := os.ReadFile(p); string(got) != "never" {
			t.Errorf("%s = %q, want never", p, got)
		}
	}
	// Missing knobs are a silent no-op, never an error/panic.
	DisableTHPPaths(filepath.Join(dir, "no-such-enabled"), filepath.Join(dir, "no-such-defrag"))
	// The unit execs the Go binary, never /bin/sh -c.
	unit := thpUnitContent("/opt/5gpn/bin/5gpn-go")
	if !strings.Contains(unit, "ExecStart=/opt/5gpn/bin/5gpn-go disable-thp") {
		t.Errorf("THP unit must exec the Go binary:\n%s", unit)
	}
	if strings.Contains(unit, "/bin/sh") || strings.Contains(unit, "bash") {
		t.Errorf("THP unit must not involve a shell:\n%s", unit)
	}
}
