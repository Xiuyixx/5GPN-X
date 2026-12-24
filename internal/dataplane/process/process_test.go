package process

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMihomoDefaultPaths(t *testing.T) {
	if DefaultBinaryPath != "/opt/5gpn/bin/mihomo" || ConfigPathFor("", "jp") != "/opt/5gpn/etc/mihomo/jp.yaml" || LogPathFor("", "jp") != "/var/log/5gpn/mihomo-jp.log" {
		t.Fatalf("unexpected mihomo paths: %s %s %s", DefaultBinaryPath, ConfigPathFor("", "jp"), LogPathFor("", "jp"))
	}
}

func TestStartStopLifecycle(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	startTestInstance(t, inst)
	if !inst.Running() {
		t.Fatalf("instance should be running after Start")
	}
	if inst.PID() <= 0 {
		t.Fatalf("PID should be set, got %d", inst.PID())
	}
	if st := inst.Status(); st.SocksAddr != "127.0.0.1:7891" {
		t.Fatalf("SocksAddr = %q, want 127.0.0.1:7891", st.SocksAddr)
	}
	// Second Start while running must fail.
	if err := inst.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("double start should fail, got %v", err)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if inst.Running() {
		t.Fatalf("instance should be stopped after Stop")
	}
	if inst.State() != StateStopped {
		t.Fatalf("state = %s, want stopped", inst.State())
	}
	// Stop is idempotent.
	if err := inst.Stop(); err != nil {
		t.Fatalf("second Stop should be a no-op: %v", err)
	}
}

func TestStartFailsOnBadConfigWithMihomoOutput(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, func(c *Config) {
		c.ConfigPath = writeConfig(t, dir, "bad.yaml", `{"BAD_CONFIG": true}`)
	})
	err := inst.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "invalid config") {
		t.Fatalf("start with bad config should carry mihomo output, got %v", err)
	}
	if inst.Running() {
		t.Fatalf("bad config must not leave a process running")
	}
}

func TestStartFailsOnMissingBinary(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, func(c *Config) {
		c.BinaryPath = filepath.Join(dir, "no-such-binary")
	})
	if err := inst.Start(context.Background()); err == nil {
		t.Fatalf("missing binary should fail Start")
	}
}

func TestRestartChangesPID(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	startTestInstance(t, inst)
	pid1 := inst.PID()
	if err := inst.Restart(context.Background()); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if !inst.Running() {
		t.Fatalf("instance should be running after Restart")
	}
	if inst.PID() == pid1 {
		t.Fatalf("restart should produce a new PID (got same %d)", pid1)
	}
}

func TestLogCaptureAndRotation(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, func(c *Config) {
		c.MaxLogBytes = 10 // force rotation of a pre-existing log
	})
	logPath := inst.LogPath()
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("old log line that exceeds ten bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	startTestInstance(t, inst)
	// Give the stub a moment to print its startup lines.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if strings.Contains(inst.LastOutput(), "mihomo starting") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("log did not capture startup lines, got %q", inst.LastOutput())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("oversized log should have been rotated to .1: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "mihomo starting") {
		t.Fatalf("new log should contain startup lines, got %q", string(data))
	}
}

func TestCrashRestartsWithBackoffThenFails(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FAKE_RUN_MODE", "crash")
	crashes := make(chan error, 10)
	inst := testInstance(t, dir, func(c *Config) {
		c.Restart = RestartPolicy{MaxRestarts: 2, InitialBackoff: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond}
		c.OnCrash = func(name string, err error) { crashes <- err }
	})
	startTestInstance(t, inst)
	// 1 initial run + 2 restarts = 3 unexpected exits, then Failed.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if inst.State() == StateFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("instance should reach Failed, state=%s restarts=%d", inst.State(), inst.Restarts())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := inst.Restarts(); got != 2 {
		t.Fatalf("restarts = %d, want 2 (bounded, not unlimited)", got)
	}
	if got := inst.Failures(); got != 3 {
		t.Fatalf("failures = %d, want 3", got)
	}
	if err := inst.LastExit(); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("last exit should carry the stub's fatal line, got %v", err)
	}
	select {
	case err := <-crashes:
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("OnCrash should receive the crash error, got %v", err)
		}
	default:
		t.Fatalf("OnCrash should have been called")
	}
	// Manual Start after failure works again (with a staying stub).
	t.Setenv("FAKE_RUN_MODE", "stay")
	if err := inst.Start(context.Background()); err != nil {
		t.Fatalf("manual start after failure: %v", err)
	}
	if !inst.Running() || inst.Restarts() != 0 {
		t.Fatalf("manual start should reset restarts, running=%v restarts=%d", inst.Running(), inst.Restarts())
	}
}

func TestStopDuringBackoffDoesNotRestart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FAKE_RUN_MODE", "crash")
	inst := testInstance(t, dir, func(c *Config) {
		c.Restart = RestartPolicy{MaxRestarts: 5, InitialBackoff: 5 * time.Second, MaxBackoff: 5 * time.Second}
	})
	startTestInstance(t, inst)
	// Wait until the crash is observed (state restarting).
	deadline := time.Now().Add(5 * time.Second)
	for {
		if inst.State() == StateRestarting || inst.State() == StateFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected restarting state, got %s", inst.State())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("Stop during backoff: %v", err)
	}
	if inst.State() != StateStopped {
		t.Fatalf("state after stop during backoff = %s, want stopped", inst.State())
	}
	time.Sleep(200 * time.Millisecond)
	if inst.Running() || inst.State() != StateStopped {
		t.Fatalf("instance restarted after Stop: state=%s", inst.State())
	}
}

func TestValidateInstanceName(t *testing.T) {
	for _, bad := range []string{"", "has space", "a/b", "a.b", "bad@name"} {
		if err := ValidateInstanceName(bad); err == nil {
			t.Fatalf("name %q should be rejected", bad)
		}
	}
	for _, good := range []string{"smart", "jp-1", "node_2", "香港"} {
		if err := ValidateInstanceName(good); err != nil {
			t.Fatalf("name %q should be accepted: %v", good, err)
		}
	}
}

func TestRestartPolicyBackoff(t *testing.T) {
	p := RestartPolicy{MaxRestarts: 5, InitialBackoff: time.Second, MaxBackoff: 5 * time.Second}
	if got := p.Backoff(0); got != time.Second {
		t.Fatalf("backoff(0) = %v", got)
	}
	if got := p.Backoff(1); got != 2*time.Second {
		t.Fatalf("backoff(1) = %v", got)
	}
	if got := p.Backoff(10); got != 5*time.Second {
		t.Fatalf("backoff should cap at MaxBackoff, got %v", got)
	}
}

// A bridge that crashes occasionally but runs healthily between
// crashes must not exhaust its restart budget: after a full
// CrashResetWindow of uptime the failure count resets, so
// intermittent crashes months apart never add up to a permanent
// failure. (Without the reset, MaxRestarts=2 is reached after
// three crashes no matter how far apart they are.)
func TestCrashBudgetResetsAfterHealthyRun(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, func(c *Config) {
		c.Restart = RestartPolicy{
			MaxRestarts:      2,
			InitialBackoff:   10 * time.Millisecond,
			MaxBackoff:       20 * time.Millisecond,
			CrashResetWindow: 10 * time.Millisecond,
		}
		// The stub exits too fast to outlast any window
		// reliably, so the "-d" invocation is a 50ms sleeper
		// that then crashes: every run is a healthy 50ms run,
		// five times the window. (check still runs the stub.)
		c.Command = func(name string, args ...string) *exec.Cmd {
			if len(args) > 0 && args[0] == "-d" {
				return exec.Command("sh", "-c", "sleep 0.05; exit 3")
			}
			return exec.Command(name, args...)
		}
	})
	startTestInstance(t, inst)
	// Every crash follows a 50ms healthy run, so every crash
	// resets the budget: the instance must still be restarting
	// after a second of repeated crashes, never Failed.
	time.Sleep(1 * time.Second)
	if st := inst.State(); st == StateFailed {
		t.Fatalf("state = failed after 1s of spaced crashes; the crash budget should have reset between crashes")
	}
	if got := inst.Restarts(); got < 3 {
		t.Fatalf("restarts = %d, want >= 3 (supervisor kept restarting instead of failing)", got)
	}
	if got := inst.Failures(); got > 2 {
		t.Fatalf("failures = %d, want <= 2 (each healthy run resets the count)", got)
	}
}

// Two concurrent Start calls must not start two processes: the
// second fails with "already running" and the first process
// keeps running (M33).
func TestConcurrentStartStartsOneProcess(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	start := make(chan struct{})
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = inst.Start(context.Background())
		}(i)
	}
	close(start)
	wg.Wait()
	succeeded := 0
	for _, err := range errs {
		if err == nil {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("concurrent Starts: %d succeeded, want exactly 1 (errs=%v)", succeeded, errs)
	}
	if !inst.Running() || inst.PID() <= 0 {
		t.Fatalf("instance should be running with one process after concurrent Starts: %+v", inst.Status())
	}
}
