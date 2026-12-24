package process

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// killPID SIGKILLs pid and waits until it is gone (or a zombie).
func killPID(t *testing.T, pid int) {
	t.Helper()
	if pid <= 0 {
		t.Fatalf("no pid to kill")
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		t.Fatalf("FindProcess(%d): %v", pid, err)
	}
	if err := proc.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL %d: %v", pid, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if bridgeProcessDead(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("process %d did not die after SIGKILL", pid)
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTryAdoptAcceptsSemanticallyEqualConfig(t *testing.T) {
	// N2-1: a live bridge whose on-disk config is byte-different
	// but semantically identical (re-indented, keys reordered)
	// must be adopted on its port, not killed and restarted.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	if _, err := m1.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	first, _ := m1.Get("jp")
	firstPID := first.PID()

	// Rewrite the config with different formatting only: compact
	// JSON plus a trailing newline, keys in a different order.
	cfgPath := filepath.Join(dir, "mihomo", "jp.yaml")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	compact = append(compact, '\n')
	if err := os.WriteFile(cfgPath, compact, 0o600); err != nil {
		t.Fatal(err)
	}

	m2 := listeningManager(t, dir)
	var logs []string
	m2.WithLogf(func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) })
	inst, err := m2.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")})
	if err != nil {
		t.Fatalf("second-process Add: %v", err)
	}
	if inst.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("adopted instance = %s, want 127.0.0.1:7891 (no second bridge)", inst.SocksAddr())
	}
	if first, ok := m1.Get("jp"); !ok || !first.Running() || first.PID() != firstPID {
		t.Fatalf("adoption must not disturb the original bridge (pid %d)", firstPID)
	}
	if joined := strings.Join(logs, "\n"); !strings.Contains(joined, "adopted live bridge") {
		t.Fatalf("adoption was not logged: %v", logs)
	}
}

func TestTryAdoptMismatchNamesFieldsNotSecrets(t *testing.T) {
	// N2-1: when the on-disk config genuinely differs, the
	// mismatch must name the differing FIELDS (so the operator
	// can see why the bridge was replaced) without ever leaking
	// the values (passwords, keys).
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	ss := outbounds.Mapped{Outbound: outbounds.Outbound{
		"type": "ss", "name": "jp", "server": "127.0.0.1",
		"port": 8388, "cipher": "aes-256-gcm", "password": "s3cret-one",
	}}
	if _, err := m1.Add(context.Background(), "jp", ss); err != nil {
		t.Fatal(err)
	}
	other := outbounds.Mapped{Outbound: outbounds.Outbound{
		"type": "ss", "name": "jp", "server": "127.0.0.1",
		"port": 8388, "cipher": "aes-256-gcm", "password": "different-two",
	}}
	m2 := listeningManager(t, dir)
	var logs []string
	m2.WithLogf(func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) })
	inst, err := m2.Add(context.Background(), "jp", other)
	if err != nil {
		t.Fatalf("Add with a changed exit: %v", err)
	}
	if inst.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("replacement instance = %s, want 127.0.0.1:7891", inst.SocksAddr())
	}
	note := strings.Join(logs, "\n")
	if !strings.Contains(note, "password") {
		t.Fatalf("mismatch log = %q, want it to name the differing field", note)
	}
	if strings.Contains(note, "s3cret-one") || strings.Contains(note, "different-two") {
		t.Fatalf("mismatch log = %q, must never leak secret values", note)
	}
}

func TestManagerAddReusesDeadBridgePort(t *testing.T) {
	// N2-1: when the on-disk bridge is dead, a cross-process Add
	// must reuse its port instead of marching max+1 (7891→7892…)
	// on every call.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	if _, err := m1.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	first, _ := m1.Get("jp")
	killPID(t, first.PID())
	waitFor(t, 5*time.Second, "first bridge to be observed dead", func() bool {
		return !first.Running()
	})

	m2 := listeningManager(t, dir)
	inst, err := m2.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")})
	if err != nil {
		t.Fatalf("second-process Add: %v", err)
	}
	if inst.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("re-add after death = %s, want 127.0.0.1:7891 (dead bridge's port reused)", inst.SocksAddr())
	}
	if !inst.Running() {
		t.Fatal("re-added instance should be running")
	}
}

func TestAdoptedRunningDetectsDeadBridge(t *testing.T) {
	// N2-2(a): an adopted instance must report not-Running as
	// soon as its foreign bridge dies — never trust the memory
	// state that says Running.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	if _, err := m1.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	m2 := listeningManager(t, dir)
	m2.adoptWatchInterval = time.Hour // keep the watcher out of this test
	if _, err := m2.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	adopted, _ := m2.Get("jp")
	if !adopted.Running() {
		t.Fatal("adopted instance should report running while the bridge lives")
	}
	first, _ := m1.Get("jp")
	killPID(t, first.PID())
	waitFor(t, 5*time.Second, "adopted instance to report not-running", func() bool {
		return !adopted.Running()
	})
}

func TestGatewayRecoversAfterBridgeRestartOnNewPort(t *testing.T) {
	// N2-2 (the acceptance scenario): ctl restarts the bridge on
	// a NEW port; the gateway's adopted instance still names the
	// old dead port. A gateway bring-up (Manager.Start, what
	// engine.Up runs on SIGHUP) must re-sync to the live bridge
	// on the new port — no new process, no stale dialer address —
	// and a real SOCKS dial through the re-resolved address must
	// succeed.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir) // the gateway
	m1.adoptWatchInterval = time.Hour
	m2 := listeningManager(t, dir) // the first ctl process
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("jp")}
	if _, err := m2.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatal(err)
	}
	if _, err := m1.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatalf("gateway adopt: %v", err)
	}
	gw, _ := m1.Get("jp")
	if gw.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("gateway adopted = %s, want 127.0.0.1:7891", gw.SocksAddr())
	}

	// ctl restarts the bridge on a new port: kill the old
	// process, rewrite the on-disk config to 7892, and Add from
	// a fresh ctl process (which reuses the rewritten port).
	second, _ := m2.Get("jp")
	killPID(t, second.PID())
	cfgBytes, err := BridgeConfig([]outbounds.Mapped{mapped}, "jp", 7892)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mihomo", "jp.yaml"), cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	m3 := listeningManager(t, dir) // the second ctl process
	if _, err := m3.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatalf("ctl restart on a new port: %v", err)
	}
	if third, _ := m3.Get("jp"); third.SocksAddr() != "127.0.0.1:7892" {
		t.Fatalf("restarted bridge = %s, want 127.0.0.1:7892", third.SocksAddr())
	}

	// The gateway still names the dead port — until it brings
	// the exit up again (SIGHUP reload).
	if gw.Running() {
		t.Fatal("gateway instance must report not-running once its bridge is gone")
	}
	if err := m1.Start(context.Background(), "jp"); err != nil {
		t.Fatalf("gateway bring-up after ctl restart: %v", err)
	}
	if gw.SocksAddr() != "127.0.0.1:7892" {
		t.Fatalf("gateway bridge address = %s, want 127.0.0.1:7892 (re-resolved to the live bridge)", gw.SocksAddr())
	}
	if gw.PID() != 0 {
		t.Fatalf("gateway must not have started a second bridge (pid %d)", gw.PID())
	}
	// A real dial through the re-resolved address succeeds.
	dialer := egress.NewSOCKS5Dialer(gw.SocksAddr())
	dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(dctx, "example.com:443")
	if err != nil {
		t.Fatalf("dial through the re-resolved bridge: %v", err)
	}
	_ = conn.Close()
	// And the ctl bridge is untouched: still the only bridge.
	if third, _ := m3.Get("jp"); !third.Running() {
		t.Fatal("ctl bridge must still be running")
	}
}

func TestGatewayRecoversAfterAdoptedBridgeDies(t *testing.T) {
	// N2-2(c): the adopted bridge dies outright (no replacement).
	// A gateway bring-up must restart it on the same port and
	// prove it answers — SIGHUP reports success only when the
	// exit is actually dialable again.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	m1.adoptWatchInterval = time.Hour
	m2 := listeningManager(t, dir)
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("jp")}
	if _, err := m2.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatal(err)
	}
	if _, err := m1.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatalf("gateway adopt: %v", err)
	}
	gw, _ := m1.Get("jp")
	second, _ := m2.Get("jp")
	originalAddr := second.SocksAddr()
	killPID(t, second.PID())
	waitFor(t, 5*time.Second, "gateway instance to report not-running", func() bool {
		return !gw.Running()
	})
	if err := m1.Start(context.Background(), "jp"); err != nil {
		t.Fatalf("gateway bring-up after bridge death: %v", err)
	}
	if !gw.Running() || gw.PID() == 0 {
		t.Fatalf("gateway bridge should be an owned running process after bring-up: %+v", gw.Status())
	}
	if gw.SocksAddr() != originalAddr {
		t.Fatalf("gateway bridge address = %s, want %s (same port)", gw.SocksAddr(), originalAddr)
	}
	dialer := egress.NewSOCKS5Dialer(gw.SocksAddr())
	dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(dctx, "example.com:443")
	if err != nil {
		t.Fatalf("dial through the recovered bridge: %v", err)
	}
	_ = conn.Close()
}

func TestManagerStartFailsWhenBridgeDoesNotListen(t *testing.T) {
	// N2-2(c): a start that follows a dead state must fail when
	// the bridge never answers — the caller (SIGHUP reload) must
	// report failure, not success.
	m, dir := testManager(t)
	if _, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	inst, _ := m.Get("jp")
	// The stub exits 3 when the config contains CRASH_ON_RUN:
	// poison the on-disk config, then kill the running process
	// so the instance reaches Failed.
	cfgPath := filepath.Join(dir, "mihomo", "jp.yaml")
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\nCRASH_ON_RUN\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	killPID(t, inst.PID())
	waitFor(t, 5*time.Second, "instance to reach Failed", func() bool {
		return inst.State() == StateFailed
	})
	err = m.Start(context.Background(), "jp")
	if err == nil {
		t.Fatal("Start after a dead state must fail when the bridge never answers")
	}
	if !strings.Contains(err.Error(), "not answering") {
		t.Fatalf("Start error = %v, want it to say the bridge is not answering", err)
	}
	if inst.Running() {
		t.Fatal("a bridge that never answers must not report running")
	}
}

func TestAdoptIsReadOnly(t *testing.T) {
	// N2-4: Adopt never starts a process — a probe can resolve
	// the real bridge without side effects.
	_, dir := testManager(t)
	m := listeningManager(t, dir)
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("jp")}
	if _, adopted, err := m.Adopt(context.Background(), "jp", mapped); err != nil || adopted {
		t.Fatalf("Adopt with no bridge = %v, %v, want (nil, false, nil)", adopted, err)
	}
	if got := m.UsedPorts(); len(got) != 0 {
		t.Fatalf("Adopt must not allocate a port, used=%v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "mihomo", "jp.yaml")); !os.IsNotExist(err) {
		t.Fatal("Adopt must not create a config")
	}
	if _, ok := m.Get("jp"); ok {
		t.Fatal("Adopt must not register an instance")
	}
}

func TestAdoptedBridgeDeathRestartsSamePort(t *testing.T) {
	// N2-3: the adopted-bridge watcher notices the death, records
	// it, and restarts the bridge on the same port — the exit
	// heals without a gateway restart.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	m1.adoptWatchInterval = 200 * time.Millisecond
	var logs []string
	m1.WithLogf(func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	m2 := listeningManager(t, dir)
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("jp")}
	if _, err := m2.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatal(err)
	}
	if _, err := m1.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatalf("gateway adopt: %v", err)
	}
	gw, _ := m1.Get("jp")
	second, _ := m2.Get("jp")
	originalAddr := second.SocksAddr()
	killPID(t, second.PID())
	waitFor(t, 15*time.Second, "watcher to restart the adopted bridge", func() bool {
		return gw.Running() && gw.PID() != 0
	})
	if gw.SocksAddr() != originalAddr {
		t.Fatalf("restarted bridge = %s, want %s (same port)", gw.SocksAddr(), originalAddr)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "stopped answering") {
		t.Fatalf("watcher logs = %q, want a death line with the reason", joined)
	}
	// The watcher restart and the listener coming up are not atomic:
	// Running() can report true from a greeting probe while the
	// freshly restarted process is still settling (notably under
	// -race, where the restart is slower), so retry the real dial
	// until it succeeds instead of dialing exactly once.
	var lastErr error
	dialed := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		dialer := egress.NewSOCKS5Dialer(gw.SocksAddr())
		dctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := dialer.DialContext(dctx, "example.com:443")
		cancel()
		if err == nil {
			_ = conn.Close()
			dialed = true
			break
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	if !dialed {
		t.Fatalf("dial through the watcher-restarted bridge: %v", lastErr)
	}
}

func TestInstanceCrashIsLoggedToFile(t *testing.T) {
	// N2-3: an unexpected exit leaves a [crash] line with the
	// wait error in the instance log file — the death is no
	// longer silent.
	m, _ := testManager(t)
	if _, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	inst, _ := m.Get("jp")
	killPID(t, inst.PID())
	waitFor(t, 5*time.Second, "instance to reach Failed", func() bool {
		return inst.State() == StateFailed
	})
	data, err := os.ReadFile(inst.LogPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "[crash]") {
		t.Fatalf("instance log = %q, want a [crash] line", string(data))
	}
	if !strings.Contains(string(data), "signal: killed") {
		t.Fatalf("instance log = %q, want the wait error (signal: killed)", string(data))
	}
	if last := inst.LastExit(); last == nil || !strings.Contains(last.Error(), "signal: killed") {
		t.Fatalf("LastExit = %v, want the wait error", last)
	}
}

// When an adopted bridge moves to a new port, the Manager must
// tell the dialer owner (M27): the hook fires with the new
// address when the gateway re-syncs, so the gateway can
// re-register its dialer instead of dialing the dead old port.
func TestAdoptedPortMoveNotifiesSocksAddrChanged(t *testing.T) {
	_, dir := testManager(t)
	m1 := listeningManager(t, dir) // the gateway
	m1.adoptWatchInterval = time.Hour
	m2 := listeningManager(t, dir) // the first ctl process
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("jp")}
	if _, err := m2.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatal(err)
	}
	var got []string
	m1.WithSocksAddrChanged(func(name, addr string) { got = append(got, name+"@"+addr) })
	if _, err := m1.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatalf("gateway adopt: %v", err)
	}
	// ctl restarts the bridge on a new port.
	second, _ := m2.Get("jp")
	killPID(t, second.PID())
	cfgBytes, err := BridgeConfig([]outbounds.Mapped{mapped}, "jp", 7892)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mihomo", "jp.yaml"), cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	m3 := listeningManager(t, dir)
	if _, err := m3.Add(context.Background(), "jp", mapped); err != nil {
		t.Fatalf("ctl restart on a new port: %v", err)
	}
	if err := m1.Start(context.Background(), "jp"); err != nil {
		t.Fatalf("gateway bring-up after port move: %v", err)
	}
	if len(got) != 1 || got[0] != "jp@127.0.0.1:7892" {
		t.Fatalf("OnSocksAddrChanged calls = %v, want [jp@127.0.0.1:7892]", got)
	}
}
