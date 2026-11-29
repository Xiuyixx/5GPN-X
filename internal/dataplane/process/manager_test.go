package process

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
)

func testManager(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := writeStub(t, binDir)
	base := Config{
		BinaryPath:  stub,
		ConfigDir:   filepath.Join(dir, "sing-box"),
		LogDir:      filepath.Join(dir, "log"),
		StopTimeout: 2 * time.Second,
		GracePeriod: 100 * time.Millisecond,
		Restart:     RestartPolicy{MaxRestarts: 0, InitialBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond},
		SkipCheck:   false,
	}
	m := NewManager(base)
	// No live upstream in the sandbox: the default validator
	// would dial the real internet, so tests inject a validator.
	// The end-to-end Validate itself is covered in health_test.go.
	m.WithValidator(func(ctx context.Context, inst *Instance) error { return nil })
	m.WithIPv6Prober(func(ctx context.Context, inst *Instance) bool { return false })
	t.Cleanup(func() {
		for _, inst := range m.List() {
			_ = inst.Stop()
		}
	})
	return m, dir
}

func TestManagerAddRegistersWithPortAndConfig(t *testing.T) {
	m, dir := testManager(t)
	inst, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if inst.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("first instance port = %s, want 127.0.0.1:7891", inst.SocksAddr())
	}
	if !inst.Running() {
		t.Fatalf("added instance should be running")
	}
	cfgPath := filepath.Join(dir, "sing-box", "jp.json")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("bridge config should exist at %s: %v", cfgPath, err)
	}
	if !strings.Contains(string(data), `"listen_port": 7891`) {
		t.Fatalf("bridge config should carry the allocated port, got %s", string(data))
	}
	if _, ok := m.Get("jp"); !ok {
		t.Fatalf("added instance should be registered")
	}
	// Second exit gets max+1.
	inst2, err := m.Add(context.Background(), "us", outbounds.Mapped{Outbound: outbounds.Direct("us")})
	if err != nil {
		t.Fatalf("Add second: %v", err)
	}
	if inst2.SocksAddr() != "127.0.0.1:7892" {
		t.Fatalf("second instance port = %s, want 127.0.0.1:7892", inst2.SocksAddr())
	}
}

func TestManagerAddDuplicateRejected(t *testing.T) {
	m, _ := testManager(t)
	if _, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err == nil {
		t.Fatalf("duplicate instance name should be rejected")
	}
}

func TestManagerAddValidationFailureRollsBack(t *testing.T) {
	m, dir := testManager(t)
	m.WithValidator(func(ctx context.Context, inst *Instance) error {
		return errors.New("GET /generate_204: connection refused")
	})
	_, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("failed validation should roll back, got %v", err)
	}
	if _, ok := m.Get("jp"); ok {
		t.Fatalf("failed instance must not stay registered")
	}
	if _, err := os.Stat(filepath.Join(dir, "sing-box", "jp.json")); !os.IsNotExist(err) {
		t.Fatalf("failed instance config must be deleted")
	}
	if got := m.UsedPorts(); len(got) != 0 {
		t.Fatalf("failed instance port must be released, used=%v", got)
	}
	// Re-adding after the rollback gets the same first port
	// again (7891), proving the release.
	m.WithValidator(func(ctx context.Context, inst *Instance) error { return nil })
	inst, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")})
	if err != nil {
		t.Fatalf("re-add after rollback: %v", err)
	}
	if inst.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("re-add port = %s, want 127.0.0.1:7891", inst.SocksAddr())
	}
}

func TestManagerRemoveDeletesConfigAndFreesPort(t *testing.T) {
	m, dir := testManager(t)
	if _, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Add(context.Background(), "us", outbounds.Mapped{Outbound: outbounds.Direct("us")}); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(context.Background(), "jp"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, ok := m.Get("jp"); ok {
		t.Fatalf("removed instance must be unregistered")
	}
	if _, err := os.Stat(filepath.Join(dir, "sing-box", "jp.json")); !os.IsNotExist(err) {
		t.Fatalf("removed instance config must be deleted")
	}
	if got := m.UsedPorts(); len(got) != 1 || got[7892] != "us" {
		t.Fatalf("used ports after remove = %v, want only 7892=us", got)
	}
	// The next add takes max+1 (7893), not the freed 7891 —
	// the freed port is only reused when it becomes the max+1
	// candidate again (e.g. after all higher ports are gone).
	inst, err := m.Add(context.Background(), "eu", outbounds.Mapped{Outbound: outbounds.Direct("eu")})
	if err != nil {
		t.Fatal(err)
	}
	if inst.SocksAddr() != "127.0.0.1:7893" {
		t.Fatalf("add after remove = %s, want 127.0.0.1:7893", inst.SocksAddr())
	}
	if err := m.Remove(context.Background(), "ghost"); err == nil {
		t.Fatalf("removing an unknown instance should fail")
	}
}

func TestManagerResyncPortsFromDisk(t *testing.T) {
	m, dir := testManager(t)
	// A config left on disk by an instance this Manager did not
	// create (e.g. after a restart) must reserve its port.
	bridge, err := BridgeConfig([]outbounds.Mapped{{Outbound: outbounds.Direct("old")}}, "old", 7901)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sing-box"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sing-box", "old.json"), bridge, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.ResyncPorts(); err != nil {
		t.Fatal(err)
	}
	inst, err := m.Add(context.Background(), "new", outbounds.Mapped{Outbound: outbounds.Direct("new")})
	if err != nil {
		t.Fatal(err)
	}
	if inst.SocksAddr() != "127.0.0.1:7902" {
		t.Fatalf("add after resync = %s, want 127.0.0.1:7902 (max on-disk + 1)", inst.SocksAddr())
	}
}

func TestManagerApplyConfigPerInstance(t *testing.T) {
	m, dir := testManager(t)
	if _, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Add(context.Background(), "us", outbounds.Mapped{Outbound: outbounds.Direct("us")}); err != nil {
		t.Fatal(err)
	}
	usBefore, _ := m.Get("us")
	usPID := usBefore.PID()
	// Update only jp: us must be untouched (same PID, same file).
	jpCfg, err := BridgeConfig([]outbounds.Mapped{{Outbound: outbounds.Direct("jp")}}, "jp", 7891)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyConfig(context.Background(), "jp", jpCfg); err != nil {
		t.Fatalf("ApplyConfig jp: %v", err)
	}
	usAfter, _ := m.Get("us")
	if usAfter.PID() != usPID {
		t.Fatalf("updating jp restarted us (pid %d -> %d)", usPID, usAfter.PID())
	}
	usData, err := os.ReadFile(filepath.Join(dir, "sing-box", "us.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(usData), `"listen_port": 7892`) {
		t.Fatalf("us config changed by jp update: %s", string(usData))
	}
	if err := m.ApplyConfig(context.Background(), "ghost", jpCfg); err == nil {
		t.Fatalf("ApplyConfig on unknown instance should fail")
	}
}

func TestManagerHealthAll(t *testing.T) {
	m, _ := testManager(t)
	if _, err := m.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	// Health dials the real ValidateTargets (internet) in the
	// sandbox; it must return a result per instance without
	// erroring the call itself — DOWN is the expected sandbox
	// outcome, and the shape (not the state) is what this
	// test asserts.
	hs := m.HealthAll(context.Background())
	if len(hs) != 1 {
		t.Fatalf("HealthAll = %v, want one entry", hs)
	}
	st, ok := hs["jp"]
	if !ok {
		t.Fatalf("HealthAll missing jp: %v", hs)
	}
	if st.State == "" {
		t.Fatalf("HealthAll jp has no state: %+v", st)
	}
}

// TestFakeSingBoxProcess is the re-exec helper for the adoption
// tests: when FAKE_SINGBOX_PROCESS=1, this test binary acts as a
// sing-box that REALLY listens on its SOCKS port. The shell-script
// stub never listens, so it cannot stand in for a live bridge
// whose listener must die with the process — the post-kill
// liveness probe would keep seeing the test's own listener and
// rightly refuse. Started through Config.Command by the adoption
// tests below; skipped in normal runs. `check` never reaches it
// (CheckConfig invokes the binary path directly, i.e. the stub),
// only `run` does.
func TestFakeSingBoxProcess(t *testing.T) {
	if os.Getenv("FAKE_SINGBOX_PROCESS") != "1" {
		t.Skip("fake sing-box helper only")
	}
	args := os.Args[1:]
	var cmd string
	var cfgPath string
	for i, a := range args {
		if a == "check" || a == "run" || a == "version" {
			cmd = a
			for j := i + 1; j+1 < len(args); j++ {
				if args[j] == "-c" {
					cfgPath = args[j+1]
				}
			}
			break
		}
	}
	switch cmd {
	case "version":
		fmt.Fprintln(os.Stdout, "sing-box version 1.14.5")
		return
	case "check":
		data, err := os.ReadFile(cfgPath)
		if err != nil || strings.Contains(string(data), "BAD_CONFIG") {
			os.Exit(1)
		}
		return
	case "run":
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			os.Exit(1)
		}
		var cfg bridgeConfigPorts
		if err := json.Unmarshal(data, &cfg); err != nil || len(cfg.Inbounds) == 0 {
			os.Exit(1)
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Inbounds[0].ListenPort))
		if err != nil {
			os.Exit(1)
		}
		// Serve SOCKS5 greetings until killed. SIGTERM ends
		// the process (Go's default) and the listener dies
		// with it — that is the stop signal the Manager sends.
		// A greeting is answered [5,0]; a following CONNECT
		// request is answered with success (bound 127.0.0.1:0)
		// and the connection is then held briefly, so a real
		// SOCKS5 dialer can prove a dial through the bridge
		// end to end (N2-2 recovery tests).
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				if head[0] != 5 {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, int(head[1]))); err != nil {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				// Optional CONNECT: 4-byte head + address +
				// 2-byte port. Answer success, then hold the
				// connection until the peer goes away (or 2s).
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var addrLen int
				switch req[3] {
				case 1:
					addrLen = 4
				case 3:
					lb := make([]byte, 1)
					if _, err := io.ReadFull(c, lb); err != nil {
						return
					}
					addrLen = int(lb[0])
				case 4:
					addrLen = 16
				default:
					return
				}
				if _, err := io.ReadFull(c, make([]byte, addrLen+2)); err != nil {
					return
				}
				if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
			}(conn)
		}
	default:
		os.Exit(2)
	}
}

// listeningManager builds a Manager whose bridge processes are
// the re-exec helper above (they really listen on their SOCKS
// port), over the given directories.
func listeningManager(t *testing.T, dir string) *Manager {
	t.Helper()
	m := NewManager(Config{
		BinaryPath:  filepath.Join(dir, "bin", "sing-box"),
		ConfigDir:   filepath.Join(dir, "sing-box"),
		LogDir:      filepath.Join(dir, "log"),
		StopTimeout: 2 * time.Second,
		GracePeriod: 100 * time.Millisecond,
		Restart:     RestartPolicy{MaxRestarts: 0, InitialBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond},
		Command: func(name string, args ...string) *exec.Cmd {
			full := append([]string{"-test.run=TestFakeSingBoxProcess"}, args...)
			cmd := exec.Command(os.Args[0], full...)
			cmd.Env = append(os.Environ(), "FAKE_SINGBOX_PROCESS=1")
			return cmd
		},
	})
	m.WithValidator(func(ctx context.Context, inst *Instance) error { return nil })
	m.WithIPv6Prober(func(ctx context.Context, inst *Instance) bool { return false })
	t.Cleanup(func() {
		for _, inst := range m.List() {
			_ = inst.Stop()
		}
	})
	return m
}

func TestManagerAddAdoptsLiveBridgeFromAnotherProcess(t *testing.T) {
	// N2 (a): --add-exit in one ctl process starts a bridge and
	// the process exits, orphaning it; --set-exit in the next
	// process must adopt that live bridge, not start a second
	// sing-box beside it on a new port.
	_, dir := testManager(t)
	// testManager's stub never listens; swap both managers to
	// the listening helper so the bridge is really live.
	m1 := listeningManager(t, dir)
	if _, err := m1.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}

	m2 := listeningManager(t, dir)
	inst, err := m2.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")})
	if err != nil {
		t.Fatalf("second-process Add: %v", err)
	}
	if inst.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("adopted instance = %s, want 127.0.0.1:7891 (no second bridge)", inst.SocksAddr())
	}
	if !inst.Running() {
		t.Fatal("adopted instance should report running")
	}
	if inst.PID() != 0 {
		t.Fatalf("adopted instance PID = %d, want 0 (no child owned by this process)", inst.PID())
	}
	if got := m2.UsedPorts(); len(got) != 1 || got[7891] != "jp" {
		t.Fatalf("used ports after adopt = %v, want only 7891=jp", got)
	}
	// The first manager's bridge is untouched: still the same
	// running process.
	if first, ok := m1.Get("jp"); !ok || !first.Running() {
		t.Fatal("adoption must not disturb the original bridge")
	}
}

func TestManagerAddReplacesStaleLiveBridge(t *testing.T) {
	// A live bridge whose on-disk config no longer matches the
	// requested exit (the exit was re-added with a different
	// node) must be stopped before a fresh instance starts —
	// otherwise the old bridge keeps serving the old exit.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	if _, err := m1.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}

	m2 := listeningManager(t, dir)
	inst, err := m2.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp2")})
	if err != nil {
		t.Fatalf("Add with a changed exit: %v", err)
	}
	if inst.SocksAddr() != "127.0.0.1:7891" {
		t.Fatalf("replacement instance = %s, want 127.0.0.1:7891 (stale bridge stopped, port reused)", inst.SocksAddr())
	}
	if first, ok := m1.Get("jp"); !ok || first.Running() {
		t.Fatal("stale bridge process should have been stopped")
	}
	if inst.PID() == 0 {
		t.Fatal("replacement instance should own a child process")
	}
}

func TestManagerStopAdoptedKillsForeignProcess(t *testing.T) {
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	if _, err := m1.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	m2 := listeningManager(t, dir)
	if _, err := m2.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}
	// Stop through the adopting manager kills the foreign
	// process but keeps the config and port for a later Start.
	if err := m2.Stop("jp"); err != nil {
		t.Fatalf("Stop adopted: %v", err)
	}
	if first, ok := m1.Get("jp"); !ok || first.Running() {
		t.Fatal("foreign bridge process should be stopped")
	}
	if inst, ok := m2.Get("jp"); !ok || inst.Running() {
		t.Fatal("adopted instance should report stopped after Stop")
	}
	if _, err := os.Stat(filepath.Join(dir, "sing-box", "jp.json")); err != nil {
		t.Fatalf("Stop must keep the bridge config: %v", err)
	}
	// Start again: this manager now owns the process, on the
	// same port.
	if err := m2.Start(context.Background(), "jp"); err != nil {
		t.Fatalf("Start after adopted Stop: %v", err)
	}
	if inst, ok := m2.Get("jp"); !ok || !inst.Running() || inst.PID() == 0 {
		t.Fatalf("restarted instance should be an owned running process: %+v", inst.Status())
	}
}

func TestManagerRemoveReclaimsOnDiskOnlyBridge(t *testing.T) {
	// N2 (b): --del-exit in a ctl process that never started the
	// bridge must still stop it and delete its config — the
	// bridge is on disk, not in this process's memory.
	_, dir := testManager(t)
	m1 := listeningManager(t, dir)
	if _, err := m1.Add(context.Background(), "jp", outbounds.Mapped{Outbound: outbounds.Direct("jp")}); err != nil {
		t.Fatal(err)
	}

	m2 := listeningManager(t, dir)
	if err := m2.Remove(context.Background(), "jp"); err != nil {
		t.Fatalf("Remove on-disk-only: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sing-box", "jp.json")); !os.IsNotExist(err) {
		t.Fatal("bridge config must be deleted by Remove")
	}
	if first, ok := m1.Get("jp"); !ok || first.Running() {
		t.Fatal("foreign bridge process should be stopped by Remove")
	}
	if got := m2.UsedPorts(); len(got) != 0 {
		t.Fatalf("used ports after Remove = %v, want none", got)
	}
	if err := m2.Remove(context.Background(), "jp"); !errors.Is(err, ErrInstanceNotFound) {
		t.Fatalf("second Remove = %v, want ErrInstanceNotFound", err)
	}
}

// Two concurrent Adds for the same exit must start exactly one
// bridge: the second sees the in-flight Add (M30) and fails,
// instead of both passing the existence check and starting two
// sing-box processes for one exit.
func TestManagerAddConcurrentSameNameStartsOneBridge(t *testing.T) {
	m, _ := testManager(t)
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("jp")}
	start := make(chan struct{})
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = m.Add(context.Background(), "jp", mapped)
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
		t.Fatalf("concurrent Adds: %d succeeded, want exactly 1 (errs=%v)", succeeded, errs)
	}
	inst, ok := m.Get("jp")
	if !ok || !inst.Running() {
		t.Fatalf("one registered running bridge expected after concurrent Adds, got ok=%v inst=%+v", ok, inst)
	}
}
