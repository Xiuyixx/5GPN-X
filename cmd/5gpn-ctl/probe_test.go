package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
)

// startSocksGreetingServer is a minimal SOCKS5-speaking listener
// for probe tests: it answers the greeting with [5,0], answers one
// CONNECT with success, then closes (so the TLS layer sees a benign
// EOF). A greeting-only liveness probe simply gets [5,0] and goes
// away.
func startSocksGreetingServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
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
				_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
			}(c)
		}
	}()
	return ln
}

// probeTestEnv wires a ctl test env for --probe: the exit testn2 in
// the store, default exit local, and the given rules. It returns
// the env and the bridge config dir (empty when no bridge is staged).
func probeTestEnv(t *testing.T, rules string, bridgePort int) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	e.mgr.SetRulesStore(e.store)
	e.writeFile(t, e.rulesFile, rules)
	setCurrentExitD30(t, e, "local")
	if _, err := e.mgr.AddExitURI("testn2", "socks5://127.0.0.1:11080"); err != nil {
		t.Fatalf("AddExitURI: %v", err)
	}
	if bridgePort <= 0 {
		return e
	}
	exit, err := e.mgr.ExitStore().LoadExit("testn2")
	if err != nil {
		t.Fatalf("LoadExit: %v", err)
	}
	mapped, err := outbounds.FromExit("testn2", exit)
	if err != nil {
		t.Fatalf("FromExit: %v", err)
	}
	cfgBytes, err := process.BridgeConfig([]outbounds.Mapped{mapped}, "testn2", bridgePort)
	if err != nil {
		t.Fatalf("BridgeConfig: %v", err)
	}
	cfgDir := filepath.Join(e.dir, "sing-box")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "testn2.json"), cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	e.cli.Dataplane = process.NewManager(process.Config{
		ConfigDir: cfgDir,
		LogDir:    filepath.Join(e.dir, "log"),
	})
	return e
}

func TestProbeLayer2ReflectsUserRules(t *testing.T) {
	// N2-4: layer 2 must show the user's block rule, not the
	// default FINAL. Before the fix the probe decided from an
	// empty table and every domain showed FINAL→direct.
	e := probeTestEnv(t, "DOMAIN-SUFFIX,blocked.example,block\nFINAL,direct\n", 0)
	if code := e.run("--probe", "blocked.example"); code != 0 {
		t.Fatalf("probe blocked target exit code = %d, want 0 (a block is a clean verdict, not a failure)", code)
	}
	out := e.out.String()
	if !strings.Contains(out, "拦截") {
		t.Fatalf("probe output =\n%s\nwant layer 2 to report the block rule", out)
	}
}

func TestProbeLayer3AdoptsLiveBridge(t *testing.T) {
	// N2-4: with a healthy bridge on disk, layer 3 must resolve
	// the named exit (not "exit missing") and the probe must pass
	// through it.
	ln := startSocksGreetingServer(t)
	bridgePort := ln.Addr().(*net.TCPAddr).Port

	e := probeTestEnv(t, "DOMAIN-SUFFIX,example.com,testn2\nFINAL,direct\n", bridgePort)
	if code := e.run("--probe", "example.com"); code != 0 {
		t.Fatalf("probe exit code = %d, want 0; output:\n%s\nstderr:\n%s", code, e.out.String(), e.errOut.String())
	}
	out := e.out.String()
	if strings.Contains(out, "出口缺失") {
		t.Fatalf("probe output =\n%s\nwant layer 3 to resolve the adopted bridge, not report it missing", out)
	}
	if !strings.Contains(out, "testn2") {
		t.Fatalf("probe output =\n%s\nwant layer 3 to name the exit testn2", out)
	}
}

func TestProbeLayer3ReportsDeadBridgeMissing(t *testing.T) {
	// N2-4 (negative): a bridge config on disk with nothing
	// listening is honestly missing at layer 3 — the probe must
	// not silently fall back to DIRECT and call the target
	// reachable through the exit.
	ln := startSocksGreetingServer(t)
	bridgePort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close() // kill the listener: the bridge is dead

	e := probeTestEnv(t, "DOMAIN-SUFFIX,example.com,testn2\nFINAL,direct\n", bridgePort)
	if code := e.run("--probe", "example.com"); code == 0 {
		t.Fatalf("probe exit code = 0, want 1 for a dead bridge; output:\n%s", e.out.String())
	}
	if !strings.Contains(e.out.String(), "出口缺失") {
		t.Fatalf("probe output =\n%s\nwant layer 3 to report the dead bridge missing", e.out.String())
	}
}

func TestProbeAdoptIsReadOnly(t *testing.T) {
	// N2-4: probing must not start a bridge. The config dir
	// still holds only the staged config afterwards, and no
	// sing-box process was started (the dataplane manager has
	// no instance beyond the adopted one — and with a dead
	// bridge, none at all).
	ln := startSocksGreetingServer(t)
	bridgePort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	e := probeTestEnv(t, "DOMAIN-SUFFIX,example.com,testn2\nFINAL,direct\n", bridgePort)
	_ = e.run("--probe", "example.com")
	dp := e.cli.Dataplane.(*process.Manager)
	if got := dp.UsedPorts(); len(got) != 0 {
		t.Fatalf("probe allocated ports %v, want none (adopt-only)", got)
	}
	entries, err := os.ReadDir(filepath.Join(e.dir, "sing-box"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "testn2.json" {
		t.Fatalf("config dir = %v, want only the staged testn2.json", entries)
	}
}
