package process

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// fix12: --list-exits showed link=down for every named exit even
// while the bridge was running and carrying traffic, because
// exitLink only consulted the CLI process's own in-memory map.
// BridgeLive probes the on-disk bridge config + its SOCKS port
// instead, so the displayed link status is truthful.

// startFakeSOCKS5 serves a minimal SOCKS5 greeting responder on a
// loopback port and returns the port.
func startFakeSOCKS5(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 3)
				_, _ = io.ReadFull(c, buf)
				_, _ = c.Write([]byte{5, 0})
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeBridgeConfig(t *testing.T, dir, name string, port int) {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"inbounds": []map[string]any{{"listen_port": port}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFix12BridgeLive(t *testing.T) {
	m, dir := testManager(t)
	cfgDir := filepath.Join(dir, "sing-box")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// No config on disk: the exit has no bridge; that is a known
	// "not live", not an unknown.
	if live, known := m.BridgeLive("node1"); live || !known {
		t.Fatalf("no config: live=%v known=%v, want false,true", live, known)
	}

	// Config on disk with a live SOCKS port: the bridge is up,
	// even though this Manager never registered it (the real
	// case: a bridge started by another process).
	port := startFakeSOCKS5(t)
	writeBridgeConfig(t, cfgDir, "node1", port)
	if live, known := m.BridgeLive("node1"); !live || !known {
		t.Fatalf("live bridge: live=%v known=%v, want true,true", live, known)
	}

	// Config on disk but nothing listening on its port: dead.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	writeBridgeConfig(t, cfgDir, "node2", deadPort)
	if live, known := m.BridgeLive("node2"); live || !known {
		t.Fatalf("dead bridge: live=%v known=%v, want false,true", live, known)
	}

	// A config file that is not a bridge config (no inbounds
	// port): not live, known.
	if err := os.WriteFile(filepath.Join(cfgDir, "node3.json"), []byte(`{"log":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if live, known := m.BridgeLive("node3"); live || !known {
		t.Fatalf("non-bridge config: live=%v known=%v, want false,true", live, known)
	}
}

func TestFix12BridgeLiveUnreadableDir(t *testing.T) {
	// ConfigDir is a regular file, not a directory: the config
	// cannot even be read, so the state is unknown.
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(Config{ConfigDir: file})
	if live, known := m.BridgeLive("node1"); live || known {
		t.Fatalf("unreadable dir: live=%v known=%v, want false,false", live, known)
	}
}
