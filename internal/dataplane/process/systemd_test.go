package process

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/service"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Each unit owns its child, independently of both simulated gateway managers.
type unitHarness struct {
	service.Systemctl
	dir, bin string
	children map[string]*exec.Cmd
	enabled  map[string]bool
	fail     string
}

func (h *unitHarness) Status(_ context.Context, u string) string {
	if h.children[u] != nil {
		return "active"
	}
	return "inactive"
}
func (h *unitHarness) Enable(_ context.Context, u string, now bool) error {
	h.enabled[u] = true
	return nil
}
func (h *unitHarness) Disable(ctx context.Context, u string, now bool) error {
	delete(h.enabled, u)
	if now {
		return h.Stop(ctx, u)
	}
	return nil
}
func (h *unitHarness) Stop(_ context.Context, u string) error {
	if c := h.children[u]; c != nil {
		_ = c.Process.Kill()
		_ = c.Wait()
		delete(h.children, u)
	}
	return nil
}
func (h *unitHarness) Restart(ctx context.Context, u string) error {
	_ = h.Stop(ctx, u)
	return h.Start(ctx, u)
}
func (h *unitHarness) Start(_ context.Context, u string) error {
	if h.fail == u {
		h.fail = ""
		return errors.New("injected failure")
	}
	id := strings.TrimSuffix(strings.TrimPrefix(u, "5gpn-mihomo@"), ".service")
	file := filepath.Join(h.dir, id+".yaml")
	var cmd *exec.Cmd
	if h.bin != "" {
		home := filepath.Join(h.dir, id)
		if err := os.MkdirAll(home, 0700); err != nil {
			return err
		}
		// Fixture only: allow the echo domain before loopback rejection.
		// Leave the managed file and literal address policy untouched.
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var cfg map[string]any
		if err = json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
		cfg["hosts"] = map[string]string{"echo.test": "127.0.0.1"}
		rules := cfg["rules"].([]any)
		proxy := cfg["proxies"].([]any)[0].(map[string]any)["name"].(string)
		cfg["rules"] = append([]any{"DOMAIN,echo.test," + proxy}, rules...)
		raw, err = json.Marshal(cfg)
		if err != nil {
			return err
		}
		file = filepath.Join(home, "echo.yaml")
		if err = os.WriteFile(file, raw, 0600); err != nil {
			return err
		}
		cmd = exec.Command(h.bin, "-d", home, "-f", file)

	} else {
		cmd = exec.Command(os.Args[0], "-test.run=TestFakeMihomoProcess", "--", "-d", h.dir, "-f", file)
		cmd.Env = append(os.Environ(), "FAKE_MIHOMO_PROCESS=1")
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	h.children[u] = cmd
	return nil
}
func TestIndependentMihomoUnits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	bin := os.Getenv("MIHOMO_BIN")
	h := &unitHarness{dir: dir, bin: bin, children: map[string]*exec.Cmd{}, enabled: map[string]bool{}}
	defer func() {
		for u := range h.children {
			_ = h.Stop(ctx, u)
		}
	}()
	manager := func() *Manager {
		m := NewManager(Config{Systemd: true, BinaryPath: bin, ConfigDir: dir, SkipCheck: bin == ""})
		m.systemctl = h
		return m
	}
	one := manager()
	a, b := "HKBN-WTT", "日本"
	mapping := func(n string) outbounds.Mapped { return outbounds.Mapped{Outbound: outbounds.Direct(n)} }
	x, err := one.Add(ctx, a, mapping(a))
	if err != nil {
		t.Fatal(err)
	}
	y, err := one.Add(ctx, b, mapping(b))
	if err != nil {
		t.Fatal(err)
	}
	if x.SocksAddr() == y.SocksAddr() || !x.Running() || !y.Running() || len(h.enabled) != 2 {
		t.Fatal("nodes not independent")
	}
	if n, ok := InstanceName(InstanceID(b)); !ok || n != b {
		t.Fatal("invalid Unicode mapping")
	}
	if bin != "" {
		testMihomoRelay(t, ctx, x.SocksAddr())
		testMihomoRelay(t, ctx, y.SocksAddr())
	}
	pid := h.children[unitFor(a)].Process.Pid
	two := manager()
	if _, err := two.Add(ctx, a, mapping(a)); err != nil || pid != h.children[unitFor(a)].Process.Pid {
		t.Fatal("gateway restart bounced node", err)
	}
	h.fail = unitFor(b)
	old, _ := os.ReadFile(y.ConfigPath())
	if _, err := two.Add(ctx, b, mapping("new")); err == nil {
		t.Fatal("expected restart failure")
	}
	after, _ := os.ReadFile(y.ConfigPath())
	if string(old) != string(after) || !y.Running() {
		t.Fatal("old config and listener not restored")
	}
	if err := two.Remove(ctx, b); err != nil {
		t.Fatal(err)
	}
	if !x.Running() || len(h.enabled) != 1 || h.children[unitFor(a)].Process.Pid != pid {
		t.Fatal("removing one node changed the other")
	}
	if _, err := net.DialTimeout("tcp", y.SocksAddr(), 100*time.Millisecond); err == nil {
		t.Fatal("deleted node still listening")
	}
}

func testMihomoRelay(t *testing.T, ctx context.Context, addr string) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, e := l.Accept()
		if e == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	d := egress.NewSOCKS5Dialer(addr)
	blocked, err := d.DialContext(ctx, l.Addr().String())
	if err == nil {
		_ = blocked.SetDeadline(time.Now().Add(time.Second))
		_, _ = blocked.Write([]byte("deny"))
		n, _ := blocked.Read(make([]byte, 4))
		blocked.Close()
		if n != 0 {
			t.Fatal("literal loopback reached TCP echo")
		}
	}
	c, err := d.DialContext(ctx, "echo.test:"+strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatal("TCP", err)
	}
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	go func() {
		b := make([]byte, 100)
		n, a, e := u.ReadFrom(b)
		if e == nil {
			_, _ = u.WriteTo(b[:n], a)
		}
	}()
	relay, err := egress.NewSOCKS5UDPDialer(addr).DialUDP(ctx, "echo.test:"+strconv.Itoa(u.LocalAddr().(*net.UDPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	_ = relay.(interface{ SetReadDeadline(time.Time) error }).SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err = relay.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if n, err := relay.Read(buf); err != nil || n != 4 || string(buf) != "pong" {
		t.Fatal("UDP", n, err)
	}
}
