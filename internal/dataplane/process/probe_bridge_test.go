package process

import (
	"bytes"
	"context"
	"errors"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProbeBridgePreservesGateway(t *testing.T) {
	ctx := context.Background()
	_, dir := testManager(t)
	owner := listeningManager(t, dir)
	bot := listeningManager(t, dir)
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("jp")}
	inst, err := owner.Add(ctx, "jp", mapped)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "gateway listener", func() bool { return probeSOCKS5(inst.SocksAddr()) })
	pid := inst.PID()
	data, err := os.ReadFile(inst.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		after, err := os.ReadFile(inst.ConfigPath())
		if err != nil || !bytes.Equal(data, after) || pid != inst.PID() || !probeSOCKS5(inst.SocksAddr()) {
			t.Fatalf("probe disturbed gateway, err=%v pid=%d want %d", err, inst.PID(), pid)
		}
		if len(bot.List()) != 0 || len(bot.UsedPorts()) != 0 {
			t.Fatal("probe retained a bridge or port")
		}
	}
	for i := 0; i < 3; i++ {
		addr, cleanup, err := bot.ProbeBridge(ctx, "jp", mapped)
		if err != nil {
			t.Fatal(err)
		}
		if addr != inst.SocksAddr() {
			t.Fatal("did not borrow gateway")
		}
		cleanup()
		check()
	}
	bot.WithValidator(func(context.Context, *Instance) error { return errors.New("unreachable") })
	if _, _, err := bot.ProbeBridge(ctx, "jp", mapped); err == nil {
		t.Fatal("borrowed listener bypassed verification")
	}
	check()
	other := outbounds.Mapped{Outbound: outbounds.Direct("different")}
	if _, adopted, err := bot.Adopt(ctx, "jp", other); err != nil || adopted {
		t.Fatal("adopted mismatched gateway", err)
	}
	check()
	bot.base.Systemd = true
	var path string
	bot.WithValidator(func(ctx context.Context, i *Instance) error {
		if i.cfg.Systemd {
			return errors.New("temporary probe must not use systemd")
		}
		path = i.ConfigPath()
		return nil
	})
	addr, cleanup, err := bot.ProbeBridge(ctx, "jp", other)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if addr == inst.SocksAddr() || path == "" || filepath.Dir(path) == owner.ConfigDir() {
		t.Fatal("unisolated probe")
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatal("left probe directory")
	}
	check()
}
