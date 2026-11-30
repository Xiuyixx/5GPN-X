package bot

// 1.2.11 regressions: the Bot must verify the gateway's
// published live exit after a switch, instead of trusting
// that SIGHUP was delivered (1.2.10: the reload failed
// inside the gateway, the data plane stayed on the old exit,
// and the Bot still announced "✅ 已切换").

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

// shrinkLiveExitPoll makes the verification fail fast in tests
// (the production 10s timeout would make a failure-path test
// hang). Restores the production values on return.
func shrinkLiveExitPoll(t *testing.T) {
	t.Helper()
	origInterval, origTimeout := liveExitPollInterval, liveExitPollTimeout
	liveExitPollInterval = 10 * time.Millisecond
	liveExitPollTimeout = 100 * time.Millisecond
	t.Cleanup(func() {
		liveExitPollInterval, liveExitPollTimeout = origInterval, origTimeout
	})
}

// liveExitOps builds Ops over fix11Manager with a ReloadGateway
// fake controlled by publish: when publish is set, the fake
// simulates a healthy gateway reload (it re-reads the
// just-switched current-exit and publishes it as live); when
// clear, it simulates a gateway whose reload failed (SIGHUP
// delivered, but the live exit never moves).
func liveExitOps(t *testing.T, publish bool) (*Ops, *manage.Manager) {
	t.Helper()
	mgr := fix11Manager(t)
	ops := NewLiveOps(LiveOpsOptions{
		Manager:   mgr,
		Systemctl: &fakeCtl{statuses: map[string]string{}},
		ReloadGateway: func(context.Context) error {
			if publish {
				if cur, err := mgr.ExitStore().CurrentExit(); err == nil {
					_ = mgr.PublishLiveExit(cur)
				}
			}
			return nil
		},
		ExitIP: func(context.Context) string { return "" },
	})
	// The gateway starts on local: publish it, so the live
	// exit is known before any switch.
	if err := mgr.PublishLiveExit("local"); err != nil {
		t.Fatal(err)
	}
	return ops, mgr
}

func TestBotSetExitReportsFailedReload(t *testing.T) {
	// The 1.2.10 scenario, replayed: the gateway is on local,
	// the user switches to node1, SIGHUP is delivered, but the
	// reload fails inside the gateway (bridge config gone) and
	// the live exit stays local. The Bot must NOT announce the
	// switch -- it must name the exit the gateway is still on.
	shrinkLiveExitPoll(t)
	ops, mgr := liveExitOps(t, false)
	ctx := context.Background()
	got := ops.SetExit(ctx, "node1")
	if strings.Contains(got, "已切换到") {
		t.Fatalf("SetExit(node1) with a failed reload = %q, must not report success", got)
	}
	if !strings.Contains(got, "切换未生效") {
		t.Fatalf("SetExit(node1) with a failed reload = %q, want 切换未生效", got)
	}
	if !strings.Contains(got, "网关仍在用 local") {
		t.Fatalf("SetExit(node1) with a failed reload = %q, want the live exit (local) named", got)
	}
	// The switch itself was saved (current-exit moved); only
	// the data plane did not follow. The panel must stay
	// honest about both halves.
	cur, err := mgr.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != "node1" {
		t.Fatalf("current exit after failed reload = %q, want node1 (the switch was saved)", cur)
	}
	if live, err := mgr.ExitStore().LiveExit(); err != nil || live != "local" {
		t.Fatalf("live exit after failed reload = %q, %v, want local", live, err)
	}
}

func TestBotSetExitReportsUnpublishedLiveExit(t *testing.T) {
	// A gateway that never published (pre-1.2.11, or one that
	// never started) leaves no live-exit file: the Bot must
	// say it cannot confirm the switch, not claim success.
	shrinkLiveExitPoll(t)
	mgr := fix11Manager(t)
	ops := NewLiveOps(LiveOpsOptions{
		Manager:       mgr,
		Systemctl:     &fakeCtl{statuses: map[string]string{}},
		ReloadGateway: func(context.Context) error { return nil },
		ExitIP:        func(context.Context) string { return "" },
	})
	got := ops.SetExit(context.Background(), "node1")
	if strings.Contains(got, "已切换到") {
		t.Fatalf("SetExit(node1) with no live-exit file = %q, must not report success", got)
	}
	if !strings.Contains(got, "未上报当前出口") {
		t.Fatalf("SetExit(node1) with no live-exit file = %q, want 未上报当前出口", got)
	}
}

func TestBotSetExitRecoversStaleGateway(t *testing.T) {
	// The early-return path: current-exit already names
	// node1, but the gateway is stale on local (an earlier
	// failed reload). Tapping node1 again must not say "已是
	//默认出口，无需重复切换" -- it forces a reload and, once
	// the gateway lands, reports the switch.
	shrinkLiveExitPoll(t)
	ops, mgr, reloads := fix11LiveOps(t)
	ctx := context.Background()
	got := ops.SetExit(ctx, "node1")
	if !strings.Contains(got, "已切换到") {
		t.Fatalf("setup SetExit(node1) = %q, want success", got)
	}
	// Simulate the stale gateway: the live exit falls back
	// to local while current-exit still says node1.
	if err := mgr.PublishLiveExit("local"); err != nil {
		t.Fatal(err)
	}
	before := len(*reloads)
	got = ops.SetExit(ctx, "node1")
	if !strings.Contains(got, "已切换到") {
		t.Fatalf("SetExit(node1) on a stale gateway = %q, want the switch reported after recovery", got)
	}
	if len(*reloads) <= before {
		t.Fatalf("reloads = %v, want a forced reload to recover the stale gateway", *reloads)
	}
	if live, err := mgr.ExitStore().LiveExit(); err != nil || live != "node1" {
		t.Fatalf("live exit after recovery = %q, %v, want node1", live, err)
	}
}
