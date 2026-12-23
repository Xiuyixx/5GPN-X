package manage

// N6 hot-reload regressions: Manager.Reload must pick up, in the
// same process (no restart), both halves of the live routing
// state — the compiled rule table (written by another process,
// e.g. 5gpn-ctl) and the default exit (current-exit file) — and
// must keep the previous table when a recompile fails.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagerReloadPicksUpRuleChangeFromAnotherProcess(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	if d := m.Decision("", "telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("setup: Decision(telegram.org) = %+v", d)
	}
	// Simulate 5gpn-ctl in another process: rewrite the rules
	// file on disk directly, bypassing this manager's Store.Apply
	// (which only refreshes the ctl process's own table). Reload
	// is the only thing that can see the change in this process.
	if err := os.WriteFile(tree.store.RulesPath, []byte("DOMAIN-SUFFIX,example.org,Proxy\nFINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if d := m.Decision("", "example.org"); d.Action != "proxy" || d.Egress != "DIRECT" || d.Rule != "DOMAIN-SUFFIX,example.org,proxy" {
		t.Fatalf("after Reload: Decision(example.org) = %+v, want proxy:DIRECT via the new rule", d)
	}
	if d := m.Decision("", "telegram.org"); d.Rule != "FINAL" {
		t.Fatalf("after Reload: Decision(telegram.org) = %+v, want FINAL (old rule removed)", d)
	}
}

func TestManagerReloadPicksUpExitChange(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	// Default local: the GEOSITE rule still decides (no mode
	// short-circuit anymore).
	if d := m.Decision("", "telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("setup: Decision(telegram.org) = %+v", d)
	}
	// Another process switches the default exit to local: the
	// rule still decides, and only unmatched traffic changes
	// (FINAL goes from the old default to DIRECT).
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if d := m.Decision("", "telegram.org"); d.Action != "proxy" || d.Egress != "DIRECT" || d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("after exit switch to local: Decision(telegram.org) = %+v, want proxy:DIRECT via the RULE-SET rule", d)
	}
	if d := m.Decision("", "unmatched.example"); d.Action != "DIRECT" || d.Rule != "FINAL" {
		t.Fatalf("after exit switch to local: Decision(unmatched) = %+v, want DIRECT FINAL", d)
	}
	// A legacy "smart" value in the file reads as local, and the
	// rule chain still applies.
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("smart\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if d := m.Decision("", "telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("after exit switch to legacy smart: Decision(telegram.org) = %+v, want the GEOSITE rule", d)
	}
	// A named default exit only catches unmatched traffic now:
	// the rule still decides telegram.org, FINAL goes to node1.
	// The exit must exist for real (on disk and in the config):
	// only the default switch itself is out-of-band, as it
	// would be from another process. The store must know the
	// exit exists: CompileTable synthesises FINAL,<exit> from
	// the current exit, and the target only resolves when
	// ExitExists says so (the gateway wires it the same way in
	// runAllContext); the engine resolves the bare proxy rule's
	// default egress through the manager's exit store (see
	// buildEngineLocked).
	if _, err := m.AddExit("node1", testSSURI); err != nil {
		t.Fatal(err)
	}
	tree.store.ExitExists = func(name string) bool { return name == "node1" }
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("node1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if d := m.Decision("", "telegram.org"); d.Action != "node1" || d.Egress != "node1" || d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("after exit switch to node1: Decision(telegram.org) = %+v, want proxy:node1 via the RULE-SET rule", d)
	}
	if d := m.Decision("", "unmatched.example"); d.Action != "node1" || d.Rule != "FINAL" {
		t.Fatalf("after exit switch to node1: Decision(unmatched) = %+v, want FINAL node1", d)
	}
}

func TestManagerReloadKeepsOldTableOnFailure(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	if err := os.WriteFile(tree.store.RulesPath, []byte("BOGUS,,\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err == nil {
		t.Fatal("Reload with a broken rules file should fail")
	}
	if d := m.Decision("", "telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("after failed Reload: Decision(telegram.org) = %+v, want the previous table", d)
	}
}

func TestManagerReloadWithoutStoreRefreshesDefaultExitOnly(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	// No rules store attached: Reload is still a default-exit
	// refresh, not an error.
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload without a store: %v", err)
	}
	// No store means no GEOSITE set: telegram.org falls through
	// to FINAL, which the reload synced to the local default.
	if d := m.Decision("", "telegram.org"); d.Action != "DIRECT" || d.Rule != "FINAL" {
		t.Fatalf("after Reload: Decision(telegram.org) = %+v, want DIRECT FINAL", d)
	}
}

func TestManagerReloadBringsUpNamedExit(t *testing.T) {
	// N2: a reload that switches the default exit to a named exit
	// must bring that exit's bridge up in THIS process.
	// Refreshing the default alone would leave the gateway
	// deciding the exit with no dialer for it, and the fail-closed
	// gateway would drop every connection until a restart.
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatal(err)
	}
	eng := &mockEngine{}
	m.SetExitEngine(eng)
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("node1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if len(eng.ups) != 1 || eng.ups[0] != "node1" {
		t.Fatalf("engine ups after Reload to node1 = %v, want [node1]", eng.ups)
	}
	// Switching back to local brings no bridge up.
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload to local: %v", err)
	}
	if len(eng.ups) != 1 {
		t.Fatalf("engine ups after Reload to local = %v, want no further Up", eng.ups)
	}
	// And with no engine wired at all, Reload to a named exit
	// is still a mode refresh, not an error (ErrEngineNotWired
	// is ignored).
	m.SetExitEngine(nil)
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("node1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload without an engine: %v", err)
	}
	// No store attached, so the GEOSITE set is unregistered and
	// telegram.org falls through to FINAL — now node1.
	if d := m.Decision("", "telegram.org"); d.Action != "node1" || d.Rule != "FINAL" {
		t.Fatalf("after Reload: Decision = %+v, want FINAL node1", d)
	}
}

func TestManagerReloadWithoutRulesFile(t *testing.T) {
	// 2026-11-29 outage: a fresh install that never wrote a
	// custom rule has no rules.conf, and every SIGHUP reload
	// failed in CompileTable ("no rules yet") — so an exit added
	// through the Bot never took effect until a full gateway
	// restart, and the gateway dropped the new exit's traffic
	// fail-closed (HKBN-WTT, 10766 drops in 30 minutes). The
	// reload must succeed with defaults + a synthesised FINAL,
	// and must bring the new default's bridge up in this process.
	tree := newD21Tree(t, "local")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	// Simulate the fresh install: the rules file does not exist.
	if err := os.Remove(tree.store.RulesPath); err != nil {
		t.Fatal(err)
	}
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules without a rules file: %v", err)
	}
	// Another process (the Bot) adds a named exit and switches
	// the default to it; the reload it triggers must succeed.
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatal(err)
	}
	tree.store.ExitExists = func(name string) bool { return name == "node1" }
	eng := &mockEngine{}
	m.SetExitEngine(eng)
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("node1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload without a rules file: %v", err)
	}
	if len(eng.ups) != 1 || eng.ups[0] != "node1" {
		t.Fatalf("engine ups after Reload to node1 = %v, want [node1]", eng.ups)
	}
	if d := m.Decision("", "unmatched.example"); d.Action != "node1" || d.Rule != "FINAL" {
		t.Fatalf("after Reload: Decision(unmatched) = %+v, want FINAL node1", d)
	}
}

func TestReloadPublishesLiveExit(t *testing.T) {
	// 1.2.11: every Reload publishes the live exit, so the Bot
	// can verify a switch landed instead of trusting SIGHUP
	// delivery (1.2.10: the reload failed, the gateway kept
	// FINAL=DIRECT, and the Bot still announced success).
	tree := newD21Tree(t, "local")
	m := tree.mgr
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatal(err)
	}
	eng := &mockEngine{}
	m.SetExitEngine(eng)
	readLive := func() string {
		t.Helper()
		live, err := m.ExitStore().LiveExit()
		if err != nil {
			t.Fatalf("LiveExit: %v", err)
		}
		return live
	}
	// Reload to the named exit publishes it.
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("node1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload to node1: %v", err)
	}
	if got := readLive(); got != "node1" {
		t.Fatalf("live exit after Reload to node1 = %q, want node1", got)
	}
	// Reload back to local publishes local.
	if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload to local: %v", err)
	}
	if got := readLive(); got != "local" {
		t.Fatalf("live exit after Reload to local = %q, want local", got)
	}
}

func TestReloadPublishesOldExitOnFailure(t *testing.T) {
	// 1.2.11: a reload that fails rolls the in-memory default
	// back (reloadLocked restore), so the published live exit
	// must be the OLD exit, not the requested one -- that is
	// exactly what lets the Bot tell a failed reload apart
	// from a landed one. Mirrors the 1.2.10 sequence: on the
	// named exit, switch to local (lands), switch back (the
	// bridge bring-up fails, as if its config were gone).
	tree := newD21Tree(t, "local")
	m := tree.mgr
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatal(err)
	}
	eng := &mockEngine{}
	m.SetExitEngine(eng)
	writeCurrent := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(tree.dir, "conf", "current-exit"), []byte(name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	readLive := func() string {
		t.Helper()
		live, err := m.ExitStore().LiveExit()
		if err != nil {
			t.Fatalf("LiveExit: %v", err)
		}
		return live
	}
	// On node1: reload lands, live exit is node1.
	writeCurrent("node1")
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload to node1: %v", err)
	}
	if got := readLive(); got != "node1" {
		t.Fatalf("live exit after Reload to node1 = %q, want node1", got)
	}
	// Switch to local: lands, live exit is local.
	writeCurrent("local")
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload to local: %v", err)
	}
	if got := readLive(); got != "local" {
		t.Fatalf("live exit after Reload to local = %q, want local", got)
	}
	// Switch back to node1, but the bridge bring-up fails
	// (the 1.2.10 missing-config failure): the reload fails
	// and the live exit must stay local.
	eng.upErr = fmt.Errorf("start sing-box bridge %q: config /opt/5gpn/etc/sing-box/node1.json: no such file or directory", "node1")
	writeCurrent("node1")
	if err := m.Reload(); err == nil {
		t.Fatal("Reload with a failing bridge bring-up should fail")
	}
	if got := readLive(); got != "local" {
		t.Fatalf("live exit after failed Reload = %q, want local (the old exit)", got)
	}
}

func TestPublishLiveExitRoundTrip(t *testing.T) {
	m, _ := newTestManager(t)
	// A store that never published has no live exit: missing
	// is unknown, not local (CurrentExit defaults missing to
	// local; LiveExit must not, or the Bot would read a
	// pre-1.2.11 gateway as "local").
	if _, err := m.ExitStore().LiveExit(); err == nil {
		t.Fatal("LiveExit with no published file should error")
	}
	if err := m.PublishLiveExit("node1"); err != nil {
		t.Fatalf("PublishLiveExit: %v", err)
	}
	if live, err := m.ExitStore().LiveExit(); err != nil || live != "node1" {
		t.Fatalf("LiveExit = %q, %v, want node1", live, err)
	}
	if err := m.PublishLiveExit("local"); err != nil {
		t.Fatalf("PublishLiveExit(local): %v", err)
	}
	if live, err := m.ExitStore().LiveExit(); err != nil || live != "local" {
		t.Fatalf("LiveExit = %q, %v, want local", live, err)
	}
}

// 1.2.12: WaitLiveExit is the shared live-exit verification
// (Bot since 1.2.11, ctl since 1.2.12). The poll is shrunk so
// a mismatch does not wait the production 10s.
func TestWaitLiveExitMatchesPublishedExit(t *testing.T) {
	m, _ := newTestManager(t)
	if err := m.PublishLiveExit("node1"); err != nil {
		t.Fatal(err)
	}
	poll := LiveExitPoll{Interval: 10 * time.Millisecond, Timeout: 100 * time.Millisecond, Freshness: 2 * time.Second}
	if err := m.WaitLiveExit(context.Background(), "node1", time.Now(), true, poll); err != nil {
		t.Fatalf("WaitLiveExit(node1) after publishing node1 = %v, want nil", err)
	}
}

func TestWaitLiveExitReportsWrongExit(t *testing.T) {
	m, _ := newTestManager(t)
	if err := m.PublishLiveExit("local"); err != nil {
		t.Fatal(err)
	}
	poll := LiveExitPoll{Interval: 10 * time.Millisecond, Timeout: 100 * time.Millisecond, Freshness: 2 * time.Second}
	err := m.WaitLiveExit(context.Background(), "node1", time.Now(), true, poll)
	if err == nil {
		t.Fatal("WaitLiveExit(node1) with live=local = nil, want a mismatch")
	}
	var mm *LiveExitMismatch
	if !errors.As(err, &mm) || mm.Live != "local" || mm.Stale {
		t.Fatalf("WaitLiveExit(node1) with live=local = %v (%T), want *LiveExitMismatch{Live: local}", err, err)
	}
}

func TestWaitLiveExitReportsMissingFile(t *testing.T) {
	m, _ := newTestManager(t)
	poll := LiveExitPoll{Interval: 10 * time.Millisecond, Timeout: 100 * time.Millisecond, Freshness: 2 * time.Second}
	err := m.WaitLiveExit(context.Background(), "node1", time.Now(), true, poll)
	if err == nil {
		t.Fatal("WaitLiveExit(node1) with no live-exit file = nil, want a mismatch")
	}
	var mm *LiveExitMismatch
	if !errors.As(err, &mm) || mm.Live != "" || mm.Stale {
		t.Fatalf("WaitLiveExit(node1) with no file = %v (%T), want *LiveExitMismatch{Live: \"\"}", err, err)
	}
}

func TestWaitLiveExitRequiresFreshFile(t *testing.T) {
	m, _ := newTestManager(t)
	if err := m.PublishLiveExit("node1"); err != nil {
		t.Fatal(err)
	}
	poll := LiveExitPoll{Interval: 10 * time.Millisecond, Timeout: 100 * time.Millisecond, Freshness: 2 * time.Second}
	// Content matches, but the file predates the switch (since
	// is an hour in the future): with requireFresh it must
	// report stale, not match.
	err := m.WaitLiveExit(context.Background(), "node1", time.Now().Add(time.Hour), true, poll)
	if err == nil {
		t.Fatal("WaitLiveExit(node1) with a stale file = nil, want a stale mismatch")
	}
	var mm *LiveExitMismatch
	if !errors.As(err, &mm) || mm.Live != "node1" || !mm.Stale {
		t.Fatalf("WaitLiveExit(node1) with a stale file = %v (%T), want *LiveExitMismatch{Live: node1, Stale: true}", err, err)
	}
	// The same file matches when freshness is not required.
	if err := m.WaitLiveExit(context.Background(), "node1", time.Time{}, false, poll); err != nil {
		t.Fatalf("WaitLiveExit(node1, requireFresh=false) with a stale file = %v, want nil", err)
	}
}

func TestReloadKeepsAppRulesWhenBridgeFails(t *testing.T) {
	// 1.2.13: the AI-apps-to-WTT bug. The user set the five AI
	// apps to DIRECT; the config said DIRECT, but every SIGHUP
	// reload failed because the WTT bridge could not come up
	// (missing config / crashing sing-box), and reloadLocked
	// rolled the engine back — so the gateway kept routing the
	// AI domains to FINAL/WTT even though the file said DIRECT.
	// A bridge failure must not roll back rule changes when the
	// default exit did not change: the policy stays live and
	// the reload reports applied. (When the default DID change,
	// the switch did not land and the old rollback still
	// applies — TestReloadPublishesOldExitOnFailure.)
	ctx := context.Background()
	gw, bot, dir := newFix12Managers(t)
	// The default exit is the named WTT exit (current-exit file),
	// so bringUpDefaultExitLocked actually tries its bridge.
	if _, err := gw.AddExitURI("WTT", testSSURI); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "conf", "current-exit"), []byte("WTT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Establish WTT as the running default first (no bridge
	// wired yet, so bring-up is a no-op): the reload under test
	// must be a policy refresh with an UNCHANGED default, not a
	// switch to a new one.
	if err := gw.Reload(); err != nil {
		t.Fatalf("establish default WTT: %v", err)
	}
	// Now the bridge fails (the 1.2.10 missing-config failure).
	eng := &mockEngine{upErr: fmt.Errorf("start sing-box bridge %q: config /opt/5gpn/etc/sing-box/WTT.json: no such file or directory", "WTT")}
	gw.SetExitEngine(eng)

	// The Bot sets the five AI apps to DIRECT (writes the config).
	for _, app := range []string{"chatgpt", "claude", "gemini", "grok", "meta"} {
		if err := bot.SetApp(ctx, app, "DIRECT"); err != nil {
			t.Fatalf("bot SetApp(%s): %v", app, err)
		}
	}
	// The SIGHUP reload must pick the app targets up even though
	// the WTT bridge cannot come up (the default did not change:
	// it was WTT and stays WTT).
	if err := gw.Reload(); err != nil {
		t.Fatalf("gateway Reload with failing bridge: %v (want nil: policy applied)", err)
	}
	for _, domain := range []string{"chatgpt.com", "openai.com", "claude.ai", "anthropic.com", "gemini.google.com", "grok.com"} {
		if d := gw.Decision("", domain); !d.IsProxy() || d.Egress != "DIRECT" {
			t.Errorf("post-reload %s: action %q egress %q rule %q, want proxy:DIRECT", domain, d.Action, d.Egress, d.Rule)
		}
		if d := gw.DecisionContext(ctx, "", domain); !d.IsProxy() || d.Egress != "DIRECT" {
			t.Errorf("post-reload-context %s: action %q egress %q rule %q, want proxy:DIRECT", domain, d.Action, d.Egress, d.Rule)
		}
	}
	// Non-app traffic still follows FINAL (WTT).
	if d := gw.Decision("", "discord.com"); !d.IsProxy() || d.Egress != "WTT" {
		t.Errorf("post-reload discord.com: action %q egress %q, want proxy:WTT (FINAL)", d.Action, d.Egress)
	}
}

func TestPreferenceReloadHookRollback(t *testing.T) {
	m, _ := newTestManager(t)
	old := m.Engine()
	cfg := m.Snapshot()
	off := false
	cfg.PreferIPv4 = &off
	if err := cfg.Save(m.paths.Config); err != nil {
		t.Fatal(err)
	}
	calls := 0
	refused := errors.New("registry refused")
	m.SetRuntimePreferenceReloader(func(prefer bool) error {
		calls++
		if prefer {
			t.Error("hook saw stale preference")
		}
		return refused
	})
	for _, reload := range []func() error{m.Reload, m.ReloadRuntime} {
		if err := reload(); !errors.Is(err, refused) {
			t.Fatalf("reload: %v", err)
		}
		if !m.Snapshot().IPv4Preferred() || m.Engine() != old {
			t.Fatal("failed hook did not restore policy and config")
		}
	}
	if calls != 2 {
		t.Fatalf("got %d hook calls, want 2", calls)
	}
	m.SetRuntimeReloader(nil)
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
	snap := m.Snapshot()
	*snap.PreferIPv4 = true
	if m.Snapshot().IPv4Preferred() {
		t.Fatal("snapshot aliases live preference")
	}
}
