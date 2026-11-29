package main

// N6 hot reload: --set-exit signals the exit switch into the
// running gateway (SIGHUP reload, no restart), falling back to a
// restart only when the reload fails; --proxy-domain applies its
// rule change the same way --set-rules does.

import (
	"errors"
	"strings"
	"testing"
)

func TestN6SetExitHotReloadsWhenGatewayActive(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("--add-exit: exit %d: %s", code, e.errOut.String())
	}
	setGatewayActiveD30(e, "active")
	if code := e.run("--set-exit", "node1"); code != exitOK {
		t.Fatalf("--set-exit node1: exit %d: %s", code, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "Default exit active: node1") {
		t.Fatalf("--set-exit output %q", e.out.String())
	}
	if n := countReloadCallsD30(e); n != 1 {
		t.Fatalf("reload calls = %d, want 1 (%v)", n, e.ctl.callList())
	}
	if n := countRestartCallsD30(e); n != 0 {
		t.Fatalf("restart calls = %d, want 0 — an exit switch must not restart the gateway (%v)", n, e.ctl.callList())
	}
	// Switching back to local is a real change too: it reloads.
	if code := e.run("--set-exit", "local"); code != exitOK {
		t.Fatalf("--set-exit local: exit %d: %s", code, e.errOut.String())
	}
	if n := countReloadCallsD30(e); n != 2 {
		t.Fatalf("reload calls = %d, want 2 (%v)", n, e.ctl.callList())
	}
}

func TestN6SetExitNoReloadWhenNoChangeOrGatewayInactive(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("--add-exit: exit %d: %s", code, e.errOut.String())
	}
	// Gateway inactive: the switch is saved, nothing is signalled
	// (the gateway reads the new exit at its next start).
	if code := e.run("--set-exit", "node1"); code != exitOK {
		t.Fatalf("--set-exit node1: exit %d: %s", code, e.errOut.String())
	}
	if n := countReloadCallsD30(e); n != 0 {
		t.Fatalf("reload calls = %d, want 0 with an inactive gateway (%v)", n, e.ctl.callList())
	}
	if n := countRestartCallsD30(e); n != 0 {
		t.Fatalf("restart calls = %d, want 0 with an inactive gateway (%v)", n, e.ctl.callList())
	}
	// Gateway active, but the switch is a no-op (node1 already
	// active): the gateway already runs this exit, no signal.
	setGatewayActiveD30(e, "active")
	if code := e.run("--set-exit", "node1"); code != exitOK {
		t.Fatalf("--set-exit node1 again: exit %d: %s", code, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "Default exit active: node1") {
		t.Fatalf("no-op --set-exit output %q (N7: always confirm)", e.out.String())
	}
	if n := countReloadCallsD30(e); n != 0 {
		t.Fatalf("reload calls = %d, want 0 for a no-op switch (%v)", n, e.ctl.callList())
	}
}

func TestN6SetExitReloadFailureFallsBackToRestart(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("--add-exit: exit %d: %s", code, e.errOut.String())
	}
	setGatewayActiveD30(e, "active")
	e.ctl.reloadErr = errors.New("systemctl: unit has no ExecReload")
	if code := e.run("--set-exit", "node1"); code != exitOK {
		t.Fatalf("--set-exit with failing reload: exit %d, want %d (err %q)", code, exitOK, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "hot reload of 5gpn-go.service failed (systemctl: unit has no ExecReload); falling back to restart") {
		t.Fatalf("--set-exit output %q, want the reload-failure warning", e.out.String())
	}
	if n := countReloadCallsD30(e); n != 1 {
		t.Fatalf("reload calls = %d, want 1 (%v)", n, e.ctl.callList())
	}
	if n := countRestartCallsD30(e); n != 1 {
		t.Fatalf("restart calls = %d, want 1 (%v)", n, e.ctl.callList())
	}
}

func TestN6SetExitReloadAndRestartFailureIsErrorAndExitStaysSwitched(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("--add-exit: exit %d: %s", code, e.errOut.String())
	}
	setGatewayActiveD30(e, "active")
	e.ctl.reloadErr = errors.New("systemctl: unit has no ExecReload")
	e.ctl.restartErr = errors.New("systemctl: unit failed to start")
	if code := e.run("--set-exit", "node1"); code != exitErr {
		t.Fatalf("--set-exit with failing reload+restart: exit %d, want %d (out %q)", code, exitErr, e.out.String())
	}
	if !strings.Contains(e.errOut.String(), "exit switched but hot reload failed (systemctl: unit has no ExecReload) and restart 5gpn-go.service failed") {
		t.Fatalf("--set-exit stderr %q", e.errOut.String())
	}
	cur, err := e.mgr.ExitStore().CurrentExit()
	if err != nil || cur != "node1" {
		t.Fatalf("current exit = %q, err %v, want node1 (the switch stays saved)", cur, err)
	}
}

func TestN6ProxyDomainHotReloadsWhenActive(t *testing.T) {
	e := newTestEnv(t)
	setCurrentExitD30(t, e, "local")
	setGatewayActiveD30(e, "active")
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--proxy-domain", "proxy.example", "direct"); code != exitOK {
		t.Fatalf("--proxy-domain: exit %d: %s", code, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "gateway hot-reloaded (no restart)") {
		t.Fatalf("--proxy-domain output %q, want the hot-reload line", e.out.String())
	}
	if n := countReloadCallsD30(e); n != 1 {
		t.Fatalf("reload calls = %d, want 1 (%v)", n, e.ctl.callList())
	}
	if n := countRestartCallsD30(e); n != 0 {
		t.Fatalf("restart calls = %d, want 0 (%v)", n, e.ctl.callList())
	}
}

// TestN6SetExitRestartFallbackVerifiesGatewayIsUp pins the
// restart-fallback check: a reload that falls back to a restart
// must fail when the gateway does not come back up, even though
// systemctl restart returned 0. Reporting "Default exit active"
// while the gateway is down would leave the user believing the
// switch took effect.
func TestN6SetExitRestartFallbackVerifiesGatewayIsUp(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("--add-exit: exit %d: %s", code, e.errOut.String())
	}
	setGatewayActiveD30(e, "active")
	e.ctl.reloadErr = errors.New("systemctl: unit has no ExecReload")
	e.ctl.downAfterRestart = true
	if code := e.run("--set-exit", "node1"); code != exitErr {
		t.Fatalf("--set-exit with a gateway that stays down after restart: exit %d, want %d (out %q)", code, exitErr, e.out.String())
	}
	if !strings.Contains(e.errOut.String(), "did not come up after restart") {
		t.Fatalf("--set-exit stderr %q, want it to say the gateway did not come up", e.errOut.String())
	}
	if n := countRestartCallsD30(e); n != 1 {
		t.Fatalf("restart calls = %d, want 1 (%v)", n, e.ctl.callList())
	}
	// The switch itself stays saved (as with the other failure
	// paths): only the "active" report is withheld.
	cur, err := e.mgr.ExitStore().CurrentExit()
	if err != nil || cur != "node1" {
		t.Fatalf("current exit = %q, err %v, want node1 (the switch stays saved)", cur, err)
	}
}
