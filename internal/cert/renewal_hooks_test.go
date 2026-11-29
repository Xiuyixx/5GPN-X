package cert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// U1: the pre/post hooks are Go functions (Manager.RunPreHook /
// RunPostHook), installed as symlinks to the Go binary. These tests
// pin the behaviour the retired .sh files had: pre opens public
// TCP/80 (and stops the gateway only for a still-standalone
// lineage), post removes the opening and restores the gateway.

func writeRenewalConfForHook(t *testing.T, m *Manager, authenticator string) {
	t.Helper()
	dir := m.Config.RenewalDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	conf := "[renewalparams]\nauthenticator = " + authenticator + "\nserver = https://acme-v02.api.letsencrypt.org/directory\n"
	if err := os.WriteFile(filepath.Join(dir, "dns.example.com.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunPreHookOpensACMEPort(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, _ := testManager(t)
	svc.active["5gpn-go"] = true
	writeRenewalConfForHook(t, m, "standalone")
	if err := m.RunPreHook(ctx); err != nil {
		t.Fatal(err)
	}
	// Only a still-standalone lineage stops the gateway.
	if len(svc.stops) != 1 || svc.stops[0] != "5gpn-go" {
		t.Errorf("stops = %v, want one stop of 5gpn-go", svc.stops)
	}
	if data, err := os.ReadFile(m.Config.RenewStatePath); err != nil || string(data) != "stopped-by-certbot\n" {
		t.Errorf("renew state = %q, %v", data, err)
	}
	// Both tables get the temporary public :80 accept.
	for _, tbl := range []string{"fgpn", "filter"} {
		if !exec.called("nft", "insert", "rule", "inet", tbl, "input", "tcp", "dport", "80", "accept", "comment", `"5gpn-acme-tmp"`) {
			t.Errorf("missing nft insert for inet %s; calls: %v", tbl, exec.argvList())
		}
	}
	// The attempt stamp is written (best-effort in production;
	// here the state dir exists via the test root).
	if _, err := os.Stat(filepath.Join(m.Config.StateDir, "cert-renew-attempt")); err != nil {
		t.Errorf("attempt stamp missing: %v", err)
	}
}

func TestRunPreHookWebrootDoesNotStopGateway(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, _ := testManager(t)
	svc.active["5gpn-go"] = true
	writeRenewalConfForHook(t, m, "webroot")
	if err := m.RunPreHook(ctx); err != nil {
		t.Fatal(err)
	}
	if len(svc.stops) != 0 {
		t.Errorf("stops = %v, want none for a webroot lineage", svc.stops)
	}
	if _, err := os.Stat(m.Config.RenewStatePath); !os.IsNotExist(err) {
		t.Error("renew state must not exist when the gateway was not stopped")
	}
	if !exec.called("nft", "insert", "rule", "inet", "fgpn", "input", "tcp", "dport", "80", "accept", "comment", `"5gpn-acme-tmp"`) {
		t.Errorf("ACME :80 opening missing; calls: %v", exec.argvList())
	}
}

func TestRunPreHookInsertFailureRestoresGateway(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, _ := testManager(t)
	svc.active["5gpn-go"] = true
	writeRenewalConfForHook(t, m, "standalone")
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" && len(args) > 0 && args[0] == "insert" {
			return "", errors.New("nft insert failed (injected)")
		}
		return "", nil
	}
	if err := m.RunPreHook(ctx); err == nil {
		t.Fatal("insert failure must fail the pre hook")
	}
	// A stopped gateway is restarted and the state is cleared, so
	// a failed renewal never leaves the gateway down.
	if len(svc.starts) != 1 || svc.starts[0] != "5gpn-go" {
		t.Errorf("starts = %v, want one restart of 5gpn-go", svc.starts)
	}
	if _, err := os.Stat(m.Config.RenewStatePath); !os.IsNotExist(err) {
		t.Error("renew state must be cleared after a failed pre hook")
	}
}

func TestRunPostHookRemovesRulesAndRestoresGateway(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, _ := testManager(t)
	// The pre hook stopped the gateway and left its state file.
	if err := os.MkdirAll(filepath.Dir(m.Config.RenewStatePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.Config.RenewStatePath, []byte("stopped-by-certbot\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// One leftover temporary rule in each table's listing.
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" && len(args) > 1 && args[0] == "-a" {
			return "table inet fgpn {\n chain input {\n  tcp dport 80 accept comment \"5gpn-acme-tmp\" # handle 42\n }\n}\n", nil
		}
		return "", nil
	}
	if err := m.RunPostHook(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"fgpn", "filter"} {
		if !exec.called("nft", "delete", "rule", "inet", tbl, "input", "handle", "42") {
			t.Errorf("temporary rule not deleted from inet %s; calls: %v", tbl, exec.argvList())
		}
	}
	if _, err := os.Stat(m.Config.RenewStatePath); !os.IsNotExist(err) {
		t.Error("renew state must be removed by the post hook")
	}
	if len(svc.starts) == 0 || svc.starts[0] != "5gpn-go" {
		t.Errorf("starts = %v, want the gateway started", svc.starts)
	}
	if _, err := os.Stat(filepath.Join(m.Config.StateDir, "cert-renew-finished")); err != nil {
		t.Errorf("finished stamp missing: %v", err)
	}
}

func TestRunPostHookStartsDownGatewayWithoutState(t *testing.T) {
	ctx := context.Background()
	m, _, svc, _, _ := testManager(t)
	// No state file, gateway down: the fallback start still runs.
	if err := m.RunPostHook(ctx); err != nil {
		t.Fatal(err)
	}
	if len(svc.starts) != 1 || svc.starts[0] != "5gpn-go" {
		t.Errorf("starts = %v, want one fallback start", svc.starts)
	}
}

// TestEnsureHooksReplacesStale pins the startup refresh: an old
// pre hook (.sh, stop-only) is replaced by a symlink, a missing
// post hook is installed as a symlink, a current deploy symlink
// is untouched, other projects' hooks are untouched, and a second
// call is a no-op.
func TestEnsureHooksReplacesStale(t *testing.T) {
	dir := t.TempDir()
	stage := t.TempDir()
	goBinary := filepath.Join(t.TempDir(), "5gpn-go")
	for _, kind := range []string{"pre", "post", "deploy"} {
		if err := os.MkdirAll(filepath.Join(dir, kind), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldPre := "#!/bin/bash\nsystemctl stop 5gpn-go.service\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "pre", PreHookName), []byte(oldPre), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(goBinary, filepath.Join(dir, "deploy", DeployHookName)); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "deploy", "99-other.sh")
	if err := os.WriteFile(other, []byte("#!/bin/bash\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	changed, err := ensureHooks(context.Background(), dir, stage, goBinary, runDirect)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("存在旧钩子时应返回 changed=true")
	}
	for _, h := range []struct{ kind, name string }{
		{"pre", PreHookName}, {"post", PostHookName}, {"deploy", DeployHookName},
	} {
		p := filepath.Join(dir, h.kind, h.name)
		target, err := os.Readlink(p)
		if err != nil {
			t.Fatalf("%s 钩子不是 symlink: %v", h.kind, err)
		}
		if target != goBinary {
			t.Errorf("%s 钩子指向 %q, want Go binary %q", h.kind, target, goBinary)
		}
		if data, err := os.ReadFile(p); err == nil && strings.Contains(string(data), "#!/bin/bash") {
			t.Errorf("%s 钩子仍是 shell 脚本", h.kind)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("不应触碰其它项目的钩子")
	}

	called := false
	changed, err = ensureHooks(context.Background(), dir, stage, goBinary, func(ctx context.Context, argv []string) error {
		called = true
		return nil
	})
	if err != nil || changed || called {
		t.Fatalf("钩子已是当前版本时不应改动: changed=%v called=%v err=%v", changed, called, err)
	}
}

func TestEnsureHooksSkipsWithoutCertbot(t *testing.T) {
	called := false
	run := func(ctx context.Context, argv []string) error {
		called = true
		return nil
	}
	changed, err := ensureHooks(context.Background(), filepath.Join(t.TempDir(), "missing"), t.TempDir(), "/opt/5gpn/bin/5gpn-go", run)
	if err != nil || changed || called {
		t.Fatalf("没有 renewal-hooks 目录时不应改动: changed=%v called=%v err=%v", changed, called, err)
	}
}
