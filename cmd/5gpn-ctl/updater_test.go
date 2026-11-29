package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// seedBuiltinCache writes a minimal cn-domain / geoip:cn cache pair
// into dir (the Fetcher's cache file names).
func seedBuiltinCache(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cn-domain.list"), []byte("example.cn\ncn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip_cn.list"), []byte("1.0.1.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultUpdateRulesOffline(t *testing.T) {
	e := newTestEnv(t)
	cacheDir := filepath.Join(e.confDir, "rulesets")
	seedBuiltinCache(t, cacheDir)
	t.Setenv("PGW_UPDATE_RULES_OFFLINE", "1")
	if err := defaultUpdateRules(context.Background(), e.svc, cacheDir, false, false); err != nil {
		t.Fatalf("defaultUpdateRules offline: %v", err)
	}
	calls := strings.Join(e.ctl.callList(), "\n")
	if !strings.Contains(calls, "restart 5gpn-go.service") {
		t.Fatalf("restart missing: %s", calls)
	}
	// Missing cached list in offline mode is an error.
	e2 := newTestEnv(t)
	t.Setenv("PGW_UPDATE_RULES_OFFLINE", "1")
	if err := defaultUpdateRules(context.Background(), e2.svc, filepath.Join(e2.confDir, "rulesets"), false, false); err == nil {
		t.Fatal("defaultUpdateRules offline with no cache should fail")
	}
}

// TestDefaultUpdateRulesOfflineFlag checks the --offline flag path
// (D07): with no env var set, the flag alone must skip the downloads
// (there is no network in this sandbox) and still restart.
func TestDefaultUpdateRulesOfflineFlag(t *testing.T) {
	e := newTestEnv(t)
	t.Setenv("PGW_UPDATE_RULES_OFFLINE", "")
	cacheDir := filepath.Join(e.confDir, "rulesets")
	seedBuiltinCache(t, cacheDir)
	if err := defaultUpdateRules(context.Background(), e.svc, cacheDir, true, false); err != nil {
		t.Fatalf("defaultUpdateRules --offline flag: %v", err)
	}
	calls := strings.Join(e.ctl.callList(), "\n")
	if !strings.Contains(calls, "restart 5gpn-go.service") {
		t.Fatalf("offline restart missing: %s", calls)
	}
}

// TestDefaultUpdateRulesRenderOnly checks the --render-only flag
// (D07): like offline, but the runtime is NOT restarted.
func TestDefaultUpdateRulesRenderOnly(t *testing.T) {
	e := newTestEnv(t)
	cacheDir := filepath.Join(e.confDir, "rulesets")
	seedBuiltinCache(t, cacheDir)
	if err := defaultUpdateRules(context.Background(), e.svc, cacheDir, false, true); err != nil {
		t.Fatalf("defaultUpdateRules --render-only: %v", err)
	}
	calls := strings.Join(e.ctl.callList(), "\n")
	if strings.Contains(calls, "restart 5gpn-go.service") {
		t.Fatalf("render-only must not restart the runtime: %s", calls)
	}
	// Render-only with no cache fails, like offline.
	e2 := newTestEnv(t)
	if err := defaultUpdateRules(context.Background(), e2.svc, filepath.Join(e2.confDir, "rulesets"), false, true); err == nil {
		t.Fatal("render-only with no cache should fail")
	}
}

// TestDefaultUpdateRulesOnline downloads both lists from a fake
// server, then proves the fail-safe: a 500 keeps the old cache
// (update still succeeds, with a stale warning), while a 500 with
// no cache at all fails.
func TestDefaultUpdateRulesOnline(t *testing.T) {
	directBody := "example.cn\ncn\nfull:exact.example\n"
	geoBody := "1.0.1.0/24\n1.0.2.0/23\n"
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/direct-list.txt":
			_, _ = w.Write([]byte(directBody))
		case "/cn.txt":
			_, _ = w.Write([]byte(geoBody))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	builtinSetsForUpdate = []ruleset.BuiltinSet{
		{Name: ruleset.BuiltinCNDomainName, URL: srv.URL + "/direct-list.txt", Behavior: "domain", IntervalHours: 24},
		{Name: ruleset.BuiltinGeoIPCNName, URL: srv.URL + "/cn.txt", Behavior: "ipcidr", IntervalHours: 24},
	}
	defer func() { builtinSetsForUpdate = nil }()

	e := newTestEnv(t)
	cacheDir := filepath.Join(e.confDir, "rulesets")
	if err := defaultUpdateRules(context.Background(), e.svc, cacheDir, false, false); err != nil {
		t.Fatalf("defaultUpdateRules online: %v", err)
	}
	for _, want := range []struct{ path, body string }{
		{"cn-domain.list", directBody},
		{"geoip_cn.list", geoBody},
	} {
		got, err := os.ReadFile(filepath.Join(cacheDir, want.path))
		if err != nil || string(got) != want.body {
			t.Fatalf("cached %s = %q (err %v), want %q", want.path, string(got), err, want.body)
		}
	}
	if calls := strings.Join(e.ctl.callList(), "\n"); !strings.Contains(calls, "restart 5gpn-go.service") {
		t.Fatalf("online restart missing: %s", calls)
	}

	// Upstream 500 with a warm cache: update succeeds (stale) and
	// the cache bytes are untouched.
	fail = true
	before, err := os.ReadFile(filepath.Join(cacheDir, "cn-domain.list"))
	if err != nil {
		t.Fatal(err)
	}
	if err := defaultUpdateRules(context.Background(), e.svc, cacheDir, false, false); err != nil {
		t.Fatalf("defaultUpdateRules online with failing upstream must keep the cache, got error: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(cacheDir, "cn-domain.list"))
	if err != nil || string(after) != string(before) {
		t.Fatalf("stale update changed the cache: %q -> %q (err %v)", string(before), string(after), err)
	}

	// Upstream 500 with a cold cache: hard failure, nothing cached.
	e2 := newTestEnv(t)
	if err := defaultUpdateRules(context.Background(), e2.svc, filepath.Join(e2.confDir, "rulesets"), false, false); err == nil {
		t.Fatal("defaultUpdateRules online with failing upstream and no cache should fail")
	}
}

// TestUpdateRulesCLIModes checks the CLI flag plumbing (D06/D07/D08):
// --offline / --render-only reach the delegate, anything else is a
// usage error, and the usage text no longer carries the stale
// mihomo / wa-shim wording.
func TestUpdateRulesCLIModes(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--update-rules", "--offline"); code != exitOK {
		t.Fatalf("--update-rules --offline: exit %d: %s", code, e.errOut.String())
	}
	if code := e.run("--update-rules", "--render-only"); code != exitOK {
		t.Fatalf("--update-rules --render-only: exit %d: %s", code, e.errOut.String())
	}
	if len(e.updateRulesModes) != 2 {
		t.Fatalf("modes = %v", e.updateRulesModes)
	}
	if e.updateRulesModes[0] != [2]bool{true, false} {
		t.Fatalf("offline mode = %v, want {true false}", e.updateRulesModes[0])
	}
	if e.updateRulesModes[1] != [2]bool{false, true} {
		t.Fatalf("render-only mode = %v, want {false true}", e.updateRulesModes[1])
	}
	for _, args := range [][]string{
		{"--update-rules", "--bogus"},
		{"--update-rules", "--offline", "--render-only"},
		{"--update-rules", "extra"},
	} {
		if code := e.run(args...); code != exitUsage {
			t.Fatalf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
	if code := e.run("--help"); code != exitOK {
		t.Fatalf("--help: exit %d", code)
	}
	help := e.out.String()
	for _, stale := range []string{
		"mihomo rule-provider",
		"Install/repair the iOS WhatsApp no-SNI TCP/443 shim",
		"GFWList/ChinaList",
	} {
		if strings.Contains(help, stale) {
			t.Fatalf("usage still contains %q", stale)
		}
	}
	for _, want := range []string{
		"Add a Go rule-set source",
		"Ensure the gateway owns :443 and register WhatsApp domains",
		"--update-rules [--offline | --render-only]",
		"direct-list.txt",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("usage missing %q:\n%s", want, help)
		}
	}
}
