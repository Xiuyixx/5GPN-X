package rules

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeRulesetRoundTripper serves a minimal valid rule list for the
// one remote rule set the built-in defaults merge (the Speedtest
// list), and 404s every other URL, so rule compilation never
// touches the network. The built-in defaults always merge that
// remote RULE-SET, so a nil store Client would fetch it over the
// real network and every rule write would fail offline. No rules
// test depends on the fetched content, so one canned domain
// suffices — and an arbitrary remote URL must still fail, the way
// it does with no network, so a user-added remote RULE-SET is
// still rejected (TestStoreAddRuleSet pins this).
type fakeRulesetRoundTripper struct{}

func (fakeRulesetRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() == "https://clashios.app/static/rules/speedtest-domain-set.yaml" {
		return &http.Response{
			Status:     "200 OK",
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("DOMAIN-SUFFIX,speedtest.net\n")),
			Request:    req,
		}, nil
	}
	return &http.Response{
		Status:     "404 Not Found",
		StatusCode: http.StatusNotFound,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("not found")),
		Request:    req,
	}, nil
}

func fakeRulesetClient() *http.Client {
	return &http.Client{Transport: fakeRulesetRoundTripper{}}
}

// testStore builds a Store rooted at dir with a no-op Apply and a
// fake exit set.
func testStore(t *testing.T, exits ...string) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s := &Store{
		RulesPath:    filepath.Join(dir, "rules.conf"),
		DefaultPath:  filepath.Join(dir, "rules-default.conf"),
		KeepPath:     filepath.Join(dir, "keep-categories"),
		DirectPath:   filepath.Join(dir, "direct-categories"),
		Client:       fakeRulesetClient(),
		LockFile:     filepath.Join(dir, "lock", "5gpn-routing.lock"),
		RulesetCache: filepath.Join(dir, "rulesets"),
		CurrentExit:  "", // no FINAL synthesis
		ExitExists: func(name string) bool {
			for _, e := range exits {
				if e == name {
					return true
				}
			}
			return false
		},
		ListExits: func() []string { return append([]string(nil), exits...) },
	}
	// Default rules file: the built-in speedtest line.
	if err := os.WriteFile(s.DefaultPath, []byte(DefaultRulesText), 0o644); err != nil {
		t.Fatal(err)
	}
	// Apply validates the model compiles (no-op render).
	s.Apply = func(m *Model) error { return nil }
	return s, dir
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestStoreLock(t *testing.T) {
	s, _ := testStore(t)
	unlock, err := s.Lock()
	if err != nil {
		t.Fatal(err)
	}
	// A second Lock on the same file blocks; use a non-blocking probe
	// via a second Store pointing at the same file.
	s2 := &Store{LockFile: s.LockFile}
	done := make(chan error, 1)
	go func() {
		u, err := s2.Lock()
		if err == nil {
			u()
		}
		done <- err
	}()
	// Give the goroutine a moment; it must still be blocked.
	select {
	case err := <-done:
		t.Fatalf("second lock acquired while first held (err=%v)", err)
	default:
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatalf("second lock failed after release: %v", err)
	}
}

func TestStoreSetRulesCanonicalises(t *testing.T) {
	s, _ := testStore(t, "WTT")
	// Legacy spellings are canonicalised at write time: a bare
	// exit name becomes proxy:<exit>, "local" becomes direct.
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,WTT", "DOMAIN-SUFFIX,ads.example,local"}); err != nil {
		t.Fatalf("SetRules: %v", err)
	}
	got := readFile(t, s.RulesPath)
	if !strings.Contains(got, "DOMAIN-SUFFIX,example.com,proxy:WTT") {
		t.Fatalf("rules = %q, want proxy:WTT", got)
	}
	if !strings.Contains(got, "DOMAIN-SUFFIX,ads.example,direct") {
		t.Fatalf("rules = %q, want local -> direct", got)
	}
	// The built-in Speedtest default is merged ahead of the user
	// rules at compile time (it is not written to the file).
	lines, err := s.RuleLines()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range lines {
		if strings.HasPrefix(line, "RULE-SET,https://clashios.app/static/rules/speedtest-domain-set.yaml,proxy") {
			found = true
		}
	}
	if !found {
		t.Fatalf("RuleLines = %v, want the Speedtest default first", lines)
	}
}

// TestStoreSetRulesRejectsLegacyCategory pins the policy-map
// removal: a rule action naming a legacy category (a bare name
// that is not a known exit) is rejected with the available exits
// named, and the previous rules are left intact.
func TestStoreSetRulesRejectsLegacyCategory(t *testing.T) {
	s, _ := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, s.RulesPath)
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,AI"}); err == nil {
		t.Fatal("legacy category AI accepted")
	} else if !strings.Contains(err.Error(), "WTT") {
		t.Fatalf("error %q must name the available exits", err)
	}
	if got := readFile(t, s.RulesPath); got != before {
		t.Fatalf("rules after rejected write = %q, want %q", got, before)
	}
	// A legacy category line in an existing file still routes
	// (migrated to the default exit in memory) and is reported
	// for the Bot hint.
	if err := os.WriteFile(s.RulesPath, []byte("DOMAIN-SUFFIX,example.com,AI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	legacy, err := s.LegacyLines()
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy) != 1 || !strings.Contains(legacy[0], "AI") {
		t.Fatalf("LegacyLines = %v", legacy)
	}
	if _, _, err := s.CompileTable(); err != nil {
		t.Fatalf("CompileTable with a legacy line: %v", err)
	}
}

// TestStoreCompileTableWithoutRulesFile pins the 2026-11-29
// outage: a fresh install that never wrote a custom rule has no
// rules.conf, and CompileTable must still succeed (defaults +
// a FINAL synthesised from the current exit). The old os.Stat
// gate failed every SIGHUP reload on such a host ("no rules
// yet"), so an exit added through the Bot never took effect
// until a full gateway restart — and the gateway dropped the
// new exit's traffic fail-closed in the meantime.
func TestStoreCompileTableWithoutRulesFile(t *testing.T) {
	s, dir := testStore(t, "WTT")
	// Never write the rules file: RulesPath must not exist.
	if _, err := os.Stat(s.RulesPath); !os.IsNotExist(err) {
		t.Fatalf("setup: rules file unexpectedly exists: %v", err)
	}
	exitFile := filepath.Join(dir, "current-exit")
	if err := os.WriteFile(exitFile, []byte("WTT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.CurrentExit = exitFile
	table, _, err := s.CompileTable()
	if err != nil {
		t.Fatalf("CompileTable without a rules file: %v", err)
	}
	if table.Final != "proxy:WTT" {
		t.Fatalf("table.Final = %q, want proxy:WTT", table.Final)
	}
}

func TestStoreAddRulePrepends(t *testing.T) {
	s, _ := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddRule("DOMAIN-SUFFIX,new.example,WTT"); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	lines, err := LoadFile(s.RulesPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0] != "DOMAIN-SUFFIX,new.example,proxy:WTT" {
		t.Fatalf("rules = %v", lines)
	}
	// A bad rule is rejected and the old rules restored.
	if err := s.AddRule("BOGUS-TYPE,x,proxy:WTT"); err == nil {
		t.Fatal("bad rule accepted")
	}
	// A legacy category action is rejected the same way.
	if err := s.AddRule("DOMAIN-SUFFIX,other.example,AI"); err == nil {
		t.Fatal("legacy category accepted")
	}
	// A duplicate is rejected (5gpn-next AddRule).
	if err := s.AddRule("DOMAIN-SUFFIX,new.example,proxy:WTT"); err == nil {
		t.Fatal("duplicate rule accepted")
	}
	lines, _ = LoadFile(s.RulesPath)
	if len(lines) != 2 || lines[0] != "DOMAIN-SUFFIX,new.example,proxy:WTT" {
		t.Fatalf("rules after failed add = %v", lines)
	}
}

func TestStoreAddRuleSet(t *testing.T) {
	s, _ := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	// Local file source.
	list := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(list, []byte("example.org\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.AddRuleSet(list, "proxy:WTT"); err != nil {
		t.Fatalf("AddRuleSet local: %v", err)
	}
	lines, _ := LoadFile(s.RulesPath)
	if lines[0] != "RULE-SET,"+list+",proxy:WTT" {
		t.Fatalf("rules = %v", lines)
	}
	// Remote URL source (validated at regen; the fetch fails here
	// because there is no network, so the add is rejected and the
	// old rules restored).
	if err := s.AddRuleSet("https://example.com/list.yaml", "proxy:WTT"); err == nil {
		t.Fatal("unreachable remote ruleset accepted")
	}
	lines, _ = LoadFile(s.RulesPath)
	if lines[0] != "RULE-SET,"+list+",proxy:WTT" {
		t.Fatalf("rules after failed remote add = %v", lines)
	}
	// .srs is rejected outright.
	if err := s.AddRuleSet("https://example.com/list.srs", "proxy:WTT"); err == nil {
		t.Fatal(".srs accepted")
	}
	// Relative paths and missing files are rejected.
	if err := s.AddRuleSet("relative/list.txt", "proxy:WTT"); err == nil {
		t.Fatal("relative path accepted")
	}
	if err := s.AddRuleSet("/nonexistent/list.txt", "proxy:WTT"); err == nil {
		t.Fatal("missing file accepted")
	}
	// A legacy category target is rejected.
	if err := s.AddRuleSet(list, "AI"); err == nil {
		t.Fatal("legacy category target accepted")
	}
}

func TestStoreSetRulesRollbackOnApplyFailure(t *testing.T) {
	s, _ := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, s.RulesPath)
	// Make Apply fail for the new rules only.
	s.Apply = func(m *Model) error {
		for _, r := range m.Rules {
			if r.Value == "bad.example" {
				return errors.New("apply failed")
			}
		}
		return nil
	}
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,bad.example,proxy:WTT"}); err == nil {
		t.Fatal("failing apply accepted")
	}
	if got := readFile(t, s.RulesPath); got != before {
		t.Fatalf("rules after rollback = %q, want %q", got, before)
	}
}

func TestStoreImportRules(t *testing.T) {
	s, _ := testStore(t, "WTT")
	input := "DOMAIN-SUFFIX,example.com,AI\nDOMAIN-SUFFIX,ads.example,Advert\n"
	if err := s.ImportRules(strings.NewReader(input)); err != nil {
		t.Fatalf("ImportRules: %v", err)
	}
	got := readFile(t, s.RulesPath)
	// Imported categories map to canonical actions: anything that
	// is not direct/block becomes the default exit (bare proxy),
	// and block-ish names (advert/hijack/...) become block. The
	// policy map is gone, so the category names do not survive.
	if !strings.Contains(got, "DOMAIN-SUFFIX,example.com,proxy") {
		t.Fatalf("rules = %q, want AI -> proxy", got)
	}
	if !strings.Contains(got, "DOMAIN-SUFFIX,ads.example,block") {
		t.Fatalf("rules = %q, want Advert -> block", got)
	}
	// Empty conversion is rejected and the old rules kept.
	if err := s.ImportRules(strings.NewReader("# nothing\n")); err == nil {
		t.Fatal("empty import accepted")
	}
	if got2 := readFile(t, s.RulesPath); got2 != got {
		t.Fatalf("rules after failed import = %q", got2)
	}
}

// TestStoreImportRulesPersistsKeepDirectCategories pins the D28
// behaviour against lib/rules.sh:204-212: import-rules persists the
// KEEP/DIRECT categories to the keep-categories / direct-categories
// files and reads them back on the next import when the
// PGW_KEEP_CATEGORIES / PGW_DIRECT_CATEGORIES env vars are empty.
// The env vars win over the files when set. (The category names
// themselves no longer survive the import: with the policy map
// gone, every non-direct category maps to the default exit.)
func TestStoreImportRulesPersistsKeepDirectCategories(t *testing.T) {
	s, _ := testStore(t, "WTT")
	input := "DOMAIN-SUFFIX,example.com,AI\nDOMAIN-SUFFIX,other.example,Other\nDOMAIN-SUFFIX,cn.example,China\n"
	t.Setenv("PGW_KEEP_CATEGORIES", "AI")
	t.Setenv("PGW_DIRECT_CATEGORIES", "China")
	if err := s.ImportRules(strings.NewReader(input)); err != nil {
		t.Fatalf("ImportRules: %v", err)
	}
	// The env values were written back to the files.
	if got := readFile(t, s.KeepPath); got != "AI" {
		t.Fatalf("keep-categories = %q, want AI", got)
	}
	if got := readFile(t, s.DirectPath); got != "China" {
		t.Fatalf("direct-categories = %q, want China", got)
	}
	// China still forces direct; the other categories become proxy.
	got := readFile(t, s.RulesPath)
	if !strings.Contains(got, "DOMAIN-SUFFIX,cn.example,direct") {
		t.Fatalf("direct category China was not honoured: %q", got)
	}
	if !strings.Contains(got, "DOMAIN-SUFFIX,example.com,proxy") {
		t.Fatalf("kept category AI must map to proxy: %q", got)
	}
	// A second import with the env vars unset must reuse the
	// persisted files: China still forces direct.
	t.Setenv("PGW_KEEP_CATEGORIES", "")
	t.Setenv("PGW_DIRECT_CATEGORIES", "")
	if err := s.ImportRules(strings.NewReader(input)); err != nil {
		t.Fatalf("ImportRules (second, from files): %v", err)
	}
	got = readFile(t, s.RulesPath)
	if !strings.Contains(got, "DOMAIN-SUFFIX,cn.example,direct") {
		t.Fatalf("direct category China was not reused from file: %q", got)
	}
	if !strings.Contains(got, "DOMAIN-SUFFIX,other.example,proxy") {
		t.Fatalf("unkept category must fold to proxy: %q", got)
	}
	// Env overrides the persisted files when set.
	t.Setenv("PGW_KEEP_CATEGORIES", "Other")
	if err := s.ImportRules(strings.NewReader(input)); err != nil {
		t.Fatalf("ImportRules (env override): %v", err)
	}
	if got := readFile(t, s.KeepPath); got != "Other" {
		t.Fatalf("keep-categories = %q, want Other after env override", got)
	}
	// The direct file is still honoured (env DIRECT empty, file
	// still says China) and was rewritten, not dropped.
	if got := readFile(t, s.DirectPath); got != "China" {
		t.Fatalf("direct-categories = %q, want China", got)
	}
}

func TestStoreRegenSynthesisesFinal(t *testing.T) {
	s, dir := testStore(t, "WTT")
	// Pin the current exit to a concrete exit.
	cur := filepath.Join(dir, "current-exit")
	if err := os.WriteFile(cur, []byte("WTT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.CurrentExit = cur
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	m, err := s.Regen()
	if err != nil {
		t.Fatalf("Regen: %v", err)
	}
	if m.Final != "proxy:WTT" {
		t.Fatalf("Final = %q, want proxy:WTT (synthesised from current exit)", m.Final)
	}
	// An explicit FINAL wins over the current exit.
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT", "FINAL,direct"}); err != nil {
		t.Fatal(err)
	}
	m, err = s.Regen()
	if err != nil {
		t.Fatal(err)
	}
	if m.Final != "direct" {
		t.Fatalf("Final = %q, want direct", m.Final)
	}
}

func TestStoreProxyDomain(t *testing.T) {
	s, dir := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	// Proxy a domain through exit WTT: only the rules file changes
	// now (P2: the mosdns override files are gone; the single
	// engine decides from the user rules).
	if err := s.ProxyDomain("new.example", "WTT"); err != nil {
		t.Fatalf("ProxyDomain: %v", err)
	}
	lines, _ := LoadFile(s.RulesPath)
	if len(lines) == 0 || lines[0] != "DOMAIN-SUFFIX,new.example,proxy:WTT" {
		t.Fatalf("rules = %v", lines)
	}
	if _, err := os.Stat(filepath.Join(dir, "mosdns")); !os.IsNotExist(err) {
		t.Fatal("ProxyDomain must not create mosdns files anymore")
	}
	// Direct: the rule, not an override file.
	if err := s.ProxyDomain("direct.example", "direct"); err != nil {
		t.Fatalf("ProxyDomain direct: %v", err)
	}
	lines, _ = LoadFile(s.RulesPath)
	if lines[0] != "DOMAIN-SUFFIX,direct.example,direct" {
		t.Fatalf("rules = %v", lines)
	}
	// Re-proxying the same domain replaces the old rule (no dup).
	if err := s.ProxyDomain("new.example", "direct"); err != nil {
		t.Fatalf("ProxyDomain re-target: %v", err)
	}
	lines, _ = LoadFile(s.RulesPath)
	count := 0
	for _, l := range lines {
		if strings.Contains(l, "new.example") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("new.example appears %d times in %v", count, lines)
	}
	_ = dir
}

func TestStoreProxyDomainRollback(t *testing.T) {
	s, _ := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	beforeRules := readFile(t, s.RulesPath)
	// Make Regen fail so the transaction rolls back.
	s.Apply = func(m *Model) error { return errors.New("apply failed") }
	if err := s.ProxyDomain("fail.example", "WTT"); err == nil {
		t.Fatal("failing ProxyDomain accepted")
	}
	if got := readFile(t, s.RulesPath); got != beforeRules {
		t.Fatalf("rules after rollback = %q, want %q", got, beforeRules)
	}
	// Invalid domain / unknown target are rejected before any write.
	if err := s.ProxyDomain("not a domain", "WTT"); err == nil {
		t.Fatal("invalid domain accepted")
	}
	if err := s.ProxyDomain("ok.example", "NoSuchExit"); err == nil {
		t.Fatal("unknown target accepted")
	}
	if got := readFile(t, s.RulesPath); got != beforeRules {
		t.Fatalf("rules changed by rejected ProxyDomain: %q", got)
	}
}

// TestStoreMigrateOverrides pins the P2 one-time migration: the
// mosdns override files become user rules, then the files are
// deleted. A proxy entry with no proxy target stays pending and its
// file is kept; a second run is a no-op.
func TestStoreMigrateOverrides(t *testing.T) {
	s, dir := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,already.example,direct"}); err != nil {
		t.Fatal(err)
	}
	mosdnsDir := filepath.Join(dir, "mosdns")
	if err := os.MkdirAll(mosdnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(mosdnsDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("override-direct.txt", "direct.example\nalready.example\n")
	write("override-proxy.txt", "proxy.example\n")
	write("override-block.txt", "block.example\n")
	write("domain-overrides.conf", "conf.example=direct\n")
	write("gfwlist-extra-local.txt", "extra.example\n")

	migrated, pending, err := s.MigrateOverrides(mosdnsDir, "WTT")
	if err != nil {
		t.Fatalf("MigrateOverrides: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending = %v, want none", pending)
	}
	want := map[string]bool{
		"DOMAIN-SUFFIX,block.example,block":     true,
		"DOMAIN-SUFFIX,conf.example,direct":     true,
		"DOMAIN-SUFFIX,direct.example,direct":   true,
		"DOMAIN-SUFFIX,extra.example,proxy:WTT": true,
		"DOMAIN-SUFFIX,proxy.example,proxy:WTT": true,
	}
	if len(migrated) != len(want) {
		t.Fatalf("migrated = %v, want %v", migrated, want)
	}
	for _, m := range migrated {
		if !want[m] {
			t.Fatalf("migrated has unexpected %q", m)
		}
	}
	// already.example already had a rule: no duplicate, no migration.
	lines, _ := LoadFile(s.RulesPath)
	count := 0
	for _, l := range lines {
		if strings.Contains(l, "already.example") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("already.example appears %d times in %v", count, lines)
	}
	// All source files deleted.
	for _, name := range []string{"override-direct.txt", "override-proxy.txt", "override-block.txt", "domain-overrides.conf", "gfwlist-extra-local.txt"} {
		if _, err := os.Stat(filepath.Join(mosdnsDir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s was not deleted", name)
		}
	}
	// Second run: no-op.
	migrated, pending, err = s.MigrateOverrides(mosdnsDir, "WTT")
	if err != nil || len(migrated) != 0 || len(pending) != 0 {
		t.Fatalf("second run = (%v, %v, %v), want no-op", migrated, pending, err)
	}
}

func TestStoreMigrateOverridesProxyWithoutTarget(t *testing.T) {
	s, dir := testStore(t, "WTT")
	if err := s.SetRules([]string{"DOMAIN-SUFFIX,example.com,proxy:WTT"}); err != nil {
		t.Fatal(err)
	}
	mosdnsDir := filepath.Join(dir, "mosdns")
	if err := os.MkdirAll(mosdnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mosdnsDir, "override-direct.txt"), []byte("direct.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mosdnsDir, "override-proxy.txt"), []byte("proxy.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// No proxy target: the direct entry migrates, the proxy entry
	// stays pending and override-proxy.txt is kept.
	migrated, pending, err := s.MigrateOverrides(mosdnsDir, "")
	if err != nil {
		t.Fatalf("MigrateOverrides: %v", err)
	}
	if len(migrated) != 1 || migrated[0] != "DOMAIN-SUFFIX,direct.example,direct" {
		t.Fatalf("migrated = %v", migrated)
	}
	if len(pending) != 1 || pending[0] != "proxy.example" {
		t.Fatalf("pending = %v, want [proxy.example]", pending)
	}
	if _, err := os.Stat(filepath.Join(mosdnsDir, "override-direct.txt")); !os.IsNotExist(err) {
		t.Fatal("override-direct.txt should be deleted")
	}
	if _, err := os.Stat(filepath.Join(mosdnsDir, "override-proxy.txt")); err != nil {
		t.Fatal("override-proxy.txt must be kept while entries are pending")
	}
	// With a target, the pending entry migrates and the file goes.
	migrated, pending, err = s.MigrateOverrides(mosdnsDir, "WTT")
	if err != nil || len(pending) != 0 || len(migrated) != 1 {
		t.Fatalf("retry = (%v, %v, %v)", migrated, pending, err)
	}
	if _, err := os.Stat(filepath.Join(mosdnsDir, "override-proxy.txt")); !os.IsNotExist(err) {
		t.Fatal("override-proxy.txt should be deleted after migration")
	}
}

// A RULE-SET fetch failure must not fail the whole compile for a
// proxy/direct rule: the rule is skipped with a log and the rest
// of the table (including the good rules) still compiles, so a
// SIGHUP reload is not bricked by one dead third-party list host
// and the new exit's bridge still comes up.
func TestCompileTableSkipsFailedRuleSetProxyRule(t *testing.T) {
	s, _ := testStore(t, "WTT")
	logs := []string{}
	s.Logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	rules := "RULE-SET,https://example.com/dead-list.yaml,proxy\n" +
		"DOMAIN-SUFFIX,good.example,proxy:WTT\n"
	if err := os.WriteFile(s.RulesPath, []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	table, m, err := s.CompileTable()
	if err != nil {
		t.Fatalf("CompileTable with a dead proxy rule-set: %v", err)
	}
	for _, r := range table.Rules {
		if r.Kind == RuleSet && strings.Contains(r.Value, "dead-list.yaml") {
			t.Fatalf("dead rule-set rule survived the compile: %v", r)
		}
	}
	found := false
	for _, r := range m.Rules {
		if r.Kind == DomainSuffix && r.Value == "good.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("good rule missing from compiled model: %+v", m.Rules)
	}
	if len(logs) == 0 || !strings.Contains(strings.Join(logs, "\n"), "dead-list.yaml") {
		t.Fatalf("skip was not logged: %v", logs)
	}
}

// The same fetch failure for a block rule must still fail the
// compile: dropping a block rule would be fail-open.
func TestCompileTableFailsOnFailedRuleSetBlockRule(t *testing.T) {
	s, _ := testStore(t, "WTT")
	if err := os.WriteFile(s.RulesPath, []byte("RULE-SET,https://example.com/dead-list.yaml,block\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompileTable(); err == nil {
		t.Fatal("dead block rule-set accepted; a dropped block rule would be fail-open")
	}
}

// A rule whose exit no longer exists is skipped (proxy/direct),
// not a whole-table failure; the good rules still compile. (With
// exit knowledge the legacy-category migration already folds an
// unknown exit to the default proxy; the skip here covers a store
// with no exit knowledge at all, where resolveTarget cannot
// validate the name.)
func TestCompileTableSkipsRuleWithUnknownExit(t *testing.T) {
	s, _ := testStore(t, "WTT")
	s.ExitExists = nil
	s.ListExits = nil
	rules := "DOMAIN-SUFFIX,gone.example,proxy:DeletedExit\n" +
		"DOMAIN-SUFFIX,good.example,direct\n"
	if err := os.WriteFile(s.RulesPath, []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	table, _, err := s.CompileTable()
	if err != nil {
		t.Fatalf("CompileTable with an unknown-exit rule: %v", err)
	}
	for _, r := range table.Rules {
		if r.Value == "gone.example" {
			t.Fatalf("unknown-exit rule survived the compile: %v", r)
		}
	}
	found := false
	for _, r := range table.Rules {
		if r.Value == "good.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("good rule missing from compiled table: %+v", table.Rules)
	}
}

// A slow (hanging) rule-set host must not hang the reload: the
// whole table is bounded to 10s, after which the proxy rule is
// skipped and the compile succeeds.
func TestCompileTableSlowRuleSetServerIsBounded(t *testing.T) {
	s, _ := testStore(t, "WTT")
	// The fake client serves the speedtest default; a hanging
	// transport stands in for the dead list host.
	s.Client = &http.Client{Transport: hangingRulesetRoundTripper{}}
	if err := os.WriteFile(s.RulesPath, []byte("RULE-SET,https://example.com/slow-list.yaml,proxy\nDOMAIN-SUFFIX,good.example,proxy:WTT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, m, err := s.CompileTable()
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("CompileTable with a hanging rule-set host: %v", err)
	}
	if elapsed > 20*time.Second {
		t.Fatalf("compile took %v, want it bounded near 10s", elapsed)
	}
	found := false
	for _, r := range m.Rules {
		if r.Kind == DomainSuffix && r.Value == "good.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("good rule missing after slow rule-set skip: %+v", m.Rules)
	}
}

// hangingRulesetRoundTripper serves the speedtest default and
// blocks forever on any other URL (until the request ctx ends).
type hangingRulesetRoundTripper struct{}

func (hangingRulesetRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() == "https://clashios.app/static/rules/speedtest-domain-set.yaml" {
		return &http.Response{
			Status:     "200 OK",
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("DOMAIN-SUFFIX,speedtest.net\n")),
			Request:    req,
		}, nil
	}
	<-req.Context().Done()
	return nil, req.Context().Err()
}
