package manage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

const (
	testSSURI     = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388#Tokyo"
	testTrojanURI = "trojan://secret@10.0.0.2:443#TrojanNode"
	testSocksURI  = "socks5://10.0.0.3:1080#SocksNode"
	testWGConf    = "[Interface]\nPrivateKey = AAAA\nAddress = 10.6.0.2/32\n\n[Peer]\nPublicKey = BBBB\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0\n"
)

func newTestStore(t *testing.T) (*ExitStore, string) {
	t.Helper()
	dir := t.TempDir()
	paths := ExitPaths{
		ExitsDir:     filepath.Join(dir, "exits"),
		WireGuardDir: filepath.Join(dir, "wg"),
		ConfDir:      filepath.Join(dir, "conf"),
		RulesFile:    filepath.Join(dir, "rules.conf"),
	}
	s := NewExitStore(paths)
	if err := s.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func newTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	paths := Paths{
		Config:   filepath.Join(dir, "conf", "5gpn-go.json"),
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:      filepath.Join(dir, "conf"),
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        filepath.Join(dir, "rules.conf"),
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	}
	m, err := Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	return m, dir
}

func mustAddURI(t *testing.T, s *ExitStore, name, uri string) ExitInfo {
	t.Helper()
	info, err := s.AddExit(name, uri)
	if err != nil {
		t.Fatalf("AddExit(%q, %q): %v", name, uri, err)
	}
	return info
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// fakeProber returns a canned state per host; it records calls.
type fakeProber struct {
	states map[string]egress.ProbeState
	calls  []string
}

func (f *fakeProber) Probe(_ context.Context, host string, _ int) egress.ProbeState {
	f.calls = append(f.calls, host)
	if s, ok := f.states[host]; ok {
		return s
	}
	return egress.ProbeDOWN
}

// mockEngine records lifecycle calls and can fail Up / Apply.
type mockEngine struct {
	ups, downs, applies, removes []string
	upErr                        error
	applyErr                     error
	removeErr                    error
}

func (m *mockEngine) Up(_ context.Context, e *egress.Exit) error {
	m.ups = append(m.ups, e.Name)
	return m.upErr
}
func (m *mockEngine) Down(_ context.Context, e *egress.Exit) error {
	m.downs = append(m.downs, e.Name)
	return nil
}
func (m *mockEngine) Apply(_ context.Context, name string) error {
	m.applies = append(m.applies, name)
	return m.applyErr
}
func (m *mockEngine) Remove(_ context.Context, e *egress.Exit) error {
	m.removes = append(m.removes, e.Name)
	return m.removeErr
}

func TestAddExitNameValidation(t *testing.T) {
	s, _ := newTestStore(t)
	cases := []struct {
		name    string
		wantErr error
	}{
		{"jp1", nil},
		{"日本节点", nil},
		{"a_b-c9", nil},
		{"local", egress.ErrReservedExitName},
		{"smart", egress.ErrReservedExitName},
		{"", egress.ErrInvalidExitName},
		{"12345678901234567", egress.ErrInvalidExitName},
		{"bad name", egress.ErrInvalidExitName},
		{"bad/name", egress.ErrInvalidExitName},
	}
	for _, tc := range cases {
		_, err := s.AddExit(tc.name, testSSURI)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("AddExit(%q) = %v, want nil", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("AddExit(%q) = %v, want error wrapping %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestAddExitURIWritesNewFormat(t *testing.T) {
	s, dir := newTestStore(t)
	info := mustAddURI(t, s, "jp1", testSSURI)
	if info.Type != "shadowsocks" || info.Server != "10.0.0.1" || info.Port != 8388 {
		t.Fatalf("info = %#v", info)
	}
	if info.Addr != "10.0.0.1:8388" || info.Detail != "10.0.0.1:8388" {
		t.Fatalf("addr/detail = %q / %q", info.Addr, info.Detail)
	}
	// .type holds the exits.sh vocabulary, not the mihomo "ss".
	if got := readFile(t, filepath.Join(dir, "exits", "jp1.type")); got != "shadowsocks\n" {
		t.Fatalf(".type = %q", got)
	}
	// .uri holds the raw URI, 0600.
	if got := readFile(t, filepath.Join(dir, "exits", "jp1.uri")); got != testSSURI+"\n" {
		t.Fatalf(".uri = %q", got)
	}
	if mode := fileMode(t, filepath.Join(dir, "exits", "jp1.uri")); mode != 0o600 {
		t.Fatalf(".uri mode = %o, want 0600", mode)
	}
	// .yaml is node.Parsed JSON -- NOT a mihomo config. The exit
	// name comes from the filename: Parsed.Name is the URI
	// fragment ("Tokyo"), the exit is "jp1".
	yamlPath := filepath.Join(dir, "exits", "jp1.yaml")
	if mode := fileMode(t, yamlPath); mode != 0o600 {
		t.Fatalf(".yaml mode = %o, want 0600", mode)
	}
	raw := readFile(t, yamlPath)
	if strings.Contains(raw, `"proxies"`) || strings.Contains(raw, `"tun"`) {
		t.Fatalf(".yaml looks like a mihomo config: %s", raw)
	}
	var parsed node.Parsed
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf(".yaml is not node.Parsed JSON: %v", err)
	}
	if parsed.Server != "10.0.0.1" || parsed.Port != 8388 || parsed.Type != "ss" || parsed.Name != "Tokyo" {
		t.Fatalf("parsed .yaml = %#v", parsed)
	}
	// Duplicate add is rejected.
	if _, err := s.AddExit("jp1", testTrojanURI); !errors.Is(err, egress.ErrExitExists) {
		t.Fatalf("duplicate add err = %v, want ErrExitExists", err)
	}
}

func TestAddExitFromFileAndReader(t *testing.T) {
	s, dir := newTestStore(t)
	uriFile := filepath.Join(dir, "share.txt")
	if err := os.WriteFile(uriFile, []byte(testTrojanURI+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := s.AddExit("tj", uriFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != "trojan" {
		t.Fatalf("type = %q", info.Type)
	}
	info, err = s.AddExitReader("rd", strings.NewReader(testSocksURI))
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != "socks" || info.Server != "10.0.0.3" {
		t.Fatalf("reader add: %#v", info)
	}
}

func TestAddExitInlineCredentials(t *testing.T) {
	// add_exit greps user:/pass:/remote-dns: lines out of pasted
	// input; like PGW_USER/PGW_PASS they only apply to socks/http.
	s, dir := newTestStore(t)
	input := "user: alice\npass: s3cret\nremote-dns: 1\n" + testSocksURI + "\n"
	if _, err := s.AddExit("sk", input); err != nil {
		t.Fatal(err)
	}
	var parsed node.Parsed
	raw := readFile(t, filepath.Join(dir, "exits", "sk.yaml"))
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Username != "alice" || parsed.Password != "s3cret" {
		t.Fatalf("inline creds not applied: %#v", parsed)
	}
	if !parsed.RemoteDNS {
		t.Fatal("inline remote-dns not applied")
	}
}

func TestAddExitWireGuard(t *testing.T) {
	s, dir := newTestStore(t)
	info, err := s.AddExit("wg1", testWGConf)
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != "wireguard" || info.Detail != "203.0.113.1:51820" {
		t.Fatalf("info = %#v", info)
	}
	// Table = off is forced (exits.sh sed).
	stored := readFile(t, filepath.Join(dir, "wg", "pgw-wg1.conf"))
	if !strings.Contains(stored, "Table = off") {
		t.Fatalf("stored wg conf lacks Table = off:\n%s", stored)
	}
	if got := readFile(t, filepath.Join(dir, "exits", "wg1.type")); got != "wireguard\n" {
		t.Fatalf(".type = %q", got)
	}
	// No .yaml for WireGuard exits: the wg conf is the source of truth.
	if _, err := os.Stat(filepath.Join(dir, "exits", "wg1.yaml")); !os.IsNotExist(err) {
		t.Fatal("WireGuard exit should have no .yaml")
	}

	// Table = <other> is rewritten, not duplicated.
	conf := strings.Replace(testWGConf, "Address = 10.6.0.2/32", "Address = 10.6.0.3/32\nTable = 123", 1)
	if _, err := s.AddExit("wg2", conf); err != nil {
		t.Fatal(err)
	}
	stored = readFile(t, filepath.Join(dir, "wg", "pgw-wg2.conf"))
	if strings.Contains(stored, "Table = 123") || !strings.Contains(stored, "Table = off") {
		t.Fatalf("Table rewrite failed:\n%s", stored)
	}

	cases := []struct {
		name string
		conf string
	}{
		{"bad1", "[Interface]\nPrivateKey = k\nAddress = 10.6.0.2/32\n"},  // no [Peer]
		{"bad2", "[Peer]\nPublicKey = p\nEndpoint = 203.0.113.1:51820\n"}, // no [Interface]
		// Stricter than exits.sh: no Endpoint / no IPv4 address
		// cannot build a usable exit, so the shared migrate
		// parser rejects it.
		{"bad3", "[Interface]\nPrivateKey = k\nAddress = 10.6.0.2/32\n\n[Peer]\nPublicKey = p\nAllowedIPs = 0.0.0.0/0\n"},
		{"bad4", "not a uri and not wireguard"},
	}
	for _, tc := range cases {
		if _, err := s.AddExit(tc.name, tc.conf); err == nil {
			t.Errorf("AddExit(%q) accepted invalid input", tc.name)
		}
	}
}

func TestDeleteExitGuards(t *testing.T) {
	s, dir := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	mustAddURI(t, s, "jp2", testTrojanURI)

	if err := s.DeleteExit(context.Background(), "nope"); !errors.Is(err, egress.ErrExitNotFound) {
		t.Fatalf("unknown delete err = %v", err)
	}
	if err := s.DeleteExit(context.Background(), "local"); err == nil || !strings.Contains(err.Error(), "cannot be removed") {
		t.Fatalf("local delete err = %v", err)
	}

	// Referenced by routing rules: refused.
	rulesPath := filepath.Join(dir, "rules.conf")
	if err := os.WriteFile(rulesPath, []byte("DOMAIN-SUFFIX,example.com,jp1\nFINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteExit(context.Background(), "jp1"); err == nil || !strings.Contains(err.Error(), "routing rules") {
		t.Fatalf("rules-referenced delete err = %v", err)
	}
	// (The policy-map guard is gone with the policy map in
	// fix13: app targets live in cfg.Apps, and rules name exits
	// directly.)

	// Active exit: drop the rules reference first, then switch
	// to local and delete; the files are removed.
	if err := os.WriteFile(rulesPath, []byte("FINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteExit(context.Background(), "jp1"); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current after deleting active exit = %q", cur)
	}
	for _, f := range []string{"jp1.yaml", "jp1.type", "jp1.uri"} {
		if _, err := os.Stat(filepath.Join(dir, "exits", f)); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after delete", f)
		}
	}
	if err := s.DeleteExit(context.Background(), "jp2"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteExitRemovesBridge(t *testing.T) {
	// N2 (b): deleting an exit must reclaim its bridge through
	// the engine's Remove (stop + delete bridge config), not
	// just the exit files. A Remove failure fails the deletion
	// loudly instead of claiming success while a bridge runs.
	s, dir := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	eng := &mockEngine{}
	s.SetEngine(eng)
	if err := s.DeleteExit(context.Background(), "jp1"); err != nil {
		t.Fatalf("DeleteExit: %v", err)
	}
	if len(eng.removes) != 1 || eng.removes[0] != "jp1" {
		t.Fatalf("engine removes = %v, want [jp1]", eng.removes)
	}
	if len(eng.downs) != 0 {
		t.Fatalf("engine downs = %v, want none (Remove replaces Down on delete)", eng.downs)
	}
	for _, f := range []string{"jp1.yaml", "jp1.type", "jp1.uri"} {
		if _, err := os.Stat(filepath.Join(dir, "exits", f)); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after delete", f)
		}
	}

	// A bridge that cannot be reclaimed blocks the deletion
	// and the exit files stay.
	mustAddURI(t, s, "jp2", testTrojanURI)
	eng.removeErr = errors.New("bridge still listening")
	if err := s.DeleteExit(context.Background(), "jp2"); err == nil || !strings.Contains(err.Error(), "bridge still listening") {
		t.Fatalf("DeleteExit with failing Remove err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "exits", "jp2.type")); err != nil {
		t.Fatalf("exit files must stay when bridge removal fails: %v", err)
	}
}

func TestRenameExit(t *testing.T) {
	s, dir := newTestStore(t)
	mustAddURI(t, s, "old", testSSURI)
	if _, err := s.AddExit("wg1", testWGConf); err != nil {
		t.Fatal(err)
	}

	// Guards (table-driven).
	for _, tc := range []struct{ old, new string }{
		{"local", "x"}, {"smart", "x"}, {"old", "local"}, {"old", "smart"},
		{"old", "bad name"}, {"missing", "x"}, {"old", "wg1"},
	} {
		if err := s.RenameExit(context.Background(), tc.old, tc.new); err == nil {
			t.Errorf("RenameExit(%q, %q) accepted", tc.old, tc.new)
		}
	}

	// Plain rename: files move, .yaml content untouched (Parsed
	// JSON carries no exit-name field; the name is the filename).
	yamlBefore := readFile(t, filepath.Join(dir, "exits", "old.yaml"))
	if err := s.RenameExit(context.Background(), "old", "new"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "exits", "old.yaml")); !os.IsNotExist(err) {
		t.Fatal("old.yaml still exists")
	}
	if got := readFile(t, filepath.Join(dir, "exits", "new.yaml")); got != yamlBefore {
		t.Fatal(".yaml content changed by rename")
	}
	if got := readFile(t, filepath.Join(dir, "exits", "new.type")); got != "shadowsocks\n" {
		t.Fatalf("new.type = %q", got)
	}

	// Active exit follows the rename.
	if _, _, err := s.ApplyCurrentExit(context.Background(), "new"); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameExit(context.Background(), "new", "new2"); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.CurrentExit(); cur != "new2" {
		t.Fatalf("current after renaming active exit = %q", cur)
	}
}

func TestRenameExitRewritesReferences(t *testing.T) {
	s, dir := newTestStore(t)
	mustAddURI(t, s, "old", testSSURI)
	if err := os.WriteFile(filepath.Join(dir, "rules.conf"),
		[]byte("# comment\nDOMAIN-SUFFIX,example.com,old\nDOMAIN,other.com,direct\nFINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// No router config is regenerated on rename anymore: the
	// single engine rebuilds from the rewritten files on reload.
	if err := s.RenameExit(context.Background(), "old", "new"); err != nil {
		t.Fatal(err)
	}
	// The legacy bare-name reference is rewritten to the
	// canonical proxy:<new> action (fix13).
	if got := readFile(t, filepath.Join(dir, "rules.conf")); !strings.Contains(got, "DOMAIN-SUFFIX,example.com,proxy:new") || strings.Contains(got, ",old") {
		t.Fatalf("rules.conf not rewritten:\n%s", got)
	}
}

func TestRenameExitRollbackOnReactivateFailure(t *testing.T) {
	s, dir := newTestStore(t)
	mustAddURI(t, s, "old", testSSURI)
	rulesBefore := "DOMAIN-SUFFIX,example.com,old\nFINAL,direct\n"
	if err := os.WriteFile(filepath.Join(dir, "rules.conf"), []byte(rulesBefore), 0o644); err != nil {
		t.Fatal(err)
	}
	// Rename the active exit with an engine whose Up fails: the
	// re-activation of the new name fails and the rename must roll
	// back (files + references + current-exit).
	if _, _, err := s.ApplyCurrentExit(context.Background(), "old"); err != nil {
		t.Fatal(err)
	}
	eng := &mockEngine{upErr: errors.New("bridge failed to start")}
	s.SetEngine(eng)
	err := s.RenameExit(context.Background(), "old", "new")
	if err == nil || !strings.Contains(err.Error(), "previous exit restored") {
		t.Fatalf("rename err = %v, want rollback error", err)
	}
	// Everything is back: old files, new files gone, refs intact.
	for _, f := range []string{"old.yaml", "old.type", "old.uri"} {
		if _, err := os.Stat(filepath.Join(dir, "exits", f)); err != nil {
			t.Fatalf("%s missing after rollback: %v", f, err)
		}
	}
	for _, f := range []string{"new.yaml", "new.type", "new.uri"} {
		if _, err := os.Stat(filepath.Join(dir, "exits", f)); !os.IsNotExist(err) {
			t.Fatalf("%s exists after rollback", f)
		}
	}
	if got := readFile(t, filepath.Join(dir, "rules.conf")); got != rulesBefore {
		t.Fatalf("rules.conf after rollback:\n%s", got)
	}
}

func TestApplyCurrentExitTransaction(t *testing.T) {
	s, _ := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	// Deterministic preflight: fake prober says DOWN.
	s.SetProber(&fakeProber{states: map[string]egress.ProbeState{"10.0.0.1": egress.ProbeDOWN}})

	changed, warnings, err := s.ApplyCurrentExit(context.Background(), "jp1")
	if err != nil || !changed {
		t.Fatalf("switch: changed=%v err=%v", changed, err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "endpoint TCP probe failed (DOWN)") {
		t.Fatalf("preflight warnings = %v", warnings)
	}
	if cur, _ := s.CurrentExit(); cur != "jp1" {
		t.Fatalf("current = %q", cur)
	}
	// Same exit again: no-op.
	changed, _, err = s.ApplyCurrentExit(context.Background(), "jp1")
	if err != nil || changed {
		t.Fatalf("re-switch: changed=%v err=%v", changed, err)
	}
	// Unknown exit: no write.
	if _, _, err := s.ApplyCurrentExit(context.Background(), "nope"); err == nil {
		t.Fatal("unknown exit switch accepted")
	}
	if cur, _ := s.CurrentExit(); cur != "jp1" {
		t.Fatalf("current after failed switch = %q", cur)
	}
	// Back to local.
	changed, _, err = s.ApplyCurrentExit(context.Background(), "local")
	if err != nil || !changed {
		t.Fatalf("switch to local: changed=%v err=%v", changed, err)
	}
	// "smart" is not an exit: the removed mode is always refused,
	// with or without a rules file, and the current exit is untouched.
	if _, _, err := s.ApplyCurrentExit(context.Background(), "smart"); err == nil {
		t.Fatal("smart switch accepted")
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current after rejected smart switch = %q, want local", cur)
	}
}

func TestApplyCurrentExitSmartRejectedWithRules(t *testing.T) {
	s, dir := newTestStore(t)
	if err := os.WriteFile(filepath.Join(dir, "rules.conf"), []byte("FINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Even with a rules file, "smart" is not a switchable exit:
	// the mode is gone, the single engine always runs.
	if _, _, err := s.ApplyCurrentExit(context.Background(), "smart"); err == nil {
		t.Fatal("smart switch with rules accepted")
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current after rejected smart switch = %q, want local", cur)
	}
	// A stored "smart" current-exit reads back as local.
	if err := os.WriteFile(filepath.Join(dir, "current-exit"), []byte("smart\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("stored smart current-exit reads as %q, want local", cur)
	}
}

func TestApplyCurrentExitEngineRollback(t *testing.T) {
	s, _ := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	eng := &mockEngine{}
	s.SetEngine(eng)

	// Up failure: no write at all.
	eng.upErr = errors.New("wg-quick failed")
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp1"); err == nil {
		t.Fatal("switch with failing Up accepted")
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current after failed Up = %q", cur)
	}
	if len(eng.applies) != 0 {
		t.Fatalf("Apply called despite Up failure: %v", eng.applies)
	}

	// Apply failure: current-exit rolls back, new exit is Downed.
	eng.upErr = nil
	eng.applyErr = errors.New("apply failed")
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp1"); err == nil {
		t.Fatal("switch with failing Apply accepted")
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current after failed Apply = %q, want rollback to local", cur)
	}
	if len(eng.downs) != 1 || eng.downs[0] != "jp1" {
		t.Fatalf("downs after rollback = %v, want [jp1]", eng.downs)
	}

	// Success: Up, then Apply, then the previous exit is Downed.
	eng.applyErr = nil
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp1"); err != nil {
		t.Fatal(err)
	}
	if len(eng.ups) != 3 || len(eng.applies) != 2 {
		t.Fatalf("ups=%v applies=%v", eng.ups, eng.applies)
	}
	mustAddURI(t, s, "jp2", testTrojanURI)
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp2"); err != nil {
		t.Fatal(err)
	}
	if len(eng.downs) != 2 || eng.downs[1] != "jp1" {
		t.Fatalf("previous exit not Downed on switch: %v", eng.downs)
	}
}

// TestApplyCurrentExitEgressVerifier proves the P3 switch-time
// gate: a named exit whose bridge fails end-to-end verification
// (real GET /generate_204 through its SOCKS5 address) is refused
// before current-exit is written, and the just-started bridge is
// brought back down.
func TestApplyCurrentExitEgressVerifier(t *testing.T) {
	s, _ := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	eng := &mockEngine{}
	s.SetEngine(eng)
	s.SetEgressVerifier(func(context.Context, string) error {
		return errors.New("generate_204 timeout")
	})
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp1"); err == nil {
		t.Fatal("switch to unverified exit accepted")
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current after failed verification = %q, want local", cur)
	}
	if len(eng.downs) != 1 || eng.downs[0] != "jp1" {
		t.Fatalf("downs after failed verification = %v, want [jp1]", eng.downs)
	}
	if len(eng.applies) != 0 {
		t.Fatalf("Apply called despite failed verification: %v", eng.applies)
	}
	// Passing verification lets the switch through.
	s.SetEgressVerifier(func(context.Context, string) error { return nil })
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp1"); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.CurrentExit(); cur != "jp1" {
		t.Fatalf("current = %q, want jp1", cur)
	}
}

// TestPreStartRuleExits proves the f3cd52b gap is closed (P3
// acceptance): with a rule pointing at a named exit,
// PreStartRuleExits brings that exit's bridge up, so later traffic
// is not fail-closed for lack of a started bridge — whatever the
// default exit is.
func TestPreStartRuleExits(t *testing.T) {
	m, dir := newTestManager(t)
	mustAddURI(t, m.ExitStore(), "jp1", testSSURI)
	eng := &mockEngine{}
	m.SetExitEngine(eng)
	// Default exit local + a rule sending example.com to jp1.
	if err := os.WriteFile(filepath.Join(dir, "conf", "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.refreshDefaultExit()
	// Register jp1 as a known egress (Compile's exitExists check)
	// and point one rule at it; FINAL comes from cfg.Final, not
	// from a Rules line.
	m.cfg.Egress = []config.EgressConfig{{Name: "jp1", Type: "shadowsocks", URI: testSSURI}}
	m.cfg.Rules = []string{"DOMAIN-SUFFIX,example.com,jp1"}
	m.cfg.Final = "DIRECT"
	m.engine.Store(nil) // rebuild from the new rules
	if err := m.PreStartRuleExits(context.Background()); err != nil {
		t.Fatalf("PreStartRuleExits: %v", err)
	}
	if len(eng.ups) != 1 || eng.ups[0] != "jp1" {
		t.Fatalf("ups = %v, want [jp1]", eng.ups)
	}
	// The compiled engine still routes through jp1 afterwards:
	// the pre-started bridge is the one the decision uses.
	if d := m.Decision("", "example.com"); d.Egress != "jp1" {
		t.Fatalf("Decision(example.com) = %+v, want egress jp1", d)
	}
}

func TestExitUpDownRequireEngine(t *testing.T) {
	s, _ := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	ctx := context.Background()
	if err := s.ExitUp(ctx, "jp1"); !errors.Is(err, egress.ErrEngineNotWired) {
		t.Fatalf("ExitUp without engine err = %v", err)
	}
	if err := s.ExitDown(ctx, "jp1"); !errors.Is(err, egress.ErrEngineNotWired) {
		t.Fatalf("ExitDown without engine err = %v", err)
	}
	if err := s.ExitUp(ctx, "nope"); !errors.Is(err, egress.ErrEngineNotWired) {
		t.Fatalf("ExitUp unknown without engine err = %v (engine check comes first)", err)
	}
	eng := &mockEngine{}
	s.SetEngine(eng)
	if err := s.ExitUp(ctx, "jp1"); err != nil {
		t.Fatal(err)
	}
	if err := s.ExitDown(ctx, "jp1"); err != nil {
		t.Fatal(err)
	}
	if len(eng.ups) != 1 || len(eng.downs) != 1 {
		t.Fatalf("engine calls ups=%v downs=%v", eng.ups, eng.downs)
	}
	if err := s.ExitUp(ctx, "nope"); !errors.Is(err, egress.ErrExitNotFound) {
		t.Fatalf("ExitUp unknown err = %v", err)
	}
}

func TestCheckExits(t *testing.T) {
	s, dir := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	if _, err := s.AddExit("wg1", testWGConf); err != nil {
		t.Fatal(err)
	}
	// A .type-only exit: no endpoint to probe -> UNKNOWN.
	if err := os.WriteFile(filepath.Join(dir, "exits", "bare.type"), []byte("vmess\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A router exit: skipped by check_exits, like the original.
	if err := os.WriteFile(filepath.Join(dir, "exits", "smart.type"), []byte("router\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.SetProber(&fakeProber{states: map[string]egress.ProbeState{"10.0.0.1": egress.ProbeUP}})

	results, err := s.CheckExits(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Sorted by name; smart skipped; wg is UDP_UNTESTED (no probe
	// call), bare is UNKNOWN, jp1 is UP.
	want := "  bare    UNKNOWN\n  jp1  10.0.0.1:8388  UP\n  wg1  203.0.113.1:51820  UDP_UNTESTED\n"
	if got := FormatCheckResults(results); got != want {
		t.Fatalf("check_exits output:\n%q\nwant:\n%q", got, want)
	}
	if _, err := s.CheckExit(context.Background(), "smart"); err == nil {
		t.Fatal("single check of a router exit accepted")
	}
	one, err := s.CheckExit(context.Background(), "jp1")
	if err != nil || one.State != egress.ProbeUP {
		t.Fatalf("single check: %#v, %v", one, err)
	}
}

func TestListExits(t *testing.T) {
	s, dir := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	if _, err := s.AddExit("wg1", testWGConf); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListExits()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Name != "local" || list[0].Type != "direct" || !list[0].Current {
		t.Fatalf("list head = %#v", list)
	}
	if list[1].Name != "jp1" || list[1].Detail != "10.0.0.1:8388" {
		t.Fatalf("list[1] = %#v", list[1])
	}
	if list[2].Name != "wg1" || list[2].Detail != "203.0.113.1:51820" {
		t.Fatalf("list[2] = %#v", list[2])
	}
	if _, _, err := s.ApplyCurrentExit(context.Background(), "wg1"); err != nil {
		t.Fatal(err)
	}
	list, _ = s.ListExits()
	if list[0].Current || !list[2].Current {
		t.Fatalf("current flags after switch: %#v", list)
	}

	// Legacy mihomo .yaml: still listed, server/port extracted,
	// marked Legacy.
	legacy := `{"mode": "rule", "tun": {"device": "pgw-old"}, "proxies": [{"name": "out", "type": "ss", "server": "198.51.100.7", "port": 8388}]}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "exits", "old.yaml"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "exits", "old.type"), []byte("shadowsocks\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	list, _ = s.ListExits()
	var found *ExitInfo
	for i := range list {
		if list[i].Name == "old" {
			found = &list[i]
		}
	}
	if found == nil || !found.Legacy || found.Server != "198.51.100.7" || found.Port != 8388 {
		t.Fatalf("legacy exit info = %#v", found)
	}
}

func TestMigrateSingBoxLegacy(t *testing.T) {
	s, dir := newTestStore(t)
	// No legacy files: no-op, no backup dir.
	mig, err := s.MigrateSingBoxLegacy(context.Background())
	if err != nil || len(mig.Moved) != 0 || mig.BackupDir != "" {
		t.Fatalf("empty migration = %#v, %v", mig, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "exits", "singbox-backup")); !os.IsNotExist(err) {
		t.Fatal("backup dir created with nothing to migrate")
	}

	// Two legacy exits, one of them current.
	for _, name := range []string{"sb1", "sb2"} {
		if err := os.WriteFile(filepath.Join(dir, "exits", name+".json"), []byte("{\"outbounds\":[]}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "exits", name+".type"), []byte("vmess\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "conf", "current-exit"), []byte("sb1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stopped := 0
	s.SetLegacyStopper(func(context.Context) error { stopped++; return nil })
	mig, err = s.MigrateSingBoxLegacy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(mig.Moved) != 2 || mig.Moved[0] != "sb1" || mig.Moved[1] != "sb2" {
		t.Fatalf("moved = %v", mig.Moved)
	}
	if !mig.CurrentReset || stopped != 1 {
		t.Fatalf("migration = %#v, stopped=%d", mig, stopped)
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current after migration = %q", cur)
	}
	for _, name := range []string{"sb1", "sb2"} {
		if _, err := os.Stat(filepath.Join(dir, "exits", "singbox-backup", name+".json")); err != nil {
			t.Fatalf("backup %s.json missing: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "exits", "singbox-backup", name+".type")); err != nil {
			t.Fatalf("backup %s.type missing: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "exits", name+".json")); !os.IsNotExist(err) {
			t.Fatalf("original %s.json still present", name)
		}
	}
	if len(mig.Warnings) == 0 || !strings.Contains(mig.Warnings[0], "singbox-backup") {
		t.Fatalf("warnings = %v", mig.Warnings)
	}

	// Current exit untouched when it was not a legacy exit.
	if err := os.WriteFile(filepath.Join(dir, "exits", "sb3.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "conf", "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mig, err = s.MigrateSingBoxLegacy(context.Background())
	if err != nil || mig.CurrentReset {
		t.Fatalf("second migration = %#v, %v", mig, err)
	}
}

func TestManagerExitSync(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	info, err := m.AddExit("jp1", testSSURI)
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != "shadowsocks" {
		t.Fatalf("info = %#v", info)
	}
	snap := m.Snapshot()
	if len(snap.Egress) != 2 { // DIRECT + jp1
		t.Fatalf("config egress = %#v", snap.Egress)
	}
	var found *config.EgressConfig
	for i := range snap.Egress {
		if snap.Egress[i].Name == "jp1" {
			found = &snap.Egress[i]
		}
	}
	if found == nil || found.Type != "shadowsocks" || found.Server != "10.0.0.1" || found.Addr != "10.0.0.1:8388" {
		t.Fatalf("config entry = %#v", found)
	}
	// Set the app override while the current exit is still local:
	// under a named default exit SetApp just sets the override
	// (D10: no mode switch anymore), which is covered by
	// TestD10SetAppKeepsDefaultExit.
	if err := m.SetApp(ctx, "chatgpt", "jp1"); err != nil {
		t.Fatal(err)
	}
	// Switching updates Final; local folds to DIRECT.
	if _, _, err := m.ApplyCurrentExit(ctx, "jp1"); err != nil {
		t.Fatal(err)
	}
	if got := m.Snapshot().Final; got != "jp1" {
		t.Fatalf("Final = %q", got)
	}
	if err := m.RenameExit(ctx, "jp1", "jp2"); err != nil {
		t.Fatal(err)
	}
	snap = m.Snapshot()
	if snap.Final != "jp2" || snap.Apps["chatgpt"] != "jp2" {
		t.Fatalf("config after rename: Final=%q Apps=%v", snap.Final, snap.Apps)
	}
	if err := m.DeleteExit(ctx, "jp2"); err != nil {
		// jp2 is the current exit: DeleteExit switches to local
		// first, then removes it.
		t.Fatal(err)
	}
	if got := m.Snapshot().Final; got != "DIRECT" {
		t.Fatalf("Final after deleting active exit = %q", got)
	}
	for _, e := range m.Snapshot().Egress {
		if e.Name == "jp2" {
			t.Fatal("jp2 still in config after delete")
		}
	}
	if _, _, err := m.ApplyCurrentExit(ctx, "local"); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureLayout(t *testing.T) {
	dir := t.TempDir()
	s := NewExitStore(ExitPaths{
		ExitsDir:     filepath.Join(dir, "exits"),
		WireGuardDir: filepath.Join(dir, "wg"),
		ConfDir:      filepath.Join(dir, "conf"),
	})
	if err := s.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.CurrentExit(); cur != "local" {
		t.Fatalf("current = %q", cur)
	}
	if got := readFile(t, filepath.Join(dir, "conf", "current-exit")); got != "local\n" {
		t.Fatalf("current-exit = %q", got)
	}
}

// fix10 (5gpn-next): exits live in /var/lib, not /etc. A store
// whose LegacyExitsDir holds files migrates them on layout.
func TestMigrateLegacyExits(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy-exits")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	// A legacy exit: the three files AddExit writes.
	if err := os.WriteFile(filepath.Join(legacy, "jp1.uri"), []byte(testSSURI+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "jp1.type"), []byte("ss\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "jp1.yaml"), []byte("type: shadowsocks\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A legacy file whose name already exists in the new dir
	// must be left in place (never overwrite a live exit).
	newDir := filepath.Join(dir, "exits")
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newDir, "kept.uri"), []byte(testSocksURI+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "kept.uri"), []byte(testSSURI+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewExitStore(ExitPaths{
		ExitsDir:       newDir,
		LegacyExitsDir: legacy,
		WireGuardDir:   filepath.Join(dir, "wg"),
		ConfDir:        filepath.Join(dir, "conf"),
	})
	if err := s.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	// jp1 moved, content preserved; the new-dir copy of kept
	// was not overwritten, and its legacy file stayed behind.
	if got := readFile(t, filepath.Join(newDir, "jp1.uri")); got != testSSURI+"\n" {
		t.Fatalf("migrated jp1.uri = %q", got)
	}
	if got := readFile(t, filepath.Join(newDir, "jp1.yaml")); got != "type: shadowsocks\n" {
		t.Fatalf("migrated jp1.yaml = %q", got)
	}
	if got := readFile(t, filepath.Join(newDir, "kept.uri")); got != testSocksURI+"\n" {
		t.Fatalf("kept.uri overwritten: %q", got)
	}
	if _, err := os.Stat(filepath.Join(legacy, "kept.uri")); err != nil {
		t.Fatalf("conflicting legacy file must stay: %v", err)
	}
	// The legacy dir is not empty (kept.uri stayed), so it must
	// still exist; a second store whose legacy dir drains fully
	// removes it.
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("non-empty legacy dir must remain: %v", err)
	}
	if got, err := s.ListExits(); err != nil || len(got) != 2 {
		t.Fatalf("ListExits = %v, %v; want jp1 + kept", got, err)
	}
}

// fix10 (5gpn-next): a store whose legacy dir drains fully on
// migration removes the empty legacy dir.
func TestMigrateLegacyExitsRemovesEmptyDir(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy-exits")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "jp1.uri"), []byte(testSSURI+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "jp1.type"), []byte("ss\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewExitStore(ExitPaths{
		ExitsDir:       filepath.Join(dir, "exits"),
		LegacyExitsDir: legacy,
		WireGuardDir:   filepath.Join(dir, "wg"),
		ConfDir:        filepath.Join(dir, "conf"),
	})
	if err := s.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("empty legacy dir must be removed, stat err = %v", err)
	}
}

// fix10 (5gpn-next): verification failure at add time rolls the
// exit back — no files, no listing, no current-exit change —
// and the error names the failure, never the URI.
func TestAddExitVerifierFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	exitsDir := filepath.Join(dir, "exits")
	s := NewExitStore(ExitPaths{
		ExitsDir:     exitsDir,
		WireGuardDir: filepath.Join(dir, "wg"),
		ConfDir:      filepath.Join(dir, "conf"),
	})
	seen := ""
	s.SetAddVerifier(func(_ context.Context, exit *egress.Exit) error {
		seen = exit.Name
		return errors.New("dial tcp: connection refused")
	})
	if _, err := s.AddExit("jp1", testSSURI); err == nil {
		t.Fatal("add must fail when verification fails")
	} else if strings.Contains(err.Error(), testSSURI) {
		t.Fatalf("error must not echo the URI: %v", err)
	}
	if seen != "jp1" {
		t.Fatalf("verifier saw %q, want jp1", seen)
	}
	for _, f := range []string{"jp1.uri", "jp1.type", "jp1.yaml"} {
		if _, err := os.Stat(filepath.Join(exitsDir, f)); !os.IsNotExist(err) {
			t.Fatalf("rolled-back file %s must not exist", f)
		}
	}
	if s.Exists("jp1") {
		t.Fatal("rolled-back exit must not be listed")
	}
}

// fix10 (5gpn-next): verification success keeps the exit.
func TestAddExitVerifierSuccessKeepsExit(t *testing.T) {
	dir := t.TempDir()
	exitsDir := filepath.Join(dir, "exits")
	s := NewExitStore(ExitPaths{
		ExitsDir:     exitsDir,
		WireGuardDir: filepath.Join(dir, "wg"),
		ConfDir:      filepath.Join(dir, "conf"),
	})
	seen := ""
	s.SetAddVerifier(func(_ context.Context, exit *egress.Exit) error {
		seen = exit.Name
		return nil
	})
	info, err := s.AddExit("jp1", testSSURI)
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "jp1" || seen != "jp1" {
		t.Fatalf("info = %+v, verifier saw %q", info, seen)
	}
	if !s.Exists("jp1") {
		t.Fatal("verified exit must be listed")
	}
}

// fix10: no verifier wired (unit tests, or a caller that cannot
// bridge) — the add still lands, unverified.
func TestAddExitWithoutVerifierSkipsCheck(t *testing.T) {
	dir := t.TempDir()
	s := NewExitStore(ExitPaths{
		ExitsDir:     filepath.Join(dir, "exits"),
		WireGuardDir: filepath.Join(dir, "wg"),
		ConfDir:      filepath.Join(dir, "conf"),
	})
	if _, err := s.AddExit("jp1", testSSURI); err != nil {
		t.Fatal(err)
	}
	if !s.Exists("jp1") {
		t.Fatal("exit must be listed")
	}
}

// fix10 (5gpn-next): the Manager sanitizes names at the add
// boundary (a pasted remark with spaces becomes a safe internal
// name) and auto-generates a name for empty/reserved input
// instead of failing the add.
func TestManagerAddExitSanitizesName(t *testing.T) {
	m, _ := newTestManager(t)
	info, err := m.AddExitURI("HKBN WTT", testSSURI)
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "HKBN-WTT" {
		t.Fatalf("stored name = %q, want HKBN-WTT", info.Name)
	}
	if !m.ExitStore().Exists("HKBN-WTT") {
		t.Fatal("sanitized exit must be listed")
	}
	// A reserved name (local) is auto-generated, not rejected.
	info, err = m.AddExitURI("local", testSocksURI)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(info.Name, "node") {
		t.Fatalf("reserved name must auto-generate, got %q", info.Name)
	}
	// An empty name is auto-generated too.
	info, err = m.AddExitURI("", testTrojanURI)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(info.Name, "node") {
		t.Fatalf("empty name must auto-generate, got %q", info.Name)
	}
}
