package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/install"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// newStubBridgeManager builds a process.Manager whose instances are
// long-lived `sleep` processes (never a real sing-box binary): the
// bridge "runs" and owns a SOCKS port, but nothing listens on it, so
// an end-to-end probe through it must report DOWN. Registration-gate
// validation is skipped for the same reason.
func newStubBridgeManager(t *testing.T) *process.Manager {
	t.Helper()
	dir := t.TempDir()
	mgr := process.NewManager(process.Config{
		BinaryPath: "/bin/sleep",
		ConfigDir:  filepath.Join(dir, "sing-box"),
		LogDir:     filepath.Join(dir, "log"),
		SkipCheck:  true,
		Command: func(name string, args ...string) *exec.Cmd {
			return exec.Command("sleep", "30")
		},
		StopTimeout: 2 * time.Second,
		GracePeriod: 100 * time.Millisecond,
	})
	mgr.WithValidator(func(ctx context.Context, inst *process.Instance) error { return nil })
	mgr.WithIPv6Prober(func(ctx context.Context, inst *process.Instance) bool { return false })
	return mgr
}

func TestListExitsFormat(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--list-exits"); code != exitOK {
		t.Fatalf("list-exits on empty tree: exit %d: %s", code, e.errOut.String())
	}
	want := "==========================================\n" +
		"      Egress Exits\n" +
		"==========================================\n" +
		"  local        direct      from this server *\n" +
		"==========================================\n" +
		"  ( * = default exit )  set with: 5gpn-ctl --set-exit <name|local>\n"
	if e.out.String() != want {
		t.Fatalf("list-exits output:\n%q\nwant:\n%q", e.out.String(), want)
	}

	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("add-exit: exit %d: %s", code, e.errOut.String())
	}
	// Wire the fake dataplane (as the other exit tests do): the
	// add above starts no bridge, so node1 must read link=down
	// through BridgeLive. A nil dataplane would read "unknown"
	// (fix12: it can no longer claim "down" for a state it
	// cannot see).
	e.cli.Dataplane = newFakeDataplane()
	if code := e.run("--list-exits"); code != exitOK {
		t.Fatalf("list-exits: exit %d: %s", code, e.errOut.String())
	}
	// Exact row format from list_exits: "  %-12s %-11s %s link=%s".
	if !strings.Contains(e.out.String(), "  node1        shadowsocks example.com:8388 link=down\n") {
		t.Fatalf("list-exits row missing/wrong: %q", e.out.String())
	}
	// The .type/.uri/.yaml files exist on disk.
	for _, suffix := range []string{".type", ".uri", ".yaml"} {
		if _, err := os.Stat(filepath.Join(e.exitsDir, "node1"+suffix)); err != nil {
			t.Fatalf("node1%s missing: %v", suffix, err)
		}
	}
}

func TestAddExitFromStdinAndFile(t *testing.T) {
	e := newTestEnv(t)
	// Stdin paste path (no second argument).
	e.cli.Stdin = strings.NewReader(ssURI + "\n")
	if code := e.run("--add-exit", "paste1"); code != exitOK {
		t.Fatalf("add-exit from stdin: exit %d: %s", code, e.errOut.String())
	}
	// File path.
	uriFile := filepath.Join(e.dir, "node.uri")
	e.writeFile(t, uriFile, ssURI+"\n")
	if code := e.run("--add-exit", "file1", uriFile); code != exitOK {
		t.Fatalf("add-exit from file: exit %d: %s", code, e.errOut.String())
	}
	// Duplicate name is an execution failure, not usage.
	if code := e.run("--add-exit", "paste1", ssURI); code != exitErr {
		t.Fatalf("duplicate add-exit: exit %d, want %d", code, exitErr)
	}
	// Reserved names (fix10, 5gpn-next): "local"/"smart" no
	// longer fail the add — the name is auto-generated into a
	// free node<N> name, and the exit lands under it.
	before, err := e.mgr.ExitStore().ListExits()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"local", "smart"} {
		if code := e.run("--add-exit", name, ssURI); code != exitOK {
			t.Fatalf("reserved name %q: exit %d, want %d (auto-generated)", name, code, exitOK)
		}
	}
	after, err := e.mgr.ExitStore().ListExits()
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before)+2 {
		t.Fatalf("exits = %d, want %d after two reserved-name adds", len(after), len(before)+2)
	}
	seenBefore := map[string]bool{}
	for _, info := range before {
		seenBefore[info.Name] = true
	}
	added := 0
	for _, info := range after {
		if seenBefore[info.Name] {
			continue
		}
		added++
		if !strings.HasPrefix(info.Name, "node") {
			t.Fatalf("reserved-name exit stored as %q, want auto-generated node name", info.Name)
		}
	}
	if added != 2 {
		t.Fatalf("added = %d, want 2", added)
	}
	// Garbage input.
	if code := e.run("--add-exit", "bad1", "not a uri or wg config"); code != exitErr {
		t.Fatalf("garbage add-exit: exit %d, want %d", code, exitErr)
	}
}

// TestSetExitNamedFromNamedExitB4 pins B4 in the post-smart model:
// switching the default exit from one named exit to another used to
// fail because the synthesised FINAL,<new default exit> was
// validated with the store's ExitExists hook unset (which only
// knows DIRECT/REJECT). The switch reloads the compiled table
// against the shared rules store, and the table synthesises
// FINAL,<new default exit> from current-exit — but the store's
// ExitExists hook is only assigned inside the RulesStore()
// accessor. cmdSetExit never called it, so the reload validated the
// synthesised FINAL with ExitExists == nil (which only knows
// DIRECT/REJECT) and failed. The fix primes the accessor before
// the switch (deps.go), and this test mirrors the production wiring
// exactly to catch a regression. It also covers the local ->
// named path and checks the compiled model actually decides
// (FINAL + user rule).
func TestSetExitNamedFromNamedExitB4(t *testing.T) {
	e := newTestEnv(t)
	// No built-in defaults: DefaultRulesText carries a remote
	// RULE-SET that a rebuild would have to fetch.
	defaults := filepath.Join(e.dir, "rules-default.conf")
	e.writeFile(t, defaults, "")
	e.store.DefaultPath = defaults
	// Production shape: ExitExists starts nil; only the RulesStore()
	// accessor wires it.
	e.store.ExitExists = nil
	e.cli.RulesStore = func() *rules.Store {
		// Fresh store over the same paths, exactly like the
		// production accessor (deps.go): the reload runs while
		// the manager's ExitStore holds its lock, so asking the
		// manager's store would deadlock.
		e.store.ExitExists = func(name string) bool {
			return manage.NewExitStore(e.mgr.ExitStore().Paths()).Exists(name)
		}
		return e.store
	}
	// Rules without an explicit FINAL: the table synthesises
	// FINAL,<default exit> from current-exit.
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,direct\n")

	if code := e.run("--add-exit", "testn2", ssURI); code != exitOK {
		t.Fatalf("add-exit: exit %d: %s", code, e.errOut.String())
	}
	if code := e.run("--add-exit", "testn1", ssURI); code != exitOK {
		t.Fatalf("add-exit: exit %d: %s", code, e.errOut.String())
	}
	if code := e.run("--set-exit", "testn2"); code != exitOK {
		t.Fatalf("set-exit testn2: exit %d: %s", code, e.errOut.String())
	}
	// 1) Named exit -> named exit (B4: failed before the fix).
	if code := e.run("--set-exit", "testn1"); code != exitOK {
		t.Fatalf("set-exit testn1 from testn2: exit %d: %s", code, e.errOut.String())
	}
	if got := readCurrentExit(t, e); got != "testn1" {
		t.Fatalf("current-exit = %q, want testn1", got)
	}
	if got := readConfigFinal(t, e); got != "testn1" {
		t.Fatalf("config Final = %q, want testn1", got)
	}
	// The compiled model's FINAL is a canonical action now
	// (fix13): proxy:<exit>, not the bare exit name.
	if got := compiledModel(t, e); got.Final != "proxy:testn1" {
		t.Fatalf("compiled model Final = %q, want proxy:testn1", got.Final)
	} else if got := resolvedFor(t, got, "example.com"); got != "direct" {
		t.Fatalf("example.com resolved = %q, want direct", got)
	}
	// 2) local -> named (unaffected path, must not regress).
	if code := e.run("--set-exit", "local"); code != exitOK {
		t.Fatalf("set-exit local: exit %d: %s", code, e.errOut.String())
	}
	if code := e.run("--set-exit", "testn2"); code != exitOK {
		t.Fatalf("set-exit testn2 from local: exit %d: %s", code, e.errOut.String())
	}
	if got := compiledModel(t, e); got.Final != "proxy:testn2" {
		t.Fatalf("compiled model Final = %q, want proxy:testn2", got.Final)
	} else if got := resolvedFor(t, got, "example.com"); got != "direct" {
		t.Fatalf("example.com resolved = %q, want direct", got)
	}
}

// readConfigFinal reads the persisted config Final after a switch.
func readConfigFinal(t *testing.T, e *testEnv) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.confDir, "5gpn-go.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Final       string `json:"final"`
		DefaultExit string `json:"default_exit"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultExit == "" {
		t.Fatal("config has no default_exit after set-exit")
	}
	return cfg.Final
}

// compiledModel compiles the rule table the way the gateway reload
// does (a fresh store over the test paths, ExitExists wired to the
// exit tree), to assert what the running engine decides.
func compiledModel(t *testing.T, e *testEnv) *rules.Model {
	t.Helper()
	store := rules.NewStore()
	store.RulesPath = e.rulesFile
	store.DefaultPath = filepath.Join(e.dir, "rules-default.conf")
	store.LockFile = filepath.Join(e.dir, "run/lock/5gpn-routing.lock")
	store.RulesetCache = filepath.Join(e.dir, "etc/5gpn/rulesets")
	// The builtin remote RULE-SET in DefaultRulesText must resolve
	// offline, exactly like newTestEnv's store.
	store.Client = fakeRulesetClient()
	store.CurrentExit = filepath.Join(e.confDir, "current-exit")
	store.ExitExists = func(name string) bool {
		return manage.NewExitStore(e.mgr.ExitStore().Paths()).Exists(name)
	}
	m, err := store.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return m
}

func readCurrentExit(t *testing.T, e *testEnv) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.confDir, "current-exit"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// resolvedFor returns the Resolved target of the DOMAIN-SUFFIX rule
// for domain in the compiled model.
func resolvedFor(t *testing.T, m *rules.Model, domain string) string {
	t.Helper()
	for _, r := range m.Rules {
		if r.Kind == rules.DomainSuffix && strings.EqualFold(r.Value, domain) {
			return r.Resolved
		}
	}
	t.Fatalf("no DOMAIN-SUFFIX rule for %s in model %+v", domain, m)
	return ""
}

func TestSetExitSwitchesCurrentExit(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("add-exit: %s", e.errOut.String())
	}
	// 1.2.12: --set-exit verifies the gateway's live exit, so
	// the gateway must be active for the success path (an
	// inactive gateway reports "saved, takes effect at next
	// start" instead of "active").
	setGatewayActiveD30(e, "active")
	if code := e.run("--set-exit", "node1"); code != exitOK {
		t.Fatalf("set-exit node1: exit %d: %s", code, e.errOut.String())
	}
	data, err := os.ReadFile(filepath.Join(e.confDir, "current-exit"))
	if err != nil || strings.TrimSpace(string(data)) != "node1" {
		t.Fatalf("current-exit = %q, err %v", string(data), err)
	}
	if !strings.Contains(e.out.String(), "Default exit active: node1") {
		t.Fatalf("set-exit output %q", e.out.String())
	}
	// Switching to the same exit is a no-op for state, but still
	// confirms success (N7: `--set-exit local` on an already-local
	// exit used to print nothing at all).
	if code := e.run("--set-exit", "node1"); code != exitOK {
		t.Fatalf("set-exit same: exit %d", code)
	}
	if !strings.Contains(e.out.String(), "Default exit active: node1") {
		t.Fatalf("set-exit same output %q, want the success line", e.out.String())
	}
	// Back to local.
	if code := e.run("--set-exit", "local"); code != exitOK {
		t.Fatalf("set-exit local: exit %d: %s", code, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "Default exit active: local") {
		t.Fatalf("set-exit local output %q, want the success line", e.out.String())
	}
	// "smart" is not an exit: the removed mode is always refused,
	// with or without a rules file.
	if code := e.run("--set-exit", "smart"); code != exitErr {
		t.Fatalf("set-exit smart without rules: exit %d, want %d", code, exitErr)
	}
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--set-exit", "smart"); code != exitErr {
		t.Fatalf("set-exit smart with rules: exit %d, want %d", code, exitErr)
	}
	if got := readCurrentExit(t, e); got != "local" {
		t.Fatalf("current-exit after rejected smart switch = %q, want local", got)
	}
}

func TestRenameAndDeleteExit(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("add-exit: %s", e.errOut.String())
	}
	if code := e.run("--rename-exit", "node1", "node2"); code != exitOK {
		t.Fatalf("rename-exit: exit %d: %s", code, e.errOut.String())
	}
	if _, err := os.Stat(filepath.Join(e.exitsDir, "node1.type")); !os.IsNotExist(err) {
		t.Fatal("old .type file still exists after rename")
	}
	if _, err := os.Stat(filepath.Join(e.exitsDir, "node2.type")); err != nil {
		t.Fatalf("new .type file missing: %v", err)
	}
	// Renaming a reserved name fails.
	if code := e.run("--rename-exit", "local", "x"); code != exitErr {
		t.Fatalf("rename local: exit %d, want %d", code, exitErr)
	}
	// Deleting the active exit switches to local first.
	if code := e.run("--set-exit", "node2"); code != exitOK {
		t.Fatalf("set-exit node2: %s", e.errOut.String())
	}
	if code := e.run("--del-exit", "node2"); code != exitOK {
		t.Fatalf("del-exit: exit %d: %s", code, e.errOut.String())
	}
	data, _ := os.ReadFile(filepath.Join(e.confDir, "current-exit"))
	if strings.TrimSpace(string(data)) != "local" {
		t.Fatalf("current-exit after delete = %q, want local", string(data))
	}
	// local cannot be deleted.
	if code := e.run("--del-exit", "local"); code != exitErr {
		t.Fatalf("del-exit local: exit %d, want %d", code, exitErr)
	}
}

func TestCheckExitsFormat(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("add-exit: %s", e.errOut.String())
	}
	if code := e.run("--check-exits"); code != exitOK {
		t.Fatalf("check-exits: exit %d: %s", code, e.errOut.String())
	}
	// Exact check_exits line: "  <name>  <host:port>  <state>".
	line := e.out.String()
	if !strings.HasPrefix(line, "  node1  example.com:8388  ") {
		t.Fatalf("check-exits line %q", line)
	}
	state := strings.TrimSpace(strings.TrimPrefix(line, "  node1  example.com:8388  "))
	switch egress.ProbeState(state) {
	case egress.ProbeUP, egress.ProbeDOWN, egress.ProbeTimeout, egress.ProbeDNSError, egress.ProbeUnknown:
	default:
		t.Fatalf("check-exits state %q is not a ProbeState", state)
	}
}

// TestSingBoxEngineUpDown replaces the old TestDataplaneEngineUpDown
// (the temporary dataplaneEngine is gone; exit lifecycle now goes
// through install.SingBoxEngine). It also proves --check-exits still
// probes end to end through the instance SOCKS5 inbound: the exit's
// endpoint is a live loopback listener, so a direct probe would say
// UP — only a probe routed through the (SOCKS-deaf) stub bridge
// says DOWN.
func TestSingBoxEngineUpDown(t *testing.T) {
	e := newTestEnv(t)
	dp := newStubBridgeManager(t)
	engine := install.NewSingBoxEngine(dp, egress.NewRegistry())
	// Mirror the production wiring (deps.go): Apply loads through
	// a fresh store over the same paths, never through the
	// manager itself — the store calls Apply while holding its
	// lock, and Manager.LoadExit would take that same lock.
	engine.LoadExit = func(ctx context.Context, name string) (*egress.Exit, error) {
		return manage.NewExitStore(e.mgr.ExitStore().Paths()).LoadExit(name)
	}
	e.mgr.SetExitEngine(engine)
	e.mgr.SetExitProber(engine.Prober())
	e.cli.Dataplane = dp
	ctx := context.Background()

	// A live loopback listener: the control case. The direct
	// prober must say UP, so DOWN below can only come from the
	// bridge route.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if got := egress.NewDirectProber().Probe(ctx, "127.0.0.1", port); got != egress.ProbeUP {
		t.Fatalf("direct probe of the live listener = %v, want UP (control case broken)", got)
	}

	uri := fmt.Sprintf("ss://aes-256-gcm:password123@127.0.0.1:%d#Loop", port)
	if _, err := e.mgr.AddExitURI("loop", uri); err != nil {
		t.Fatalf("AddExitURI: %v", err)
	}
	// Up starts the stub bridge and registers its dialer + prober.
	if err := engine.Up(ctx, mustLoadExit(t, e, "loop")); err != nil {
		t.Fatalf("engine Up: %v", err)
	}
	t.Cleanup(func() { _ = dp.Stop("loop") })
	if _, ok := engine.SocksAddr("loop"); !ok {
		t.Fatal("engine should report a SOCKS address after Up")
	}
	// A second Up is a no-op (idempotent).
	if err := engine.Up(ctx, mustLoadExit(t, e, "loop")); err != nil {
		t.Fatalf("engine Up (second): %v", err)
	}
	// A legacy router-typed exit has no bridge instance.
	if err := engine.Up(ctx, &egress.Exit{Name: "smart", Type: egress.TypeRouter}); err != nil {
		t.Fatalf("engine Up (router): %v", err)
	}
	// Manager-level probe goes through the bridge prober, not the
	// direct endpoint probe.
	r, err := e.mgr.CheckExit(ctx, "loop")
	if err != nil {
		t.Fatalf("CheckExit: %v", err)
	}
	if r.State != egress.ProbeDOWN {
		t.Errorf("CheckExit via bridge = %v, want DOWN (direct probe is UP)", r.State)
	}
	// CLI --check-exits renders the same verdict through its
	// per-instance branch.
	if code := e.run("--check-exits"); code != exitOK {
		t.Fatalf("check-exits: exit %d: %s", code, e.errOut.String())
	}
	wantLine := fmt.Sprintf("  loop  127.0.0.1:%d  DOWN\n", port)
	if e.out.String() != wantLine {
		t.Fatalf("check-exits output %q, want %q", e.out.String(), wantLine)
	}
	// A named switch through the CLI goes through engine.Apply
	// without deadlocking on the store lock.
	if code := e.run("--set-exit", "loop"); code != exitOK {
		t.Fatalf("--set-exit loop: exit %d: %s", code, e.errOut.String())
	}
	if code := e.run("--set-exit", "local"); code != exitOK {
		t.Fatalf("--set-exit local: exit %d: %s", code, e.errOut.String())
	}
	// Down stops the bridge.
	if err := engine.Down(ctx, mustLoadExit(t, e, "loop")); err != nil {
		t.Fatalf("engine Down: %v", err)
	}
	if err := engine.Apply(ctx, "loop"); err != nil {
		t.Fatalf("engine Apply: %v", err)
	}
}

func mustLoadExit(t *testing.T, e *testEnv, name string) *egress.Exit {
	t.Helper()
	exit, err := e.mgr.LoadExit(name)
	if err != nil {
		t.Fatalf("LoadExit(%q): %v", name, err)
	}
	return exit
}

func TestAddExitRegistersBridge(t *testing.T) {
	e := newTestEnv(t)
	dp := newFakeDataplane()
	e.cli.Dataplane = dp
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("add-exit: exit %d: %s", code, e.errOut.String())
	}
	if len(dp.added) != 1 || dp.added[0] != "node1" {
		t.Fatalf("bridge registration calls: %v", dp.added)
	}
	// Deleting the exit removes the bridge too.
	if code := e.run("--del-exit", "node1"); code != exitOK {
		t.Fatalf("del-exit: exit %d: %s", code, e.errOut.String())
	}
	if len(dp.removed) != 1 || dp.removed[0] != "node1" {
		t.Fatalf("bridge removal calls: %v", dp.removed)
	}
}
