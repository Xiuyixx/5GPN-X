package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/service"
)

func TestShowRulesEmptyAndSet(t *testing.T) {
	e := newTestEnv(t)
	if code := e.run("--show-rules"); code != exitOK {
		t.Fatalf("show-rules empty: exit %d", code)
	}
	if !strings.Contains(e.out.String(), "No routing rules set") {
		t.Fatalf("show-rules empty output %q", e.out.String())
	}
	// --set-rules from a file, then --show-rules prints it verbatim.
	src := filepath.Join(e.dir, "rules.txt")
	e.writeFile(t, src, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--set-rules", src); code != exitOK {
		t.Fatalf("set-rules: exit %d: %s", code, e.errOut.String())
	}
	if code := e.run("--show-rules"); code != exitOK {
		t.Fatalf("show-rules: exit %d", code)
	}
	if e.out.String() != "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n" {
		t.Fatalf("show-rules output %q", e.out.String())
	}
}

func TestSetRulesFromStdin(t *testing.T) {
	e := newTestEnv(t)
	e.cli.Stdin = strings.NewReader("DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--set-rules"); code != exitOK {
		t.Fatalf("set-rules from stdin: exit %d: %s", code, e.errOut.String())
	}
	data, err := os.ReadFile(e.rulesFile)
	if err != nil || !strings.Contains(string(data), "example.com") {
		t.Fatalf("rules file after stdin set-rules: %q, err %v", string(data), err)
	}
	// Missing file is an execution failure.
	if code := e.run("--set-rules", filepath.Join(e.dir, "nope.txt")); code != exitErr {
		t.Fatalf("set-rules missing file: exit %d, want %d", code, exitErr)
	}
}

func TestAddRulePrependsAndRebuilds(t *testing.T) {
	e := newTestEnv(t)
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--add-rule", "DOMAIN-SUFFIX,top.example,proxy"); code != exitOK {
		t.Fatalf("add-rule: exit %d: %s", code, e.errOut.String())
	}
	// No gateway state in the fake systemctl: the gateway is not
	// active, so the change is saved and deferred.
	if !strings.Contains(e.out.String(), "Rules updated (3 rules); gateway not restarted (5gpn-go.service is not active)") {
		t.Fatalf("add-rule output %q", e.out.String())
	}
	if calls := e.ctl.callList(); slices.Contains(calls, "restart 5gpn-go.service") {
		t.Fatalf("add-rule restarted the gateway with an inactive gateway: calls %v", calls)
	}
	data, _ := os.ReadFile(e.rulesFile)
	if !strings.HasPrefix(string(data), "DOMAIN-SUFFIX,top.example,proxy\n") {
		t.Fatalf("add-rule did not prepend: %q", string(data))
	}
	// An empty rule is an execution failure (exit 1): the store
	// rejects it.
	if code := e.run("--add-rule", ""); code != exitErr {
		t.Fatalf("add-rule empty: exit %d, want %d", code, exitErr)
	}
}

func TestAddRuleSetLocalFile(t *testing.T) {
	e := newTestEnv(t)
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	setFile := filepath.Join(e.dir, "set.yaml")
	e.writeFile(t, setFile, "payload:\n  - '+.example.net'\n")
	if code := e.run("--add-ruleset", setFile, "proxy"); code != exitOK {
		t.Fatalf("add-ruleset: exit %d: %s", code, e.errOut.String())
	}
	data, _ := os.ReadFile(e.rulesFile)
	if !strings.Contains(string(data), "RULE-SET,"+setFile+",proxy") {
		t.Fatalf("add-ruleset did not prepend RULE-SET: %q", string(data))
	}
	// A relative path / missing file fails.
	if code := e.run("--add-ruleset", "relative.yaml", "proxy"); code != exitErr {
		t.Fatalf("add-ruleset relative: exit %d, want %d", code, exitErr)
	}
	if code := e.run("--add-ruleset", "/nonexistent.yaml", "proxy"); code != exitErr {
		t.Fatalf("add-ruleset missing: exit %d, want %d", code, exitErr)
	}
}

func TestImportRules(t *testing.T) {
	e := newTestEnv(t)
	list := filepath.Join(e.dir, "list.txt")
	e.writeFile(t, list, "DOMAIN-SUFFIX,example.com,AI\nDOMAIN-SUFFIX,example.org,AI\n")
	if code := e.run("--import-rules", list); code != exitOK {
		t.Fatalf("import-rules: exit %d: %s", code, e.errOut.String())
	}
	data, _ := os.ReadFile(e.rulesFile)
	// The converter's legacy category targets are mapped to
	// canonical actions on import (the policy map is gone):
	// AI is not direct/block, so it becomes the default exit.
	if !strings.Contains(string(data), "DOMAIN-SUFFIX,example.com,proxy") {
		t.Fatalf("imported rules %q", string(data))
	}
	if strings.Contains(string(data), ",AI") {
		t.Fatalf("imported rules kept a legacy category action: %q", string(data))
	}
	if code := e.run("--import-rules", filepath.Join(e.dir, "nope.txt")); code != exitErr {
		t.Fatalf("import-rules missing: exit %d, want %d", code, exitErr)
	}
}

// The policy commands are gone with the policy map (fix13):
// --show/set/del/rename-policy are unknown options now (exit 2),
// not execution failures.
func TestPolicyCommandsRemoved(t *testing.T) {
	e := newTestEnv(t)
	for _, args := range [][]string{
		{"--show-policy"},
		{"--set-policy", "Proxy", "direct"},
		{"--del-policy", "Proxy"},
		{"--rename-policy", "Proxy", "Proxy2"},
	} {
		if code := e.run(args...); code != exitUsage {
			t.Errorf("%v: got exit %d, want %d (usage)", args, code, exitUsage)
		}
	}
	if !strings.Contains(e.errOut.String(), "unknown option") {
		t.Fatalf("removed policy option stderr %q, want an unknown-option error", e.errOut.String())
	}
}

func TestProxyDomain(t *testing.T) {
	e := newTestEnv(t)
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--proxy-domain", "proxy.example", "direct"); code != exitOK {
		t.Fatalf("proxy-domain: exit %d: %s", code, e.errOut.String())
	}
	rulesData, _ := os.ReadFile(e.rulesFile)
	if !strings.HasPrefix(string(rulesData), "DOMAIN-SUFFIX,proxy.example,direct\n") {
		t.Fatalf("proxy-domain did not prepend rule: %q", string(rulesData))
	}
	// P2: no override-direct.txt is written any more — the rules
	// file is the only store.
	if _, err := os.Stat(filepath.Join(e.mosdnsDir, "override-direct.txt")); !os.IsNotExist(err) {
		t.Fatalf("proxy-domain must not write override-direct.txt (err %v)", err)
	}
	// Invalid domain / unknown target fail.
	if code := e.run("--proxy-domain", "not a domain", "direct"); code != exitErr {
		t.Fatalf("proxy-domain bad domain: exit %d, want %d", code, exitErr)
	}
	if code := e.run("--proxy-domain", "ok.example", "no-such-exit"); code != exitErr {
		t.Fatalf("proxy-domain bad target: exit %d, want %d", code, exitErr)
	}
}

// --- D30 (as amended by N6, and by the removal of the smart
// mode): rule changes hot-reload the gateway (SIGHUP) whenever
// 5gpn-go.service is active — the single engine always runs, so
// there is no mode gate anymore. The gateway is restarted only as
// a fallback when the reload fails; with no live gateway nothing
// is signalled and the saved rules apply at the next start.

func setCurrentExitD30(t *testing.T, e *testEnv, exit string) {
	t.Helper()
	e.writeFile(t, filepath.Join(e.confDir, "current-exit"), exit+"\n")
}

func setGatewayActiveD30(e *testEnv, state string) {
	e.ctl.states[service.UnitGoRuntime] = state
}

func countRestartCallsD30(e *testEnv) int {
	n := 0
	for _, c := range e.ctl.callList() {
		if c == "restart "+service.UnitGoRuntime {
			n++
		}
	}
	return n
}

func countReloadCallsD30(e *testEnv) int {
	n := 0
	for _, c := range e.ctl.callList() {
		if c == "reload "+service.UnitGoRuntime {
			n++
		}
	}
	return n
}

func TestD30RulesChangeHotReloadsGatewayWhenActive(t *testing.T) {
	cases := []struct {
		name string
		seed func(t *testing.T, e *testEnv) []string
	}{
		{"set-rules", func(t *testing.T, e *testEnv) []string {
			src := filepath.Join(e.dir, "rules.txt")
			e.writeFile(t, src, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
			return []string{"--set-rules", src}
		}},
		{"add-rule", func(t *testing.T, e *testEnv) []string {
			e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
			return []string{"--add-rule", "DOMAIN-SUFFIX,top.example,proxy"}
		}},
		{"add-ruleset", func(t *testing.T, e *testEnv) []string {
			e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
			setFile := filepath.Join(e.dir, "set.yaml")
			e.writeFile(t, setFile, "payload:\n  - '+.example.net'\n")
			return []string{"--add-ruleset", setFile, "proxy"}
		}},
		{"import-rules", func(t *testing.T, e *testEnv) []string {
			list := filepath.Join(e.dir, "list.txt")
			e.writeFile(t, list, "DOMAIN-SUFFIX,example.com,AI\nDOMAIN-SUFFIX,example.org,AI\n")
			return []string{"--import-rules", list}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			// Default exit local: no smart mode is needed for the
			// hot reload — the engine always runs.
			setCurrentExitD30(t, e, "local")
			setGatewayActiveD30(e, "active")
			args := tc.seed(t, e)
			if code := e.run(args...); code != exitOK {
				t.Fatalf("%v: exit %d: %s", args, code, e.errOut.String())
			}
			if !strings.Contains(e.out.String(), "hot-reloaded into the running gateway (no restart)") {
				t.Fatalf("%v: output %q", args, e.out.String())
			}
			if n := countReloadCallsD30(e); n != 1 {
				t.Fatalf("%v: reload calls = %d, want 1 (%v)", args, n, e.ctl.callList())
			}
			if n := countRestartCallsD30(e); n != 0 {
				t.Fatalf("%v: restart calls = %d, want 0 — hot reload must not restart (%v)", args, n, e.ctl.callList())
			}
		})
	}
}

func TestD30RulesChangeHotReloadsGatewayWhenExitLocal(t *testing.T) {
	e := newTestEnv(t)
	// Default exit local, gateway active: the change is hot
	// reloaded — the old smart gate is gone.
	setCurrentExitD30(t, e, "local")
	setGatewayActiveD30(e, "active")
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--add-rule", "DOMAIN-SUFFIX,top.example,proxy"); code != exitOK {
		t.Fatalf("add-rule: exit %d: %s", code, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "hot-reloaded into the running gateway (no restart)") {
		t.Fatalf("add-rule output %q", e.out.String())
	}
	if n := countRestartCallsD30(e); n != 0 {
		t.Fatalf("restart calls = %d, want 0 (%v)", n, e.ctl.callList())
	}
	if n := countReloadCallsD30(e); n != 1 {
		t.Fatalf("reload calls = %d, want 1 (%v)", n, e.ctl.callList())
	}
}

func TestD30RulesChangeDoesNotRestartWhenGatewayInactive(t *testing.T) {
	e := newTestEnv(t)
	setCurrentExitD30(t, e, "local")
	// No gateway state in the fake systemctl: Status reports
	// "unknown", i.e. not active (the old `is-active --quiet` check).
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--add-rule", "DOMAIN-SUFFIX,top.example,proxy"); code != exitOK {
		t.Fatalf("add-rule: exit %d: %s", code, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "gateway not restarted (5gpn-go.service is not active)") {
		t.Fatalf("add-rule output %q", e.out.String())
	}
	if n := countRestartCallsD30(e); n != 0 {
		t.Fatalf("restart calls = %d, want 0 (%v)", n, e.ctl.callList())
	}
	if n := countReloadCallsD30(e); n != 0 {
		t.Fatalf("reload calls = %d, want 0 (%v)", n, e.ctl.callList())
	}
}

func TestD30RestartFailureIsAnErrorAndRulesStaySaved(t *testing.T) {
	e := newTestEnv(t)
	setCurrentExitD30(t, e, "local")
	setGatewayActiveD30(e, "active")
	e.ctl.reloadErr = errors.New("systemctl: unit has no ExecReload")
	e.ctl.restartErr = errors.New("systemctl: unit failed to start")
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--add-rule", "DOMAIN-SUFFIX,top.example,proxy"); code != exitErr {
		t.Fatalf("add-rule with failing reload+restart: exit %d, want %d (out %q)", code, exitErr, e.out.String())
	}
	if !strings.Contains(e.errOut.String(), "rules saved but hot reload failed (systemctl: unit has no ExecReload) and restart 5gpn-go.service failed") {
		t.Fatalf("add-rule stderr %q", e.errOut.String())
	}
	if strings.Contains(e.out.String(), "hot-reloaded into the running gateway") || strings.Contains(e.out.String(), "hot reload failed, restarted 5gpn-go.service") {
		t.Fatalf("add-rule claimed an apply that failed: %q", e.out.String())
	}
	data, _ := os.ReadFile(e.rulesFile)
	if !strings.HasPrefix(string(data), "DOMAIN-SUFFIX,top.example,proxy\n") {
		t.Fatalf("rules were not saved despite the apply failure: %q", string(data))
	}
}

// fix13: after a successful --add-rule, the CLI shows what the
// rule does, matched against the manager's live engine.
func TestAddRuleShowsEffect(t *testing.T) {
	e := newTestEnv(t)
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	cases := []struct {
		rule   string
		sample string
		effect string
	}{
		{"DOMAIN-SUFFIX,top.example,proxy", "top.example", "经网关、由网关本机直出，网站看到服务器 IP"},
		{"DOMAIN-SUFFIX,direct.example,direct", "direct.example", "由手机直连（不经网关），网站看到手机 IP"},
		{"DOMAIN-SUFFIX,blocked.example,block", "blocked.example", "拦截（不连接）"},
	}
	for _, tc := range cases {
		if code := e.run("--add-rule", tc.rule); code != exitOK {
			t.Fatalf("add-rule %q: exit %d: %s", tc.rule, code, e.errOut.String())
		}
		if !strings.Contains(e.out.String(), "Effect: "+tc.sample+" matches "+tc.rule+" — "+tc.effect) {
			t.Fatalf("add-rule %q output %q, want the effect line", tc.rule, e.out.String())
		}
	}
	// A rule with no sample domain (IP-CIDR) adds cleanly and
	// prints no effect line.
	if code := e.run("--add-rule", "IP-CIDR,203.0.113.0/24,block"); code != exitOK {
		t.Fatalf("add-rule IP-CIDR: exit %d: %s", code, e.errOut.String())
	}
	if strings.Contains(e.out.String(), "Effect:") {
		t.Fatalf("IP-CIDR add-rule output %q, want no effect line", e.out.String())
	}
}

// fix13: a legacy category action is rejected at write time, and
// the store's error (naming the action and the available exits)
// is printed verbatim.
func TestAddRuleRejectsLegacyCategory(t *testing.T) {
	e := newTestEnv(t)
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if code := e.run("--add-rule", "DOMAIN-SUFFIX,top.example,AI"); code != exitErr {
		t.Fatalf("add-rule legacy category: exit %d, want %d", code, exitErr)
	}
	if !strings.Contains(e.errOut.String(), `"AI"`) || !strings.Contains(e.errOut.String(), "available:") {
		t.Fatalf("add-rule legacy category stderr %q, want the action and the available exits named", e.errOut.String())
	}
	data, _ := os.ReadFile(e.rulesFile)
	if strings.Contains(string(data), "top.example") {
		t.Fatalf("rejected rule was still written: %q", string(data))
	}
}

func TestSetRulesRejectsLegacyCategory(t *testing.T) {
	e := newTestEnv(t)
	src := filepath.Join(e.dir, "rules.txt")
	e.writeFile(t, src, "DOMAIN-SUFFIX,example.com,AI\nFINAL,direct\n")
	if code := e.run("--set-rules", src); code != exitErr {
		t.Fatalf("set-rules legacy category: exit %d, want %d", code, exitErr)
	}
	if !strings.Contains(e.errOut.String(), "line 1") || !strings.Contains(e.errOut.String(), `"AI"`) {
		t.Fatalf("set-rules legacy category stderr %q, want the line number and reason", e.errOut.String())
	}
}

// fix13: --show-rules flags lines that fail validation and hints
// at how many lines still use legacy category actions.
func TestShowRulesFlagsProblemsAndLegacy(t *testing.T) {
	e := newTestEnv(t)
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,good.example,proxy\nDOMAIN-SUFFIX,legacy.example,AI\nDOMAIN-SUFFIX,bad.example,no-such-exit\nGARBAGE LINE\nFINAL,direct\n")
	if code := e.run("--show-rules"); code != exitOK {
		t.Fatalf("show-rules: exit %d: %s", code, e.errOut.String())
	}
	out := e.out.String()
	// The file itself is printed verbatim.
	for _, line := range []string{"DOMAIN-SUFFIX,good.example,proxy", "DOMAIN-SUFFIX,legacy.example,AI", "GARBAGE LINE", "FINAL,direct"} {
		if !strings.Contains(out, line) {
			t.Fatalf("show-rules output %q, missing %q", out, line)
		}
	}
	// Each bad line is flagged with its line number and reason.
	for _, want := range []string{
		"! line 2: ",
		"! line 3: ",
		"! line 4: format should be TYPE,VALUE,ACTION",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("show-rules output %q, want flag %q", out, want)
		}
	}
	// Good lines are not flagged, and the legacy hint names the
	// count (AI and no-such-exit are both bare unknown names).
	if strings.Contains(out, "! line 1:") || strings.Contains(out, "! line 5:") {
		t.Fatalf("show-rules output %q, flagged a good line", out)
	}
	if !strings.Contains(out, "! 2 line(s) still use legacy category actions") {
		t.Fatalf("show-rules output %q, want the legacy hint", out)
	}
}
