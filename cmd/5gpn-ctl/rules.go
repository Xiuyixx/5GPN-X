package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// countRuleLines counts non-blank, non-comment lines in the rules
// file, the same count regen_smart printed.
func countRuleLines(path string) int {
	lines, err := rules.LoadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		n++
	}
	return n
}

// rebuiltOK reports the new rules and applies them. N6 hot reload
// (D30 as amended): a rule change no longer restarts the gateway.
// When the current exit is smart and 5gpn-go.service is active,
// the change is signalled into the running gateway with
// `systemctl reload` (SIGHUP — the gateway re-reads its rules and
// current exit, PID and live connections unchanged); only when
// that reload fails does the CLI fall back to restarting the
// service, and a failed restart is an error (the rules are already
// saved, so the message says so). When the gateway is not active,
// nothing is signalled: the saved rules apply when the gateway
// next starts, and the message says so instead of claiming a reload.
//
// The old "Smart router rebuilt (N rules)." line was misleading:
// the Go store only rebuilds the in-process decision table, and a
// running gateway would never pick the new rules up until it
// restarted. The new copy always says how the change reached the
// running gateway (or why it did not need to).
func (c *CLI) rebuiltOK(ctx context.Context) error {
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	n := countRuleLines(store.RulesPath)
	method, reason, err := c.applyToGateway(ctx, "rules")
	if err != nil {
		return err
	}
	switch method {
	case applyReloaded:
		c.okf("Rules updated (%d rules); hot-reloaded into the running gateway (no restart).", n)
	case applyRestarted:
		c.okf("Rules updated (%d rules); hot reload failed, restarted %s to apply them (default exit: %s).", n, service.UnitGoRuntime, c.currentExitName())
	default:
		c.okf("Rules updated (%d rules); gateway not restarted (%s).", n, reason)
	}
	return nil
}

// applyMethod is how a saved rules/policy change reached the
// running gateway (see applyToGateway).
const (
	// applyReloaded: `systemctl reload` (SIGHUP) succeeded — the
	// running gateway re-read the change, PID unchanged.
	applyReloaded = "reloaded"
	// applyRestarted: the hot reload failed and the CLI fell back
	// to restarting 5gpn-go.service.
	applyRestarted = "restarted"
	// applyDeferred: no live apply was attempted — the gateway is
	// not active (or no service manager is wired); reason says why.
	applyDeferred = "deferred"
)

// applyToGateway applies a saved rules change to the running
// gateway. It keeps the D30 shape (apply live only when
// 5gpn-go.service is active — the Go analogue of
// lib/rules.sh:78-81's `systemctl is-active` check) but drops the
// old "current exit is smart" gate: the single policy engine always
// runs, so a saved rule change is always due for a hot reload when
// the gateway is active, whatever the default exit is. The
// mechanism is the N6 hot reload first (`systemctl reload`, SIGHUP),
// and restart only as a fallback when the reload fails. It returns
// applyDeferred with a human-readable reason when no live apply
// is due, so the caller can say so instead of claiming a reload.
// When both the reload and the fallback restart fail it returns an
// error; the change is already saved by then, so savedWhat names
// what was saved ("rules") in the error.
// currentExitName reports the default exit for status lines
// ("local" when unknown); best-effort, never an error.
func (c *CLI) currentExitName() string {
	m, err := c.manager()
	if err != nil {
		return "local"
	}
	if cur, err := m.ExitStore().CurrentExit(); err == nil && cur != "" {
		return cur
	}
	return "local"
}

func (c *CLI) applyToGateway(ctx context.Context, savedWhat string) (method, reason string, err error) {
	svc, err := c.services()
	if err != nil {
		return applyDeferred, "service manager is not wired", nil
	}
	if !service.IsActive(ctx, svc.Systemctl(), service.UnitGoRuntime) {
		return applyDeferred, fmt.Sprintf("%s is not active", service.UnitGoRuntime), nil
	}
	if err := svc.Reload(ctx, service.UnitGoRuntime); err == nil {
		return applyReloaded, "", nil
	} else {
		reloadErr := err
		c.warnf("hot reload of %s failed (%v); falling back to restart", service.UnitGoRuntime, reloadErr)
		if err := svc.Restart(ctx, service.UnitGoRuntime); err != nil {
			return "", "", fmt.Errorf("%s saved but hot reload failed (%v) and restart %s failed: %w", savedWhat, reloadErr, service.UnitGoRuntime, err)
		}
		return applyRestarted, "", nil
	}
}

// reloadGatewayForExit hot-reloads a saved default-exit switch into
// the running gateway (N6): on SIGHUP the gateway re-reads the
// current-exit file (and the rule table), so the switch takes
// effect with the gateway PID unchanged. Every default exit
// (local or named) is decided live by the gateway. It is a no-op when the gateway
// is not active (it reads the new exit at its next start) or no
// service manager is wired. A failed reload falls back to a
// restart; when both fail it returns an error (the exit is already
// switched by then, so the message says so).
func (c *CLI) reloadGatewayForExit(ctx context.Context) error {
	svc, err := c.services()
	if err != nil {
		return nil
	}
	if !service.IsActive(ctx, svc.Systemctl(), service.UnitGoRuntime) {
		return nil
	}
	if err := svc.Reload(ctx, service.UnitGoRuntime); err == nil {
		return nil
	} else {
		reloadErr := err
		c.warnf("hot reload of %s failed (%v); falling back to restart", service.UnitGoRuntime, reloadErr)
		if err := svc.Restart(ctx, service.UnitGoRuntime); err != nil {
			return fmt.Errorf("exit switched but hot reload failed (%v) and restart %s failed: %w", reloadErr, service.UnitGoRuntime, err)
		}
		// systemctl restart returning 0 only means the restart was
		// issued: verify the gateway actually came up before
		// reporting the switch as active.
		if !service.IsActive(ctx, svc.Systemctl(), service.UnitGoRuntime) {
			return fmt.Errorf("exit switched but hot reload failed (%v) and %s did not come up after restart", reloadErr, service.UnitGoRuntime)
		}
		return nil
	}
}

func (c *CLI) cmdSetRules(ctx context.Context, src string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	lines, err := c.readRuleLines(src)
	if err != nil {
		return err
	}
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	if err := store.SetRules(lines); err != nil {
		return err
	}
	return c.rebuiltOK(ctx)
}

// cmdShowRules prints the current routing rules file verbatim
// (show_rules in lib/rules.sh). Lines that fail validation are
// flagged in place (Store.RuleProblems), and a one-line hint names
// how many lines still use legacy category actions
// (Store.LegacyLines): both are warnings, not errors — the file
// keeps routing (legacy actions migrate to the default exit in
// memory), but the lines should be rewritten to canonical actions.
func (c *CLI) cmdShowRules(ctx context.Context) error {
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	lines, err := rules.LoadFile(store.RulesPath)
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		c.infof("No routing rules set. Add them with: 5gpn-ctl --set-rules <file>")
		return nil
	}
	problems, _ := store.RuleProblems()
	for i, line := range lines {
		fmt.Fprintln(c.out(), line)
		if reason, bad := problems[i+1]; bad {
			c.warnf("line %d: %s", i+1, reason)
		}
	}
	if legacy, err := store.LegacyLines(); err == nil && len(legacy) > 0 {
		c.warnf("%d line(s) still use legacy category actions; rewrite them as direct / block / proxy / proxy:<exit>", len(legacy))
	}
	return nil
}

// ruleSampleDomain extracts a sample domain from a rule line, for
// the effect explanation after --add-rule: only DOMAIN and
// DOMAIN-SUFFIX rules have one (IP-CIDR / GEOIP / RULE-SET rules
// do not match a single domain). "" means no explanation applies.
func ruleSampleDomain(rule string) string {
	kind, value, _, err := rules.SplitCanonical(rule)
	if err != nil {
		return ""
	}
	switch kind {
	case rules.Domain, rules.DomainSuffix:
	default:
		return ""
	}
	v := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	v = strings.TrimPrefix(v, "*.")
	if !rules.ValidDomain(v) {
		return ""
	}
	return v
}

// explainAddedRule prints what the just-added rule does, matched
// against the manager's live engine (Manager.ExplainRule). It runs
// after the add and the hot reload, so the manager refreshes its
// table from the store first. Best-effort: a missing manager, a
// refresh failure, or a rule with no sample domain skips the line
// — the add itself already succeeded.
func (c *CLI) explainAddedRule(rule string) {
	sample := ruleSampleDomain(rule)
	if sample == "" {
		return
	}
	m, err := c.manager()
	if err != nil {
		return
	}
	if err := m.RefreshRules(); err != nil {
		return
	}
	matched, effect, err := m.ExplainRule(sample)
	if err != nil {
		return
	}
	if matched != "" {
		c.infof("Effect: %s matches %s — %s", sample, matched, effect)
		return
	}
	c.infof("Effect: %s — %s", sample, effect)
}

func (c *CLI) cmdAddRule(ctx context.Context, rule string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	// The store validates and canonicalises the rule at write
	// time; its error already names the line, the reason, and the
	// available exits, so it is returned verbatim.
	if err := store.AddRule(rule); err != nil {
		return err
	}
	if err := c.rebuiltOK(ctx); err != nil {
		return err
	}
	c.explainAddedRule(rule)
	return nil
}

func (c *CLI) cmdAddRuleSet(ctx context.Context, source, target string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	if err := store.AddRuleSet(source, target); err != nil {
		return err
	}
	return c.rebuiltOK(ctx)
}

func (c *CLI) cmdImportRules(ctx context.Context, src string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("usage: --import-rules <rule-list-file>")
	}
	defer f.Close()
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	if err := store.ImportRules(f); err != nil {
		return err
	}
	return c.rebuiltOK(ctx)
}

func (c *CLI) cmdProxyDomain(ctx context.Context, domain, target string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	if err := store.ProxyDomain(domain, target); err != nil {
		return err
	}
	// The domain rule is a rule change: signal it into the running
	// gateway the same way --set-rules does (N6 hot reload; no
	// live apply is due when the gateway is not active, and the
	// message below already says the DNS side applies to private
	// gateway clients only). A failed apply (reload and restart
	// both failed) is an error; the domain rule stays saved.
	method, reason, err := c.applyToGateway(ctx, "domain rule")
	if err != nil {
		return err
	}
	switch method {
	case applyReloaded:
		c.okf("Domain '%s' -> %s; DNS override applies to private gateway clients only; gateway hot-reloaded (no restart)", domain, target)
	case applyRestarted:
		c.okf("Domain '%s' -> %s; DNS override applies to private gateway clients only; hot reload failed, gateway restarted to apply it", domain, target)
	default:
		c.okf("Domain '%s' -> %s; DNS override applies to private gateway clients only; gateway not restarted (%s)", domain, target, reason)
	}
	return nil
}
