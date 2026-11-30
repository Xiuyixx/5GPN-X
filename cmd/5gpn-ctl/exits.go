package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

const exitsBorder = "=========================================="

// cmdListExits renders list_exits from lib/exits.sh verbatim:
// border, "Egress Exits" header, the synthetic local row, then one
// row per exit: "  %-12s %-11s %s link=%s" plus " *" on the default exit.
func (c *CLI) cmdListExits(ctx context.Context) error {
	m, err := c.manager()
	if err != nil {
		return err
	}
	exits, err := m.ListExits()
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(exitsBorder + "\n")
	b.WriteString("      Egress Exits\n")
	b.WriteString(exitsBorder + "\n")
	for _, e := range exits {
		mark := ""
		if e.Current {
			mark = " *"
		}
		if e.Name == egress.Local {
			fmt.Fprintf(&b, "  %-12s %-11s %s%s\n", e.Name, e.Type, e.Detail, mark)
			continue
		}
		fmt.Fprintf(&b, "  %-12s %-11s %s link=%s%s\n", e.Name, e.Type, e.Detail, c.exitLink(ctx, e.Name), mark)
	}
	b.WriteString(exitsBorder + "\n")
	b.WriteString("  ( * = default exit )  set with: 5gpn-ctl --set-exit <name|local>\n")
	fmt.Fprint(c.out(), b.String())
	return nil
}

// exitLink reports "up" when a dataplane bridge instance for the exit
// is running, else "down" (the shell used `ip link show`). The
// in-process instance map is consulted first (a bridge this CLI
// started); otherwise the on-disk bridge config is probed, so a
// bridge running in the gateway process still reads "up" instead
// of the old always-"down" (fix12: a short-lived CLI never
// registers instances, so Get() alone missed every live bridge).
// "unknown" when the state cannot be determined (no dataplane
// wired, or the config dir is unreadable).
func (c *CLI) exitLink(ctx context.Context, name string) string {
	if c.Dataplane == nil {
		return "unknown"
	}
	if inst, ok := c.Dataplane.Get(name); ok && inst != nil && inst.Running() {
		return "up"
	}
	if live, known := c.Dataplane.BridgeLive(name); known {
		if live {
			return "up"
		}
		return "down"
	}
	return "unknown"
}

// cmdCheckExits renders check_exits from lib/exits.sh: one
// "  <name>  <host:port>  <state>" line per exit (router exits
// skipped). When a dataplane bridge instance exists for an exit, the
// probe goes *through* that instance's SOCKS5 inbound via
// process.InstanceProber (end-to-end: TCP plus a TLS handshake on
// :443); otherwise the direct endpoint probe in manage is used.
func (c *CLI) cmdCheckExits(ctx context.Context) error {
	m, err := c.manager()
	if err != nil {
		return err
	}
	exits, err := m.ListExits()
	if err != nil {
		return err
	}
	var results []manage.CheckResult
	for _, e := range exits {
		if e.Name == egress.Local || e.Type == egress.TypeRouter {
			continue
		}
		if inst, ok := c.instanceFor(e.Name); ok {
			results = append(results, manage.CheckResult{
				Name:     e.Name,
				Endpoint: e.Addr,
				State:    process.NewInstanceProber(inst).Probe(ctx, e.Server, e.Port),
			})
			continue
		}
		r, err := m.CheckExit(ctx, e.Name)
		if err != nil {
			return err
		}
		results = append(results, r)
	}
	fmt.Fprint(c.out(), manage.FormatCheckResults(results))
	return nil
}

func (c *CLI) instanceFor(name string) (*process.Instance, bool) {
	if c.Dataplane == nil {
		return nil, false
	}
	return c.Dataplane.Get(name)
}

// cmdAddExit adds an exit from a file, a literal URI/WireGuard config,
// or stdin (paste, end with Ctrl-D) when no source is given,
// mirroring add_exit in lib/exits.sh.
func (c *CLI) cmdAddExit(ctx context.Context, name, src string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	m, err := c.manager()
	if err != nil {
		return err
	}
	if src == "" {
		content, err := c.readPastedInput(fmt.Sprintf("Paste a WireGuard config OR a supported proxy URI for '%s', end with Ctrl-D:", name))
		if err != nil {
			return err
		}
		src = string(content)
	}
	info, err := m.AddExit(name, src)
	if err != nil {
		return err
	}
	c.okf("Exit '%s' added (%s)", info.Name, info.Detail)
	// Best-effort bridge registration: a failure here does not roll
	// the exit back -- the bridge is (re)registered when the exit is
	// switched to via --set-exit (ExitEngine.Up).
	if err := c.registerBridge(ctx, m, info); err != nil {
		c.warnf("bridge registration for exit %q failed (retry with --set-exit %s): %v", name, name, err)
	}
	return nil
}

// registerBridge maps a newly added exit to its sing-box bridge
// outbound and registers it with the dataplane manager. Nil
// dataplane means "not wired yet" and is a no-op.
func (c *CLI) registerBridge(ctx context.Context, m *manage.Manager, info manage.ExitInfo) error {
	if c.Dataplane == nil {
		return nil
	}
	if _, ok := c.Dataplane.Get(info.Name); ok {
		return nil
	}
	mapped, err := mapExitInfoToBridge(m, info)
	if err != nil {
		return err
	}
	_, err = c.Dataplane.Add(ctx, info.Name, mapped)
	return err
}

func mapExitInfoToBridge(m *manage.Manager, info manage.ExitInfo) (outbounds.Mapped, error) {
	switch info.Type {
	case egress.TypeWireGuard:
		wgPath := m.ExitStore().Paths().WireGuardFile(info.Name)
		wg, err := migrate.ParseWireGuardFile(wgPath, info.Name)
		if err != nil {
			return outbounds.Mapped{}, err
		}
		return outbounds.FromWireGuard(info.Name, wg)
	case egress.TypeRouter:
		return outbounds.Mapped{}, fmt.Errorf("exit %q is a router, not a sing-box outbound", info.Name)
	default:
		if info.URI == "" {
			return outbounds.Mapped{}, fmt.Errorf("exit %q has no proxy URI to bridge", info.Name)
		}
		parsed, err := node.Parse(info.URI)
		if err != nil {
			return outbounds.Mapped{}, err
		}
		return outbounds.FromParsed(info.Name, parsed)
	}
}

func (c *CLI) cmdRenameExit(ctx context.Context, oldName, newName string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	m, err := c.manager()
	if err != nil {
		return err
	}
	if err := m.RenameExit(ctx, oldName, newName); err != nil {
		return err
	}
	c.okf("Exit '%s' renamed to '%s'", oldName, newName)
	// The bridge instance is keyed by exit name: drop the old one
	// (best effort); the new name registers on next --set-exit.
	if c.Dataplane != nil {
		if _, ok := c.Dataplane.Get(oldName); ok {
			_ = c.Dataplane.Remove(ctx, oldName)
		}
	}
	return nil
}

func (c *CLI) cmdSetExit(ctx context.Context, name string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	m, err := c.manager()
	if err != nil {
		return err
	}
	// B4 (kept): the store's ExitExists hook is only assigned
	// inside the RulesStore() accessor, and a --set-exit rebuild
	// that never calls the accessor would validate the
	// synthesised FINAL,<default exit> with ExitExists == nil.
	// Prime the accessor first so the rebuild sees the wired
	// hook; RulesStore is nil only in unwired (test) CLIs.
	if c.RulesStore != nil {
		c.RulesStore()
	}
	// D36: the switch goes through SwitchEgressFull, the single
	// gated switch entry (domestic rules ready + bridge
	// end-to-end verification) — calling ApplyCurrentExit
	// directly would bypass gate 1. It returns the same
	// (changed, warnings) the old direct call did, so the N7
	// confirmation and the SIGHUP reload below are unchanged.
	changed, warnings, err := m.SwitchEgressFull(ctx, name)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		c.warnf("%s", w)
	}
	// 1.2.12: a switch is only "active" once the gateway's data
	// plane is actually on the new exit. reloadGatewayForExit
	// only proves SIGHUP was delivered (or the restart was
	// issued); a reload that failed inside the gateway (the
	// 1.2.10 root cause: missing bridge config, reload rolled
	// back to DIRECT while current-exit already said WTT) was
	// invisible, so --set-exit announced "Default exit active"
	// while the data plane stayed on the old exit -- the same
	// misreport the Bot fixed in 1.2.11. Verify the gateway's
	// published live exit before confirming.
	if !c.gatewayActive(ctx) {
		// No gateway to verify against: the switch is saved
		// and the gateway reads it at its next start. Say
		// so instead of claiming it is active now.
		c.okf("Default exit saved: %s (gateway not running; takes effect at next start)", name)
		return nil
	}
	if changed {
		// N6: signal the switch into the running gateway (SIGHUP
		// reload, no restart); a failed reload falls back to a
		// restart, and if both fail the switch stays saved but
		// the command reports the apply failure.
		since := time.Now()
		if err := c.reloadGatewayForExit(ctx); err != nil {
			return err
		}
		if err := m.WaitLiveExit(ctx, name, since, true, c.liveExitPoll()); err != nil {
			return fmt.Errorf("exit switched but the gateway did not confirm the new exit: %w", err)
		}
	} else {
		// No-op switch: the gateway should already be on this
		// exit. Verify it is; a stale gateway (current-exit
		// says name but the data plane is on an older exit,
		// 1.2.10) gets one forced reload and a re-check, the
		// way the Bot recovers it.
		if err := m.WaitLiveExit(ctx, name, time.Time{}, false, c.liveExitPoll()); err != nil {
			since := time.Now()
			if rerr := c.reloadGatewayForExit(ctx); rerr != nil {
				return rerr
			}
			if verr := m.WaitLiveExit(ctx, name, since, true, c.liveExitPoll()); verr != nil {
				return fmt.Errorf("exit already set but the gateway did not confirm it: %w", verr)
			}
		}
	}
	// Always confirm success, even when the exit is already active:
	// ApplyCurrentExit reports changed=false for a no-op switch, and
	// the old "print only when changed" behaviour left `--set-exit
	// local` (the common case — local is usually already active)
	// with no output at all, looking like a silent failure (N7).
	// The message is the same as for a real switch.
	c.okf("Default exit active: %s", name)
	return nil
}

// gatewayActive reports whether the gateway service is running.
// No service manager wired means "not active" (an unwired/test
// CLI has no gateway to verify a switch against).
func (c *CLI) gatewayActive(ctx context.Context) bool {
	svc, err := c.services()
	if err != nil {
		return false
	}
	return service.IsActive(ctx, svc.Systemctl(), service.UnitGoRuntime)
}

// liveExitPoll is the live-exit verification poll (1.2.12):
// the LiveExitPoll field overrides it in tests; zero means
// manage.DefaultLiveExitPoll.
func (c *CLI) liveExitPoll() manage.LiveExitPoll {
	if c.LiveExitPoll.Timeout > 0 {
		return c.LiveExitPoll
	}
	return manage.DefaultLiveExitPoll
}

func (c *CLI) cmdDelExit(ctx context.Context, name string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	m, err := c.manager()
	if err != nil {
		return err
	}
	if err := m.DeleteExit(ctx, name); err != nil {
		return err
	}
	c.okf("Exit '%s' removed", name)
	if c.Dataplane != nil {
		if _, ok := c.Dataplane.Get(name); ok {
			_ = c.Dataplane.Remove(ctx, name)
		}
	}
	return nil
}

// readRuleLines reads routing rules from a file, or from stdin when
// src is empty (paste, end with Ctrl-D).
func (c *CLI) readRuleLines(src string) ([]string, error) {
	var data []byte
	var err error
	switch {
	case src != "":
		data, err = os.ReadFile(src)
		if err != nil {
			return nil, fmt.Errorf("rules file not found: %s", src)
		}
	case !c.stdinIsTerminal():
		data, err = io.ReadAll(c.stdin())
		if err != nil {
			return nil, err
		}
	default:
		data, err = c.readPastedInput("Paste routing rules for the 'smart' exit, end with Ctrl-D:")
		if err != nil {
			return nil, err
		}
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}
