package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// defaultUpdateRules is the P2 replacement for the old
// lib/update-rules.sh port (`5gpn-ctl --update-rules`): it refreshes
// the builtin rule sets — Loyalsoldier direct-list.txt (cn-domain)
// and geoip/cn.txt (geoip:cn) — into the ruleset cache dir, and
// restarts the Go runtime (which now owns DoT :853 and loads the
// sets at startup) so the new lists take effect.
//
// Modes mirror update-rules.sh:304 ("" | --offline | --render-only):
//   - online (offline=false, renderOnly=false): download both lists
//     (SHA-compared, changed-only), validate the cache, restart.
//   - offline: skip the downloads and only validate the lists
//     already on disk; a missing or empty cached list is an error,
//     as in the shell. This is the mode for offline / weak-network
//     hosts.
//   - render-only: like offline, but also skip the restart, so the
//     validated cache is staged without touching the running
//     runtime.
//
// Download failure is fail-safe (P2 §5): a list whose download
// fails keeps its old cache and is reported as stale (a stderr
// warning, not an error); only a list with no usable cache at all
// fails the update. Nothing is ever cleared or replaced by an
// empty set.
//
// PGW_UPDATE_RULES_OFFLINE=1 still forces offline mode, as before
// the CLI flags existed, so the weekly timer and scripts can force
// it without flags.
func defaultUpdateRules(ctx context.Context, svc *service.Manager, rulesetCacheDir string, offline, renderOnly bool) error {
	if rulesetCacheDir == "" {
		rulesetCacheDir = ruleset.CacheDir("")
	}
	if os.Getenv("PGW_UPDATE_RULES_OFFLINE") == "1" {
		offline = true
	}
	// --render-only implies --offline (update-rules.sh: the download
	// branch runs only when the mode is empty; both --offline and
	// --render-only validate the cached lists instead).
	if renderOnly {
		offline = true
	}
	if err := os.MkdirAll(rulesetCacheDir, 0o755); err != nil {
		return err
	}
	fetcher := ruleset.NewFetcher(rulesetCacheDir)
	var loaded *ruleset.BuiltinLoad
	if offline {
		loaded = ruleset.LoadBuiltinSetsCached(fetcher)
	} else {
		loaded = ruleset.LoadBuiltinSetsFrom(ctx, fetcher, updateRulesSets())
	}
	if len(loaded.Failed) > 0 {
		names := make([]string, 0, len(loaded.Failed))
		for name := range loaded.Failed {
			names = append(names, name)
		}
		sort.Strings(names)
		var details []string
		for _, name := range names {
			details = append(details, fmt.Sprintf("%s: %v", name, loaded.Failed[name]))
		}
		return fmt.Errorf("rule-set update failed (no usable cache): %s", strings.Join(details, "; "))
	}
	// Stale entries kept their old cache: warn, do not fail.
	if len(loaded.Stale) > 0 {
		names := make([]string, 0, len(loaded.Stale))
		for name := range loaded.Stale {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(os.Stderr, "warning: %s download failed (%v); using cached list\n", name, loaded.Stale[name])
		}
	}
	if !loaded.Ready() {
		return fmt.Errorf("builtin rule sets incomplete after update (cn-domain: %d domains, geoip:cn: %d prefixes)", loaded.CNDomainCount(), loaded.GeoIPCNCount())
	}
	if renderOnly {
		return nil
	}
	if svc != nil {
		if err := svc.Restart(ctx, service.UnitGoRuntime); err != nil {
			return fmt.Errorf("restart %s failed: %w", service.UnitGoRuntime, err)
		}
	}
	return nil
}

// builtinSetsForUpdate overrides the download sources (tests point
// it at an httptest server); nil means the Loyalsoldier defaults
// from ruleset.DefaultBuiltinSets.
var builtinSetsForUpdate []ruleset.BuiltinSet

func updateRulesSets() []ruleset.BuiltinSet {
	if builtinSetsForUpdate != nil {
		return builtinSetsForUpdate
	}
	return ruleset.DefaultBuiltinSets()
}
