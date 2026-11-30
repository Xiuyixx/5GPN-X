package manage

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// Manager-level exit operations.
//
// These are the only exit add/delete/rename operations: they
// perform the ExitStore filesystem transaction first and then keep
// config.Config in sync (egress entry, Final, app overrides), so the
// Go config and the on-disk exit tree never disagree. The old
// config-only methods (AddURI / DeleteEgress / RenameEgress) were
// deleted: they touched only config.Config, bypassing the file
// store and the switch verification gates, so a config entry could
// claim an exit that did not exist on disk (or vice versa).
// SetDefault remains, as a thin wrapper over SwitchEgress.
//
// A config entry missing for a file-backed exit (e.g. a legacy tree
// migrated before the config existed) is not an error here: the
// sync is lenient -- entries are replaced-or-appended on add,
// removed-if-present on delete, renamed-if-present on rename.

// ExitStore returns the manager's on-disk exit store (paths derived
// from the legacy paths passed to Open, production defaults
// otherwise). Use it for operations that do not touch config.Config,
// or to install the Engine / Prober / rebuilder hooks.
func (m *Manager) ExitStore() *ExitStore { return m.exits }

// PublishLiveExit records name as the exit this process is
// actually running on (see ExitStore.PublishLiveExit). Only the
// gateway process calls it: Manager.Reload after every SIGHUP
// reload, and Runtime.ApplyCurrentExit at startup.
func (m *Manager) PublishLiveExit(name string) error {
	return m.exits.PublishLiveExit(name)
}

// LoadExit returns the metadata record for one exit, for callers
// (the sing-box engine) that build data-plane state from it.
func (m *Manager) LoadExit(name string) (*egress.Exit, error) {
	return m.exits.LoadExit(name)
}

// SetExitEngine installs the data-plane engine for exit lifecycle
// (M13). See ExitEngine.
func (m *Manager) SetExitEngine(e ExitEngine) { m.exits.SetEngine(e) }

// SetExitProber installs the health prober for check_exits
// (default: direct endpoint TCP probe).
func (m *Manager) SetExitProber(p egress.Prober) { m.exits.SetProber(p) }

// SetEgressVerifier installs the switch-time end-to-end check for
// a named exit (P3): the ExitStore calls it after bringing the
// bridge up and before writing current-exit. See
// ExitStore.SetEgressVerifier.
func (m *Manager) SetEgressVerifier(fn func(ctx context.Context, name string) error) {
	m.exits.SetEgressVerifier(fn)
}

// SetAddVerifier installs the add-time end-to-end check for a
// newly stored exit (fix10, 5gpn-next AddEgress). See
// ExitStore.SetAddVerifier.
func (m *Manager) SetAddVerifier(fn func(ctx context.Context, exit *egress.Exit) error) {
	m.exits.SetAddVerifier(fn)
}

// SetSwitchVerifier installs the Bot-process switch/test-time
// end-to-end check for a named exit (fix11): the Bot has no
// running bridge, so Gate 2 and TestEgress verify through a
// temporary sing-box bridge (fix10 AddBridgeVerifier) instead of
// skipping verification. The gateway/ctl processes do not wire
// this; they verify through bridgeAddr / the engine.
func (m *Manager) SetSwitchVerifier(fn func(ctx context.Context, exit *egress.Exit) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.switchVerifier = fn
}

// SetFetchRuleSet installs the rule-set fetcher SetApp uses to
// pre-fetch an app's community lists (5gpn-next SetAppEgress).
// Nil (the default) means no pre-fetch. Production entry points
// wire the ruleset Fetcher; unit tests leave it nil so SetApp
// never touches the network.
func (m *Manager) SetFetchRuleSet(fn func(ctx context.Context, name, url string) (string, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fetchRuleSet = fn
}

// sanitizeAddName resolves a user-facing add name to a valid
// internal name (5gpn-next AddEgress: user name preferred for
// display, internal name sanitized). The input is sanitized
// (free-form remarks with spaces become "a-b"); an empty or
// reserved result auto-generates a unique node<N> name instead of
// failing the add. The store still strictly validates the result,
// so a name that survives sanitizing is always storable.
func (m *Manager) sanitizeAddName(name string) string {
	if n := egress.SanitizeExitName(name); n != "" {
		return n
	}
	return m.generateExitName()
}

// generateExitName picks a free "node<N>" name (5gpn-next's
// node<timestamp%10000> fallback, probed for collisions against
// the live store). "" when the namespace is exhausted; the caller
// then fails the add instead of storing under a colliding name.
func (m *Manager) generateExitName() string {
	base := int(time.Now().Unix() % 10000)
	for i := 0; i < 10000; i++ {
		cand := fmt.Sprintf("node%d", (base+i)%10000)
		if !m.exits.Exists(cand) {
			return cand
		}
	}
	return ""
}

// SetLegacyStopper installs the callback that stops legacy sing-box
// units during MigrateSingBoxLegacy.
func (m *Manager) SetLegacyStopper(fn func(ctx context.Context) error) {
	m.exits.SetLegacyStopper(fn)
}

// EnsureExitLayout creates the exit directories and a default
// current-exit of "local" when missing.
func (m *Manager) EnsureExitLayout() error { return m.exits.EnsureLayout() }

// AddExit adds an exit from a proxy URI, a WireGuard config, or a
// path to a file holding either (see ExitStore.AddExit), and records
// it in config.Config.
func (m *Manager) AddExit(name, src string) (ExitInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name = m.sanitizeAddName(name)
	if name == "" {
		return ExitInfo{}, fmt.Errorf("cannot generate a free exit name")
	}
	info, err := m.exits.AddExit(name, src)
	if err != nil {
		return ExitInfo{}, err
	}
	m.syncAddedExitLocked(info)
	return info, m.saveLocked()
}

// AddExitURI adds a proxy-URI exit explicitly.
func (m *Manager) AddExitURI(name, uri string) (ExitInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name = m.sanitizeAddName(name)
	if name == "" {
		return ExitInfo{}, fmt.Errorf("cannot generate a free exit name")
	}
	info, err := m.exits.AddExitURI(name, uri)
	if err != nil {
		return ExitInfo{}, err
	}
	m.syncAddedExitLocked(info)
	return info, m.saveLocked()
}

// AddExitWireGuard adds a WireGuard exit explicitly from wg conf text.
func (m *Manager) AddExitWireGuard(name, wgConf string) (ExitInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name = m.sanitizeAddName(name)
	if name == "" {
		return ExitInfo{}, fmt.Errorf("cannot generate a free exit name")
	}
	info, err := m.exits.AddExitWireGuard(name, wgConf)
	if err != nil {
		return ExitInfo{}, err
	}
	m.syncAddedExitLocked(info)
	return info, m.saveLocked()
}

// DeleteExit removes an exit from disk and from config.Config.
//
// 5gpn-next RemoveEgress: deleting an exit cleans up its
// references instead of refusing -- custom rules naming it are
// dropped, apps split to it fall back to following the default,
// and a FINAL naming it falls back to DIRECT (the config sync
// below). The drop goes through the rules store when one is
// attached, so the compiled table refreshes atomically; without
// a store the file is rewritten directly and the engine is
// invalidated by the save.
func (m *Manager) DeleteExit(ctx context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// M15: the rules/app cleanup must not land before the exit
	// itself is gone — a failed store delete used to leave the
	// rules and app splits dropped while the exit still existed.
	// Snapshot the rules file and the app splits first, drop
	// them, and restore both from the snapshot if the store
	// delete fails. (The drop has to precede the store delete:
	// the store refuses to delete an exit its rules still
	// reference, so a pure delete-first reorder cannot work.)
	var origRules []string
	var haveOrigRules bool
	var origApps map[string]string
	var origAppsChanged map[string]int64
	if s := m.rulesStore.Load(); s != nil && s.RulesPath != "" {
		if lines, err := rules.LoadFile(s.RulesPath); err == nil {
			origRules = lines
			haveOrigRules = true
		}
		lines, err := rules.LoadFile(s.RulesPath)
		if err == nil {
			kept := make([]string, 0, len(lines))
			dropped := false
			for _, line := range lines {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
					parts := strings.Split(trimmed, ",")
					if ruleActionNamesExit(strings.TrimSpace(parts[len(parts)-1]), name) {
						dropped = true
						continue
					}
				}
				kept = append(kept, line)
			}
			if dropped {
				if err := s.SetRules(kept); err != nil {
					return fmt.Errorf("cannot remove exit %q: dropping its rules failed: %w", name, err)
				}
			}
		}
	} else if m.exits != nil && m.exits.Paths().RulesFile != "" {
		if lines, err := rules.LoadFile(m.exits.Paths().RulesFile); err == nil {
			origRules = lines
			haveOrigRules = true
		}
		if err := m.exits.dropRulesTargetLocked(name); err != nil {
			return fmt.Errorf("cannot remove exit %q: dropping its rules failed: %w", name, err)
		}
	}
	restoreRules := func() error {
		if !haveOrigRules {
			return nil
		}
		if s := m.rulesStore.Load(); s != nil && s.RulesPath != "" {
			return s.SetRules(origRules)
		}
		if m.exits != nil && m.exits.Paths().RulesFile != "" {
			return writeFileAtomic(m.exits.Paths().RulesFile, []byte(strings.Join(origRules, "\n")), 0o644)
		}
		return nil
	}
	// Apps split to the deleted exit fall back to the default.
	origApps = make(map[string]string, len(m.cfg.Apps))
	for k, v := range m.cfg.Apps {
		origApps[k] = v
	}
	origAppsChanged = make(map[string]int64, len(m.cfg.AppsChanged))
	for k, v := range m.cfg.AppsChanged {
		origAppsChanged[k] = v
	}
	for key, target := range m.cfg.Apps {
		if target == name {
			delete(m.cfg.Apps, key)
			delete(m.cfg.AppsChanged, key)
		}
	}
	if err := m.exits.DeleteExit(ctx, name); err != nil {
		m.cfg.Apps = origApps
		m.cfg.AppsChanged = origAppsChanged
		if rerr := restoreRules(); rerr != nil {
			return fmt.Errorf("cannot remove exit %q: %w (restoring its rules also failed: %v)", name, err, rerr)
		}
		return err
	}
	// Deleting the active exit switches current-exit to local first.
	m.refreshDefaultExitLocked()
	kept := make([]config.EgressConfig, 0, len(m.cfg.Egress))
	for _, e := range m.cfg.Egress {
		if e.Name != name {
			kept = append(kept, e)
		}
	}
	m.cfg.Egress = kept
	// The store switches current-exit to "local" first when the
	// deleted exit was active; the config default follows it.
	if m.cfg.Final == name {
		m.cfg.Final = "DIRECT"
	}
	if m.cfg.DefaultExit == name {
		m.cfg.DefaultExit = "local"
	}
	return m.saveLocked()
}

// RenameExit renames an exit on disk (files + routing references,
// transactional) and in config.Config (entry, Final, app overrides).
func (m *Manager) RenameExit(ctx context.Context, oldName, newName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.exits.RenameExit(ctx, oldName, newName); err != nil {
		return err
	}
	// A rename of the current exit renames current-exit with it.
	m.refreshDefaultExitLocked()
	// Lenient config sync: a missing config entry is not an error
	// -- the file rename already succeeded.
	for i := range m.cfg.Egress {
		if m.cfg.Egress[i].Name == oldName {
			m.cfg.Egress[i].Name = newName
		}
	}
	if m.cfg.Final == oldName {
		m.cfg.Final = newName
	}
	if m.cfg.DefaultExit == oldName {
		m.cfg.DefaultExit = newName
	}
	for key, target := range m.cfg.Apps {
		if target == oldName {
			m.cfg.Apps[key] = newName
		}
	}
	return m.saveLocked()
}

// ListExits lists the on-disk exits (see ExitStore.ListExits).
func (m *Manager) ListExits() ([]ExitInfo, error) { return m.exits.ListExits() }

// ApplyCurrentExit sets the default exit (see
// ExitStore.ApplyCurrentExit) and records the new default in
// config.Config ("local" folds to "DIRECT" for Final, as
// loadCurrent does; DefaultExit keeps the "local" spelling).
// It returns whether the exit changed, the preflight warnings, and
// any error.
//
// P5: the config save goes through saveAndReloadLocked, so a disk
// save failure (or a registry re-sync failure) rolls the in-memory
// config, the disk bytes and the engine back to the pre-switch
// state — and the store switch is rolled back best-effort too, so
// the current-exit file cannot disagree with the config about
// which exit is the default.
func (m *Manager) ApplyCurrentExit(ctx context.Context, name string) (bool, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prevDefault, _ := m.exits.CurrentExit()
	prevCfg := clone(m.cfg)
	changed, warnings, err := m.exits.ApplyCurrentExit(ctx, name)
	if err != nil {
		return changed, warnings, err
	}
	// Keep the cached default exit in sync even on a no-op switch
	// (the cache may predate the current-exit file).
	m.refreshDefaultExitLocked()
	if changed {
		m.cfg.Final = apps.NormalizeTarget(name)
		if m.cfg.Final == "DIRECT" {
			m.cfg.DefaultExit = "local"
		} else {
			m.cfg.DefaultExit = name
		}
		if err := m.saveAndReloadLocked(prevCfg); err != nil {
			// M18: the store rollback is part of the failure,
			// not a best-effort footnote. prevDefault == ""
			// means the previous current-exit could not even
			// be read (CurrentExit only returns "" on a read
			// error), so there is no known exit to roll back
			// to — say so explicitly instead of silently
			// leaving the store on the new exit while the
			// config rolled back to the old one.
			switch {
			case prevDefault == "":
				return changed, warnings, fmt.Errorf("%w; cannot roll back current-exit: previous exit unknown", err)
			case prevDefault == name:
				return changed, warnings, err
			default:
				if rerr := m.exits.SetExit(ctx, prevDefault); rerr != nil {
					m.refreshDefaultExitLocked()
					return changed, warnings, fmt.Errorf("%w; rolling back current-exit to %q also failed: %v", err, prevDefault, rerr)
				}
				m.refreshDefaultExitLocked()
			}
			return changed, warnings, err
		}
	}
	return changed, warnings, nil
}

// SetExit switches the current exit, discarding preflight warnings
// (use ApplyCurrentExit when they matter).
func (m *Manager) SetExit(ctx context.Context, name string) error {
	_, _, err := m.ApplyCurrentExit(ctx, name)
	return err
}

// CheckExits probes every exit (see ExitStore.CheckExits).
func (m *Manager) CheckExits(ctx context.Context) ([]CheckResult, error) {
	return m.exits.CheckExits(ctx)
}

// CheckExit probes a single exit.
func (m *Manager) CheckExit(ctx context.Context, name string) (CheckResult, error) {
	return m.exits.CheckExit(ctx, name)
}

// ExitUp brings one exit up via the engine (ErrEngineNotWired when
// no engine is installed yet).
func (m *Manager) ExitUp(ctx context.Context, name string) error {
	return m.exits.ExitUp(ctx, name)
}

// ExitDown brings one exit down via the engine.
func (m *Manager) ExitDown(ctx context.Context, name string) error {
	return m.exits.ExitDown(ctx, name)
}

// MigrateSingBoxLegacy moves legacy sing-box *.json exits to the
// backup dir (see ExitStore.MigrateSingBoxLegacy).
func (m *Manager) MigrateSingBoxLegacy(ctx context.Context) (LegacyMigration, error) {
	return m.exits.MigrateSingBoxLegacy(ctx)
}

// syncAddedExitLocked replaces-or-appends the config entry for a
// newly added exit. Type uses the exits.sh .type vocabulary, so a
// later LoadLegacy reads it back unchanged.
func (m *Manager) syncAddedExitLocked(info ExitInfo) {
	entry := config.EgressConfig{
		Name:   info.Name,
		Type:   info.Type,
		Server: info.Server,
		Addr:   info.Addr,
		URI:    info.URI,
	}
	for i := range m.cfg.Egress {
		if m.cfg.Egress[i].Name == info.Name {
			m.cfg.Egress[i] = entry
			return
		}
	}
	m.cfg.Egress = append(m.cfg.Egress, entry)
}
