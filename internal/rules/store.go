// Store implements the rules.sh management operations in Go:
// routing_lock (flock), regen_smart (compile + validate + apply, with
// rollback), set_rules / add_rule / add_ruleset / import_rules, and
// the proxy_domain dual-engine transaction.
//
// Rule lines are canonicalised at write time (NormalizeLine,
// 5gpn-next normalizeRuleLocked): a line is stored as
// TYPE,VALUE,ACTION with the action one of direct / block / proxy /
// proxy:<Exit>. There is no policy map anymore: the old
// category indirection (a rule naming a category, resolved through
// policy-map.conf) is gone, and an unknown exit is rejected at
// write time with the available exits named.
package rules

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// Default paths (overridable per-Store for tests).
const (
	DefaultRulesPath      = "/etc/5gpn/rules.conf"
	DefaultRulesDefault   = "/etc/5gpn/rules-default.conf"
	DefaultKeepPath       = "/etc/5gpn/keep-categories"
	DefaultDirectPath     = "/etc/5gpn/direct-categories"
	DefaultLockFile       = "/run/lock/5gpn-routing.lock"
	DefaultRulesetCache   = "/etc/5gpn/rulesets"
	DefaultCurrentExitRel = "current-exit"
)

// Store is the management handle for the smart-routing rules.
type Store struct {
	// Paths.
	RulesPath    string
	DefaultPath  string
	KeepPath     string
	DirectPath   string
	LockFile     string
	RulesetCache string
	CurrentExit  string // current-exit file; "" disables FINAL synthesis

	// Client fetches remote rule sets; nil uses http.DefaultClient.
	Client *http.Client

	// Apply is called by Regen with the compiled model (the data-plane
	// render/restart step; M13 owns the sing-box rendering). Nil is a
	// no-op that only validates.
	Apply func(m *Model) error
	// DNSUpdater applies a just-written user rule to the running
	// gateway (SIGHUP hot reload, restart on failure). Nil is a
	// no-op.
	DNSUpdater func() error
	// ExitExists reports whether an exit name exists (exits dir or
	// WireGuard config). Nil treats only DIRECT/REJECT as known.
	ExitExists func(name string) bool
	// ListExits returns the exit names in order (canonical names,
	// "local" first when present); used for action validation
	// error messages. Nil yields no exits.
	ListExits func() []string
	// Logf receives skip/fallback diagnostics (nil = log.Printf).
	// A skipped rule-set rule is logged here, never silently.
	Logf func(format string, args ...any)

	// resolveMu guards cachedSpeedtest.
	resolveMu       sync.Mutex
	cachedSpeedtest *ruleset.Set
}

func (s *Store) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// compileTimeout bounds one whole CompileTable's rule-set
// fetching: 10s total for the table, not per fetch. A dead
// third-party list host used to hang every SIGHUP reload
// indefinitely (resolveSet used context.Background() and
// http.DefaultClient, which has no timeout at all), and the
// reload died before the new exit's bridge came up.
const compileTimeout = 10 * time.Second

// NewStore returns a Store with the production default paths.
func NewStore() *Store {
	return &Store{
		RulesPath:    DefaultRulesPath,
		DefaultPath:  DefaultRulesDefault,
		KeepPath:     DefaultKeepPath,
		DirectPath:   DefaultDirectPath,
		LockFile:     lockFileFromEnv(),
		RulesetCache: ruleset.CacheDir(""),
		CurrentExit:  filepath.Join(dns.DefaultConfDir, DefaultCurrentExitRel),
	}
}

func lockFileFromEnv() string {
	if v := os.Getenv("PGW_ROUTING_LOCK_FILE"); v != "" {
		return v
	}
	return DefaultLockFile
}

// Lock acquires the routing lock (flock, routing_lock in the
// original) and returns an unlock function. The lock file is created
// with its parent directory as needed.
func (s *Store) Lock() (func(), error) {
	path := s.LockFile
	if path == "" {
		path = lockFileFromEnv()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// effectiveLines returns the built-in defaults followed by the rules
// file (defaults are higher priority).
func (s *Store) effectiveLines() ([]string, error) {
	var out []string
	if s.DefaultPath != "" {
		def, err := LoadFile(s.DefaultPath)
		if err != nil {
			return nil, err
		}
		out = append(out, def...)
	} else {
		out = append(out, DefaultRules()...)
	}
	file, err := LoadFile(s.RulesPath)
	if err != nil {
		return nil, err
	}
	return append(out, file...), nil
}

// currentExitTarget returns the default exit as a canonical FINAL
// action ("" when it is local or the file is absent). A legacy
// "smart" value also yields "": it meant "the engine decides",
// which is now always true, with a local default.
func (s *Store) currentExitTarget() string {
	if s.CurrentExit == "" {
		return ""
	}
	data, err := os.ReadFile(s.CurrentExit)
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(data))
	if v == "" || v == "smart" || v == "local" {
		return ""
	}
	return "proxy:" + v
}

// resolveSet loads the rule set for a RULE-SET/GEOIP value
// (5gpn-next form: text lists). A bare geosite name loads the
// MetaCubeX text list; a manager-registered name (cn-domain, the
// app-<list> sets, geoip:*) defers to the engine's registry
// (nil set, no error — the engine resolves it from its own sets,
// and skips the rule with a log when it is not loaded).
// ctx bounds the fetch (CompileTable passes one 10s ctx for the
// whole table); the built-in speedtest set is cached after its
// first successful fetch, so it is not re-downloaded on every
// reload.
func (s *Store) resolveSet(ctx context.Context, kind Kind, value string) (*ruleset.Set, error) {
	if kind == RuleSet && value == BuiltinSpeedtestURL {
		s.resolveMu.Lock()
		cached := s.cachedSpeedtest
		s.resolveMu.Unlock()
		if cached != nil {
			return cached, nil
		}
		set, err := s.fetchSet(ctx, kind, value)
		if err != nil {
			return nil, err
		}
		s.resolveMu.Lock()
		s.cachedSpeedtest = set
		s.resolveMu.Unlock()
		return set, nil
	}
	return s.fetchSet(ctx, kind, value)
}

func (s *Store) fetchSet(ctx context.Context, kind Kind, value string) (*ruleset.Set, error) {
	opts := ruleset.LoadOptions{Client: s.Client, CacheDir: s.RulesetCache}
	switch kind {
	case GEOIP:
		return ruleset.Load(ctx, ruleset.GeoipURL(value), opts)
	default:
		if !strings.HasPrefix(value, "http://") && !strings.HasPrefix(value, "https://") && !strings.HasPrefix(value, "/") {
			if ruleset.IsManagerSetName(value) {
				return nil, nil
			}
			return ruleset.Load(ctx, ruleset.GeositeURL(value), opts)
		}
		return ruleset.Load(ctx, value, opts)
	}
}

// resolveTarget validates a canonical action (direct / block /
// proxy / proxy:<Exit>) and returns it unchanged, or an error for
// an unknown exit. This is the rules.Compile contract: Parse has
// already canonicalised the action, so this only checks the exit
// exists.
func (s *Store) resolveTarget(action string) (string, error) {
	canonical, err := CanonicalAction(action, s.normalizeOptions())
	if err != nil {
		return "", err
	}
	return canonical, nil
}

// exitCanonical resolves an exit name case-insensitively against
// the exit list ("local" is handled by CanonicalAction before
// this is consulted).
func (s *Store) exitCanonical(name string) (string, bool) {
	if s.ListExits == nil {
		if s.exitExists(name) {
			return name, true
		}
		return "", false
	}
	for _, e := range s.ListExits() {
		if e == name {
			return e, true
		}
	}
	for _, e := range s.ListExits() {
		if strings.EqualFold(e, name) {
			return e, true
		}
	}
	return "", false
}

// normalizeOptions builds the write-time validation options for
// this store: exit names resolve case-insensitively against the
// exit list, and the error names the available exits.
func (s *Store) normalizeOptions() NormalizeOptions {
	var names []string
	if s.ListExits != nil {
		names = s.ListExits()
	}
	return NormalizeOptions{ExitCanonical: s.exitCanonical, ExitNames: names}
}

// normalizeLines canonicalises rule lines for a write, skipping
// blanks and comments. The first bad line rejects the whole write
// with its line number and reason.
func (s *Store) normalizeLines(lines []string) ([]string, error) {
	opts := s.normalizeOptions()
	var out []string
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			out = append(out, raw)
			continue
		}
		canonical, err := NormalizeLine(line, opts)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		out = append(out, canonical)
	}
	return out, nil
}

// migrateLegacyTargets rewrites legacy category actions in a parsed
// table to the default exit (bare "proxy"): rules written before
// the policy map was removed named a category (e.g. "AI") where a
// canonical action now belongs. The old InitPolicyMap seeded such
// a category to the first named exit, which is the default exit in
// the common case, so "proxy" preserves the effective routing.
// The file itself is rewritten to canonical form on the next
// write; this migration only affects the in-memory table, so an
// old rules.conf keeps routing after the upgrade instead of
// failing the whole compile.
func (s *Store) migrateLegacyTargets(t *Table) {
	// Without exit knowledge there is nothing to distinguish a
	// legacy category from a valid exit; leave the table alone
	// and let Compile's resolveTarget reject unknown exits.
	if s.ExitExists == nil {
		return
	}
	migrate := func(action string) string {
		if !strings.HasPrefix(action, "proxy:") {
			return action
		}
		name := strings.TrimSpace(action[len("proxy:"):])
		if strings.EqualFold(name, "DIRECT") || name == "" {
			return action
		}
		if s.exitExists(name) {
			return action
		}
		return "proxy"
	}
	for i := range t.Rules {
		if migrated := migrate(t.Rules[i].Target); migrated != t.Rules[i].Target {
			t.Rules[i].Target = migrated
			t.Rules[i].Raw = string(t.Rules[i].Kind) + "," + t.Rules[i].Value + "," + migrated
		}
	}
	if t.Final != "" {
		t.Final = migrate(t.Final)
	}
}

// LegacyLines returns the raw file lines whose action names a
// legacy category (a bare name that is not a known exit): they
// still route (migrated to the default exit in memory) but should
// be rewritten to a canonical action. The Bot surfaces the count.
func (s *Store) LegacyLines() ([]string, error) {
	lines, err := LoadFile(s.RulesPath)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			continue
		}
		act := strings.TrimSpace(parts[len(parts)-1])
		if strings.HasPrefix(strings.ToLower(act), "proxy:") {
			act = strings.TrimSpace(act[len("proxy:"):])
		}
		switch strings.ToLower(act) {
		case "", "direct", "local", "dir", "direct-out", "block", "reject", "reject-drop", "proxy":
			continue
		}
		if !s.exitExists(act) {
			out = append(out, raw)
		}
	}
	return out, nil
}

// RuleProblems reports the rules-file lines that fail validation,
// keyed by 1-based line number, with the reason (5gpn-next
// RuleProblems). Blank lines and comments are not problems; a
// legacy category action is one (it is rejected at write time).
// The Bot flags these lines in the rules list instead of letting
// a bad line silently vanish at compile time.
func (s *Store) RuleProblems() (map[int]string, error) {
	lines, err := LoadFile(s.RulesPath)
	if err != nil {
		return nil, err
	}
	opts := s.normalizeOptions()
	out := map[int]string{}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if _, err := NormalizeLine(line, opts); err != nil {
			out[i+1] = err.Error()
		}
	}
	return out, nil
}

func (s *Store) exitExists(name string) bool {
	if s.ExitExists == nil {
		return false
	}
	return s.ExitExists(name)
}

// CompileTable parses the effective rules (defaults + file),
// synthesises a FINAL from the current concrete exit when no FINAL
// line exists, and resolves the table into a Model. It returns both
// the resolved table (the single source of truth for live decisions,
// D21) and the compiled model.
//
// A missing rules file is a legitimate state, not an error: a fresh
// install that never wrote a custom rule has no rules.conf, and
// the table is still well-defined (built-in defaults + a FINAL
// synthesised from the current exit). Requiring the file here used
// to fail every SIGHUP reload on such a host ("no rules yet"),
// so an exit added through the Bot never took effect until a full
// gateway restart — the reload died before it could bring the new
// exit's bridge up, and the gateway dropped the exit's traffic
// fail-closed (2026-11-29: HKBN-WTT, 10766 drops in 30 minutes).
func (s *Store) CompileTable() (*Table, *Model, error) {
	lines, err := s.effectiveLines()
	if err != nil {
		return nil, nil, err
	}
	// Synthesise FINAL from the current concrete exit (regen_smart).
	hasFinal := false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(t), "FINAL,") {
			hasFinal = true
			break
		}
	}
	if !hasFinal {
		if cur := s.currentExitTarget(); cur != "" {
			lines = append(append([]string(nil), lines...), "FINAL,"+cur)
		}
	}
	// One bounded ctx for every rule-set fetch in this table
	// (10s total, not per fetch), so one dead list host cannot
	// hang the reload and block the new exit's bridge.
	ctx, cancel := context.WithTimeout(context.Background(), compileTimeout)
	defer cancel()
	resolve := func(kind Kind, value string) (*ruleset.Set, error) {
		return s.resolveSet(ctx, kind, value)
	}
	// A rule-set fetch failure must not fail the entire compile
	// for a non-essential set — but a dropped block rule would
	// be fail-open, so block rules still fail the compile.
	skipSetError := func(r Rule, err error) bool {
		if r.Target == "block" {
			return false
		}
		s.logf("rules: skipping %s rule %q (target %s): rule-set fetch failed: %v", r.Kind, r.Value, r.Target, err)
		return true
	}
	table, err := ParseTableWithResolveErrors(lines, nil, resolve, skipSetError)
	if err != nil {
		return nil, nil, err
	}
	// Legacy categories (a rule action naming a category from the
	// removed policy map) migrate to the default exit in memory,
	// so an old rules.conf keeps routing after the upgrade; the
	// file is rewritten to canonical form on the next write.
	s.migrateLegacyTargets(table)
	// A FINAL naming an unknown exit (a stale category, or an
	// exit deleted after the file was written) is dropped and
	// re-synthesised from the current exit instead of failing
	// the whole compile.
	if table.Final != "" {
		if _, err := s.resolveTarget(table.Final); err != nil {
			table.Final = ""
			if cur := s.currentExitTarget(); cur != "" {
				table.Final = cur
			}
		}
	}
	// One bad rule must not fail the entire table compile (the
	// policy engine already skips unresolvable rules this way):
	// a rule whose target no longer resolves (an exit deleted
	// after the file was written) is skipped with a log for
	// proxy/direct rules. A block rule still fails the compile
	// — dropping it would be fail-open — and a bad FINAL still
	// fails in Compile below.
	kept := table.Rules[:0]
	for _, r := range table.Rules {
		if _, err := s.resolveTarget(r.Target); err != nil {
			if r.Target == "block" {
				return nil, nil, fmt.Errorf("rule %s: %w", r.Raw, err)
			}
			s.logf("rules: skipping rule %q: %v", r.Raw, err)
			continue
		}
		kept = append(kept, r)
	}
	table.Rules = kept
	m, err := Compile(table, s.resolveTarget)
	if err != nil {
		return nil, nil, err
	}
	return table, m, nil
}

// RuleLines returns the effective rule lines (built-in defaults
// followed by the rules file), skipping blanks and comments.
// This is what the gateway compiles; cfg.Rules is a legacy field
// the engine only reads when no rules store is attached, so
// counting it reported 0 in production (fix12: the status
// "rules" counter and show-rules both read the dead field).
func (s *Store) RuleLines() ([]string, error) {
	lines, err := s.effectiveLines()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		t := strings.TrimSpace(line)
		// Both comment styles are skipped.
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

// Compile parses the effective rules (defaults + file), synthesises a
// FINAL from the current concrete exit when no FINAL line exists, and
// resolves the table into a Model.
func (s *Store) Compile() (*Model, error) {
	_, m, err := s.CompileTable()
	return m, err
}

// Regen compiles and validates the rules and calls Apply (regen_smart
// in the original). The caller restores the rules/policy files when
// Regen fails; Regen itself only validates and applies.
func (s *Store) Regen() (*Model, error) {
	m, err := s.Compile()
	if err != nil {
		return nil, err
	}
	if s.Apply != nil {
		if err := s.Apply(m); err != nil {
			return nil, fmt.Errorf("apply: %w", err)
		}
	}
	return m, nil
}

// backup returns the current contents of path (nil when absent) so a
// caller can restore it.
func backupFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return data, nil
}

func restoreFile(path string, data []byte) {
	if data == nil {
		os.Remove(path)
		return
	}
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.WriteFile(path, data, 0o644)
}

// SetRules replaces the rules file with lines and regens
// (set_rules in the original). Every line is canonicalised
// first: the first bad line rejects the whole write with its
// line number and reason, and the previous rules are restored.
// On failure the previous rules are restored and a best-effort
// regen runs.
func (s *Store) SetRules(lines []string) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	oldRules, err := backupFile(s.RulesPath)
	if err != nil {
		return err
	}
	canonical, err := s.normalizeLines(lines)
	if err != nil {
		return err
	}
	if err := WriteFile(s.RulesPath, canonical); err != nil {
		return err
	}
	if _, err := s.Regen(); err != nil {
		restoreFile(s.RulesPath, oldRules)
		s.Regen()
		return fmt.Errorf("rules rejected; previous rules restored: %w", err)
	}
	return nil
}

// AddRule prepends one rule to the rules file and regens (add_rule in
// the original). The rule is canonicalised first (a legacy category
// action is rejected with the available exits named); duplicates are
// rejected like 5gpn-next. On failure the previous rules are restored.
func (s *Store) AddRule(rule string) error {
	rule = strings.TrimSpace(rule)
	if rule == "" || strings.ContainsAny(rule, "\n\r") {
		return fmt.Errorf("a rule must be one non-empty line")
	}
	canonical, err := NormalizeLine(rule, s.normalizeOptions())
	if err != nil {
		return err
	}
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	oldRules, err := backupFile(s.RulesPath)
	if err != nil {
		return err
	}
	old, err := LoadFile(s.RulesPath)
	if err != nil {
		return err
	}
	for _, line := range old {
		if strings.EqualFold(strings.TrimSpace(line), canonical) {
			return fmt.Errorf("rule already exists: %s", canonical)
		}
	}
	lines := append([]string{canonical}, old...)
	if err := WriteFile(s.RulesPath, lines); err != nil {
		return err
	}
	if _, err := s.Regen(); err != nil {
		restoreFile(s.RulesPath, oldRules)
		s.Regen()
		return fmt.Errorf("rule rejected; previous rules restored: %w", err)
	}
	return nil
}

// AddRuleSet validates a rule-set source and prepends a RULE-SET rule
// (add_ruleset in the original). The target is a canonical action.
func (s *Store) AddRuleSet(source, policy string) error {
	if source == "" || policy == "" {
		return fmt.Errorf("usage: AddRuleSet <url|path> <exit|direct|block>")
	}
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		// Remote: validated by one fetch now, so a typo'd or
		// dead URL is rejected at write time instead of
		// silently landing as a rule that never matches. A
		// list that goes dead later is a different story: the
		// SIGHUP reload skips it (CompileTable) instead of
		// failing the whole table.
		ctx, cancel := context.WithTimeout(context.Background(), compileTimeout)
		defer cancel()
		if _, err := s.resolveSet(ctx, RuleSet, source); err != nil {
			return fmt.Errorf("rule-set unreachable: %s: %w", source, err)
		}
	} else if strings.HasPrefix(source, "/") {
		if _, err := os.Stat(source); err != nil {
			return fmt.Errorf("rule-set file not found: %s", source)
		}
	} else {
		return fmt.Errorf("rule-set source must be an http(s) URL or absolute local path")
	}
	if strings.HasSuffix(strings.ToLower(source), ".srs") {
		return fmt.Errorf("sing-box .srs rule-sets are unsupported; use mihomo .mrs, text, or YAML")
	}
	if _, err := CanonicalAction(policy, s.normalizeOptions()); err != nil {
		return err
	}
	return s.AddRule("RULE-SET," + source + "," + policy)
}

// ImportRules converts a rule list, persists the keep/direct
// categories, replaces the rules file, and regens (import_rules in
// the original). Converted rules carry legacy category targets;
// they are mapped to canonical actions (direct stays direct,
// block-ish becomes block, anything else becomes the default exit
// "proxy") before the write. On failure the previous rules are
// restored.
func (s *Store) ImportRules(r io.Reader) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	keep := ruleset.ConvertOptionsFromEnv()
	// Persist the env categories the way the original does (KEEP_FILE
	// / DIRECT_FILE), falling back to the persisted files when the
	// env vars are empty.
	if len(keep.KeepCategories) == 0 {
		if data, err := os.ReadFile(s.KeepPath); err == nil {
			keep.KeepCategories = ruleset.SplitEnvList(string(data))
		}
	}
	if len(keep.DirectCategories) == 0 {
		if data, err := os.ReadFile(s.DirectPath); err == nil {
			keep.DirectCategories = ruleset.SplitEnvList(string(data))
		}
	}
	if len(keep.KeepCategories) > 0 && s.KeepPath != "" {
		os.MkdirAll(filepath.Dir(s.KeepPath), 0o755)
		os.WriteFile(s.KeepPath, []byte(strings.Join(keep.KeepCategories, ",")), 0o644)
	}
	if len(keep.DirectCategories) > 0 && s.DirectPath != "" {
		os.MkdirAll(filepath.Dir(s.DirectPath), 0o755)
		os.WriteFile(s.DirectPath, []byte(strings.Join(keep.DirectCategories, ",")), 0o644)
	}
	oldRules, err := backupFile(s.RulesPath)
	if err != nil {
		return err
	}
	res, err := ruleset.Convert(r, keep)
	if err != nil {
		return err
	}
	if len(res.Rules) == 0 {
		return fmt.Errorf("conversion produced no rules")
	}
	// Map the converter's legacy category targets to canonical
	// actions (the policy map is gone). The converter keeps a
	// category name when it is in the keep list (or the list is
	// empty); block-ish names become block, direct names become
	// direct, everything else becomes the default exit.
	for i, line := range res.Rules {
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			continue
		}
		act := strings.TrimSpace(parts[len(parts)-1])
		low := strings.ToLower(act)
		switch {
		case low == "direct" || low == "direct-out" || low == "dir" || low == "local":
			parts[len(parts)-1] = "direct"
		case low == "block" || low == "reject" || low == "reject-drop":
			parts[len(parts)-1] = "block"
		default:
			block := false
			for _, x := range []string{"advert", "hijack", "privacy", "reject", "广告", "malware"} {
				if strings.Contains(low, x) {
					block = true
					break
				}
			}
			if block {
				parts[len(parts)-1] = "block"
			} else {
				parts[len(parts)-1] = "proxy"
			}
		}
		res.Rules[i] = strings.Join(parts, ",")
	}
	if err := WriteFile(s.RulesPath, res.Rules); err != nil {
		return err
	}
	if _, err := s.Regen(); err != nil {
		restoreFile(s.RulesPath, oldRules)
		s.Regen()
		return fmt.Errorf("imported rules rejected; previous rules restored: %w", err)
	}
	return nil
}

// --- proxy_domain ---

var domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// ProxyDomain moves one domain to a target (proxy_domain in the
// original). P2: the rule file is the only store now — the mosdns
// override files (domain-overrides.conf, gfwlist-extra-local.txt,
// override-*.txt) are gone; the single policy engine decides from
// the user rules, so there is no second engine to keep in sync and
// no DNS-side verification step. The change is validated by the
// Regen (which compiles the new rule) and by checking the compiled
// model contains it; any failure rolls the rules file back.
func (s *Store) ProxyDomain(domain, target string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !domainRe.MatchString(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	action, err := CanonicalAction(target, s.normalizeOptions())
	if err != nil {
		return err
	}
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()

	backups, err := backupFile(s.RulesPath)
	if err != nil {
		return err
	}
	committed := false
	rollback := func() {
		if committed {
			return
		}
		restoreFile(s.RulesPath, backups)
		// Best-effort recovery of the derived state.
		s.Regen()
		if s.DNSUpdater != nil {
			s.DNSUpdater()
		}
	}
	fail := func(err error) error {
		rollback()
		return fmt.Errorf("domain change rejected; previous inputs restored: %w", err)
	}

	// Rules side: drop any existing DOMAIN-SUFFIX for the domain,
	// then prepend the new rule.
	rulesLines, err := LoadFile(s.RulesPath)
	if err != nil {
		return fail(err)
	}
	var kept []string
	for _, line := range rulesLines {
		parts := strings.Split(strings.TrimSpace(line), ",")
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "DOMAIN-SUFFIX") &&
			strings.EqualFold(strings.TrimSpace(parts[1]), domain) {
			continue
		}
		kept = append(kept, line)
	}
	if err := WriteFile(s.RulesPath, append([]string{"DOMAIN-SUFFIX," + domain + "," + action}, kept...)); err != nil {
		return fail(err)
	}

	// Validate by compiling: the new rule must be in the model,
	// resolved to the requested canonical action.
	md, err := s.Regen()
	if err != nil {
		return fail(err)
	}
	found := false
	for _, r := range md.Rules {
		if r.Kind == DomainSuffix && strings.EqualFold(r.Value, domain) {
			found = r.Resolved == action
			break
		}
	}
	if !found {
		return fail(fmt.Errorf("domain rule for %s missing from the compiled model", domain))
	}
	if s.DNSUpdater != nil {
		if err := s.DNSUpdater(); err != nil {
			return fail(err)
		}
	}
	committed = true
	return nil
}

// --- override migration (P2) ---

// overrideSource is one legacy mosdns override input and the action
// its entries mean. An empty action means the file holds
// "domain=action" lines (domain-overrides.conf).
var overrideSources = []struct {
	file   string
	action string
}{
	{"override-direct.txt", "direct"},
	{"override-proxy.txt", "proxy"},
	{"override-block.txt", "block"},
	{"domain-overrides.conf", ""},
	{"gfwlist-extra-local.txt", "proxy"},
}

// MigrateOverrides is the one-time P2 migration of the mosdns
// override files into user rules (rules.conf): override-direct ->
// DOMAIN-SUFFIX,<domain>,direct; override-block ->
// DOMAIN-SUFFIX,<domain>,block; override-proxy (and the
// gfwlist-extra-local.txt additions, which were proxy entries) ->
// DOMAIN-SUFFIX,<domain>,proxy:<proxyTarget>. Domains that already have
// a DOMAIN-SUFFIX user rule are left alone — the rule wins, and the
// file entry counts as migrated.
//
// A file is deleted only when every valid entry in it migrated (or
// was already covered). A proxy entry with no proxyTarget stays
// pending and its file is kept, so no override is ever silently
// lost. Invalid lines are ignored. Idempotent: a second run finds
// no files and is a no-op.
//
// The new rules are validated by a Regen before any file is
// deleted; a failed Regen restores the rules file and deletes
// nothing.
func (s *Store) MigrateOverrides(dir string, proxyTarget string) (migrated []string, pending []string, err error) {
	type entry struct {
		domain string
		action string
		file   string
	}
	var entries []entry
	filesWithEntries := map[string]bool{}
	for _, src := range overrideSources {
		path := filepath.Join(dir, src.file)
		lines, err := LoadFile(path)
		if err != nil {
			return nil, nil, err
		}
		if len(lines) == 0 {
			continue
		}
		for _, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var domain, action string
			if src.action == "" {
				// domain-overrides.conf: "domain=action".
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				domain, action = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
			} else {
				domain, action = strings.ToLower(line), src.action
			}
			if !domainRe.MatchString(domain) {
				continue
			}
			entries = append(entries, entry{domain, action, src.file})
			filesWithEntries[src.file] = true
		}
	}
	if len(entries) == 0 {
		return nil, nil, nil
	}

	unlock, err := s.Lock()
	if err != nil {
		return nil, nil, err
	}
	defer unlock()

	oldRules, err := backupFile(s.RulesPath)
	if err != nil {
		return nil, nil, err
	}
	existing, err := LoadFile(s.RulesPath)
	if err != nil {
		return nil, nil, err
	}
	covered := map[string]bool{}
	for _, line := range existing {
		parts := strings.Split(strings.TrimSpace(line), ",")
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "DOMAIN-SUFFIX") {
			covered[strings.ToLower(strings.TrimSpace(parts[1]))] = true
		}
	}
	seen := map[string]bool{}
	pendingFiles := map[string]bool{}
	var newRules []string
	for _, e := range entries {
		if seen[e.domain] || covered[e.domain] {
			seen[e.domain] = true
			continue
		}
		seen[e.domain] = true
		var target string
		switch e.action {
		case "direct":
			target = "direct"
		case "block":
			target = "block"
		case "proxy":
			if proxyTarget == "" {
				pending = append(pending, e.domain)
				pendingFiles[e.file] = true
				continue
			}
			target = "proxy:" + proxyTarget
		default:
			// An exit name as the action (hand-edited file).
			if s.exitExists(e.action) {
				target = "proxy:" + e.action
			} else {
				pending = append(pending, e.domain)
				pendingFiles[e.file] = true
				continue
			}
		}
		newRules = append(newRules, "DOMAIN-SUFFIX,"+e.domain+","+target)
	}
	sort.Strings(newRules)
	if len(newRules) > 0 {
		if err := WriteFile(s.RulesPath, append(append([]string(nil), newRules...), existing...)); err != nil {
			return nil, nil, err
		}
		if _, err := s.Regen(); err != nil {
			restoreFile(s.RulesPath, oldRules)
			s.Regen()
			return nil, nil, fmt.Errorf("migrated rules rejected; previous rules restored: %w", err)
		}
		migrated = newRules
	}
	for file := range filesWithEntries {
		if pendingFiles[file] {
			continue
		}
		_ = os.Remove(filepath.Join(dir, file))
	}
	return migrated, pending, nil
}
