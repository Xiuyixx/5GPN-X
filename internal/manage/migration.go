// One-time text-config migration (P7, REWRITE plan §4 P7).
//
// On first startup with no 5gpn-go.json yet, manage.Open migrates the
// durable text files (rules.conf / policy-map.conf) into the JSON
// config via migrate.LoadLegacy. This file adds the two safety
// properties the plan requires for that migration:
//
//   - backup: the text files are copied to <file>.bak BEFORE the JSON
//     is written, so a failed migration never destroys the source.
//   - decision diff: the engine compiled from the migrated JSON
//     fields (Config.Rules, canonical actions) must decide
//     identically (Action + Egress) to the engine compiled from
//     the text files over every domain the rules mention plus a
//     fixed probe set. A mismatch refuses startup (Open returns
//     the error, the JSON is not written, the text files are
//     untouched). The policy map is not part of the diff: rule
//     actions are canonical now, and a legacy category action in
//     either side compiles to the same fail-closed error rule.
//
// The text files stay the live editing surface after migration
// (rules.Store / the Bot read and write them); the JSON fields are
// the migrated snapshot and the fallback the engine uses when a
// file is gone. A later step may converge the live store onto the
// JSON; that is deliberately NOT done here (the Store's flock /
// regen / rename-guard surface is owned by the rules workstream).
package manage

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// backupTextConfig copies rules.conf and policy-map.conf to
// <file>.bak (first-migration snapshot). A .bak that already exists
// is left alone — it is the snapshot of the first migration, not to
// be overwritten by a later re-run. Missing source files are fine
// (nothing to back up). A copy failure is an error: the caller must
// refuse to proceed rather than migrate without a backup.
func backupTextConfig(legacy migrate.Paths) error {
	legacy = legacyResolved(legacy)
	for _, path := range []string{legacy.Rules, legacy.PolicyMap} {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err != nil {
			continue
		}
		bak := path + ".bak"
		if _, err := os.Stat(bak); err == nil {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s for backup: %w", path, err)
		}
		if err := os.WriteFile(bak, data, 0o644); err != nil {
			return fmt.Errorf("write backup %s: %w", bak, err)
		}
	}
	return nil
}

// legacyResolved fills the PolicyMap default the way
// migrate.Paths.resolved does (kept local: Paths.resolved is
// unexported and this package must not guess at it twice). The
// map file itself is only backed up, never read as a live
// source anymore (see verifyTextMigration).
func legacyResolved(p migrate.Paths) migrate.Paths {
	if p.PolicyMap == "" && p.Rules != "" {
		p.PolicyMap = filepath.Join(filepath.Dir(p.Rules), "policy-map.conf")
	}
	return p
}

// readLegacyPolicyMap reads a legacy policy-map.conf into
// category -> normalized target ("DIRECT", "REJECT", or an exit
// name). A missing or unreadable file yields an empty map (no
// translation). Keys are matched case-insensitively by the
// translator; the stored key keeps its written spelling.
func readLegacyPolicyMap(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || key == "" || value == "" {
			continue
		}
		switch strings.ToLower(value) {
		case "direct", "direct-out", "dir", "local":
			value = "DIRECT"
		case "block", "reject", "reject-drop":
			value = "REJECT"
		}
		out[key] = value
	}
	return out
}

// translateTableCategories resolves legacy category actions in a
// parsed rule table through the policy map (the verifier's
// counterpart of migrate.translateRuleCategories). ParseTable
// canonicalises a bare category name to "proxy:<name>"; a name
// that is a policy-map category (and not a configured exit) is
// replaced by the map's target, and the Raw line is rebuilt so
// the rule description stays truthful. Unknown names are left
// alone for the engine to fail closed on.
func translateTableCategories(table *rules.Table, policyMap map[string]string, cfg config.Config) {
	if table == nil || len(policyMap) == 0 {
		return
	}
	known := map[string]bool{}
	for _, e := range cfg.Egress {
		known[strings.ToLower(e.Name)] = true
	}
	byLower := map[string]string{}
	for k, v := range policyMap {
		byLower[strings.ToLower(k)] = v
	}
	translate := func(target string) string {
		name := strings.TrimSpace(target)
		name = strings.TrimPrefix(name, "proxy:")
		name = strings.TrimPrefix(name, "PROXY:")
		if strings.EqualFold(name, "DIRECT") || strings.EqualFold(name, "REJECT") || name == "" {
			return target
		}
		if known[strings.ToLower(name)] {
			return target
		}
		if v, ok := byLower[strings.ToLower(name)]; ok {
			return v
		}
		return target
	}
	for i := range table.Rules {
		if translated := translate(table.Rules[i].Target); translated != table.Rules[i].Target {
			table.Rules[i].Target = translated
			table.Rules[i].Raw = string(table.Rules[i].Kind) + "," + table.Rules[i].Value + "," + translated
		}
	}
	if translated := translate(table.Final); translated != table.Final {
		table.Final = translated
	}
}
func migrationProbeDomains(cfg config.Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
		if d == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	for _, line := range cfg.Rules {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch kind {
		case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD":
			add(val)
			if kind == "DOMAIN-SUFFIX" {
				add("www." + val)
			}
		}
	}
	for _, d := range []string{
		"baidu.com", "alibaba.com", "www.qq.com", "www.163.com",
		"google.com", "github.com", "cloudflare.com", "discord.com",
		"dns.google", "whatsapp.net", "www.whatsapp.com",
		"example.com", "localhost", "push.apple.com",
	} {
		add(d)
	}
	sort.Strings(out)
	return out
}

// verifyTextMigration compiles the engine twice — once from the
// text files (rules.conf parsed as a table) and once from the
// migrated JSON fields (Config.Rules) — and requires identical
// decisions. It returns (nil, "") when the two agree, and a
// descriptive error when they do not.
//
// The legacy policy-map.conf IS read here, as the translation
// source only: a category action in rules.conf ("AI") means
// nothing without the map ("AI=direct"), and the migration bakes
// that meaning into the JSON rules (migrate.translateRuleCate-
// gories), so the text side must be translated the same way
// before compiling or the comparison would compare the old
// meaning against the new spelling and refuse every migration
// that ever used a category. A missing map file simply means
// no translation; a category action then compiles to the same
// fail-closed error rule on both sides.
//
// The file side is compiled with rules.ParseTable directly on the
// rules.conf lines (no builtin defaults, no remote rule-set
// fetching): the diff is about what was migrated, and the live
// RefreshRules path already handles defaults / remote sets with
// its own failure semantics. Rule sets stay unresolved on both
// sides, so a RULE-SET / GEOIP line behaves identically
// (unmatched) in both engines.
//
// A table-parse failure is NOT a mismatch: it means the files
// cannot be compiled right now, and the same failure would hit the
// live RefreshRules path. In that case verification is skipped
// with a note and the migration proceeds — the text files stay in
// place as the live source, so nothing is lost.
func verifyTextMigration(cfg config.Config, legacy migrate.Paths) (string, error) {
	legacy = legacyResolved(legacy)
	if legacy.Rules == "" {
		return "no rules.conf path; migration diff skipped", nil
	}
	lines, err := rules.LoadFile(legacy.Rules)
	if err != nil {
		return "rules.conf not readable; migration diff skipped (live rules.conf stays authoritative)", nil
	}
	table, err := rules.ParseTable(lines, nil, nil)
	if err != nil {
		return "rule table did not parse; migration diff skipped (live rules.conf stays authoritative)", nil
	}
	// Translate legacy category actions through the policy map
	// (the same translation the migration applies to the JSON
	// side): without it a category rule compiles to a
	// fail-closed error rule here while the migrated JSON
	// carries the translated meaning, and the diff would refuse
	// every migration that ever used a category.
	translateTableCategories(table, readLegacyPolicyMap(legacy.PolicyMap), cfg)
	fileEng, err := policy.Compile(policy.CompileOptions{
		Config: cfg, Table: table,
	})
	if err != nil {
		return "", fmt.Errorf("compile engine from text files: %w", err)
	}
	jsonEng, err := policy.Compile(policy.CompileOptions{
		Config: cfg, Table: nil,
	})
	if err != nil {
		return "", fmt.Errorf("compile engine from migrated JSON: %w", err)
	}
	var bad []string
	for _, domain := range migrationProbeDomains(cfg) {
		a := fileEng.Match("", domain)
		b := jsonEng.Match("", domain)
		if a.Action != b.Action || a.Egress != b.Egress {
			bad = append(bad, fmt.Sprintf("%s: text=%s/%s json=%s/%s",
				domain, a.Action, a.Egress, b.Action, b.Egress))
			if len(bad) >= 5 {
				break
			}
		}
	}
	if len(bad) > 0 {
		return "", fmt.Errorf("migrated config decides differently from rules.conf: %s", strings.Join(bad, "; "))
	}
	return "", nil
}
