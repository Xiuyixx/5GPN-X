// Import conversion: lib/rules-import.py ported to Go. A rule list is
// converted into gateway smart-routing rules; the output keeps the
// original policy group as the rule's category, and a separate
// policy-map resolves categories to egress targets at config-gen
// time. Server-meaningless matchers are dropped; OR/AND groups are
// flattened to their domain/IP members.
//
// This lives in internal/ruleset (not a new internal/import package)
// because `import` is a Go keyword.
package ruleset

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// keepTypes are the matchers the gateway can apply.
var keepTypes = map[string]bool{
	"DOMAIN": true, "DOMAIN-SUFFIX": true, "DOMAIN-KEYWORD": true,
	"IP-CIDR": true, "IP-CIDR6": true,
	"RULE-SET": true, "GEOIP": true, "GEOSITE": true,
}

// dropTypes are client-only matchers, meaningless on a server gateway.
var dropTypes = map[string]bool{
	"PROCESS-NAME": true, "SRC-IP": true, "SRC-PORT": true, "DEST-PORT": true,
	"IN-PORT": true, "MAC-ADDRESS": true, "DEVICE-NAME": true, "IP-ASN": true,
	"USER-AGENT": true, "SUBNET": true, "PROTOCOL": true,
	"CELLULAR-RADIO": true, "SSID": true,
}

// modifiers are stripped from the policy position of a rule.
var modifiersRe = regexp.MustCompile(`^(no-resolve|extended-matching|dns-failed|pre-matching|update-interval=.*|interval=.*)$`)

// leadingSymbolsRe strips leading emoji/symbols from a category name
// (norm_category in the original: ^[^\w一-鿿]+).
var leadingSymbolsRe = regexp.MustCompile(`^[^\w一-鿿]+`)

// ConvertOptions configures Convert.
type ConvertOptions struct {
	// KeepCategories keeps only these categories distinct; the rest
	// are folded. Empty means keep all. From PGW_KEEP_CATEGORIES.
	KeepCategories []string
	// DirectCategories forces these categories to direct
	// (case-insensitive, priority over keep). From
	// PGW_DIRECT_CATEGORIES.
	DirectCategories []string
}

// ConvertOptionsFromEnv builds ConvertOptions from the environment
// (PGW_KEEP_CATEGORIES, PGW_DIRECT_CATEGORIES), splitting on commas
// and whitespace like the original.
func ConvertOptionsFromEnv() ConvertOptions {
	return ConvertOptions{
		KeepCategories:   SplitEnvList(os.Getenv("PGW_KEEP_CATEGORIES")),
		DirectCategories: SplitEnvList(os.Getenv("PGW_DIRECT_CATEGORIES")),
	}
}

// SplitEnvList splits a comma/whitespace-separated env list, dropping
// empties (the PGW_KEEP_CATEGORIES / PGW_DIRECT_CATEGORIES split).
func SplitEnvList(s string) []string {
	var out []string
	for _, f := range regexp.MustCompile(`[,\s]+`).Split(s, -1) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ConvertResult is the outcome of Convert.
type ConvertResult struct {
	// Rules are the converted gateway rules, in order, with FINAL
	// last when present.
	Rules []string
	// Categories is the sorted unique category list (CATEGORIES=).
	Categories []string
	// Converted is the number of output rules (including FINAL).
	Converted int
	// Dropped counts dropped lines/groups.
	Dropped int
	// Flattened counts OR/AND groups that yielded at least one rule.
	Flattened int
}

// WriteReport writes the stderr summary and CATEGORIES= line, exactly
// as the original prints them.
func (r *ConvertResult) WriteReport(w io.Writer) {
	fmt.Fprintf(w, "converted=%d dropped=%d or_flattened=%d categories=%d\n",
		r.Converted, r.Dropped, r.Flattened, len(r.Categories))
	fmt.Fprintf(w, "CATEGORIES=%s\n", strings.Join(r.Categories, "\t"))
}

// Convert converts a rule list read from r. The returned Rules keep
// the original policy group as each rule's category (after folding).
func Convert(r io.Reader, opts ConvertOptions) (*ConvertResult, error) {
	keep := map[string]bool{}
	for _, c := range opts.KeepCategories {
		keep[c] = true
	}
	direct := map[string]bool{}
	for _, c := range opts.DirectCategories {
		direct[strings.ToLower(c)] = true
	}
	categoryOf := func(policy string) string {
		cat := normCategory(policy)
		if direct[strings.ToLower(cat)] {
			return "direct"
		}
		if len(keep) == 0 || keep[cat] {
			return cat
		}
		low := strings.ToLower(cat)
		switch low {
		case "dir", "direct", "china", "lan", "domestic":
			return "direct"
		}
		for _, x := range []string{"advert", "hijack", "privacy", "reject", "广告", "malware"} {
			if strings.Contains(low, x) {
				return "block"
			}
		}
		return "Proxy"
	}

	res := &ConvertResult{}
	cats := map[string]bool{}
	var final *string

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		typ := strings.ToUpper(strings.TrimSpace(strings.SplitN(line, ",", 2)[0]))

		if typ == "OR" || typ == "AND" {
			members, policy := parseLogical(line)
			if policy == nil {
				continue
			}
			took := false
			for _, m := range members {
				p := csvSplit(m)
				if len(p) == 0 {
					continue
				}
				mt := strings.ToUpper(p[0])
				if keepTypes[mt] && len(p) >= 2 {
					emit(mt, p[1], *policy, categoryOf, &res.Rules)
					cats[categoryOf(*policy)] = true
					took = true
				}
			}
			if took {
				res.Flattened++
			} else {
				res.Dropped++
			}
			continue
		}

		parts := csvSplit(line)
		if typ == "FINAL" {
			if len(parts) > 1 {
				f := categoryOf(parts[1])
				final = &f
			}
			continue
		}
		if dropTypes[typ] {
			res.Dropped++
			continue
		}
		if !keepTypes[typ] || len(parts) < 3 {
			res.Dropped++
			continue
		}
		// value = parts[1]; policy = first non-modifier field after it.
		var rest []string
		for _, x := range parts[2:] {
			if !modifiersRe.MatchString(strings.Trim(strings.TrimSpace(x), `"`)) {
				rest = append(rest, x)
			}
		}
		if len(rest) == 0 {
			res.Dropped++
			continue
		}
		emit(typ, parts[1], rest[0], categoryOf, &res.Rules)
		cats[categoryOf(rest[0])] = true
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if final != nil {
		res.Rules = append(res.Rules, "FINAL,"+*final)
		cats[*final] = true
	}
	res.Converted = len(res.Rules)
	for c := range cats {
		res.Categories = append(res.Categories, c)
	}
	sort.Strings(res.Categories)
	return res, nil
}

// emit appends one converted rule, normalising IP-CIDR6 to IP-CIDR.
func emit(typ, value, category string, categoryOf func(string) string, sink *[]string) {
	typ = strings.ToUpper(typ)
	if typ == "IP-CIDR6" {
		typ = "IP-CIDR"
	}
	*sink = append(*sink, typ+","+value+","+categoryOf(category))
}

// normCategory strips quotes/whitespace then leading non-word/non-CJK
// characters; an empty result becomes "Proxy".
func normCategory(p string) string {
	p = strings.TrimSpace(strings.Trim(strings.TrimSpace(p), `"`))
	p = leadingSymbolsRe.ReplaceAllString(p, "")
	p = strings.TrimSpace(p)
	if p == "" {
		return "Proxy"
	}
	return p
}

// csvSplit splits on commas, respecting double quotes.
func csvSplit(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, ch := range s {
		switch {
		case ch == '"':
			quoted = !quoted
		case ch == ',' && !quoted:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(ch)
		}
	}
	out = append(out, strings.TrimSpace(cur.String()))
	return out
}

// splitTopParens returns the top-level (...) members inside an OR/AND
// group body.
func splitTopParens(s string) []string {
	var out []string
	depth := 0
	start := -1
	for i, ch := range s {
		switch ch {
		case '(':
			if depth == 0 {
				start = i + 1
			}
			depth++
		case ')':
			depth--
			if depth == 0 && start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		}
	}
	return out
}

// parseLogical parses "OR,((a),(b)),POLICY" into (members, policy).
func parseLogical(line string) ([]string, *string) {
	i := strings.IndexByte(line, '(')
	if i < 0 {
		return nil, nil
	}
	depth := 0
	end := -1
	for j := i; j < len(line); j++ {
		switch line[j] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = j
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return nil, nil
	}
	group := line[i+1 : end]
	tail := strings.TrimLeft(line[end+1:], ",")
	var policy *string
	if tail != "" {
		p := csvSplit(tail)[0]
		policy = &p
	}
	return splitTopParens(group), policy
}
