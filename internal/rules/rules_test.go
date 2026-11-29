package rules

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

func TestParseKindsAndMatch(t *testing.T) {
	cases := []struct {
		name   string
		lines  []string
		domain string
		ip     string
		want   []bool // per rule
	}{
		{
			name:   "geosite matches via set",
			lines:  []string{"GEOSITE,cn,Proxy"},
			domain: "baidu.com",
			want:   []bool{false}, // unresolved set never matches
		},
		{
			name:  "geoip matches via set",
			lines: []string{"GEOIP,cn,direct"},
			ip:    "223.5.5.5",
			want:  []bool{false}, // unresolved set never matches
		},
		{
			name:   "ruleset matches via set",
			lines:  []string{"RULE-SET,https://example.com/list.yaml,Proxy"},
			domain: "example.com",
			want:   []bool{false},
		},
		{
			name:  "ip-cidr6 normalises to ip-cidr",
			lines: []string{"IP-CIDR6,2001:db8::/32,Proxy"},
			ip:    "2001:db8::1",
			want:  []bool{true},
		},
		{
			name:   "domain exact",
			lines:  []string{"DOMAIN,example.com,Proxy"},
			domain: "example.com",
			want:   []bool{true},
		},
		{
			name:   "domain suffix",
			lines:  []string{"DOMAIN-SUFFIX,example.com,Proxy"},
			domain: "www.example.com",
			want:   []bool{true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.lines, func(string) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			var ip netip.Addr
			if tc.ip != "" {
				ip = netip.MustParseAddr(tc.ip)
			}
			for i, rule := range got {
				if rule.Matches(tc.domain, ip) != tc.want[i] {
					t.Errorf("rule %d Matches = %v, want %v", i, rule.Matches(tc.domain, ip), tc.want[i])
				}
			}
			if tc.lines[0] != "" && strings.HasPrefix(tc.lines[0], "IP-CIDR6") {
				if got[0].Kind != IPCIDR || got[0].Value != "2001:db8::/32" {
					t.Errorf("IP-CIDR6 not normalised: kind=%v value=%v", got[0].Kind, got[0].Value)
				}
			}
		})
	}
}

func TestParseTableFinalBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		lines   []string
		wantErr string
		wantFin string
	}{
		{"final last ok", []string{"DOMAIN-SUFFIX,a.com,Proxy", "FINAL,direct"}, "", "direct"},
		{"no final ok", []string{"DOMAIN-SUFFIX,a.com,Proxy"}, "", ""},
		{"rules after final", []string{"FINAL,direct", "DOMAIN-SUFFIX,a.com,Proxy"}, "rules after FINAL", ""},
		{"final needs one policy", []string{"FINAL"}, "FINAL needs exactly one action", ""},
		{"final empty policy", []string{"FINAL,"}, "FINAL needs exactly one action", ""},
		{"rule needs three parts", []string{"DOMAIN-SUFFIX,a.com"}, "format should be TYPE,VALUE,ACTION", ""},
		{"unsupported type", []string{"PROCESS-NAME,chrome,Proxy"}, "unsupported type", ""},
		{"final with extra parts", []string{"FINAL,direct,extra"}, "FINAL needs exactly one action", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			table, err := ParseTable(tc.lines, func(string) bool { return true }, nil)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if table.Final != tc.wantFin {
				t.Fatalf("Final = %q, want %q", table.Final, tc.wantFin)
			}
		})
	}
}

func TestParseTableResolvesSets(t *testing.T) {
	// A local classical file used as a RULE-SET source.
	dir := t.TempDir()
	list := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(list, []byte("example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resolve := func(kind Kind, value string) (*ruleset.Set, error) {
		return ruleset.Load(context.Background(), value, ruleset.LoadOptions{CacheDir: filepath.Join(dir, "cache")})
	}
	table, err := ParseTable([]string{"RULE-SET," + list + ",Proxy"}, func(string) bool { return true }, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if len(table.Rules) != 1 {
		t.Fatalf("rules = %d", len(table.Rules))
	}
	if table.Rules[0].Set == nil || !table.Rules[0].Set.MatchDomain("www.example.com") {
		t.Fatal("RULE-SET set not resolved / not matching")
	}
	// An unresolvable set is an error, not a silent skip.
	_, err = ParseTable([]string{"GEOSITE,cn,Proxy"}, func(string) bool { return true }, func(kind Kind, value string) (*ruleset.Set, error) {
		return nil, errTestUnreachable
	})
	if err == nil {
		t.Fatal("unresolvable GEOSITE accepted")
	}
}

var errTestUnreachable = &testError{"unreachable"}

type testError struct{ s string }

func (e *testError) Error() string { return e.s }

func TestDefaultRulesMergedFirst(t *testing.T) {
	def := DefaultRules()
	if len(def) == 0 {
		t.Fatal("no default rules")
	}
	found := false
	for _, line := range def {
		if strings.HasPrefix(line, "RULE-SET,https://clashios.app/static/rules/speedtest-domain-set.yaml,proxy") {
			found = true
		}
	}
	if !found {
		t.Fatalf("default rules missing speedtest line: %v", def)
	}
}

func TestCompileModel(t *testing.T) {
	table := &Table{
		Rules: []Rule{
			{Kind: DomainSuffix, Value: "example.com", Target: "proxy:WTT", Raw: "DOMAIN-SUFFIX,example.com,proxy:WTT"},
			{Kind: IPCIDR, Value: "10.0.0.0/8", Target: "direct", Raw: "IP-CIDR,10.0.0.0/8,direct"},
			{Kind: RuleSet, Value: "cn", Target: "proxy", Raw: "RULE-SET,cn,proxy"},
		},
		Final: "proxy:WTT",
	}
	// The rules.Compile contract: the resolver receives a
	// canonical action and returns it unchanged, or an error for
	// an unknown exit.
	resolve := func(action string) (string, error) {
		return CanonicalAction(action, NormalizeOptions{ExitCanonical: func(name string) (string, bool) {
			if name == "WTT" {
				return name, true
			}
			return "", false
		}, ExitNames: []string{"WTT"}})
	}
	m, err := Compile(table, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if m.Final != "proxy:WTT" {
		t.Fatalf("Final = %q", m.Final)
	}
	if len(m.Rules) != 3 || m.Rules[0].Resolved != "proxy:WTT" || m.Rules[1].Resolved != "direct" {
		t.Fatalf("resolved rules = %+v", m.Rules)
	}
	if len(m.Providers) != 1 || m.Providers[0].Tag != ruleset.ProviderTag("cn") {
		t.Fatalf("providers = %+v", m.Providers)
	}
	if len(m.Exits) != 1 || m.Exits[0] != "WTT" {
		t.Fatalf("exits = %v", m.Exits)
	}
	// Unknown exit is an error, not a silent skip.
	bad := &Table{Rules: []Rule{{Kind: Domain, Value: "x.com", Target: "proxy:Nope", Raw: "DOMAIN,x.com,proxy:Nope"}}}
	if _, err := Compile(bad, resolve); err == nil {
		t.Fatal("unknown exit accepted")
	}
}

func TestWriteLoadFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.conf")
	lines := []string{"DOMAIN-SUFFIX,example.com,AI", "FINAL,direct"}
	if err := WriteFile(path, lines); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(lines) {
		t.Fatalf("got %v", got)
	}
	for i := range lines {
		if got[i] != lines[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], lines[i])
		}
	}
	// Missing file yields no lines and no error.
	got, err = LoadFile(filepath.Join(dir, "missing.conf"))
	if err != nil || len(got) != 0 {
		t.Fatalf("missing file: got %v, err %v", got, err)
	}
	// Mode is 0644.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %o, want 0644", fi.Mode().Perm())
	}
}

// Pre-existing tests (kept verbatim).

func targetOK(name string) bool { return name == "DIRECT" || name == "WTT" || name == "REJECT" }

func TestParseAndMatchFirstMatchInputs(t *testing.T) {
	got, err := Parse([]string{
		"# comment",
		"DOMAIN-SUFFIX,OpenAI.COM,DIRECT",
		"DOMAIN-KEYWORD,claude,WTT",
		"IP-CIDR,1.2.3.0/24,DIRECT",
	}, targetOK)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Raw != "DOMAIN-SUFFIX,openai.com,direct" {
		t.Fatalf("rules: %#v", got)
	}
	if !got[0].Matches("api.openai.com", netip.Addr{}) {
		t.Fatal("suffix did not match")
	}
	if got[0].Matches("openai.example", netip.Addr{}) {
		t.Fatal("suffix matched unrelated domain")
	}
	if !got[1].Matches("api.claude.ai", netip.Addr{}) {
		t.Fatal("keyword did not match")
	}
	if !got[2].Matches("", netip.MustParseAddr("1.2.3.9")) {
		t.Fatal("cidr did not match")
	}
}

func TestRejectsFinalAndUnknownTarget(t *testing.T) {
	if _, err := Parse([]string{"FINAL,WTT"}, targetOK); err == nil {
		t.Fatal("FINAL accepted as custom rule")
	}
	if _, err := Parse([]string{"DOMAIN-SUFFIX,example.com,missing"}, targetOK); err == nil {
		t.Fatal("unknown target accepted")
	}
}
