package fw

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeRunner simulates an nft ruleset in memory: one fgpn table +
// input chain, rules with stable handles (inserting a rule never
// renumbers existing handles, as with real nft), plus an optional
// inet filter input chain for the legacy-drop check.
type fakeRunner struct {
	mu          sync.Mutex
	tableExists bool
	chainExists bool
	rules       []fakeRule // insertion order; handles are stable
	nextHandle  int
	filterChain string // full "nft -a list chain inet filter input" output, "" = absent
	calls       []string
}

type fakeRule struct {
	handle int
	text   string
}

func (f *fakeRunner) Run(_ context.Context, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	join := strings.Join(args, " ")
	switch {
	case join == "list table inet fgpn":
		if !f.tableExists {
			return "", fmt.Errorf("table does not exist")
		}
		return "table inet fgpn {\n}\n", nil
	case join == "add table inet fgpn":
		if f.tableExists {
			return "", fmt.Errorf("table already exists")
		}
		f.tableExists = true
		return "", nil
	case join == "list chain inet fgpn input" || strings.HasPrefix(join, "-a list chain inet fgpn input"):
		if !f.tableExists || !f.chainExists {
			return "", fmt.Errorf("chain does not exist")
		}
		var b strings.Builder
		b.WriteString("table inet fgpn {\n\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n")
		for _, r := range f.rules {
			fmt.Fprintf(&b, "\t\t%s # handle %d\n", r.text, r.handle)
		}
		b.WriteString("\t}\n}\n")
		return b.String(), nil
	case strings.HasPrefix(join, "add chain inet fgpn input"):
		if !f.tableExists {
			return "", fmt.Errorf("table does not exist")
		}
		f.chainExists = true
		return "", nil
	case strings.HasPrefix(join, "insert rule inet fgpn input "):
		if !f.chainExists {
			return "", fmt.Errorf("chain does not exist")
		}
		f.nextHandle++
		f.rules = append([]fakeRule{{handle: f.nextHandle, text: strings.TrimPrefix(join, "insert rule inet fgpn input ")}}, f.rules...)
		return "", nil
	case strings.HasPrefix(join, "add rule inet fgpn input "):
		if !f.chainExists {
			return "", fmt.Errorf("chain does not exist")
		}
		f.nextHandle++
		f.rules = append(f.rules, fakeRule{handle: f.nextHandle, text: strings.TrimPrefix(join, "add rule inet fgpn input ")})
		return "", nil
	case strings.HasPrefix(join, "delete rule inet fgpn input handle "):
		h, err := strconv.Atoi(strings.TrimPrefix(join, "delete rule inet fgpn input handle "))
		if err != nil {
			return "", fmt.Errorf("no such rule")
		}
		for i, r := range f.rules {
			if r.handle == h {
				f.rules = append(f.rules[:i], f.rules[i+1:]...)
				return "", nil
			}
		}
		return "", fmt.Errorf("no such rule")
	case strings.HasPrefix(join, "-a list chain inet filter input"):
		if f.filterChain == "" {
			return "", fmt.Errorf("chain does not exist")
		}
		return f.filterChain, nil
	}
	return "", fmt.Errorf("unexpected nft call: %s", join)
}

func (f *fakeRunner) writeCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "insert rule ") || strings.HasPrefix(c, "add rule ") {
			n++
		}
	}
	return n
}

func (f *fakeRunner) hasRule(substr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rules {
		if strings.Contains(r.text, substr) {
			return true
		}
	}
	return false
}

func TestEnsureIngressRestrictionsFresh(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	changed, err := EnsureIngressRestrictionsWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443, 853}, []int{443})
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("fresh ensure must report changed")
	}
	for _, want := range []string{
		`iif lo accept`,
		`ip saddr 172.22.0.0/16 tcp dport 80 accept`,
		`ip saddr 172.22.0.0/16 tcp dport 443 accept`,
		`ip saddr 172.22.0.0/16 tcp dport 853 accept`,
		`ip saddr 172.22.0.0/16 udp dport 443 accept`,
	} {
		if !f.hasRule(want) {
			t.Errorf("missing rule %q; rules: %v", want, f.rules)
		}
	}
	// No public drop on any gateway/DoT port: the phone reaches
	// the gateway from a public IP (see TestEnsureIngressRestrictionsFreshAddsNoDrops).
	for _, r := range f.rules {
		if strings.Contains(r.text, "drop") {
			t.Errorf("fresh ensure wrote a drop rule: %q", r.text)
		}
	}
	// Second run is a no-op: nothing else is written.
	before := f.writeCalls()
	changed, err = EnsureIngressRestrictionsWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443, 853}, []int{443})
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("second ensure must report unchanged")
	}
	if f.writeCalls() != before {
		t.Fatalf("second ensure wrote rules; calls: %v", f.calls)
	}
}

func TestEnsureIngressRestrictionsSetFormCoverage(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{tableExists: true, chainExists: true}
	// Pre-existing set-form allow covers 80+443; only 853 needs adding.
	f.rules = []fakeRule{{handle: 1, text: `ip saddr 172.22.0.0/16 tcp dport { 80, 443 } accept comment "5gpn-old"`}}
	f.nextHandle = 1
	changed, err := EnsureIngressRestrictionsWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443, 853}, []int{443})
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("missing 853 allow must report changed")
	}
	if !f.hasRule(`tcp dport 853 accept`) {
		t.Error("853 allow was not added")
	}
	// 80/443 must not get a second (duplicate) allow rule.
	n := 0
	for _, r := range f.rules {
		if strings.Contains(r.text, "tcp dport 80 accept") || strings.Contains(r.text, "tcp dport 443 accept") {
			n++
		}
	}
	if n != 0 {
		t.Errorf("set-form coverage must not duplicate 80/443 allows, got %d extra", n)
	}
}

func TestEnsureQUICAcceptAndRestore(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{tableExists: true, chainExists: true}
	// Legacy client reject present (old behaviour).
	f.rules = []fakeRule{{handle: 1, text: `ip saddr 172.22.0.0/16 udp dport 443 reject with icmp port-unreachable comment "5gpn-dns-quic"`}}
	f.nextHandle = 1
	changed, err := EnsureQUICAcceptWithRunner(ctx, f, "172.22.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("QUIC accept must report changed")
	}
	if !f.hasRule(`udp dport 443 accept comment "5gpn-quic-takeover"`) {
		t.Errorf("QUIC accept rule missing; rules: %v", f.rules)
	}
	if f.hasRule(`reject with icmp port-unreachable`) {
		t.Errorf("legacy QUIC reject must be removed; rules: %v", f.rules)
	}
	changed, err = EnsureQUICAcceptWithRunner(ctx, f, "172.22.0.0/16")
	if err != nil || changed {
		t.Fatalf("second QUIC accept = changed %v err %v, want unchanged", changed, err)
	}
	changed, err = RestoreQUICRejectWithRunner(ctx, f, "172.22.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("QUIC restore must report changed")
	}
	if f.hasRule(`comment "5gpn-quic-takeover"`) {
		t.Errorf("QUIC accept must be removed on restore; rules: %v", f.rules)
	}
	if !f.hasRule(`udp dport 443 reject with icmp port-unreachable comment "5gpn-dns-quic"`) {
		t.Errorf("QUIC reject rule missing after restore; rules: %v", f.rules)
	}
	changed, err = RestoreQUICRejectWithRunner(ctx, f, "172.22.0.0/16")
	if err != nil || changed {
		t.Fatalf("second QUIC restore = changed %v err %v, want unchanged", changed, err)
	}
}

func TestLegacyFilterDropWarning(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	// No filter table at all: no warning.
	if w, err := LegacyFilterDropWarningWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443}); err != nil || w != "" {
		t.Fatalf("no filter table = warning %q err %v, want none", w, err)
	}
	// Policy-drop filter table without a client accept: warning.
	f.filterChain = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tiif \"lo\" accept\n\t}\n}\n"
	if w, err := LegacyFilterDropWarningWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443}); err != nil || w == "" {
		t.Fatalf("drop filter without client accept = warning %q err %v, want a warning", w, err)
	}
	// Same table with the client accepts: no warning.
	f.filterChain = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tip saddr 172.22.0.0/16 tcp dport { 80, 443 } accept\n\t}\n}\n"
	if w, err := LegacyFilterDropWarningWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443}); err != nil || w != "" {
		t.Fatalf("drop filter with client accept = warning %q err %v, want none", w, err)
	}
}

func TestEnsureIngressRestrictionsInvalidCIDR(t *testing.T) {
	if _, err := EnsureIngressRestrictionsWithRunner(context.Background(), &fakeRunner{}, "not-a-cidr", []int{80}, nil); err == nil {
		t.Fatal("invalid client CIDR must be an error")
	}
}

// TestEnsureIngressRestrictionsRemovesPublicDrops reproduces the
// 2026-11-28 phone outage: the server's fgpn table (replica below,
// handles as listed by `nft -a list table inet fgpn`) has a public
// drop on every gateway/DoT port, so a phone on a public IP can
// never reach :853/:80/:443. The reconcile must DELETE those drops
// (not re-add them, not leave them) so a gateway restart heals the
// server instead of restoring the outage.
func TestEnsureIngressRestrictionsRemovesPublicDrops(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{tableExists: true, chainExists: true}
	f.rules = []fakeRule{
		{handle: 11, text: `ip saddr 172.22.0.0/16 udp dport 443 accept comment "5gpn-quic-takeover"`},
		{handle: 9, text: `ip saddr 172.22.0.0/16 udp dport 443 accept comment "5gpn-runtime-allow-udp-443"`},
		{handle: 7, text: `ip saddr 172.22.0.0/16 tcp dport 853 accept comment "5gpn-runtime-allow-tcp-853"`},
		{handle: 5, text: `ip saddr 172.22.0.0/16 tcp dport 443 accept comment "5gpn-runtime-allow-tcp-443"`},
		{handle: 3, text: `ip saddr 172.22.0.0/16 tcp dport 80 accept comment "5gpn-runtime-allow-tcp-80"`},
		{handle: 2, text: `iif "lo" accept comment "5gpn-loopback"`},
		{handle: 4, text: `tcp dport 80 drop comment "5gpn-runtime-deny-tcp-80"`},
		{handle: 6, text: `tcp dport 443 drop comment "5gpn-runtime-deny-tcp-443"`},
		{handle: 10, text: `udp dport 443 drop comment "5gpn-runtime-deny-udp-443"`},
		{handle: 12, text: `tcp dport 853 drop comment "5gpn-runtime-deny-tcp-853"`},
	}
	f.nextHandle = 12
	changed, err := EnsureIngressRestrictionsWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443, 853}, []int{443})
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("removing stale public drops must report changed")
	}
	for _, want := range []string{
		`comment "5gpn-runtime-deny-tcp-80"`,
		`comment "5gpn-runtime-deny-tcp-443"`,
		`comment "5gpn-runtime-deny-udp-443"`,
		`comment "5gpn-runtime-deny-tcp-853"`,
	} {
		if f.hasRule(want) {
			t.Errorf("stale public drop %s was not removed; rules: %v", want, f.rules)
		}
	}
	for _, r := range f.rules {
		if strings.Contains(r.text, "drop") {
			t.Errorf("no drop rule may remain on a gateway/DoT port: %q", r.text)
		}
	}
	// Second run is a no-op: nothing else is written.
	before := f.writeCalls()
	changed, err = EnsureIngressRestrictionsWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443, 853}, []int{443})
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("second ensure must report unchanged")
	}
	if f.writeCalls() != before {
		t.Fatalf("second ensure wrote rules; calls: %v", f.calls)
	}
}

// TestEnsureIngressRestrictionsFreshAddsNoDrops: a fresh install
// must never write a public drop on a gateway/DoT port — the phone
// reaches the gateway from a public IP, and abuse is enforced at
// the application layer (DoT rate limit + policy gating, SNI-only
// gateway dial), not by dropping the port.
func TestEnsureIngressRestrictionsFreshAddsNoDrops(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	if _, err := EnsureIngressRestrictionsWithRunner(ctx, f, "172.22.0.0/16", []int{80, 443, 853}, []int{443}); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.rules {
		if strings.Contains(r.text, "drop") {
			t.Errorf("fresh ensure wrote a drop rule: %q", r.text)
		}
	}
	for _, want := range []string{
		`iif lo accept`,
		`ip saddr 172.22.0.0/16 tcp dport 80 accept`,
		`ip saddr 172.22.0.0/16 tcp dport 443 accept`,
		`ip saddr 172.22.0.0/16 tcp dport 853 accept`,
		`ip saddr 172.22.0.0/16 udp dport 443 accept`,
	} {
		if !f.hasRule(want) {
			t.Errorf("missing rule %q; rules: %v", want, f.rules)
		}
	}
}
