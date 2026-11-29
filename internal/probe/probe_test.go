package probe

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/trace"
)

// stubPolicy answers MatchContext from a fixed Decision.
type stubPolicy struct{ dec policy.Decision }

func (s stubPolicy) MatchContext(_ context.Context, _ policy.Target) policy.Decision {
	return s.dec
}

// dialFunc adapts a function to the egress.Dialer interface.
type dialFunc func(context.Context, string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, addr string) (net.Conn, error) {
	return f(ctx, addr)
}

// stubEgress is an Egress backed by a registry plus an optional
// DIRECT dialer override (tests rewrite the dial target to a local
// listener).
type stubEgress struct {
	reg    *egress.Registry
	direct egress.Dialer
}

func (s stubEgress) Get(name string) (egress.Dialer, bool) { return s.reg.Get(name) }
func (s stubEgress) Direct() egress.Dialer {
	if s.direct != nil {
		return s.direct
	}
	return s.reg.Direct()
}
func (s stubEgress) HasProxy() bool { return s.reg.HasProxy() }

func directDecision() policy.Decision {
	return policy.Decision{Action: "DIRECT", Rule: "FINAL", Index: -1}
}

// acceptLoop serves one connection at a time until the listener
// closes; each connection is held briefly then closed.
func acceptLoop(t *testing.T, ln net.Listener) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
}

func TestProbeDirectBareIPSkipsTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptLoop(t, ln)
	p := &Prober{Policy: stubPolicy{directDecision()}, Egress: stubEgress{reg: egress.NewRegistry()}}
	tr := p.Run(context.Background(), ln.Addr().String())
	if !tr.OK() {
		t.Fatalf("bare-IP probe should pass, got:\n%s", tr.String())
	}
	var app *trace.Step
	for i := range tr.Steps {
		if tr.Steps[i].Stage == trace.StageApp {
			app = &tr.Steps[i]
		}
	}
	if app == nil || app.Status != trace.StatusSkipped {
		t.Fatalf("app layer must be skipped for bare IP, steps:\n%s", tr.String())
	}
}

func TestProbeMissingEgressIsExplicitError(t *testing.T) {
	dec := policy.Decision{Action: "gone", Egress: "gone", Rule: "DOMAIN-SUFFIX,example.com", Index: 0}
	p := &Prober{Policy: stubPolicy{dec}, Egress: stubEgress{reg: egress.NewRegistry()}}
	tr := p.Run(context.Background(), "example.com")
	if tr.OK() {
		t.Fatalf("missing exit must fail the probe, got:\n%s", tr.String())
	}
	if !strings.Contains(tr.String(), "出口缺失，已回退 DIRECT") {
		t.Fatalf("missing exit must be explicit, got:\n%s", tr.String())
	}
}

func TestProbeMissingEgressStillDialsViaDirect(t *testing.T) {
	// 5gpn-next semantics: the egress layer fails explicitly, but
	// the dial still runs through the DIRECT fallback, so the
	// trace also shows what the fallback achieves.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptLoop(t, ln)
	dec := policy.Decision{Action: "gone", Egress: "gone", Rule: "DOMAIN-SUFFIX,example.com", Index: 0}
	p := &Prober{Policy: stubPolicy{dec}, Egress: stubEgress{reg: egress.NewRegistry()}}
	tr := p.Run(context.Background(), ln.Addr().String())
	if tr.OK() {
		t.Fatalf("missing exit must fail the probe, got:\n%s", tr.String())
	}
	var egressStep, connectStep *trace.Step
	for i := range tr.Steps {
		switch tr.Steps[i].Stage {
		case trace.StageEgress:
			egressStep = &tr.Steps[i]
		case trace.StageConnect:
			connectStep = &tr.Steps[i]
		}
	}
	if egressStep == nil || egressStep.Status != trace.StatusFail {
		t.Fatalf("egress layer must fail explicitly, got:\n%s", tr.String())
	}
	if connectStep == nil || connectStep.Status != trace.StatusOK {
		t.Fatalf("connect via DIRECT fallback must succeed, got:\n%s", tr.String())
	}
}

func TestProbeBlockReturnsEarly(t *testing.T) {
	dec := policy.Decision{Action: "REJECT", Rule: "DOMAIN,blocked.example", Index: 0}
	p := &Prober{Policy: stubPolicy{dec}, Egress: stubEgress{reg: egress.NewRegistry()}}
	tr := p.Run(context.Background(), "blocked.example")
	if !tr.OK() {
		t.Fatalf("blocked target must not fail the probe, got:\n%s", tr.String())
	}
	if len(tr.Steps) != 3 { // ingress, policy, egress-skipped
		t.Fatalf("block must stop after the egress layer, got %d steps:\n%s", len(tr.Steps), tr.String())
	}
	if tr.Steps[2].Status != trace.StatusSkipped {
		t.Fatalf("egress layer must be skipped for block, got:\n%s", tr.String())
	}
}

func TestProbeNonTLSIsBenign(t *testing.T) {
	// A peer that accepts TCP then closes without speaking TLS:
	// EOF is benign (private protocol), reported as a warning,
	// not a failure.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	// Rewrite the DIRECT dial to the local listener so the probe
	// reaches it while targeting a domain name.
	direct := dialFunc(func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	})
	p := &Prober{Policy: stubPolicy{directDecision()}, Egress: stubEgress{reg: egress.NewRegistry(), direct: direct}}
	tr := p.Run(context.Background(), "example.com")
	if !tr.OK() {
		t.Fatalf("EOF peer must be benign, got:\n%s", tr.String())
	}
	var app *trace.Step
	for i := range tr.Steps {
		if tr.Steps[i].Stage == trace.StageApp {
			app = &tr.Steps[i]
		}
	}
	if app == nil || app.Status != trace.StatusWarn {
		t.Fatalf("app layer must warn on EOF, got:\n%s", tr.String())
	}
}

func TestProbeSkipsTLSForNonTLSPortAndWhatsApp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptLoop(t, ln)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	direct := dialFunc(func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	})
	eg := stubEgress{reg: egress.NewRegistry(), direct: direct}

	// Port 80 is a known non-TLS port.
	p := &Prober{Policy: stubPolicy{directDecision()}, Egress: eg}
	tr := p.Run(context.Background(), "example.com:80")
	if !tr.OK() {
		t.Fatalf("port-80 probe should pass, got:\n%s", tr.String())
	}
	// WhatsApp Noise hosts skip TLS even on 443.
	_ = port
	tr = p.Run(context.Background(), "g.whatsapp.net:443")
	if !tr.OK() {
		t.Fatalf("whatsapp probe should pass, got:\n%s", tr.String())
	}
	var app *trace.Step
	for i := range tr.Steps {
		if tr.Steps[i].Stage == trace.StageApp {
			app = &tr.Steps[i]
		}
	}
	if app == nil || app.Status != trace.StatusSkipped {
		t.Fatalf("whatsapp app layer must be skipped, got:\n%s", tr.String())
	}
}

func TestProbeIPv6FailFastHint(t *testing.T) {
	// An IPv6 literal target against a DIRECT dialer that fails
	// fast with ErrNoIPv6 must surface the fail-fast hint, not a
	// generic "unreachable".
	failFast := dialFunc(func(_ context.Context, _ string) (net.Conn, error) {
		return nil, policy.ErrNoIPv6
	})
	p := &Prober{Policy: stubPolicy{directDecision()}, Egress: stubEgress{reg: egress.NewRegistry(), direct: failFast}}
	tr := p.Run(context.Background(), "[2001:db8::1]:443")
	if tr.OK() {
		t.Fatalf("IPv6 fail-fast probe must fail, got:\n%s", tr.String())
	}
	if !strings.Contains(tr.String(), "快速失败") {
		t.Fatalf("ErrNoIPv6 must surface the fail-fast hint, got:\n%s", tr.String())
	}
}

func TestProbePolicyErrorFailsAtPolicyLayer(t *testing.T) {
	dec := policy.Decision{Err: errors.New("unknown exit \"gone\"")}
	p := &Prober{Policy: stubPolicy{dec}, Egress: stubEgress{reg: egress.NewRegistry()}}
	tr := p.Run(context.Background(), "example.com")
	if tr.OK() {
		t.Fatalf("unresolvable policy must fail, got:\n%s", tr.String())
	}
	if len(tr.Steps) != 2 || tr.Steps[1].Stage != trace.StagePolicy {
		t.Fatalf("failure must stop at the policy layer, got:\n%s", tr.String())
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"https://ipinfo.io/ip":                    "ipinfo.io",
		"http://user:pass@example.com:8080/x?q=1": "example.com:8080",
		"example.com":                             "example.com",
		"  example.com:443  ":                     "example.com:443",
		"[2001:db8::1]:443":                       "[2001:db8::1]:443",
		"https://[2001:db8::1]/path":              "[2001:db8::1]",
	}
	for in, want := range cases {
		if got := NormalizeTarget(in); got != want {
			t.Errorf("NormalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}
