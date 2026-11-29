package runtime

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

func TestDialUsesAppDirectAndDefaultExit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		if c != nil {
			_, _ = io.Copy(c, c)
			_ = c.Close()
		}
	}()
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	cfg.Final = "WTT"
	cfg.Apps["chatgpt"] = "DIRECT"
	m := manage.New(cfg, "")
	r := New(m)
	r.Register("DIRECT", egress.NewDirectDialer())
	if _, err := r.Dial(context.Background(), "chatgpt", "api.openai.com", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Dial(context.Background(), "", "example.net", ln.Addr().String()); err == nil {
		t.Fatal("missing default dialer accepted")
	}
}

func TestDialRejectsBlockedRule(t *testing.T) {
	cfg := config.Default()
	cfg.Rules = []string{"DOMAIN-SUFFIX,bad.example,REJECT"}
	m := manage.New(cfg, "")
	r := New(m)
	r.Register("DIRECT", egress.NewDirectDialer())
	if _, err := r.Dial(context.Background(), "", "bad.example:443", "127.0.0.1:1"); err == nil {
		t.Fatal("blocked target dialed")
	}
}

func TestChainEndToEnd(t *testing.T) {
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
			_, _ = io.Copy(c, c)
			_ = c.Close()
		}
	}()
	cfg := config.Default()
	cfg.Final = "HK"
	// Canonical actions (fix13): the policy map is gone, so the
	// old category targets (AI/LAN/Ads) are written as the
	// actions they meant. "Nope" names no exit in the chain's
	// ExitExists, so it stays an unresolvable error rule.
	table, err := rules.ParseTable([]string{
		"DOMAIN-SUFFIX,example.com,direct",
		"IP-CIDR,10.0.0.0/8,direct",
		"DOMAIN-SUFFIX,blocked.example,block",
		"DOMAIN-SUFFIX,unresolvable.example,proxy:Nope",
		"FINAL,WTT",
	}, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng := policy.NewChain(cfg, policy.ChainOptions{
		Table:      table,
		ExitExists: func(name string) bool { return name == "WTT" || name == "HK" },
	})
	m := manage.New(cfg, "")
	r := NewWithDecider(m, eng)
	r.Register("DIRECT", egress.NewDirectDialer())
	addr := ln.Addr().String()
	// Rule match -> direct dialer.
	if _, err := r.Dial(context.Background(), "", "www.example.com", addr); err != nil {
		t.Fatalf("Dial example.com: %v", err)
	}
	// IP literal -> IP chain -> DIRECT dialer.
	if _, err := r.DialIP(context.Background(), "", netip.MustParseAddr("10.1.2.3"), addr); err != nil {
		t.Fatalf("DialIP 10.1.2.3: %v", err)
	}
	// Decide() routes an IP-literal addr through the IP chain.
	if d := r.Decide("", "", "10.1.2.3:443"); d.Action != "DIRECT" {
		t.Fatalf("Decide IP literal -> %q", d.Action)
	}
	// Blocked rule -> error, no dial.
	if _, err := r.Dial(context.Background(), "", "blocked.example", addr); err == nil {
		t.Fatal("blocked domain dialed")
	}
	// Unresolvable target -> error, no dial.
	if _, err := r.Dial(context.Background(), "", "unresolvable.example", addr); err == nil {
		t.Fatal("unresolvable target dialed")
	}
	// No rule matches -> FINAL (WTT) -> no dialer registered -> error.
	if _, err := r.Dial(context.Background(), "", "other.example", addr); err == nil {
		t.Fatal("missing dialer accepted")
	}
	// Registering the WTT dialer makes the default work.
	r.Register("WTT", egress.NewDirectDialer())
	if _, err := r.Dial(context.Background(), "", "other.example", addr); err != nil {
		t.Fatalf("Dial other.example after registering WTT: %v", err)
	}
	// SetDecider swaps the chain.
	eng2 := policy.NewChain(cfg, policy.ChainOptions{
		Table:      table,
		ExitExists: func(name string) bool { return name == "WTT" || name == "HK" },
	})
	r.SetDecider(eng2)
	if _, err := r.Dial(context.Background(), "", "www.example.com", addr); err != nil {
		t.Fatalf("Dial after SetDecider: %v", err)
	}
}
