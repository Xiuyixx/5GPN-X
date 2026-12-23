package install

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	mdns "github.com/miekg/dns"
)

type mailUpstream struct{}

func (mailUpstream) Exchange(_ context.Context, q *mdns.Msg, _, _ string) (*mdns.Msg, time.Duration, error) {
	r := new(mdns.Msg).SetReply(q)
	r.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120}, A: net.ParseIP("93.184.216.34")}}
	return r, 0, nil
}

// Exercise the actual policy, not a fake decider with different mail rules.
func TestMailDNS(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1", Type: "socks5"})
	cfg.Apps["google"] = "node1"
	eng, err := policy.Compile(policy.CompileOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	p, err := dns.NewPipeline(dns.Config{Engine: eng, GatewayIP: "172.22.0.1", PublicGatewayIP: "203.0.113.5", LocalUpstreams: []string{"1.1.1.1"}}, mailUpstream{})
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"172.22.1.2", "198.51.100.7"} {
		for _, host := range []string{"imap.gmail.com", "smtp.gmail.com", "pop.gmail.com", "imap.googlemail.com", "smtp.googlemail.com", "pop.googlemail.com", "imap.mail.me.com", "smtp.mail.me.com", "outlook.office365.com", "smtp-mail.outlook.com", "smtp.office365.com"} {
			w := &testResponseWriter{remote: &net.TCPAddr{IP: net.ParseIP(client)}}
			p.ServeDNS(w, new(mdns.Msg).SetQuestion(host+".", mdns.TypeA))
			if len(w.msgs) != 1 || len(w.msgs[0].Answer) != 1 || w.msgs[0].Answer[0].(*mdns.A).A.String() != "93.184.216.34" {
				t.Errorf("%s %s: expected upstream address, got %v", client, host, w.msgs)
			}
		}
	}
}
