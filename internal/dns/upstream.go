package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// Exchanger is one DNS query against one upstream over one transport.
// It exists so tests can inject a fake without touching the network;
// production code uses DNSExchanger (miekg/dns).
type Exchanger interface {
	Exchange(ctx context.Context, req *mdns.Msg, network, addr string) (*mdns.Msg, time.Duration, error)
}

// DNSExchanger is the production Exchanger: a miekg/dns client per
// transport, UDP for races and TCP for the diagnostic forwarder.
type DNSExchanger struct {
	udp *mdns.Client
	tcp *mdns.Client
}

// NewDNSExchanger builds the production exchanger.
func NewDNSExchanger() *DNSExchanger {
	return &DNSExchanger{
		udp: &mdns.Client{Net: "udp", Timeout: 4 * time.Second},
		tcp: &mdns.Client{Net: "tcp", Timeout: 4 * time.Second},
	}
}

func (e *DNSExchanger) Exchange(ctx context.Context, req *mdns.Msg, network, addr string) (*mdns.Msg, time.Duration, error) {
	client := e.udp
	if network == "tcp" {
		client = e.tcp
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, 0, fmt.Errorf("invalid DNS upstream %q", addr)
	}
	return client.ExchangeContext(ctx, req, addr)
}

// upstreamAddr renders a bare IP as "ip:53" (bracketed for IPv6);
// an entry that already carries a port is passed through unchanged.
func upstreamAddr(ip string) string {
	if _, _, err := net.SplitHostPort(ip); err == nil {
		return ip
	}
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:53"
	}
	return ip + ":53"
}

// ECS subnet masks attached to upstream queries (B2): Google
// Public DNS REFUSEs ECS prefixes longer than /24 (IPv4) / /56
// (IPv6) — 8.8.8.8 returned REFUSED for 20/20 queries carrying
// ECS /32 (acceptance §6 B2). /24 and /56 are the longest
// prefixes the major public resolvers accept (RFC 7871 §7.1:
// resolvers may refuse overly specific ECS).
const (
	ecsNetmaskV4 = 24
	ecsNetmaskV6 = 56
)

// withECS returns a copy of req with an EDNS Client Subnet option
// for subnet attached. The Go net.Resolver cannot emit EDNS0 ECS,
// so the DoT layer attaches it to its own upstream queries (the
// domestic subnet 139.226.48.1 by default). An empty subnet returns
// req unchanged.
//
// RFC 6891 allows at most one OPT record per message, so a request
// that already carries EDNS0 (every real stub resolver does) has
// the ECS option appended to its existing OPT — its UDP size and
// DO bit are preserved — and a new OPT is created only when the
// request has none. (The old code unconditionally SetEdns0'd a
// second OPT, which strict upstreams answer with FORMERR.)
func withECS(req *mdns.Msg, subnet string) *mdns.Msg {
	if subnet == "" {
		return req
	}
	ip := net.ParseIP(subnet)
	if ip == nil {
		return req
	}
	out := req.Copy()
	opt := out.IsEdns0()
	if opt == nil {
		out.SetEdns0(1232, false)
		opt = out.IsEdns0()
		if opt == nil {
			return req
		}
	}
	ecs := &mdns.EDNS0_SUBNET{Code: mdns.EDNS0SUBNET, SourceNetmask: ecsNetmaskV4, SourceScope: 0, Address: ip}
	if ip.To4() == nil {
		ecs.Family = 2
		ecs.SourceNetmask = ecsNetmaskV6
	} else {
		ecs.Family = 1
	}
	// At most one EDNS0_SUBNET may be present: when the client
	// already sent one, replace it in place instead of appending
	// a second (strict upstreams answer a doubled ECS with
	// FORMERR).
	for i, o := range opt.Option {
		if _, ok := o.(*mdns.EDNS0_SUBNET); ok {
			opt.Option[i] = ecs
			return out
		}
	}
	opt.Option = append(opt.Option, ecs)
	return out
}
