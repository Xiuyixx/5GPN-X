package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

var errNoFakeResponse = errors.New("no fake response configured")

// fakeExchanger is an injectable upstream for pipeline tests: no real
// network is involved.
type fakeExchanger struct {
	// handle, when set, answers every exchange.
	handle func(req *mdns.Msg, network, addr string) (*mdns.Msg, error)
	// calls records one entry per exchange.
	mu    sync.Mutex
	calls []fakeCall
	// delays, when set, sleeps before answering per addr.
	delays map[string]time.Duration
}

// Calls returns a snapshot of the recorded exchanges.
func (f *fakeExchanger) Calls() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

type fakeCall struct {
	network string
	addr    string
	qname   string
	hasECS  bool
	ecsIP   string
}

func (f *fakeExchanger) Exchange(ctx context.Context, req *mdns.Msg, network, addr string) (*mdns.Msg, time.Duration, error) {
	call := fakeCall{network: network, addr: addr}
	if len(req.Question) > 0 {
		call.qname = req.Question[0].Name
	}
	if opt := req.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if s, ok := o.(*mdns.EDNS0_SUBNET); ok {
				call.hasECS = true
				call.ecsIP = s.Address.String()
			}
		}
	}
	// The call is recorded only after the exchange completes, so
	// waitForCalls observing N recorded calls implies N completed
	// exchanges (and N handle invocations for counting tests).
	if d, ok := f.delays[addr]; ok {
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(d):
		}
	}
	var resp *mdns.Msg
	var err error
	if f.handle != nil {
		resp, err = f.handle(req, network, addr)
	} else {
		err = errNoFakeResponse
	}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
	return resp, 0, err
}

// fakeAResponse builds a minimal A-answer response for req.
func fakeAResponse(req *mdns.Msg, ip string, ttl uint32) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: ttl},
		A:   net.ParseIP(ip),
	}}
	return resp
}
