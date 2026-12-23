package dns

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
	mdns "github.com/miekg/dns"
)

// QType constants for the rejected types (template reject_aaaa).
const (
	QTypeAAAA  = mdns.TypeAAAA  // 28
	QTypeHTTPS = mdns.TypeHTTPS // 65
	QTypeSVCB  = mdns.TypeSVCB  // 64
)

// Pipeline is the DNS decision pipeline (P4, 5gpn-next dot.go model):
// one policy.Engine decision (P1) + a bounded, singleflight upstream
// cache + the miekg/dns ServeDNS handler. Use NewPipeline; the zero
// value is not usable.
//
// ServeDNS implements the dot.go handle() flow:
//
//	AAAA / HTTPS / SVCB           -> NODATA (IPv4-only)
//	public DoT source, non-A      -> REFUSED (no policy decision)
//	public DoT source, A          -> the full policy flow, as for
//	                               clients (5gpn-next
//	                               realIPForClient): explicit
//	                               direct -> real upstream IP;
//	                               proxy / FINAL -> synthesised
//	                               PUBLIC gateway IP; block ->
//	                               NXDOMAIN. The per-IP rate limit
//	                               (D7-01) only bounds queries
//	                               that actually need an upstream
//	                               lookup: locally answerable
//	                               queries (NODATA, short-circuit
//	                               synthesis, block) are exempt,
//	                               or the limiter would REFUSED
//	                               the very synthesis that pulls
//	                               phone traffic into the gateway.
//	172.22 client source, A       -> ShortCircuit; block -> NXDOMAIN;
//	                               explicit direct -> real upstream IP;
//	                               anything else -> synthesised
//	                               IN-NETWORK gateway IP (TTL 60,
//	                               Authoritative)
//
// The plaintext listener (:5353) runs the same pipeline with
// Plaintext set: loopback diagnostics only — always the real
// upstream answer, never synthesised, no client gate.
type Pipeline struct {
	cfg Config
	// Engine is the single policy engine (P1) behind the Decider
	// interface. EngineFunc, when set, is re-read on every query
	// so a hot reload reaches DoT without restarting the server.
	Engine     Decider
	EngineFunc func() Decider
	// Plaintext selects the loopback diagnostic semantics (see above).
	Plaintext bool
	// OnRewrite is called when an A record is synthesised to the
	// gateway IP, with the querying client IP and the rewritten
	// domain. The ingress hint table hooks in here (its Record
	// method has exactly this signature) so a later TCP connection
	// from the same client can fall back to the hint when SNI/Host
	// sniffing fails (e.g. WhatsApp Noise traffic). Nil means no
	// recording. It is only called for a synthesis that is actually
	// answered, never for rejects or upstream resolutions.
	OnRewrite func(clientIP net.IP, host string)
	// OnDecision records the policy decision distribution (may be nil).
	OnDecision func(qname, action string)
	// OnResponse runs only after a response was successfully written
	// back to the client (may be nil).
	OnResponse func(qname, action string)
	// OnUpstream reports each real upstream query (cache hits do not
	// count): ok + elapsed milliseconds (may be nil).
	OnUpstream func(ok bool, ms int64)
	// OnRateLimit, when set, is called for each public-source query
	// refused by the per-IP rate limiter (observability; the count
	// is also available via PublicRateLimited). May be nil.
	OnRateLimit func(clientIP net.IP)
	// Logf receives one structured line per DoT query (D7-02):
	// client IP, qname, qtype, decision, rcode and answer. Nil
	// means log.Printf (logging is on by default — without it a
	// phone that never reaches the gateway leaves no trace at
	// all). Set to a discard func to silence it.
	Logf func(format string, args ...any)

	state      *upstreamState
	privateNet *net.IPNet
	gatewayIP  net.IP
	// publicGatewayIP is the synthesis address for public
	// (non-172.22) sources: the gateway's public IP, which the
	// phone can route to. Resolved in NewPipeline from
	// cfg.PublicGatewayIP, falling back to GatewayIP when unset,
	// so a config naming only the in-network gateway keeps the
	// old single-address behaviour.
	publicGatewayIP net.IP
	// publicGatewayIPFallback is true when publicGatewayIP fell
	// back to GatewayIP (D7-08): the public synthesis address is
	// then an in-network address the phone cannot route to, so
	// construction logs a startup warning and the status
	// surface (PublicGatewayIPFallback) says so explicitly.
	publicGatewayIPFallback bool
	// limiter bounds public-source DoT queries per source IP (B1).
	limiter *publicRateLimiter
}

// upstreamState is the lookup state shared by the DoT and plaintext
// pipelines of one Server: one bounded cache, one singleflight table,
// one exchanger.
type upstreamState struct {
	exchanger    Exchanger
	cache        *Cache
	flightMu     sync.Mutex
	flights      map[string]*inflight
	gcOnce       sync.Once
	hits, misses atomic.Uint64
}

type inflight struct {
	done chan struct{}
	resp *mdns.Msg
	err  error
}

// NewPipeline builds a pipeline from cfg (defaults applied). A nil
// exchanger uses the production DNSExchanger. The engine comes from
// cfg.Engine / cfg.EngineFunc (see Config).
func NewPipeline(cfg Config, exchanger Exchanger) (*Pipeline, error) {
	if exchanger == nil {
		exchanger = NewDNSExchanger()
	}
	// The effective static upstream list is computed from the raw
	// cfg, before WithDefaults fills Local/RemoteUpstreams with
	// their defaults (which would hide an explicit Upstream list).
	staticUpstreams := computeUpstreams(cfg)
	cfg = cfg.WithDefaults()
	_, privateNet, err := net.ParseCIDR(cfg.PrivateCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid private client CIDR %q: %w", cfg.PrivateCIDR, err)
	}
	p := &Pipeline{
		cfg:        cfg,
		Engine:     cfg.Engine,
		EngineFunc: cfg.EngineFunc,
		state: &upstreamState{
			exchanger: exchanger,
			cache:     NewCache(DefaultDOTCacheSize),
			flights:   map[string]*inflight{},
		},
		privateNet:              privateNet,
		gatewayIP:               net.ParseIP(cfg.GatewayIP),
		publicGatewayIP:         publicGatewayIP(cfg),
		publicGatewayIPFallback: cfg.PublicGatewayIP == "",
		limiter:                 newPublicRateLimiter(cfg.PublicRatePerMin, cfg.PublicRateBurst),
	}
	if p.Logf == nil {
		p.Logf = log.Printf
	}
	// D7-08: a missing public_gateway_ip silently synthesising
	// the in-network GatewayIP to public sources is a silent
	// failure (the phone cannot route to 172.22.0.1) — warn at
	// startup so it is visible before the phone reports "no
	// network".
	if p.publicGatewayIPFallback {
		p.logf("dns: WARNING: public_gateway_ip is not configured; public DoT sources will be synthesised to GatewayIP %s, which public clients cannot route to — set dns.public_gateway_ip to the gateway's public IP", p.publicGatewayIP)
	}
	// The static race list replaces cfg.Upstream so upstreams()
	// serves it when no UpstreamFunc is wired.
	p.cfg.Upstream = staticUpstreams
	return p, nil
}

// publicGatewayIP resolves the synthesis address for public
// sources from cfg (already defaulted): the configured public
// gateway IP when set and IPv4, else the in-network GatewayIP.
// Config validation rejects a non-IPv4 PublicGatewayIP, so a set
// value always parses here; the To4 check is the backstop for
// callers that build a Pipeline without validating.
func publicGatewayIP(cfg Config) net.IP {
	if cfg.PublicGatewayIP != "" {
		if ip := net.ParseIP(cfg.PublicGatewayIP); ip != nil && ip.To4() != nil {
			return ip
		}
	}
	return net.ParseIP(cfg.GatewayIP)
}

// gatewayIPFor returns the synthesis address for a query.
// When a public gateway IP is configured it is the synthesis
// address for every source, not just public ones. The in-network
// GatewayIP (172.22.0.1) is only assigned on a true intranet
// gateway; on a public deployment the server has no 172.22.0.1
// interface at all, so a 172.22 source (carrier CGNAT, e.g.
// 172.22.2.87) handed 172.22.0.1 gets a dead IP it cannot route
// to and never reaches the gateway — the phone queries DoT
// fine but makes zero takeover connections. Only when no public
// gateway IP is configured (pure intranet deployment,
// publicGatewayIPFallback) do 172.22 clients get the in-network
// GatewayIP.
func (p *Pipeline) gatewayIPFor(public bool) net.IP {
	if !p.publicGatewayIPFallback && p.publicGatewayIP != nil {
		return p.publicGatewayIP
	}
	if public && p.publicGatewayIP != nil {
		return p.publicGatewayIP
	}
	return p.gatewayIP
}

// computeUpstreams resolves the static race list from the raw cfg
// (D29, 5gpn-next): the domestic leg only — LocalUpstreams when
// set, else the domestic defaults (223.5.5.5 + 119.29.29.29).
// RemoteUpstreams and the merged Upstream list never enter the
// race: they are kept for --set-dns display / diagnosis only.
// A config whose only upstream list is the legacy merged/remote
// one (e.g. migrated from .remote_dns) therefore still races
// domestic resolvers, not the foreign list it carries.
func computeUpstreams(cfg Config) []string {
	var out []string
	seen := map[string]bool{}
	add := func(items []string) {
		for _, item := range items {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			addr := upstreamAddr(item)
			if !seen[addr] {
				seen[addr] = true
				out = append(out, addr)
			}
		}
	}
	add(cfg.LocalUpstreams)
	if len(out) == 0 {
		add(DefaultLocalUpstreams)
	}
	return out
}

// clonePlaintext returns a second pipeline sharing this one's lookup
// state (cache, singleflight, exchanger) and engine, but with the
// loopback diagnostic semantics. The Server installs it on the
// plaintext listener.
func (p *Pipeline) clonePlaintext() *Pipeline {
	q := *p
	q.Plaintext = true
	return &q
}

// normalizeDomain lower-cases a query name and strips its trailing
// dot (the old sets.go helper, kept: the cache key and ServeDNS
// both need it).
func normalizeDomain(name string) string {
	return ruleset.NormalizeHost(name)
}

// engine resolves the live policy engine for this query
// (EngineFunc wins: it re-reads the manager's current engine, so
// hot reloads reach DoT without a restart).
func (p *Pipeline) engine() Decider {
	if p.EngineFunc != nil {
		return p.EngineFunc()
	}
	return p.Engine
}

// upstreams returns the live race list: UpstreamFunc wins (the
// runtime wires it to the manager snapshot's domestic leg, so
// --set-dns takes effect without a restart), else the static list
// computed at construction. Both paths are domestic-only (D29).
func (p *Pipeline) upstreams() []string {
	if p.cfg.UpstreamFunc != nil {
		if list := computeUpstreams(Config{
			LocalUpstreams: p.cfg.UpstreamFunc(),
		}); len(list) > 0 {
			return list
		}
	}
	return p.cfg.Upstream
}

func (p *Pipeline) ecsIP() string {
	if p.cfg.DisableECS {
		return ""
	}
	return p.cfg.ECSIP
}

// StartGC starts the 2-minute cache GC loop (shared state: starting
// it twice is a no-op). The Server calls it from Serve.
func (p *Pipeline) StartGC(ctx context.Context) {
	p.state.gcOnce.Do(func() {
		go func() {
			t := time.NewTicker(2 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					p.state.cache.PurgeExpired()
				}
			}
		}()
	})
}

func (p *Pipeline) report(qname, action string) {
	if p.OnDecision != nil {
		p.OnDecision(qname, action)
	}
}

// logf emits one DoT diagnostic line (nil Logf discards it).
func (p *Pipeline) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// logQuery records one answered (or refused/failed) DoT query
// (D7-02): client IP, qname, qtype, decision, rcode and the
// answer. This is the only place the gateway can see whether the
// phone is actually querying DoT, what it asks, and what it gets.
func (p *Pipeline) logQuery(clientIP net.IP, qname string, qtype uint16, decision, rcode, answer string) {
	p.logf("dns: query client=%s qname=%s qtype=%s decision=%s rcode=%s answer=%s",
		clientIP, qname, mdns.TypeToString[qtype], decision, rcode, answer)
}

// answerSummary renders the A records of a response for the query
// log (at most a few addresses; "" when there are none).
func answerSummary(m *mdns.Msg) string {
	if m == nil {
		return ""
	}
	var ips []string
	for _, rr := range m.Answer {
		if a, ok := rr.(*mdns.A); ok {
			ips = append(ips, a.A.String())
		}
		if len(ips) >= 4 {
			break
		}
	}
	return strings.Join(ips, ",")
}

// writeResponse writes m and, only on success, reports the response.
func (p *Pipeline) writeResponse(w mdns.ResponseWriter, m *mdns.Msg, qname, action string, clientIP net.IP, qtype uint16) {
	if err := w.WriteMsg(m); err != nil {
		p.logQuery(clientIP, qname, qtype, action, "write-error", err.Error())
		return
	}
	p.logQuery(clientIP, qname, qtype, action, mdns.RcodeToString[m.Rcode], answerSummary(m))
	if p.OnResponse != nil {
		p.OnResponse(qname, action)
	}
}

// refuse writes a REFUSED response for req and logs it.
func (p *Pipeline) refuse(w mdns.ResponseWriter, req *mdns.Msg, clientIP net.IP, qname string, qtype uint16, decision string) {
	m := new(mdns.Msg)
	m.SetRcode(req, mdns.RcodeRefused)
	if err := w.WriteMsg(m); err == nil {
		p.logQuery(clientIP, qname, qtype, decision, "REFUSED", "")
	}
	if p.OnResponse != nil {
		p.OnResponse(qname, decision)
	}
}

func remoteIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return net.ParseIP(host)
	}
	return nil
}

func (p *Pipeline) isClient(ip net.IP) bool {
	if p.privateNet == nil || ip == nil {
		return false
	}
	return p.privateNet.Contains(ip)
}

// allowPublic reports whether a public-source query from ip may
// proceed under the per-IP rate limit. A nil limiter (only the
// zero Pipeline, which NewPipeline never returns) allows.
func (p *Pipeline) allowPublic(ip net.IP) bool {
	if p.limiter == nil {
		return true
	}
	return p.limiter.allow(ip.String())
}

// PublicRateLimited returns the number of public-source queries
// refused by the per-IP rate limiter since construction
// (observability for the B1 anti-abuse limit).
func (p *Pipeline) PublicRateLimited() uint64 {
	if p.limiter == nil {
		return 0
	}
	return p.limiter.limitedCount()
}

// PublicGatewayIP returns the synthesis address currently used for
// public sources (D7-08 status surface).
func (p *Pipeline) PublicGatewayIP() net.IP { return p.publicGatewayIP }

// PublicGatewayIPFallback reports whether PublicGatewayIP fell back
// to GatewayIP because dns.public_gateway_ip is unset (D7-08).
func (p *Pipeline) PublicGatewayIPFallback() bool { return p.publicGatewayIPFallback }

// ServeDNS implements mdns.Handler: the 5gpn-next dot.go handle()
// flow for DoT, and the loopback diagnostic flow for plaintext.
func (p *Pipeline) ServeDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	if len(req.Question) == 0 {
		mdns.HandleFailed(w, req)
		return
	}
	q := req.Question[0]
	name := normalizeDomain(q.Name)
	clientIP := remoteIP(w.RemoteAddr())
	fromClient := p.Plaintext || p.isClient(clientIP)
	// publicDoT is a non-client source on the DoT listener: the
	// phone's carrier IP (H-B), loopback, or any other public
	// source. It gets the same per-decision answers as a client
	// (5gpn-next realIPForClient), with synthesised answers
	// pointing at the public gateway IP it can route to — never
	// the old blanket REFUSED, and never an open resolver: the
	// per-IP rate limit above still bounds it, non-A types are
	// still REFUSED, and an upstream answer is only ever handed
	// out for an explicit direct decision.
	publicDoT := !p.Plaintext && !fromClient

	// D7-01: NO rate-limit gate here. The limiter only bounds
	// queries that need an upstream lookup (applied below, just
	// before lookup): locally answerable queries — NODATA,
	// short-circuit synthesis, block — are exempt, or a phone
	// burning its burst on A+AAAA+HTTPS triplets would get its
	// proxy synthesis REFUSED too and never reach the gateway.
	// AAAA / HTTPS / SVCB: NODATA for every DoT source (IPv4-only
	// gateway: a real IPv6 answer would win the client's Happy
	// Eyeballs race and bypass the gateway entirely). This reveals
	// nothing about the name, so public sources get it too — a
	// REFUSED here would make the phone's resolver treat the
	// resolver itself as broken.
	if q.Qtype == QTypeAAAA || q.Qtype == QTypeHTTPS || q.Qtype == QTypeSVCB {
		m := new(mdns.Msg)
		m.SetReply(req)
		m.Authoritative = true
		p.writeResponse(w, m, name, "nodata", clientIP, q.Qtype)
		return
	}

	// Non-A types from public sources get REFUSED: there is no
	// policy decision to answer them with, and forwarding them
	// upstream would be a general-purpose resolver.
	if publicDoT && q.Qtype != mdns.TypeA {
		p.refuse(w, req, clientIP, name, q.Qtype, "refused-non-a")
		return
	}

	// Plaintext (:5353, loopback diagnostics): always the real
	// upstream answer, never synthesised, no policy.
	if p.Plaintext {
		resp, err := p.lookup(req, name, q.Qtype == mdns.TypeA)
		if err != nil || resp == nil {
			p.logQuery(clientIP, name, q.Qtype, "direct", "SERVFAIL", "")
			mdns.HandleFailed(w, req)
			return
		}
		resp.Id = req.Id
		p.writeResponse(w, resp, name, "direct", clientIP, q.Qtype)
		return
	}

	// Non-A types go straight upstream, no policy.
	if q.Qtype != mdns.TypeA {
		resp, err := p.lookup(req, name, false)
		if err != nil || resp == nil {
			p.logQuery(clientIP, name, q.Qtype, "forward", "SERVFAIL", "")
			mdns.HandleFailed(w, req)
			return
		}
		resp.Id = req.Id
		p.writeResponse(w, resp, name, "forward", clientIP, q.Qtype)
		return
	}

	eng := p.engine()
	if eng == nil {
		// No engine wired: fail closed rather than resolving
		// open-ended (the old no-engine "resolve remotely, never
		// synthesise" fallback was an open resolver). A public
		// source gets REFUSED, a client SERVFAIL.
		if publicDoT {
			p.refuse(w, req, clientIP, name, q.Qtype, "refused-no-engine")
			return
		}
		p.logQuery(clientIP, name, q.Qtype, "error", "SERVFAIL", "")
		mdns.HandleFailed(w, req)
		return
	}

	// Pure-domain short-circuit first: block/proxy hits answer
	// without an upstream query (no leak, no RTT, no poisoning).
	dec, shortCircuit := eng.ShortCircuit(name, 443)

	var (
		resolved   *mdns.Msg
		resolveErr error
	)
	if !shortCircuit || dec.RealIP() {
		// D7-01: the rate limit applies here, and only here —
		// this branch is the only one that spends an upstream
		// query. A public source over the limit is REFUSED and
		// counted (PublicRateLimited / OnRateLimit); a
		// short-circuit proxy/block answer above never reaches
		// this gate.
		if publicDoT && !p.allowPublic(clientIP) {
			p.refuse(w, req, clientIP, name, q.Qtype, "rate-limited")
			if p.OnRateLimit != nil {
				p.OnRateLimit(clientIP)
			}
			p.report(name, "rate-limited")
			return
		}
		resolved, resolveErr = p.lookup(req, name, true)
		if !shortCircuit {
			if resolved != nil {
				// Second net: decide with the real answer's
				// addresses (GEOIP,cn catches domains missing
				// from cn-domain). The addresses pass the
				// poison filter first (P15): a private IP in
				// an upstream answer is never a real IP.
				dec = eng.DecideResolved(name, 443, answerAddrsForPolicy(name, resolved))
			} else {
				// D7-05 (=P7): resolution failed — fall back
				// to a pure-domain decision (DecideResolved
				// with no addresses), exactly like upstream
				// pol.Match. No second resolution: the old
				// Decide() re-resolved (up to 350ms) and could
				// flip the decision to a direct hit with no
				// answer to hand back (SERVFAIL instead of a
				// FINAL synthesis).
				dec = eng.DecideResolved(name, 443, nil)
			}
		}
	}

	// An error decision (rule matched but its target cannot be
	// resolved) fails closed: never synthesise, never answer real.
	if dec.Err != nil {
		p.logQuery(clientIP, name, q.Qtype, "error", "SERVFAIL", "")
		mdns.HandleFailed(w, req)
		p.report(name, "error")
		return
	}

	// No B1-style policy gate here anymore: a public source runs
	// the same full flow as a client (5gpn-next realIPForClient).
	// An explicit direct hit (Decision.RealIP — Index >= 0, or
	// the mode short-circuit, which policy documents as explicit
	// like a rule hit) answers with the real upstream IP; a proxy
	// hit or a FINAL fallthrough (Index -1) is synthesised to
	// the gateway IP below — per source, so the phone gets the
	// public gateway IP it can route to. The old gate REFUSED
	// every FINAL public query, which darkened all foreign sites
	// on the phone (21:52 ip.skk.moe: cloudflare/discord/visa/x/
	// medium/chatgpt all without IP). The anti-open-resolver
	// control is now the per-IP rate limit above, plus: non-A
	// public types are still REFUSED, and an upstream answer is
	// only handed out for an explicit direct decision — a
	// synthesised answer never leaks the real IP. Note the
	// resolution above still runs first on purpose: the GEOIP
	// second net needs the real upstream answer to decide.
	if dec.IsBlock() {
		m := new(mdns.Msg)
		m.SetRcode(req, mdns.RcodeNameError)
		p.writeResponse(w, m, name, "block", clientIP, q.Qtype)
		p.report(name, "block")
		return
	}

	if dec.RealIP() {
		if resolveErr != nil || resolved == nil {
			p.logQuery(clientIP, name, q.Qtype, "direct", "SERVFAIL", "")
			mdns.HandleFailed(w, req)
		} else {
			resolved.Id = req.Id
			p.writeResponse(w, resolved, name, "direct", clientIP, q.Qtype)
		}
		p.report(name, "direct")
		return
	}

	// Proxy, and FINAL direct (Index == -1): synthesise the
	// gateway IP — the public gateway address whenever one is
	// configured (gatewayIPFor), else the in-network address.
	// A 172.22 source on a public deployment cannot route to
	// 172.22.0.1 (the server has no such interface), so handing
	// it that address would be a dead IP and the phone would
	// never reach the gateway. FINAL direct must NOT return a
	// real IP — its meaning is "unmatched traffic leaves via
	// the gateway", and the phone would direct-connect it.
	synthIP := p.gatewayIPFor(publicDoT)
	if synthIP == nil {
		p.logQuery(clientIP, name, q.Qtype, "proxy", "SERVFAIL", "")
		mdns.HandleFailed(w, req)
		p.report(name, "error")
		return
	}
	if p.OnRewrite != nil {
		p.OnRewrite(clientIP, name)
	}
	m := new(mdns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	m.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: uint32(DefaultSynthesizeTTL)},
		A:   synthIP,
	}}
	p.writeResponse(w, m, name, "proxy", clientIP, q.Qtype)
	p.report(name, "proxy")
}

// CacheCounts counts one outcome per lookup, including misses coalesced
// by singleflight. Both listeners share these cumulative counters.
func (p *Pipeline) CacheCounts() (hits, misses uint64) {
	if p.state == nil {
		return 0, 0
	}
	return p.state.hits.Load(), p.state.misses.Load()
}

// lookup resolves req through the bounded cache + singleflight,
// racing all configured upstreams. requireAnswer (A queries) means
// an empty NOERROR answer does not count: it is skipped and the
// next upstream is tried, and if every upstream answers empty the
// lookup fails (SERVFAIL) instead of handing the phone an empty
// answer and caching it.
func (p *Pipeline) lookup(req *mdns.Msg, qname string, requireAnswer bool) (*mdns.Msg, error) {
	qtype := req.Question[0].Qtype
	// Snapshot once: an old race completing after reload must publish only
	// under the resolver list it actually queried.
	upstreams := p.upstreams()
	key := strings.Join(upstreams, "\x00") + "\x00" + CacheKey(qname, qtype, req.Question[0].Qclass)

	if hit, ok := p.state.cache.Get(key); ok {
		p.state.hits.Add(1)
		m := hit.Msg
		m.Id = req.Id
		m.Question = append(m.Question[:0], req.Question...)
		return m, nil
	}
	p.state.misses.Add(1)

	p.state.flightMu.Lock()
	if call, ok := p.state.flights[key]; ok {
		p.state.flightMu.Unlock()
		<-call.done
		if call.err != nil || call.resp == nil {
			return nil, call.err
		}
		m := call.resp.Copy()
		m.Id = req.Id
		m.Question = append(m.Question[:0], req.Question...)
		return m, nil
	}
	call := &inflight{done: make(chan struct{})}
	p.state.flights[key] = call
	p.state.flightMu.Unlock()

	resp, err := p.queryUpstreams(req, requireAnswer, upstreams)
	if err == nil {
		p.state.cache.putImmutable(key, resp)
	}
	call.resp, call.err = resp, err
	close(call.done)

	p.state.flightMu.Lock()
	delete(p.state.flights, key)
	p.state.flightMu.Unlock()

	if err != nil || resp == nil {
		return nil, err
	}
	m := resp.Copy()
	m.Id = req.Id
	m.Question = append(m.Question[:0], req.Question...)
	return m, nil
}

// query races req against every configured upstream over UDP (each
// carrying the ECS subnet), first usable answer wins. An empty
// NOERROR A answer is not usable: the race keeps waiting for the
// other upstreams, and if all answer empty the lookup fails rather
// than handing the client an empty answer.
func (p *Pipeline) query(req *mdns.Msg, requireAnswer bool) (*mdns.Msg, error) {
	return p.queryUpstreams(req, requireAnswer, p.upstreams())
}

func (p *Pipeline) queryUpstreams(req *mdns.Msg, requireAnswer bool, upstreams []string) (*mdns.Msg, error) {
	start := time.Now()
	if len(upstreams) == 0 {
		return nil, fmt.Errorf("no DNS upstreams configured")
	}
	ecsReq := withECS(req, p.ecsIP())
	type result struct {
		resp *mdns.Msg
		err  error
	}
	ch := make(chan result, len(upstreams))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, up := range upstreams {
		go func(up string, query *mdns.Msg) {
			// Each upstream gets its own copy: miekg/dns Pack()
			// mutates the message (OPT extended rcode), so sharing
			// one Msg across the racing goroutines is a data race.
			resp, _, err := p.state.exchanger.Exchange(ctx, query, "udp", up)
			if err == nil && resp != nil && resp.Truncated {
				resp, _, err = p.state.exchanger.Exchange(ctx, query, "tcp", up)
			}
			ch <- result{resp, err}
		}(up, ecsReq.Copy())
	}
	var lastErr error
	for range upstreams {
		r := <-ch
		if r.err == nil && r.resp != nil {
			if r.resp.Truncated {
				lastErr = fmt.Errorf("truncated DNS response over TCP")
				continue
			}
			if usableAnswer(r.resp) || (!requireAnswer && r.resp.Rcode == mdns.RcodeSuccess) {
				if p.OnUpstream != nil {
					p.OnUpstream(true, time.Since(start).Milliseconds())
				}
				return r.resp, nil
			}
			// Unusable: an error rcode (REFUSED / SERVFAIL / ...)
			// or an empty NOERROR. Either way the race keeps
			// waiting for the other upstreams — an upstream
			// refusal must never be handed to the client (B2).
			if r.resp.Rcode != mdns.RcodeSuccess && r.resp.Rcode != mdns.RcodeNameError {
				lastErr = errUpstreamRefused
			} else {
				lastErr = errEmptyAnswer
			}
			continue
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	if p.OnUpstream != nil {
		p.OnUpstream(false, time.Since(start).Milliseconds())
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("all DNS upstreams failed")
	}
	return nil, lastErr
}

var errEmptyAnswer = fmt.Errorf("all DNS upstreams returned empty answers")

var errUpstreamRefused = fmt.Errorf("all DNS upstreams returned error responses")

// usableAnswer reports whether resp counts as a successful answer
// for an A query: a NOERROR answer carrying records, or NXDOMAIN —
// the name really does not exist, and passing that through is
// correct. An empty NOERROR answer is not usable, and neither is
// any error rcode (REFUSED / SERVFAIL / ...): those mean this
// upstream failed, not that the name is unresolvable, so the race
// must keep waiting for another upstream (B2: the old code treated
// any non-NOERROR rcode as usable, so a fast REFUSED from 8.8.8.8
// won the race and was handed to the client).
func usableAnswer(resp *mdns.Msg) bool {
	if resp == nil || resp.Truncated {
		return false
	}
	if resp.Rcode == mdns.RcodeNameError {
		return true
	}
	return resp.Rcode == mdns.RcodeSuccess && len(resp.Answer) > 0
}

// answerAddrsForPolicy extracts the A records of an upstream answer
// for policy matching, applying the takeover poison filter
// (policy.FilterDNSPoisonForTakeover, P15): unspecified, loopback,
// private and link-local addresses in an upstream answer are
// dropped, so a poisoned answer cannot hit the private-network
// direct rule and be handed to the phone as a real IP. "localhost"
// is exempt.
func answerAddrsForPolicy(qname string, resp *mdns.Msg) []netip.Addr {
	var out []netip.Addr
	for _, rr := range resp.Answer {
		a, ok := rr.(*mdns.A)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(a.A); ok {
			out = append(out, ip.Unmap())
		}
	}
	if len(out) == 0 || qname == "localhost" || strings.HasSuffix(qname, ".localhost") {
		return out
	}
	filtered := out[:0]
	for _, ip := range out {
		if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			continue
		}
		filtered = append(filtered, ip)
	}
	return filtered
}

// normalizeClientName is a small helper for tests: lower-case, no
// trailing dot.
func normalizeClientName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
