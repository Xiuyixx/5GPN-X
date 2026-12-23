// Gateway is the TCP takeover ingress (route (ii), 5gpn-next
// internal/ingress/sniff model): Go itself listens on :80 (HTTP)
// and :443 (TLS). Clients connect to the gateway IP the DoT
// pipeline synthesised; the connection lands in this process, the
// target domain is recovered by sniffing, and Go dials that domain
// afresh through the policy decision and an egress dialer. There is
// no TUN and no sniff rule: the gateway IP is only ever an inbound
// destination, never an outbound dial target.
//
// Per-connection flow (handle):
//  1. ClientCIDR application-layer check, BEFORE any sniffing
//     (D3, 5gpn-next): a denied source is closed at once instead
//     of occupying a 32KB peek reader for the peek timeout. The
//     only exception is ACME http-01 on :80, which the Let's
//     Encrypt validator reaches from an arbitrary public IP (a
//     bounded 5s / 4KB attempt, not the pooled reader).
//     Production wiring (install.Runtime) passes 0.0.0.0/0 +
//     ::/0 here: the phone reaches the gateway from a public IP,
//     so no narrower range can admit it; admission is enforced
//     by the policy decision, the SNI/Host-only dial and the
//     self-connection guard below. A directly constructed Gateway
//     still defaults to DefaultClientCIDR (fail-closed, D19).
//  2. Concurrency cap (default 1024; over the cap the connection is
//     closed immediately).
//  3. peekHost: TLS ClientHello SNI or HTTP Host, peek-only (8s
//     budget, D1). The port comes from the protocol (TLS 443,
//     HTTP 80), never from a Host header port.
//  4. Sniff failure: hint table fallback (same client, 30s). Still
//     nothing: drop and count NoHost, never guess a forward.
//  5. Self-connection guard (gateway IP/host, loopback) + policy
//     decision.
//  6. Dial through egress.PublicOnly (Direct or SOCKS5 via the
//     registry; SOCKS5 hands the domain to the local sing-box
//     bridge), forward the peeked head bytes, then relay both
//     directions. There is deliberately NO gateway-level
//     first-byte watchdog and NO gateway-level bad-target cache
//     here (D11/D12, 5gpn-next): the first-byte watchdog lives
//     only inside the SOCKS5 dialer (DIRECT has no optimistic
//     CONNECT to guard against), and the bad-target cache lives
//     only there too — a gateway-level precheck would make one
//     bad target unreachable through every exit for 3 minutes,
//     and a second watchdog on DIRECT would cut off the slow
//     connections D10 already measured. The dial is logged with
//     client IP, duration and error class (D20); slow successful
//     dials (>= 2s) are logged too, so "slow" and "broken" stay
//     distinguishable.
package ingress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/hint"
	"github.com/Xiuyixx/5GPN-X/internal/netquality"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
)

// PolicyDecider resolves a sniffed domain to a routing decision.
// policy.Engine satisfies it (MatchContext has a pointer receiver).
type PolicyDecider interface {
	MatchContext(ctx context.Context, t policy.Target) policy.Decision
}

// DefaultChallengeDir is the on-disk rendezvous for ACME http-01
// challenge responses. Certbot runs as a separate process from the
// Gateway (5gpn-ctl, the Bot and certbot.timer all renew from
// outside it), so its --manual-auth-hook cannot call Set on this
// in-memory store directly; instead the hook writes one file per
// token here and Get reads it back. The directory is root-only
// (0700, files 0600) and a token is only ever written by the local
// auth hook for the few seconds its validation runs.
const DefaultChallengeDir = "/run/5gpn/acme-challenges"

// ACMEChallenges holds ACME http-01 challenge responses
// (token -> key authorization) for the :80 listener. It is filled
// by the certificate renewal flow; the gateway only answers what
// is registered here.
//
// Two lanes feed it:
//   - in-process: Set, used by cert.Manager.RegisterChallenge when
//     the Manager shares this store with the Gateway
//     (install.Runtime wires the single shared instance);
//   - cross-process: the certbot --manual-auth-hook script writes
//     <Dir>/<token> containing the key authorization, and Get
//     reads it back, because the certbot subprocess cannot reach
//     this process's memory. Delete/cleanup removes the file.
//   - webroot (P6): after EnsureWebroot rewrites a lineage to
//     webroot, certbot itself writes
//     <WebrootDir>/.well-known/acme-challenge/<token>, and Get
//     reads it back as a file fallback. The gateway still answers
//     on :80, so a webroot renewal never stops any service.
type ACMEChallenges struct {
	mu sync.RWMutex
	m  map[string]string
	// Dir is the spool directory for the cross-process lane.
	// "" means memory-only (no file fallback).
	Dir string
	// WebrootDir is the certbot webroot for the webroot lane
	// (cert.DefaultWebrootDir, /var/lib/5gpn/acme). "" disables
	// the webroot file fallback. install.Runtime wires the
	// production value; tests set it explicitly.
	WebrootDir string
}

// NewACMEChallenges returns an empty challenge store whose spool
// directory is DefaultChallengeDir.
func NewACMEChallenges() *ACMEChallenges {
	return &ACMEChallenges{m: map[string]string{}, Dir: DefaultChallengeDir}
}

// Set registers a challenge response. The token must be a valid
// ACME token (letters, digits, '-' and '_').
func (a *ACMEChallenges) Set(token, keyAuth string) error {
	if token == "" || keyAuth == "" {
		return fmt.Errorf("ACME token and key authorization are required")
	}
	if _, ok := acmeToken("/.well-known/acme-challenge/" + token); !ok {
		return fmt.Errorf("invalid ACME token %q", token)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.m[token] = keyAuth
	return nil
}

// Get returns the registered response for token: first the
// in-memory store, then the spool file <Dir>/<token> written by
// the certbot auth hook, then the webroot file
// <WebrootDir>/.well-known/acme-challenge/<token> written by
// certbot itself in webroot mode (P6). An invalid token can never
// name a file (acmeToken rejects anything but [A-Za-z0-9_-]), so a
// crafted path cannot escape either directory.
func (a *ACMEChallenges) Get(token string) (string, bool) {
	if _, ok := acmeToken("/.well-known/acme-challenge/" + token); !ok {
		return "", false
	}
	a.mu.RLock()
	v, ok := a.m[token]
	dir := a.Dir
	webroot := a.WebrootDir
	a.mu.RUnlock()
	if ok {
		return v, true
	}
	if dir == "" && webroot == "" {
		return "", false
	}
	if dir != "" {
		if keyAuth, ok := readChallengeFile(filepath.Join(dir, token)); ok {
			return keyAuth, true
		}
	}
	if webroot != "" {
		if keyAuth, ok := readChallengeFile(filepath.Join(webroot, ".well-known", "acme-challenge", token)); ok {
			return keyAuth, true
		}
	}
	return "", false
}

func readChallengeFile(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	if keyAuth := strings.TrimSpace(string(data)); keyAuth != "" {
		return keyAuth, true
	}
	return "", false
}

// Delete removes a challenge response from the in-memory store and
// the spool file, if either exists.
func (a *ACMEChallenges) Delete(token string) {
	a.mu.Lock()
	delete(a.m, token)
	dir := a.Dir
	a.mu.Unlock()
	if dir != "" {
		_ = os.Remove(filepath.Join(dir, token))
	}
}

// DefaultRelayIdleTimeout is the idle bound for a relayed TCP
// connection with no traffic in either direction (90s, the same
// value as the QUIC relayLoop IdleTimeout).
const DefaultRelayIdleTimeout = 90 * time.Second

// DefaultClientCIDR is the transparent-proxy client range
// (172.22.0.0/16), the same default the DNS pipeline
// (dns.DefaultPrivateCIDR) and the QUIC server
// (quic.DefaultClientCIDR) use. A Gateway built with no ClientCIDRs
// restricts inbound clients to this range (D19) instead of relying
// on the caller (install.Runtime) to fill it in.
const DefaultClientCIDR = "172.22.0.0/16"

// GatewayConfig configures a Gateway.
type GatewayConfig struct {
	// HTTPListen is the :80 listen address ("" disables HTTP).
	HTTPListen string
	// TLSListen is the :443 listen address ("" disables TLS).
	TLSListen string
	// ClientCIDRs restricts inbound clients at the application
	// layer; empty means the default transparent-proxy client
	// range (DefaultClientCIDR). Pass 0.0.0.0/0 explicitly to
	// allow all clients — that is what production wiring does
	// (install.Runtime), because the phone arrives from a public
	// IP; pass ::/0 alongside it for IPv6.
	ClientCIDRs []*net.IPNet
	// Logf receives gateway diagnostics (nil = discarded), e.g.
	// the N2 fail-closed drop lines. Production wiring
	// (install.Runtime, cmd/5gpn-go) always sets this to
	// log.Printf; a nil Logf here used to silently swallow the
	// unknown-egress line while traffic fell back to DIRECT.
	Logf func(format string, args ...any)
	// MaxConns caps concurrent relayed connections (0 = 1024).
	MaxConns int
	// PeekTimeout bounds sniffing the first bytes (0 = 8s, D1:
	// 5gpn-next's 8s; 3s dropped slow/lossy mobile connections
	// as NoHost before the ClientHello arrived whole).
	PeekTimeout time.Duration
	// DialTimeout bounds the outbound dial (0 = 10s).
	//
	// NOTE (D10, temporary deviation from 5gpn-next's 4s): the
	// 10s budget + one timeout retry in the DIRECT dialer stay
	// until D36 lands (FINAL via a proxy exit). D36 is currently
	// blocked — the server has no proxy exit — so restoring the
	// upstream 4s single attempt now would turn "slow but
	// sometimes reachable" into "always timed out". When a proxy
	// exit exists and FINAL flips to it, restore 4s single.
	DialTimeout time.Duration
	// RelayIdleTimeout bounds an idle relayed connection (0 =
	// DefaultRelayIdleTimeout, 90s, matching the QUIC
	// relayLoop IdleTimeout): a connection with no traffic in
	// either direction for this long is closed, so a dead
	// client can never hold a relay slot (and its buffers)
	// forever.
	RelayIdleTimeout time.Duration
	// GatewayIP / GatewayHost register this gateway with the
	// egress self-connection guard (layer 1). GatewayHost is the
	// DoT domain.
	GatewayIP   net.IP
	GatewayHost string
	// Hints is the DNS rewrite hint table (nil = fresh store).
	// It is the shared internal/hint.Store; the DoT pipeline
	// records into it via Pipeline.OnRewrite = hints.Add.
	Hints *hint.Store
	// Policy decides the egress for a sniffed domain (nil = DIRECT).
	Policy PolicyDecider
	// Direct is the direct dialer (nil = egress.NewDirectDialer).
	Direct egress.Dialer
	// Registry resolves policy egress names to dialers; a name
	// that is not registered falls back to Direct.
	Registry *egress.Registry
	// ACME answers http-01 challenges on :80 (nil = none).
	ACME *ACMEChallenges
	// Stats collects counters (nil = fresh Stats).
	Stats *Stats
}

// Gateway is a running TCP takeover ingress.
type Gateway struct {
	cfg          GatewayConfig
	hints        *hint.Store
	stats        *Stats
	sem          chan struct{}
	dialObserver func(ok bool, ms int64)
	quality      netquality.Dials

	mu      sync.Mutex
	httpLn  net.Listener
	tlsLn   net.Listener
	closing bool
}

// DefaultGatewayConfig returns the production listen addresses.
func DefaultGatewayConfig() GatewayConfig {
	return GatewayConfig{
		HTTPListen: "0.0.0.0:80",
		TLSListen:  "0.0.0.0:443",
	}
}

// SetDialObserver installs a callback for each completed outbound DialContext.
// Set it before Serve. The callback runs inline and must be fast and safe
// for concurrent calls. Pass nil to disable it.
func (g *Gateway) SetDialObserver(fn func(ok bool, ms int64)) { g.dialObserver = fn }

// NewGateway builds a Gateway from cfg. It registers GatewayIP /
// GatewayHost with the egress self-connection guard.
func NewGateway(cfg GatewayConfig) (*Gateway, error) {
	if cfg.HTTPListen == "" && cfg.TLSListen == "" {
		return nil, fmt.Errorf("gateway needs at least one listen address")
	}
	// D19: the zero value restricts clients to the
	// transparent-proxy range instead of allowing everyone.
	if len(cfg.ClientCIDRs) == 0 {
		if _, n, err := net.ParseCIDR(DefaultClientCIDR); err == nil {
			cfg.ClientCIDRs = []*net.IPNet{n}
		}
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 1024
	}
	if cfg.PeekTimeout <= 0 {
		cfg.PeekTimeout = 8 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.RelayIdleTimeout <= 0 {
		cfg.RelayIdleTimeout = DefaultRelayIdleTimeout
	}
	if cfg.GatewayIP != nil {
		egress.SetGatewayIP(cfg.GatewayIP)
	}
	if cfg.GatewayHost != "" {
		egress.SetGatewayHost(cfg.GatewayHost)
	}
	hints := cfg.Hints
	if hints == nil {
		hints = hint.NewStore(0)
	}
	stats := cfg.Stats
	if stats == nil {
		stats = &Stats{}
	}
	if cfg.Direct == nil && cfg.Registry == nil {
		cfg.Direct = egress.NewDirectDialer()
	}
	return &Gateway{
		cfg:   cfg,
		hints: hints,
		stats: stats,

		sem: make(chan struct{}, cfg.MaxConns),
	}, nil
}

// Explicitly injected dialers take precedence. Otherwise follow registry swaps.
func (g *Gateway) directDialer() egress.Dialer {
	if g.cfg.Direct != nil {
		return g.cfg.Direct
	}
	return g.cfg.Registry.Direct()
}

func (g *Gateway) ConnectionSlots() (int, int) { return len(g.sem), cap(g.sem) }

// DialQuality partitions the same bounded set of completed dial decisions.
func (g *Gateway) DialQuality() (netquality.Summary, *netquality.Breakdown) {
	return g.quality.Snapshot()
}

// Snapshot returns the current diagnostics counters.
func (g *Gateway) Snapshot() Snapshot { return g.stats.Snapshot() }

// Hints returns the hint table in use.
func (g *Gateway) Hints() *hint.Store { return g.hints }

// HTTPAddr returns the :80 listen address, or "" when not serving.
func (g *Gateway) HTTPAddr() string { return g.listenerAddr(true) }

// TLSAddr returns the :443 listen address, or "" when not serving.
func (g *Gateway) TLSAddr() string { return g.listenerAddr(false) }

func (g *Gateway) listenerAddr(http bool) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	ln := g.tlsLn
	if http {
		ln = g.httpLn
	}
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

// Serve listens on the configured addresses until ctx ends.
//
// F7-02: the two listeners are independent — a permanent accept
// error on one only logs and retries in its own accept loop (see
// acceptLoop), never closing the other listener. Only an initial
// bind failure is a startup failure (the caller / systemd
// restarts); once bound, Serve only returns when ctx ends.
func (g *Gateway) Serve(ctx context.Context) error {
	var httpLn, tlsLn net.Listener
	if g.cfg.HTTPListen != "" {
		ln, err := net.Listen("tcp", g.cfg.HTTPListen)
		if err != nil {
			return fmt.Errorf("gateway HTTP listen %s: %w", g.cfg.HTTPListen, err)
		}
		httpLn = ln
	}
	if g.cfg.TLSListen != "" {
		ln, err := net.Listen("tcp", g.cfg.TLSListen)
		if err != nil {
			if httpLn != nil {
				httpLn.Close()
			}
			return fmt.Errorf("gateway TLS listen %s: %w", g.cfg.TLSListen, err)
		}
		tlsLn = ln
	}
	g.mu.Lock()
	g.httpLn, g.tlsLn = httpLn, tlsLn
	g.mu.Unlock()
	defer g.Close()
	go func() {
		<-ctx.Done()
		g.Close()
	}()
	if httpLn != nil {
		go g.acceptLoop(httpLn, 80, ctx)
	}
	if tlsLn != nil {
		go g.acceptLoop(tlsLn, 443, ctx)
	}
	<-ctx.Done()
	return ctx.Err()
}

func (g *Gateway) acceptLoop(ln net.Listener, port int, ctx context.Context) {
	// An accept error — transient (fd exhaustion included) or
	// permanent — must never kill this listener or the other
	// one: under load the P3 pressure test died at 851
	// connections exactly this way — one EMFILE closed the
	// listener and Serve returned, RSTing everything after it.
	// Production has LimitNOFILE=65535, but a burst can still
	// exhaust fds; back off exponentially (5ms → 1s cap) and
	// keep accepting. Only a closed listener (or shutdown)
	// ends the loop. A single listener's failure is therefore
	// a log line, not a gateway-wide outage (F7-02).
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || g.isClosing() || ctx.Err() != nil {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff *= 2
				if backoff > time.Second {
					backoff = time.Second
				}
			}
			g.stats.AcceptErrors.Add(1)
			g.logf("gateway: accept error on :%d (retrying in %v): %v", port, backoff, err)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			continue
		}
		backoff = 0
		g.stats.Accepted.Add(1)
		// F7-01: the concurrency gate is acquired BEFORE
		// spawning the handler goroutine (5gpn-next acquire):
		// over the cap the connection is closed at once without
		// ever allocating a goroutine stack for it. The ACME
		// path inside handle stays bounded (5s / 4KB) and the
		// slot is released when handle returns.
		if !g.tryAcquire() {
			g.stats.OverLimit.Add(1)
			c.Close()
			continue
		}
		go g.handle(c, port, ctx)
	}
}

// isClosing reports whether Close has been called.
func (g *Gateway) isClosing() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closing
}

// Close stops the listeners. In-flight relays run to completion.
func (g *Gateway) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
	var first error
	for _, ln := range []net.Listener{g.httpLn, g.tlsLn} {
		if ln != nil {
			if err := ln.Close(); err != nil && first == nil {
				first = err
			}
		}
	}
	g.httpLn, g.tlsLn = nil, nil
	return first
}

func clientIP(conn net.Conn) net.IP {
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && addr != nil {
		return addr.IP
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func (g *Gateway) clientAllowed(ip net.IP) bool {
	if len(g.cfg.ClientCIDRs) == 0 || ip == nil {
		return len(g.cfg.ClientCIDRs) == 0
	}
	for _, n := range g.cfg.ClientCIDRs {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *Gateway) tryAcquire() bool {
	select {
	case g.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (g *Gateway) release() {
	select {
	case <-g.sem:
	default:
	}
}

// isSelfTarget reports whether host is the gateway itself: a
// registered gateway IP/host, or any loopback address. This is the
// ingress layer of the self-connection guard (the egress dialers
// enforce it again under PublicOnly).
func (g *Gateway) isSelfTarget(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return egress.IsGatewayIP(ip) || ip.IsLoopback()
	}
	return egress.IsGatewayHost(host)
}

// logf emits a gateway diagnostic line (nil Logf discards it).
func (g *Gateway) logf(format string, args ...any) {
	if g.cfg.Logf != nil {
		g.cfg.Logf(format, args...)
	}
}

// pickDialer resolves a policy decision to a dialer. REJECT/block
// returns nil (the caller drops the connection); an empty action or
// an unknown egress name is a fail-CLOSED drop too (N2, D23): it
// returns nil and the caller counts the drop in
// Stats.PolicyDenied and logs it. It must never return Direct for
// a named exit the registry does not know — that used to send
// named-exit traffic out unproxied while the user saw a 200 and
// believed it went through the proxy.
func (g *Gateway) pickDialer(dec policy.Decision, host string) egress.Dialer {
	act := strings.TrimSpace(dec.Action)
	switch strings.ToUpper(act) {
	case "DIRECT":
		return g.directDialer()
	case "REJECT", "BLOCK":
		return nil
	case "":
		g.logf("gateway: empty policy action for %q (%s); dropping connection (fail-closed, no DIRECT fallback)", host, dec.Rule)
		return nil
	case "PROXY":
		// P1: a bare proxy decision routes through its egress
		// — DIRECT means the direct dialer (the phone still
		// came through the gateway; DoT synthesised it here),
		// a named exit means that exit's dialer.
		eg := dec.EgressName()
		if eg == "" || strings.EqualFold(eg, "DIRECT") {
			return g.directDialer()
		}
		if g.cfg.Registry != nil {
			if d, ok := g.cfg.Registry.Get(eg); ok {
				return d
			}
		}
		g.logf("gateway: unknown egress %q for %q (%s); dropping connection (fail-closed, no DIRECT fallback)", eg, host, dec.Rule)
		return nil
	}
	if g.cfg.Registry != nil {
		if d, ok := g.cfg.Registry.Get(act); ok {
			return d
		}
	}
	g.logf("gateway: unknown egress %q for %q (%s); dropping connection (fail-closed, no DIRECT fallback)", act, host, dec.Rule)
	return nil
}

func (g *Gateway) handle(client net.Conn, port int, ctx context.Context) {
	defer client.Close()
	// The slot was acquired by acceptLoop before this goroutine
	// was spawned (F7-01); release it when the connection ends.
	defer g.release()

	// D3: the client allowlist runs BEFORE any sniffing. A denied
	// source used to occupy a pooled 32KB reader for the whole
	// peek timeout (8s after D1) before being dropped; now it is
	// closed at once. The one exception is ACME http-01 on :80:
	// the Let's Encrypt validator connects from an arbitrary
	// public IP, never from the client range, so a denied :80
	// connection still gets a bounded ACME-only attempt (5s, a
	// fresh 4KB reader, never the pooled one); anything else on
	// a denied connection is closed without reading.
	ip := clientIP(client)
	if !g.clientAllowed(ip) {
		// An ACME challenge-shaped request is admitted, not
		// denied (the validator is a legitimate non-client
		// source); only a connection that is neither allowed
		// nor ACME counts as ClientDenied.
		if port == 80 && g.tryDeniedACME(client) {
			return
		}
		g.stats.ClientDenied.Add(1)
		return
	}
	br := getReader(client)
	defer putReader(br)
	_ = client.SetReadDeadline(time.Now().Add(g.cfg.PeekTimeout))
	peeked, sniffErr := peekHost(br, port == 443)
	_ = client.SetReadDeadline(time.Time{})

	// ACME http-01 on :80 answers before the policy decision.
	// Only the exact challenge path reaches this branch
	// (peekHost reports ACMEToken solely for
	// GET /.well-known/acme-challenge/<token>), and an
	// unregistered token still gets a 404 from answerACME.
	if sniffErr == nil && port == 80 && peeked.ACMEToken != "" {
		g.answerACME(client, peeked.ACMEToken)
		return
	}

	var head []byte
	host := ""
	if sniffErr == nil && peeked.Host != "" {
		g.stats.SniffOK.Add(1)
		host = peeked.Host
		head = peeked.Head
		port = peeked.Port
	} else {
		// Sniff failure: hint fallback. Never override an explicit
		// sniff result — this branch only runs when sniffing failed.
		if ip != nil {
			if h, ok := g.hints.Lookup(ip); ok {
				if norm, err := normalizeSniffedHost(h); err == nil {
					g.stats.HintHit.Add(1)
					host = norm
				}
				// Forward whatever bytes already arrived (e.g. a
				// Noise handshake prefix) before relaying.
				if n := br.Buffered(); n > 0 {
					if b, err := br.Peek(n); err == nil {
						head = append([]byte(nil), b...)
					}
				}
			} else {
				g.stats.HintMiss.Add(1)
			}
		}
		if host == "" {
			g.stats.NoHost.Add(1)
			return
		}
	}

	if g.isSelfTarget(host) {
		g.stats.SelfBlocked.Add(1)
		return
	}

	var dialer egress.Dialer
	var dec policy.Decision
	if g.cfg.Policy != nil {
		// MatchContext, not Match: a domain connection must also
		// be decided by its resolved addresses (IP-CIDR/GEOIP),
		// or domestic domains missing from the list fall through.
		// F7-10: the server ctx, so a shutdown cancels an
		// in-flight policy resolution / dial instead of
		// letting it run to its own timeout.
		dec = g.cfg.Policy.MatchContext(ctx, policy.TargetFromHostPort(host, port))
		if dec.Err != nil {
			// Unresolvable category: fail-closed (drop), as
			// before — counted AND logged (D23). pickDialer
			// below is fail-closed the same way for an empty
			// action or an unknown egress name (N2): neither
			// ever falls back to DIRECT.
			g.stats.PolicyDenied.Add(1)
			g.logf("gateway: unresolvable policy for %q (%s): %v; dropping connection", host, dec.Rule, dec.Err)
			return
		}
		dialer = g.pickDialer(dec, host)
		if dialer == nil {
			g.stats.PolicyDenied.Add(1)
			return
		}
	} else {
		dialer = g.directDialer()
	}

	target := net.JoinHostPort(host, fmt.Sprint(port))
	dialCtx, cancel := context.WithTimeout(ctx, g.cfg.DialTimeout)
	defer cancel()
	ctx = egress.PublicOnly(dialCtx)
	// D20: time the dial and log failures with the client IP,
	// the duration and the error class — the previous one-line
	// log (target / egress / error) could not distinguish a
	// slow path from a dead one, nor attribute a failure to a
	// client. Slow successful dials are logged too (>= 2s), and
	// every dial feeds the DialOK / DialMsTotal counters so
	// 5gpn-ctl can show the dial latency distribution.
	dialStart := time.Now()
	source := sourceGroup(ip)
	attempts := 1
	var upstream net.Conn
	var dialErr error
	if dd, ok := dialer.(*egress.DirectDialer); ok {
		upstream, dialErr, attempts = dd.DialWithAttempts(ctx, target)
	} else {
		upstream, dialErr = dialer.DialContext(ctx, target)
	}
	dialMs := time.Since(dialStart).Milliseconds()
	if g.dialObserver != nil {
		g.dialObserver(dialErr == nil, dialMs)
	}
	class := egress.ClassifyDialError(dialErr)
	g.quality.Record(dialRoute(dec), source, class, dialMs)
	if dialErr != nil {
		// N2-2: a dial failure used to be silent (only a
		// DialErrors counter moved), so a dead exit looked
		// exactly like a healthy one in the logs while every
		// connection was dropped. Log the target, the decided
		// egress and the error, so the operator can see it.
		// Exception: a recently-dead target is NOT logged —
		// the failure that marked it dead was already logged,
		// and retries to it (mostly external scanners hitting
		// the gateway's own IP) otherwise flood the journal:
		// ~90% of dial-failure lines were recently-dead.
		// The counter still moves, so the failure rate stays
		// visible in stats.
		g.stats.DialErrors.Add(1)
		if class != "recently-dead" {
			g.logf("gateway: dial %q via %s (%s) failed: %v (client=%s dial_ms=%d class=%s attempts=%d)", target, dec.Action, dec.Rule, dialErr, ip, dialMs, class, attempts)
		}
		return
	}
	g.stats.DialOK.Add(1)
	g.stats.DialMsTotal.Add(dialMs)
	if dialMs >= 2000 {
		g.logf("gateway: slow dial %q via %s (%s): %dms (client=%s)", target, dec.Action, dec.Rule, dialMs, ip)
	}
	defer upstream.Close()

	// Forward the peeked head bytes, then relay. The head write
	// must happen before the relay starts; consume the same bytes
	// from the reader so the relay does not resend them. There is
	// no gateway-level first-byte watchdog here (D11): the SOCKS5
	// dialer already wraps its connection in one, and DIRECT
	// must not be cut off for answering slowly.
	if len(head) > 0 {
		if _, err := upstream.Write(head); err != nil {
			g.stats.DialErrors.Add(1)
			g.logf("gateway: write to upstream %q via %s (%s) failed: %v", target, dec.Action, dec.Rule, err)
			return
		}
		if _, err := io.CopyN(io.Discard, br, int64(len(head))); err != nil {
			g.stats.DialErrors.Add(1)
			g.logf("gateway: read from client for %q via %s (%s) failed: %v", target, dec.Action, dec.Rule, err)
			return
		}
	}

	g.stats.Relayed.Add(1)
	relayConn(client, br, upstream, upstream, g.cfg.RelayIdleTimeout)
}

// tryDeniedACME gives a client that failed the allowlist one
// bounded chance to be an ACME http-01 validation (D3): the Let's
// Encrypt validator connects from an arbitrary public IP, so the
// allowlist cannot admit it. 5s deadline, a fresh 4KB reader (not
// the pooled 32KB one), and only an exact challenge path is
// answered; anything else is closed when this returns. It reports
// whether the connection was an ACME challenge request (answered
// 200 or 404) — the caller counts only non-ACME denials as
// ClientDenied.
func (g *Gateway) tryDeniedACME(client net.Conn) bool {
	if g.cfg.ACME == nil {
		return false
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer client.SetReadDeadline(time.Time{})
	br := bufio.NewReaderSize(client, 4096)
	peeked, err := peekHost(br, false)
	if err == nil && peeked.ACMEToken != "" {
		g.answerACME(client, peeked.ACMEToken)
		return true
	}
	return false
}

func (g *Gateway) answerACME(client net.Conn, token string) {
	if g.cfg.ACME == nil {
		return
	}
	keyAuthStr, found := g.cfg.ACME.Get(token)
	if !found {
		fmt.Fprintf(client, "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
		return
	}
	g.stats.ACME.Add(1)
	fmt.Fprintf(client, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(keyAuthStr), keyAuthStr)
}

// relayBufPool pools the 32KB relay buffers (D38, 5gpn-next):
// one per direction, reused across connections instead of the
// per-connection 32KB allocation io.Copy makes on its own.
var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

// relayWriter hides TCPConn.ReadFrom from io.CopyBuffer. With activityReader
// as the source, ReadFrom falls back to a fresh 32 KiB buffer, bypassing ours.
type relayWriter struct{ io.Writer }

// activityReader records the time of the last successful read
// into a shared stamp, so traffic in either relay direction
// counts as activity for the whole connection.
type activityReader struct {
	r    io.Reader
	last *atomic.Int64
}

func (a *activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// relayConn pipes client<->upstream, reading the client side through
// br so bytes buffered during sniffing are not lost. A connection
// idle in BOTH directions for idleTimeout (<=0 =
// DefaultRelayIdleTimeout) is closed: without this a dead client
// held a relay slot and both copy goroutines forever (the QUIC
// relayLoop already had this bound; the TCP relay had none).
// Idle is judged on the connection as a whole — traffic in either
// direction resets it — so a one-way flow (a download with a
// silent server, a long poll) is never cut off by the other
// direction's silence.
func relayConn(client net.Conn, clientSrc io.Reader, upstream net.Conn, upstreamSrc io.Reader, idleTimeout time.Duration) {
	if idleTimeout <= 0 {
		idleTimeout = DefaultRelayIdleTimeout
	}
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	// Watchdog: close both ends once the connection has been
	// idle for the whole timeout, which unblocks both copies.
	// The tick is at most a third of the timeout (capped at 5s),
	// so detection lags the timeout by at most that much.
	interval := idleTimeout / 3
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	stopWatchdog := make(chan struct{})
	defer close(stopWatchdog)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatchdog:
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, lastActivity.Load())) > idleTimeout {
					_ = client.Close()
					_ = upstream.Close()
					return
				}
			}
		}
	}()
	done := make(chan struct{}, 2)
	bufUp := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bufUp)
	bufDown := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bufDown)
	go func() {
		_, _ = io.CopyBuffer(relayWriter{upstream}, &activityReader{r: clientSrc, last: &lastActivity}, *bufUp)
		_ = closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.CopyBuffer(relayWriter{client}, &activityReader{r: upstreamSrc, last: &lastActivity}, *bufDown)
		_ = closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}
