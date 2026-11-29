// Package whatsapp contains the native Go implementation of wa-shim
// (formerly lib/wa-shim.py): a fail-open TCP/443 listener.
//
// Only ED/WA Noise-prefix traffic from configured client CIDRs is sent to
// g.whatsapp.net; everything else is replayed unchanged to the local
// sniproxy backend (127.0.0.1:8443).
//
// The legacy external-process supervisor (Process in process.go) is kept
// for compatibility; Shim is the native replacement and does not launch
// any external binary.
package whatsapp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Route is the routing decision for a peeked connection.
type Route string

const (
	// RouteWhatsApp sends the connection to the WhatsApp edge.
	RouteWhatsApp Route = "whatsapp"
	// RouteBackend replays the connection to the local sniproxy backend.
	RouteBackend Route = "backend"
)

// Known Noise handshake heads, mirroring wa-shim.py KNOWN.
var (
	knownHandshakeHeads = [][]byte{
		{0x45, 0x44, 0x00, 0x01}, // 45440001
		{0x57, 0x41, 0x06, 0x03}, // 57410603
	}
	waPrefixes = [][]byte{{'E', 'D'}, {'W', 'A'}}
)

// Classify mirrors wa-shim.py classify: data starting with ED/WA is
// WhatsApp traffic ("known" when the first 4 bytes match a known handshake
// head, otherwise "new"); anything else goes to the backend.
func Classify(data []byte) (Route, string) {
	if len(data) >= 2 {
		for _, prefix := range waPrefixes {
			if data[0] == prefix[0] && data[1] == prefix[1] {
				for _, head := range knownHandshakeHeads {
					if len(data) >= 4 && string(data[:4]) == string(head) {
						return RouteWhatsApp, "known"
					}
				}
				return RouteWhatsApp, "new"
			}
		}
	}
	return RouteBackend, ""
}

// ShimConfig is the wa-shim configuration. Field names and defaults mirror
// the WA_SHIM_* environment variables of lib/wa-shim.py exactly; this type
// lives in this package (not internal/config) by design.
type ShimConfig struct {
	Listen         string
	Port           int
	Backend        string
	WAHost         string
	WAPort         int
	Resolvers      []string
	SelfIPs        map[string]struct{}
	AllowCIDRs     []*net.IPNet
	PeekTimeout    time.Duration
	ConnectTimeout time.Duration
	DNSTTL         time.Duration
	MaxConn        int
}

// DefaultShimConfig returns the wa-shim.py defaults.
func DefaultShimConfig() ShimConfig {
	cfg := ShimConfig{
		Listen:         "0.0.0.0",
		Port:           443,
		Backend:        "127.0.0.1:8443",
		WAHost:         "g.whatsapp.net",
		WAPort:         443,
		Resolvers:      []string{"1.1.1.1", "8.8.8.8"},
		PeekTimeout:    3 * time.Second,
		ConnectTimeout: 8 * time.Second,
		DNSTTL:         60 * time.Second,
		MaxConn:        8192,
	}
	cfg.SelfIPs = map[string]struct{}{
		"127.0.0.1": {}, "::1": {}, "0.0.0.0": {}, "::": {},
	}
	_, n1, _ := net.ParseCIDR("172.22.0.0/16")
	_, n2, _ := net.ParseCIDR("127.0.0.0/8")
	cfg.AllowCIDRs = []*net.IPNet{n1, n2}
	return cfg
}

// ShimConfigFromEnv builds a ShimConfig from the WA_SHIM_* environment
// variables, falling back to the wa-shim.py defaults for unset or
// unparseable values.
func ShimConfigFromEnv() ShimConfig {
	cfg := DefaultShimConfig()
	if v := os.Getenv("WA_SHIM_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("WA_SHIM_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Port = n
		}
	}
	if v := os.Getenv("WA_SHIM_BACKEND"); v != "" {
		cfg.Backend = v
	}
	if v := os.Getenv("WA_SHIM_WA_HOST"); v != "" {
		cfg.WAHost = v
	}
	if v := os.Getenv("WA_SHIM_WA_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.WAPort = n
		}
	}
	if v := os.Getenv("WA_SHIM_RESOLVER"); v != "" {
		if list := splitCSV(v); len(list) > 0 {
			cfg.Resolvers = list
		}
	}
	if v := os.Getenv("WA_SHIM_SELF_IPS"); v != "" {
		for _, ip := range splitCSV(v) {
			cfg.SelfIPs[ip] = struct{}{}
		}
	}
	if v := os.Getenv("WA_SHIM_ALLOW_CIDR"); v != "" {
		var nets []*net.IPNet
		for _, item := range splitCSV(v) {
			if _, n, err := net.ParseCIDR(item); err == nil {
				nets = append(nets, n)
			}
		}
		cfg.AllowCIDRs = nets
	}
	if v := os.Getenv("WA_SHIM_PEEK_TIMEOUT"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			cfg.PeekTimeout = time.Duration(f * float64(time.Second))
		}
	}
	if v := os.Getenv("WA_SHIM_CONNECT_TIMEOUT"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			cfg.ConnectTimeout = time.Duration(f * float64(time.Second))
		}
	}
	if v := os.Getenv("WA_SHIM_DNS_TTL"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			cfg.DNSTTL = time.Duration(f * float64(time.Second))
		}
	}
	if v := os.Getenv("WA_SHIM_MAXCONN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.MaxConn = n
		}
	}
	return cfg
}

func splitCSV(v string) []string {
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// Addr returns the listen address (host:port).
func (c ShimConfig) Addr() string {
	return net.JoinHostPort(c.Listen, strconv.Itoa(c.Port))
}

// Validate checks the shim configuration.
func (c ShimConfig) Validate() error {
	if c.Listen == "" {
		return fmt.Errorf("WhatsApp shim listen address is required")
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("WhatsApp shim port %d out of range", c.Port)
	}
	if c.Backend == "" {
		return fmt.Errorf("WhatsApp shim backend is required")
	}
	if _, backendPort := parseHostPort(c.Backend, 8443); backendPort < 1 || backendPort > 65535 {
		return fmt.Errorf("WhatsApp shim backend %q has an invalid port", c.Backend)
	}
	if c.WAHost == "" {
		return fmt.Errorf("WhatsApp shim WA host is required")
	}
	if c.WAPort < 1 || c.WAPort > 65535 {
		return fmt.Errorf("WhatsApp shim WA port %d out of range", c.WAPort)
	}
	if len(c.Resolvers) == 0 {
		return fmt.Errorf("WhatsApp shim resolver list is empty")
	}
	if c.PeekTimeout <= 0 || c.ConnectTimeout <= 0 || c.DNSTTL < 0 {
		return fmt.Errorf("WhatsApp shim timeouts must be positive")
	}
	if c.MaxConn < 1 {
		return fmt.Errorf("WhatsApp shim max connections must be positive")
	}
	return nil
}

// SourceAllowed mirrors wa-shim.py source_allowed.
func (c ShimConfig) SourceAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range c.AllowCIDRs {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// Shim is the native Go wa-shim listener.
type Shim struct {
	cfg      ShimConfig
	resolver *Resolver
	log      *log.Logger
	ln       net.Listener
	mu       sync.Mutex
	active   int64
	closed   atomic.Bool
}

// NewShim builds a Shim from cfg. Pass nil resolver to use the default
// hand-written DNS resolver for cfg.
func NewShim(cfg ShimConfig, resolver *Resolver) (*Shim, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = NewResolver(cfg)
	}
	return &Shim{
		cfg:      cfg,
		resolver: resolver,
		log:      log.New(os.Stderr, "wa-shim ", log.LstdFlags),
	}, nil
}

// Serve listens on cfg.Addr() and handles connections until ctx ends.
func (s *Shim) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Addr())
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	defer s.Close()
	s.log.Printf("listening %s backend=%s allow=%v", s.cfg.Addr(), s.cfg.Backend, s.cfg.AllowCIDRs)
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				if s.closed.Load() {
					return nil
				}
				return err
			}
		}
		go s.handle(conn)
	}
}

// Close stops the listener.
func (s *Shim) Close() error {
	s.closed.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	err := s.ln.Close()
	s.ln = nil
	return err
}

// Addr returns the listener address, or "" when not serving.
func (s *Shim) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *Shim) tryAcquire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= int64(s.cfg.MaxConn) {
		return false
	}
	s.active++
	return true
}

func (s *Shim) release() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
}

func remoteIP(conn net.Conn) net.IP {
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && addr != nil {
		return addr.IP
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func (s *Shim) handle(conn net.Conn) {
	defer conn.Close()
	if !s.tryAcquire() {
		return
	}
	defer s.release()

	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.PeekTimeout))
	first := peekFirst(br, s.cfg.PeekTimeout)
	_ = conn.SetReadDeadline(time.Time{})
	route, version := Classify(first)
	if route == RouteWhatsApp && s.cfg.SourceAllowed(remoteIP(conn)) {
		if addrs := s.resolver.ResolveEdge(); len(addrs) > 0 {
			s.log.Printf("WhatsApp %s src=%s -> %s", version, remoteIP(conn), addrs[0])
			if s.relay(br, conn, addrs[0], s.cfg.WAPort, first) {
				return
			}
			s.log.Printf("WhatsApp edge unavailable; failing open to backend for src=%s", remoteIP(conn))
		}
	}
	backendHost, backendPort := parseHostPort(s.cfg.Backend, 8443)
	s.relay(br, conn, backendHost, backendPort, first)
}

// peekFirst mirrors wa-shim.py peek: read up to 8 bytes, stopping early
// once 2 bytes rule out WhatsApp, or once 4 bytes are in (enough to tell a
// known handshake head from a new one). Returns whatever arrived before
// the timeout or EOF.
func peekFirst(br *bufio.Reader, timeout time.Duration) []byte {
	data := make([]byte, 0, 8)
	deadline := time.Now().Add(timeout)
	for len(data) < 8 {
		if len(data) >= 2 {
			route, _ := Classify(data)
			if route != RouteWhatsApp || len(data) >= 4 {
				break
			}
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		// The caller sets a read deadline on the connection before
		// peeking, so a stalled peer ends the read; the deadline is
		// also checked here between reads.
		chunk := make([]byte, 8-len(data))
		n, err := br.Read(chunk)
		if n > 0 {
			data = append(data, chunk[:n]...)
		}
		if err != nil {
			break
		}
	}
	return data
}

// relay dials host:port, replays first, then pipes both directions.
// It reports whether the upstream connection was established.
func (s *Shim) relay(br *bufio.Reader, client net.Conn, host string, port int, first []byte) bool {
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), s.cfg.ConnectTimeout)
	if err != nil {
		return false
	}
	defer upstream.Close()
	if len(first) > 0 {
		if _, err := upstream.Write(first); err != nil {
			return false
		}
	}
	joinConns(client, upstream, br)
	return true
}

// joinConns pipes client<->upstream, reading the client side through br so
// bytes already buffered by peekFirst are not lost. Like wa-shim.py's
// asyncio.gather of both pipes, it waits for both directions: returning
// after only one would close the client connection before the reply
// arrives.
func joinConns(client, upstream net.Conn, br *bufio.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, br)
		_ = closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		_ = closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) error {
	if tcp, ok := c.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}
	return nil
}
