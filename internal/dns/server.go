package dns

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

type Server struct {
	cfg       Config
	tcp       net.Listener
	dot       net.Listener
	tcpServer *mdns.Server
	dotServer *mdns.Server
	pipeline  *Pipeline
	mu        sync.Mutex
	closed    bool
	// OnRewrite is passed through to the DoT pipeline (see Pipeline).
	OnRewrite func(clientIP net.IP, host string)
	// OnDecision / OnResponse / OnUpstream / OnRateLimit are passed
	// through to the DoT pipeline (D7-02 observability); the
	// runtime wires them to the gateway log and Monitor.RecordDNS.
	OnDecision  func(qname, action string)
	OnResponse  func(qname, action string)
	OnUpstream  func(ok bool, ms int64)
	OnRateLimit func(clientIP net.IP)
	// Logf receives server diagnostics (nil = log.Printf).
	Logf func(format string, args ...any)
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// CacheCounts reports shared upstream cache counters (zero before Listen).
func (s *Server) CacheCounts() (hits, misses uint64) {
	s.mu.Lock()
	p := s.pipeline
	s.mu.Unlock()
	if p == nil {
		return 0, 0
	}
	return p.CacheCounts()
}

// PublicRateLimited returns the DoT pipeline's count of
// public-source queries refused by the rate limiter (0 before
// Listen).
func (s *Server) PublicRateLimited() uint64 {
	if s.pipeline == nil {
		return 0
	}
	return s.pipeline.PublicRateLimited()
}

// PublicGatewayIP returns the synthesis address the DoT pipeline
// uses for public sources ("" before Listen).
func (s *Server) PublicGatewayIP() net.IP {
	if s.pipeline == nil {
		return nil
	}
	return s.pipeline.PublicGatewayIP()
}

// PublicGatewayIPFallback reports whether the public synthesis
// address fell back to GatewayIP (D7-08).
func (s *Server) PublicGatewayIPFallback() bool {
	return s.pipeline != nil && s.pipeline.PublicGatewayIPFallback()
}

func NewServer(cfg Config) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg}, nil
}
func (s *Server) Listen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcp != nil || s.dot != nil {
		return fmt.Errorf("DNS server already listening")
	}
	// D7-09: when a GetCertificate callback is wired (the hot-
	// loading KeyPair), the certificate comes from it — do not
	// read the files once at startup. A cert file mid-renewal
	// must not fail DoT startup while the in-memory pair is
	// still good. Only load from disk when there is no callback.
	var cert tls.Certificate
	if s.cfg.GetCertificate == nil {
		c, err := loadTLSCertificate(s.cfg)
		if err != nil {
			return err
		}
		cert = c
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.cfg.GetCertificate != nil {
		// P6: the shared KeyPair hot-loads the renewed
		// certificate; DoT (and any future HTTPS listener using
		// the same pair) picks it up within 30 seconds, no
		// restart.
		tlsCfg.GetCertificate = s.cfg.GetCertificate
	} else {
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	// DoT is the primary listener: its bind failure is a startup
	// failure (the caller / systemd restarts).
	dot, err := tls.Listen("tcp", s.cfg.DoTListen, tlsCfg)
	if err != nil {
		return err
	}
	// P4: one pipeline decides for both listeners, sharing the
	// upstream cache + singleflight state. The DoT pipeline runs
	// the client-gated dot.go flow (172.22 clients full access;
	// public sources rate-limited + policy-gated, B1); the
	// plaintext pipeline is the loopback diagnostic port (:5353)
	// — real IPs only, never synthesised.
	pipeline, err := NewPipeline(s.cfg, nil)
	if err != nil {
		dot.Close()
		return err
	}
	pipeline.OnRewrite = s.OnRewrite
	pipeline.OnDecision = s.OnDecision
	pipeline.OnResponse = s.OnResponse
	pipeline.OnUpstream = s.OnUpstream
	pipeline.OnRateLimit = s.OnRateLimit
	pipeline.Logf = s.logf
	s.pipeline = pipeline
	s.dot = dot
	s.dotServer = &mdns.Server{Listener: dot, Handler: pipeline}
	// S6: the plaintext :5353 diagnostic listener is decoupled
	// from DoT — it binds after DoT, and a bind failure only
	// logs a warning. A diagnostic port must never drag :853
	// (or, via Runtime.Serve, :80/:443) down with it.
	if err := s.startPlaintextLocked(); err != nil {
		s.logf("dns: plaintext diagnostic listener %s unavailable, continuing without it: %v", s.cfg.DNSListen, err)
		return nil
	}
	return nil
}

// startPlaintextLocked (re)binds the plaintext diagnostic
// listener and installs its server. The caller holds s.mu.
func (s *Server) startPlaintextLocked() error {
	tcp, err := net.Listen("tcp", s.cfg.DNSListen)
	if err != nil {
		return err
	}
	plain := s.pipeline.clonePlaintext()
	s.tcp = tcp
	s.tcpServer = &mdns.Server{Listener: tcp, Handler: plain}
	return nil
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) currentTCPServer() *mdns.Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcpServer
}

func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var first error
	if s.tcpServer != nil {
		if err := s.tcpServer.Shutdown(); err != nil && first == nil {
			first = err
		}
		s.tcpServer = nil
	}
	if s.dotServer != nil {
		if err := s.dotServer.Shutdown(); err != nil && first == nil {
			first = err
		}
		s.dotServer = nil
	}
	if s.tcp != nil {
		if err := s.tcp.Close(); err != nil && first == nil {
			first = err
		}
		s.tcp = nil
	}
	if s.dot != nil {
		if err := s.dot.Close(); err != nil && first == nil {
			first = err
		}
		s.dot = nil
	}
	return first
}
func (s *Server) Serve(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}
	defer s.Close()
	// Start the shared upstream-cache GC (2-minute purge of
	// expired entries). The pipelines share state, so starting it
	// on the DoT handler covers both listeners.
	if h, ok := s.dotServer.Handler.(*Pipeline); ok {
		h.StartGC(ctx)
	}
	// DoT is the primary listener: only its failure (or ctx end)
	// ends Serve. The plaintext diagnostic listener runs under a
	// supervisor that restarts it with backoff when it dies, so
	// a dead :5353 never kills DoT.
	dotErr := make(chan error, 1)
	go func() { dotErr <- s.dotServer.ActivateAndServe() }()
	if s.tcpServer != nil {
		go s.servePlaintext(ctx)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-dotErr:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
}

// servePlaintext serves the plaintext diagnostic listener,
// restarting it with backoff (1s doubling to 30s) when it
// errors, until ctx ends, the server is closed, or the listener
// is gone. A listener error is a log line, never a DoT outage.
func (s *Server) servePlaintext(ctx context.Context) {
	backoff := time.Second
	for {
		srv := s.currentTCPServer()
		if srv == nil {
			return
		}
		err := srv.ActivateAndServe()
		if ctx.Err() != nil || s.isClosed() {
			return
		}
		s.logf("dns: plaintext diagnostic listener %s failed (%v); restarting in %v", s.cfg.DNSListen, err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if ctx.Err() != nil || s.isClosed() {
			return
		}
		s.mu.Lock()
		restarted := false
		if s.tcpServer == srv {
			// Free the old listener's port before rebinding.
			if s.tcp != nil {
				_ = s.tcp.Close()
				s.tcp = nil
			}
			s.tcpServer = nil
			if err := s.startPlaintextLocked(); err != nil {
				s.logf("dns: plaintext diagnostic listener %s restart failed: %v", s.cfg.DNSListen, err)
			} else {
				s.logf("dns: plaintext diagnostic listener %s restarted", s.cfg.DNSListen)
				restarted = true
			}
		}
		s.mu.Unlock()
		if restarted {
			backoff = time.Second
		} else if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}
func loadTLSCertificate(cfg Config) (tls.Certificate, error) {
	return tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
}
