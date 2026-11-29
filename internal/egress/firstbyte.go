// FirstByteGuard: the first-byte watchdog for SOCKS5 exits, shared
// by the TCP takeover gateway and the QUIC relay path's TCP dials
// (5gpn-next internal/egress/guard.go, converged here so there is
// exactly one implementation).
//
// Background: a SOCKS5 upstream (sing-box, like mihomo) replies to
// CONNECT optimistically and only then dials its own upstream; when
// that upstream is unreachable it neither errors nor closes, so the
// tunnel hangs silently until the client times out (30s). The guard
// bounds that silence: once the client has sent data, the upstream
// must produce a first byte within the budget, or the connection is
// closed and the client moves on to its next address.
//
// It only times in the "uplink sent && no downlink byte yet"
// window: the first downlink byte disarms it permanently, so long
// idle connections (XMPP push channels, etc.) are unaffected.
package egress

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// FirstByteTimeout is the first-byte budget for IPv4 targets.
//
// 6s covers "trans-oceanic + node relay + TLS handshake" (usable
// edges answer within ~1s in production) while letting the client
// move on quickly when the target is dead.
const FirstByteTimeout = 6 * time.Second

// v6FirstByteTimeout is the first-byte budget for IPv6 targets.
//
// Shorter on purpose: when IPv6 fails, Happy Eyeballs immediately
// retries IPv4, so waiting the full 6s only delays the working path.
const v6FirstByteTimeout = 2 * time.Second

// FirstByteTimeoutFor returns the watchdog budget for a target
// ("host:port"): 2s for IPv6 literals, 6s otherwise.
func FirstByteTimeoutFor(target string) time.Duration {
	if isIPv6Literal(target) {
		return v6FirstByteTimeout
	}
	return FirstByteTimeout
}

// FirstByteGuard wraps an egress connection: after the client sends
// data, if the upstream produces no byte within timeout, OnTimeout
// fires (record the bad target) and the underlying connection is
// closed, so both relay directions return at once.
//
// Only the first Write arms the timer; the first Read byte disarms
// it permanently and fires OnFirstByte (clear the bad target).
type FirstByteGuard struct {
	net.Conn
	timeout time.Duration

	// OnTimeout fires when the upstream stays silent past the
	// budget (the target is confirmed unresponsive). May be nil.
	OnTimeout func()
	// OnFirstByte fires when the first downlink byte arrives (the
	// target is confirmed usable). May be nil.
	OnFirstByte func()

	gotFirst atomic.Bool
	timedOut atomic.Bool

	mu    sync.Mutex
	timer *time.Timer
}

// NewFirstByteGuard wraps c; timeout <= 0 means FirstByteTimeout.
func NewFirstByteGuard(c net.Conn, timeout time.Duration) *FirstByteGuard {
	if timeout <= 0 {
		timeout = FirstByteTimeout
	}
	return &FirstByteGuard{Conn: c, timeout: timeout}
}

// Write forwards uplink data and arms the timer on the first write.
func (g *FirstByteGuard) Write(p []byte) (int, error) {
	n, err := g.Conn.Write(p)
	if n > 0 {
		g.arm()
	}
	return n, err
}

// Read forwards downlink data; the first byte disarms the timer.
func (g *FirstByteGuard) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if n > 0 && g.gotFirst.CompareAndSwap(false, true) {
		g.disarm()
		if g.OnFirstByte != nil {
			g.OnFirstByte()
		}
	}
	return n, err
}

func (g *FirstByteGuard) arm() {
	if g.gotFirst.Load() {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil || g.gotFirst.Load() {
		return
	}
	g.timer = time.AfterFunc(g.timeout, func() {
		if g.gotFirst.Load() {
			return
		}
		g.timedOut.Store(true)
		if g.OnTimeout != nil {
			g.OnTimeout()
		}
		// Close the underlying connection: both io.Copy
		// directions return and the tunnel converges at once.
		_ = g.Conn.Close()
	})
}

func (g *FirstByteGuard) disarm() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
}

// Close releases the timer and closes the underlying connection.
func (g *FirstByteGuard) Close() error {
	g.disarm()
	return g.Conn.Close()
}

// CloseWrite passes a half-close through to the underlying
// connection.
//
// FirstByteGuard only embeds net.Conn, so CloseWrite is not
// promoted automatically; without this the relay's
// `conn.(interface{ CloseWrite() error })` assertion fails and the
// upstream never sees FIN when the client finishes sending (some
// servers then wait forever for the request to end).
func (g *FirstByteGuard) CloseWrite() error {
	if cw, ok := g.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// TimedOut reports whether the connection was closed by the
// watchdog (upstream silent past the budget).
func (g *FirstByteGuard) TimedOut() bool { return g.timedOut.Load() }
