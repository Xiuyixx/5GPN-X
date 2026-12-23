package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeTimeoutError is a net.Error that reports Timeout.
type fakeTimeoutError struct{ msg string }

func (e fakeTimeoutError) Error() string   { return e.msg }
func (e fakeTimeoutError) Timeout() bool   { return true }
func (e fakeTimeoutError) Temporary() bool { return true }

func TestDirectDialTimeoutIs10s(t *testing.T) {
	// Deliberate deviation from 5gpn-next (4s): server-side
	// measurement showed SYN loss/latency up to ~4.19s and a
	// ~7.13s kernel retransmit window on the outbound path, so
	// DIRECT gets 10s (aligned with the gateway outer ctx).
	d := NewDirectDialer()
	if d.dialer.Timeout != DirectDialTimeout || DirectDialTimeout != 10*time.Second {
		t.Fatalf("DIRECT dialer timeout=%v, want 10s", d.dialer.Timeout)
	}
	if d.dialer.KeepAlive != 30*time.Second {
		t.Fatalf("DIRECT KeepAlive=%v, want 30s", d.dialer.KeepAlive)
	}
	// SOCKS5 stays at next's 4s.
	s := NewSOCKS5Dialer("127.0.0.1:1")
	if s.dialer.Timeout != DialTimeout || DialTimeout != 4*time.Second {
		t.Fatalf("SOCKS5 dialer timeout=%v, want 4s", s.dialer.Timeout)
	}
	if s.dialer.KeepAlive != 30*time.Second {
		t.Fatalf("SOCKS5 KeepAlive=%v, want 30s (D8)", s.dialer.KeepAlive)
	}
}

func TestDirectDialerRetriesTimeoutOnce(t *testing.T) {
	d := NewDirectDialer()
	calls := 0
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	d.dialOne = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		if calls == 1 {
			return nil, fakeTimeoutError{"dial tcp 38.150.12.11:80: i/o timeout"}
		}
		return c1, nil
	}
	conn, err := d.DialContext(context.Background(), "38.150.12.11:80")
	if err != nil {
		t.Fatalf("dial after one timeout: %v", err)
	}
	defer conn.Close()
	if calls != 2 || d.LastAttempts() != 2 {
		t.Fatalf("calls=%d attempts=%d, want 2 (one retry)", calls, d.LastAttempts())
	}
}

func TestDirectDialerNoRetryOnRefused(t *testing.T) {
	d := NewDirectDialer()
	calls := 0
	d.dialOne = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, errors.New("dial tcp 127.0.0.1:1: connect: connection refused")
	}
	if _, err := d.DialContext(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("refused dial succeeded")
	}
	if calls != 1 || d.LastAttempts() != 1 {
		t.Fatalf("calls=%d attempts=%d, want 1 (no retry for refused)", calls, d.LastAttempts())
	}
}

func TestDirectDialerRetryExhausted(t *testing.T) {
	d := NewDirectDialer()
	calls := 0
	d.dialOne = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, fakeTimeoutError{"dial tcp 38.150.12.11:80: i/o timeout"}
	}
	start := time.Now()
	if _, err := d.DialContext(context.Background(), "38.150.12.11:80"); err == nil {
		t.Fatal("always-timing-out dial succeeded")
	}
	if calls != 2 || d.LastAttempts() != 2 {
		t.Fatalf("calls=%d attempts=%d, want 2 (exactly one retry)", calls, d.LastAttempts())
	}
	// Two instant failures + one 500ms backoff: well under a
	// second; a retry must never look like a second full dial.
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("retry took %v, want < 5s", elapsed)
	}
}

func TestDirectDialerRetryRespectsCtx(t *testing.T) {
	d := NewDirectDialer()
	d.dialOne = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, fakeTimeoutError{"i/o timeout"}
	}
	// A ctx that is already done: no retry, no backoff sleep.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, err := d.DialContext(ctx, "38.150.12.11:80"); err == nil {
		t.Fatal("dial with cancelled ctx succeeded")
	}
	if d.LastAttempts() != 1 {
		t.Fatalf("attempts=%d, want 1 (cancelled ctx must not retry)", d.LastAttempts())
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancelled dial took %v, want fast fail", elapsed)
	}
}

func TestGuardIPv6FailFast(t *testing.T) {
	d := NewDirectDialer()
	d.hasV6 = false // deterministic: no v6 egress
	calls := 0
	d.dialOne = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, fmt.Errorf("must not dial")
	}
	// Public IPv6 literal: 0ms fail-fast, no dial attempted.
	if _, err := d.DialContext(context.Background(), "[2606:4700:4700::1111]:443"); !errors.Is(err, ErrNoIPv6) {
		t.Fatalf("v6 literal err=%v, want ErrNoIPv6", err)
	}
	if calls != 0 {
		t.Fatalf("v6 literal attempted %d dials, want 0", calls)
	}
	// Loopback IPv6 is not egress traffic: the guard must pass
	// it through to the dial (calls increments), not fail it.
	if _, err := d.DialContext(context.Background(), "[::1]:1"); err == nil || errors.Is(err, ErrNoIPv6) {
		t.Fatalf("loopback v6 err=%v, want the dial attempted, not ErrNoIPv6", err)
	}
	if calls != 1 {
		t.Fatalf("loopback v6 attempted %d dials, want 1 (guard passed it through)", calls)
	}
	// With v6 capability the guard passes the literal through.
	d.hasV6 = true
	d.dialOne = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, fakeTimeoutError{"i/o timeout"}
	}
	before := calls
	if _, err := d.DialContext(context.Background(), "[2606:4700:4700::1111]:443"); err == nil {
		t.Fatal("v6 dial with capability succeeded unexpectedly")
	}
	if calls-before != 2 {
		t.Fatalf("v6 literal with capability attempted %d dials, want 2 (timeout retry)", calls-before)
	}
}

func TestClassifyDialError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, "ok"},
		{ErrSelfConnect, "self-blocked"},
		{ErrNonPublicTarget, "non-public"},
		{ErrNoIPv6, "no-ipv6"},
		{ErrRecentlyDead, "recently-dead"},
		{&net.DNSError{Err: "no such host", Name: "example.test"}, "resolve"},
		{fakeTimeoutError{"i/o timeout"}, "timeout"},
		{errors.New("connect: connection refused"), "refused"},
		{context.DeadlineExceeded, "deadline"}, {context.Canceled, "context"}, {fmt.Errorf("%w: connection refused", ErrBridgeConnect), "bridge"}, {ErrSOCKSReply, "socks-reply"},
		{errors.New("boom"), "other"},
	}
	for _, c := range cases {
		if got := ClassifyDialError(c.err); got != c.want {
			t.Errorf("ClassifyDialError(%v)=%q, want %q", c.err, got, c.want)
		}
	}
}

func TestSOCKS5HandshakeDeadline(t *testing.T) {
	// A bridge that accepts but never answers the greeting: the
	// handshake must fail on the ctx deadline, not hang.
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
			go func(c net.Conn) {
				defer c.Close()
				time.Sleep(30 * time.Second) // never answer
			}(c)
		}
	}()
	d := NewSOCKS5Dialer(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	start := time.Now()
	// dialRaw: the TCP connect succeeds, the greeting stalls.
	if _, err := d.dialRaw(ctx, "example.com:443"); err == nil {
		t.Fatal("stalled SOCKS5 handshake succeeded")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("stalled handshake took %v, want the ctx deadline to bound it", elapsed)
	}
	// The 4s default (no ctx deadline) is a code constant here,
	// not a timing test: a full 4s stall per test run is not
	// worth it; the min(now+4s, ctx) construction is the same
	// line either way.
}

func TestProbeLocalIPv6IsStable(t *testing.T) {
	// The probe is cached: repeated calls agree, and it never
	// takes the 2s probe timeout twice.
	first := ProbeLocalIPv6()
	start := time.Now()
	if second := ProbeLocalIPv6(); second != first {
		t.Fatalf("probe changed between calls: %v then %v", first, second)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("cached probe took %v", elapsed)
	}
}

func TestGuardIPv6Unit(t *testing.T) {
	if err := guardIPv6("[2606:4700:4700::1111]:443", false); !errors.Is(err, ErrNoIPv6) {
		t.Fatalf("guardIPv6 v6 no-capability err=%v, want ErrNoIPv6", err)
	}
	if err := guardIPv6("[2606:4700:4700::1111]:443", true); err != nil {
		t.Fatalf("guardIPv6 v6 with capability err=%v, want nil", err)
	}
	if err := guardIPv6("example.com:443", false); err != nil {
		t.Fatalf("guardIPv6 domain err=%v, want nil (DNS decides)", err)
	}
	if err := guardIPv6("93.184.216.34:443", false); err != nil {
		t.Fatalf("guardIPv6 v4 literal err=%v, want nil", err)
	}
	if err := guardIPv6("[::1]:443", false); err != nil {
		t.Fatalf("guardIPv6 loopback err=%v, want nil", err)
	}
	if !strings.Contains(ErrNoIPv6.Error(), "IPv6") {
		t.Fatalf("ErrNoIPv6=%q, want it to name IPv6", ErrNoIPv6)
	}
}

func TestConcurrentDialAttempts(t *testing.T) {
	d := NewDirectDialer()
	first := make(chan struct{})
	done := make(chan int, 1)
	n := 0
	d.dialOne = func(_ context.Context, _, addr string) (net.Conn, error) {
		if addr == "slow.test:443" {
			n++
			if n == 1 {
				close(first)
				return nil, fakeTimeoutError{"timeout"}
			}
		}
		return nil, errors.New("refused")
	}
	go func() { _, _, count := d.DialWithAttempts(context.Background(), "slow.test:443"); done <- count }()
	<-first
	if _, _, count := d.DialWithAttempts(context.Background(), "fast.test:443"); count != 1 {
		t.Fatal(count)
	}
	if count := <-done; count != 2 {
		t.Fatal(count)
	}
	if _, _, count := d.DialWithAttempts(PublicOnly(context.Background()), "127.0.0.1:443"); count != 0 {
		t.Fatal(count)
	}
}
