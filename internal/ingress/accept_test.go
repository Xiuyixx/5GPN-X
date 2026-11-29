package ingress

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

// flakyListener fails its first n accepts with a canned error, then
// returns one connection, then blocks until closed.
type flakyListener struct {
	mu       sync.Mutex
	calls    int
	failures int
	failErr  error
	conn     net.Conn
	closed   chan struct{}
	once     sync.Once
	addr     net.Addr
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if l.calls <= l.failures {
		return nil, l.failErr
	}
	if l.calls == l.failures+1 && l.conn != nil {
		return l.conn, nil
	}
	// Block until Close; release the lock while waiting so Close
	// (which does not need it) can proceed.
	l.mu.Unlock()
	<-l.closed
	l.mu.Lock()
	return nil, net.ErrClosed
}

func (l *flakyListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *flakyListener) Addr() net.Addr { return l.addr }

func TestAcceptLoopRetriesTemporaryErrors(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	ln := &flakyListener{
		failures: 2,
		failErr:  &os.SyscallError{Syscall: "accept", Err: syscall.EMFILE},
		conn:     server,
		closed:   make(chan struct{}),
		addr:     &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 80},
	}
	g, err := NewGateway(GatewayConfig{HTTPListen: "127.0.0.1:0", PeekTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		g.acceptLoop(ln, 80, context.Background())
		close(done)
	}()
	// The two EMFILEs are retried (backoff 5ms + 10ms), then the
	// pipe connection is accepted and handled (peek times out
	// after 50ms, NoHost, dropped — the point is the accept
	// itself, not the relay).
	deadline := time.Now().Add(5 * time.Second)
	for g.stats.Accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := g.stats.Accepted.Load(); got != 1 {
		t.Fatalf("Accepted = %d, want 1 (listener died on transient errors)", got)
	}
	if got := g.stats.AcceptErrors.Load(); got != 2 {
		t.Fatalf("AcceptErrors = %d, want 2", got)
	}
	ln.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("acceptLoop did not exit after listener close")
	}
}

// F7-02: a permanent accept error is logged and retried, not
// reported up and not fatal — the loop keeps running (and so does
// the other listener) until the listener is closed.
func TestAcceptLoopPermanentErrorRetries(t *testing.T) {
	ln := &flakyListener{
		failures: 1,
		failErr:  errors.New("accept: invalid argument"),
		closed:   make(chan struct{}),
		addr:     &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 80},
	}
	g, err := NewGateway(GatewayConfig{HTTPListen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		g.acceptLoop(ln, 80, context.Background())
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for g.stats.AcceptErrors.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := g.stats.AcceptErrors.Load(); got != 1 {
		t.Fatalf("AcceptErrors = %d, want 1 (permanent error counted, loop kept running)", got)
	}
	select {
	case <-done:
		t.Fatal("acceptLoop exited on a permanent accept error; it must keep retrying")
	default:
	}
	ln.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("acceptLoop did not exit after listener close")
	}
}

func TestIsTemporaryAcceptError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&os.SyscallError{Syscall: "accept", Err: syscall.EMFILE}, true},
		{&os.SyscallError{Syscall: "accept", Err: syscall.ENFILE}, true},
		{&os.SyscallError{Syscall: "accept", Err: syscall.ENOMEM}, true},
		{&os.SyscallError{Syscall: "accept", Err: syscall.ECONNABORTED}, true},
		{net.ErrClosed, false},
		{errors.New("accept: invalid argument"), false},
	}
	for _, tc := range cases {
		if got := isTemporaryAcceptError(tc.err); got != tc.want {
			t.Errorf("isTemporaryAcceptError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
