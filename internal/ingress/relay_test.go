package ingress

import (
	"net"
	"testing"
	"time"
)

// An idle relayed connection must end: with no traffic in either
// direction for the idle timeout, relayConn returns instead of
// holding the relay slot (and both copy goroutines) forever.
func TestRelayConnIdleTimeout(t *testing.T) {
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		relayConn(clientPeer, clientPeer, upstreamPeer, upstreamPeer, 200*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("idle relay did not end within 5s (no idle timeout)")
	}
}

// Traffic resets the idle clock: a connection that keeps moving
// bytes stays up past one idle period, then ends once it goes
// quiet.
func TestRelayConnActivityResetsIdleTimeout(t *testing.T) {
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		relayConn(clientPeer, clientPeer, upstreamPeer, upstreamPeer, 300*time.Millisecond)
		close(done)
	}()
	// Drain the upstream end so the client's writes can land.
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := upstream.Read(buf); err != nil {
				return
			}
		}
	}()
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				_, _ = client.Write([]byte("x"))
			}
		}
	}()
	select {
	case <-done:
		t.Fatal("relay ended while traffic was still flowing")
	case <-time.After(900 * time.Millisecond):
	}
	// Go quiet: the relay must now end within about one idle
	// period plus slack.
	close(stop)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not end after traffic stopped")
	}
}
