package egress

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestFirstByteGuardTimeoutClosesAndReports(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	// Drain what the guard writes so Write does not block.
	go func() { _, _ = io.Copy(io.Discard, server) }()

	timedOut := make(chan struct{}, 1)
	g := NewFirstByteGuard(client, 50*time.Millisecond)
	g.OnTimeout = func() { timedOut <- struct{}{} }
	if _, err := g.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case <-timedOut:
	case <-time.After(2 * time.Second):
		t.Fatal("OnTimeout did not fire")
	}
	if !g.TimedOut() {
		t.Fatal("TimedOut() = false after watchdog fired")
	}
	// The underlying connection is closed: a further read fails.
	buf := make([]byte, 1)
	if _, err := g.Read(buf); err == nil {
		t.Fatal("read after timeout succeeded, want closed connection")
	}
}

func TestFirstByteGuardFirstByteDisarmsPermanently(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	g := NewFirstByteGuard(client, 50*time.Millisecond)
	fired := false
	g.OnTimeout = func() { fired = true }
	first := false
	g.OnFirstByte = func() { first = true }
	// net.Pipe is synchronous: the server side must read the
	// "hello" first, then send its byte. Two simultaneous
	// writes with no reader would deadlock.
	go func() {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(server, buf)
		_, _ = server.Write([]byte("x"))
	}()
	if _, err := g.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(g, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !first {
		t.Fatal("OnFirstByte did not fire")
	}
	// Idle past the budget after the first byte: no timeout.
	time.Sleep(150 * time.Millisecond)
	if fired {
		t.Fatal("watchdog fired after first byte disarmed it")
	}
	if g.TimedOut() {
		t.Fatal("TimedOut() = true after disarm")
	}
}

func TestFirstByteGuardNoWriteNeverArms(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	g := NewFirstByteGuard(client, 20*time.Millisecond)
	fired := false
	g.OnTimeout = func() { fired = true }
	time.Sleep(100 * time.Millisecond)
	if fired {
		t.Fatal("watchdog fired without any uplink write")
	}
}

func TestFirstByteGuardCloseWritePassthrough(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		if c != nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := <-accepted
	defer srv.Close()
	g := NewFirstByteGuard(c, time.Second)
	defer g.Close()
	if err := g.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	// The server side sees EOF after the half-close.
	buf := make([]byte, 1)
	if _, err := srv.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("server read after CloseWrite err=%v, want EOF", err)
	}
}
