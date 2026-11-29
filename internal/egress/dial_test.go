package egress

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestDirectDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		if c != nil {
			_, _ = io.Copy(c, c)
			_ = c.Close()
		}
	}()
	c, err := NewDirectDialer().DialContext(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("ok"))
	got := make([]byte, 2)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ok" {
		t.Fatalf("echo: %q %v", got, err)
	}
}

func TestSOCKS5Dialer(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, _ := target.Accept()
		if c != nil {
			_, _ = io.Copy(c, c)
			_ = c.Close()
		}
	}()
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		c, _ := proxy.Accept()
		if c == nil {
			return
		}
		r := bufio.NewReader(c)
		hello := make([]byte, 3)
		_, _ = io.ReadFull(r, hello)
		_, _ = c.Write([]byte{5, 0})
		req := make([]byte, 4)
		_, _ = io.ReadFull(r, req)
		if req[3] == 1 {
			b := make([]byte, 4+2)
			_, _ = io.ReadFull(r, b)
		} else {
			l, _ := r.ReadByte()
			b := make([]byte, int(l)+2)
			_, _ = io.ReadFull(r, b)
		}
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
		_, _ = io.Copy(c, c)
		_ = c.Close()
	}()
	c, err := NewSOCKS5Dialer(proxy.Addr().String()).DialContext(context.Background(), target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// TestSOCKS5ConnectServiceNamePort (F7-24): a CONNECT target may
// name its port as a service ("https") instead of a number.
func TestSOCKS5ConnectServiceNamePort(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan []byte, 1)
	go func() {
		r := bufio.NewReader(server)
		hello := make([]byte, 3)
		if _, err := io.ReadFull(r, hello); err != nil {
			return
		}
		_, _ = server.Write([]byte{5, 0})
		req := make([]byte, 4)
		if _, err := io.ReadFull(r, req); err != nil {
			return
		}
		rest := make([]byte, 0, 32)
		switch req[3] {
		case 1:
			rest = make([]byte, 6)
		case 3:
			l := make([]byte, 1)
			if _, err := io.ReadFull(r, l); err != nil {
				return
			}
			rest = make([]byte, int(l[0])+2)
		case 4:
			rest = make([]byte, 18)
		}
		if _, err := io.ReadFull(r, rest); err != nil {
			return
		}
		done <- append(append([]byte(nil), req...), rest...)
		_, _ = server.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	}()
	if err := socks5Connect(client, "example.com:https"); err != nil {
		t.Fatalf("socks5Connect(example.com:https): %v", err)
	}
	select {
	case req := <-done:
		port := int(req[len(req)-2])<<8 | int(req[len(req)-1])
		if port != 443 {
			t.Fatalf("CONNECT port = %d, want 443 (https)", port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake bridge never received the CONNECT request")
	}
}
