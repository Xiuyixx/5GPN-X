package hint

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestLookupReturnsMostRecentWithoutConsuming(t *testing.T) {
	s := NewStore(30 * time.Second)
	client := net.ParseIP("172.22.0.10")
	if _, ok := s.Lookup(client); ok {
		t.Fatal("lookup on empty store succeeded")
	}
	s.Add(client, "first.example.test")
	s.Add(client, "second.example.test")
	for i := 0; i < 3; i++ {
		host, ok := s.Lookup(client)
		if !ok || host != "second.example.test" {
			t.Fatalf("lookup %d: host=%q ok=%v", i, host, ok)
		}
	}
	// A different client must not see this client's hints.
	if _, ok := s.Lookup(net.ParseIP("172.22.0.11")); ok {
		t.Fatal("lookup leaked across clients")
	}
}

func TestHintTTLExpiry(t *testing.T) {
	s := NewStore(50 * time.Millisecond)
	client := net.ParseIP("172.22.0.10")
	s.Add(client, "short.example.test")
	if host, ok := s.Lookup(client); !ok || host != "short.example.test" {
		t.Fatalf("lookup before expiry: %q %v", host, ok)
	}
	time.Sleep(80 * time.Millisecond)
	if host, ok := s.Lookup(client); ok {
		t.Fatalf("lookup after expiry returned %q", host)
	}
}

func TestHintPerClientCapKeepsNewest(t *testing.T) {
	s := NewStore(30 * time.Second)
	client := net.ParseIP("172.22.0.10")
	for i := 0; i < MaxHostsPerClient+3; i++ {
		s.Add(client, fmt.Sprintf("host-%d.example.test", i))
	}
	host, ok := s.Lookup(client)
	if !ok || host != "host-10.example.test" {
		t.Fatalf("lookup after cap: %q %v, want host-10", host, ok)
	}
}

func TestHintMaxClientsEvictsOldest(t *testing.T) {
	s := NewStore(30 * time.Second)
	for i := 0; i < MaxClients+5; i++ {
		s.Add(net.ParseIP(fmt.Sprintf("10.0.%d.%d", i>>8, i&0xff)), "x.example.test")
	}
	if got := s.Len(); got != MaxClients {
		t.Fatalf("Len() = %d, want %d", got, MaxClients)
	}
	// The earliest clients were evicted.
	if _, ok := s.Lookup(net.ParseIP("10.0.0.0")); ok {
		t.Fatal("oldest client was not evicted")
	}
}

func TestHintAddIgnoresEmpty(t *testing.T) {
	s := NewStore(0) // 0 means DefaultTTL.
	if s.ttl != DefaultTTL {
		t.Fatalf("ttl = %v, want %v", s.ttl, DefaultTTL)
	}
	s.Add(nil, "x.example.test")
	s.Add(net.ParseIP("172.22.0.10"), "")
	if got := s.Len(); got != 0 {
		t.Fatalf("Len() = %d, want 0", got)
	}
}
