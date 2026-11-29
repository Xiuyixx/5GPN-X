package main

import (
	"context"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
)

// fix12: --list-exits showed link=down for every named exit even
// while the bridge was running and carrying traffic, because
// exitLink only consulted the CLI process's own in-memory map.
// It now falls through to BridgeLive (on-disk config + SOCKS
// probe) and says "unknown" when the state cannot be determined
// instead of lying "down".

type stubDataplane struct {
	live  map[string]bool
	known bool
}

func (s *stubDataplane) Add(ctx context.Context, name string, mapped outbounds.Mapped) (*process.Instance, error) {
	return nil, nil
}
func (s *stubDataplane) Remove(ctx context.Context, name string) error { return nil }
func (s *stubDataplane) Get(name string) (*process.Instance, bool)     { return nil, false }
func (s *stubDataplane) BridgeLive(name string) (bool, bool)           { return s.live[name], s.known }
func (s *stubDataplane) HealthAll(ctx context.Context) map[string]process.HealthStatus {
	return nil
}

func TestFix12ExitLink(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t)

	// No dataplane wired: the state cannot be determined.
	e.cli.Dataplane = nil
	if got := e.cli.exitLink(ctx, "node1"); got != "unknown" {
		t.Fatalf("nil dataplane: link=%q, want unknown", got)
	}

	// No bridge on disk: determinately down.
	e.cli.Dataplane = &stubDataplane{live: map[string]bool{}, known: true}
	if got := e.cli.exitLink(ctx, "node1"); got != "down" {
		t.Fatalf("no bridge: link=%q, want down", got)
	}

	// A bridge is listening on disk (started by the gateway
	// process, never registered here): up. This is the reported
	// case — HKBN-WTT carried traffic while --list-exits said
	// link=down.
	e.cli.Dataplane = &stubDataplane{live: map[string]bool{"node1": true}, known: true}
	if got := e.cli.exitLink(ctx, "node1"); got != "up" {
		t.Fatalf("live bridge: link=%q, want up", got)
	}

	// The config dir is unreadable: unknown, not down.
	e.cli.Dataplane = &stubDataplane{live: map[string]bool{}, known: false}
	if got := e.cli.exitLink(ctx, "node1"); got != "unknown" {
		t.Fatalf("unreadable dir: link=%q, want unknown", got)
	}
}
