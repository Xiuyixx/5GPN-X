package manage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

// fakeBridgeManager records Add/Remove calls for AddBridgeVerifier
// tests. It implements the verifier's bridgeManager interface.
type fakeBridgeManager struct {
	addErr    error
	added     int
	removed   int
	lastAdded string
}

func (f *fakeBridgeManager) Add(_ context.Context, _ string, mapped outbounds.Mapped) (*process.Instance, error) {
	f.added++
	f.lastAdded = mapped.Tag()
	if f.addErr != nil {
		return nil, f.addErr
	}
	// A nil instance means "the gate passed" — Verify only
	// checks the error, and the real gate is covered by the
	// dataplane/process package's own tests.
	return nil, nil
}

func (f *fakeBridgeManager) Remove(_ context.Context, name string) error {
	f.removed++
	return nil
}

// fix10 (5gpn-next): the bridge verifier starts a temporary
// bridge, proves it through the registration gate, and tears it
// down; the exit is verified through a real connection, not a
// bare dial.
func TestAddBridgeVerifierSuccess(t *testing.T) {
	fake := &fakeBridgeManager{}
	v := NewAddBridgeVerifier(nil)
	// Swap in the fake: the constructor's nil path builds a real
	// process.Manager, which the test must not start.
	v.mgr = fake
	p, err := node.Parse(testSSURI)
	if err != nil {
		t.Fatal(err)
	}
	exit := egress.ExitFromParsed("jp1", p)
	if err := v.Verify(context.Background(), exit); err != nil {
		t.Fatal(err)
	}
	if fake.added != 1 || fake.removed != 1 {
		t.Fatalf("added=%d removed=%d, want 1/1 (temporary bridge)", fake.added, fake.removed)
	}
	if fake.lastAdded != "jp1" {
		t.Fatalf("bridge tag = %q, want jp1", fake.lastAdded)
	}
}

// fix10 (5gpn-next): when the bridge fails to come up the
// verifier returns the error and does NOT call Remove — the
// bridge manager already rolled the failed instance back.
func TestAddBridgeVerifierFailureDoesNotRemove(t *testing.T) {
	fake := &fakeBridgeManager{addErr: errors.New("sing-box failed to start")}
	v := NewAddBridgeVerifier(nil)
	v.mgr = fake
	p, err := node.Parse(testSSURI)
	if err != nil {
		t.Fatal(err)
	}
	exit := egress.ExitFromParsed("jp1", p)
	if err := v.Verify(context.Background(), exit); err == nil {
		t.Fatal("verification must fail when the bridge fails")
	}
	if fake.added != 1 || fake.removed != 0 {
		t.Fatalf("added=%d removed=%d, want 1/0", fake.added, fake.removed)
	}
}

// fix10: the verifier never echoes the node URI or credentials
// into the error it returns.
func TestAddBridgeVerifierErrorHidesURI(t *testing.T) {
	fake := &fakeBridgeManager{addErr: errors.New("boom")}
	v := NewAddBridgeVerifier(nil)
	v.mgr = fake
	p, err := node.Parse(testSSURI)
	if err != nil {
		t.Fatal(err)
	}
	exit := egress.ExitFromParsed("jp1", p)
	err = v.Verify(context.Background(), exit)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), testSSURI) || strings.Contains(err.Error(), "cGFzc3dvcmQ") {
		t.Fatalf("error must not contain the URI or credentials: %v", err)
	}
}

// fix10: an exit the router cannot map (unknown type) fails
// verification instead of being left unverified.
func TestAddBridgeVerifierUnknownTypeFails(t *testing.T) {
	fake := &fakeBridgeManager{}
	v := NewAddBridgeVerifier(nil)
	v.mgr = fake
	exit := &egress.Exit{Name: "bad", Type: "no-such-type"}
	if err := v.Verify(context.Background(), exit); err == nil {
		t.Fatal("unmappable exit must fail verification")
	}
	if fake.added != 0 {
		t.Fatalf("bridge must not start for an unmappable exit, added=%d", fake.added)
	}
}
