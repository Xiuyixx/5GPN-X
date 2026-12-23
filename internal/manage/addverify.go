package manage

import (
	"context"
	"fmt"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// Add-time verification (fix10, 5gpn-next AddEgress): after an exit
// is stored, prove it end-to-end before the add returns, and roll
// the exit back when the proof fails — "never leave a broken exit
// in the list".
//
// The gateway owns live bridges. ProbeBridge borrows matching listeners
// without changing their lifecycle, or validates an isolated temporary one.
// Both paths require end-to-end verification, not just an open port.
//
// Errors never contain the exit's URI or credentials: the bridge
// errors name the exit and the probe detail only, so the Bot can
// show them to the user verbatim (fix9).

type bridgeManager interface {
	ProbeBridge(context.Context, string, outbounds.Mapped) (string, func(), error)
}

// AddBridgeVerifier verifies newly stored exits through a
// temporary sing-box bridge.
type AddBridgeVerifier struct {
	mgr bridgeManager
}

// NewAddBridgeVerifier returns a verifier backed by mgr. A nil mgr
// builds a default process.Manager (production binary + config
// dirs); callers that already own one (5gpn-ctl, the gateway
// runtime) pass it so the temp bridge shares their port
// allocation instead of probing from scratch.
func NewAddBridgeVerifier(mgr *process.Manager) *AddBridgeVerifier {
	if mgr == nil {
		mgr = process.NewManager(process.Config{})
	}
	return &AddBridgeVerifier{mgr: mgr}
}

// Verify proves exit end-to-end through a temporary bridge and
// tears the bridge down again. A nil error means the node really
// carries traffic; any error means the exit must not be kept.
func (v *AddBridgeVerifier) Verify(ctx context.Context, exit *egress.Exit) error {
	if v == nil || v.mgr == nil {
		return fmt.Errorf("no bridge manager wired for add-time verification")
	}
	if exit == nil {
		return fmt.Errorf("exit is required")
	}
	mapped, err := outbounds.FromExit(exit.Name, exit)
	if err != nil {
		// No sing-box mapping (e.g. a legacy router record):
		// the exit cannot be bridged, so it cannot be proven.
		// Failing the add is correct — an unverifiable exit
		// must not land in the list pretending to work.
		return fmt.Errorf("exit %q cannot be verified (no bridge mapping): %w", exit.Name, err)
	}
	_, cleanup, err := v.mgr.ProbeBridge(ctx, exit.Name, mapped)
	if err != nil {
		return err
	}
	cleanup()
	return nil
}
