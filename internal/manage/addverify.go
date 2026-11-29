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
// The verifier brings up a TEMPORARY sing-box bridge for the new
// exit through a process.Manager, lets the manager's 12s
// registration gate (Instance.Validate: a real GET /generate_204
// through the node, retried until the deadline) prove real data
// flow, then tears the bridge down again. The bridge is temporary
// on purpose: the gateway owns the long-lived bridges and starts
// (and re-validates) the exit's own bridge on switch, so the
// add-time bridge must not outlive the check.
//
// Why the registration gate instead of egress.VerifyEgress
// directly: VerifyEgress tries each target once, which spuriously
// fails a bridge that is still starting; the gate retries probe
// rounds until one succeeds or the 12s budget expires. It is the
// same end-to-end check (same targets, same /generate_204 proof)
// with the retry loop a freshly started bridge needs. The 12s
// budget is the "12s on add" the verify.go comment promises.
//
// The Bot process has no engine and no bridge address (the
// gateway process owns all bridges), so the verifier builds its
// own bridge here instead of asking the gateway: the two processes
// share no IPC, and a fresh process.Manager allocates a
// probe-verified free loopback port, so it can never collide with
// a gateway bridge. WireGuard exits are verified the same way:
// FromExit maps them to a sing-box wireguard outbound (userspace,
// no wg-quick), and the same gate proves the tunnel.
//
// Errors never contain the exit's URI or credentials: the bridge
// errors name the exit and the probe detail only, so the Bot can
// show them to the user verbatim (fix9).

// bridgeManager is the process.Manager surface the verifier needs
// (Add starts + validates, Remove stops + deletes the config).
// *process.Manager implements it; tests substitute a fake.
type bridgeManager interface {
	Add(ctx context.Context, name string, mapped outbounds.Mapped) (*process.Instance, error)
	Remove(ctx context.Context, name string) error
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
	// Add starts the bridge and runs the 12s registration gate;
	// on failure it already rolled the bridge back (stop +
	// delete config + release port), so there is nothing left
	// to clean up here.
	if _, err := v.mgr.Add(ctx, exit.Name, mapped); err != nil {
		return err
	}
	// Verified. Tear the temporary bridge down: the gateway
	// starts (and owns) the real bridge on switch. Best-effort:
	// the exit was proven good, so a teardown failure must not
	// fail the add — a leftover bridge is adopted by the
	// gateway's tryAdopt on the next Up for this exit.
	_ = v.mgr.Remove(ctx, exit.Name)
	return nil
}
