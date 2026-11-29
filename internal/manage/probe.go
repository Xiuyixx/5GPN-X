package manage

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/probe"
	"github.com/Xiuyixx/5GPN-X/internal/trace"
)

// defaultProbeRemote is the end-to-end probe target for TestEgress
// (a public host that answers on :80). It was monitor.DefaultProbeRemote;
// the health monitor is gone, so the constant lives here now.
const defaultProbeRemote = "cp.cloudflare.com:80"

// Probe runs a full layered diagnosis of target (see
// internal/probe): ingress → policy → egress → connect → app. The
// probe simulates a phone reaching the target through the gateway,
// so it dials under egress.PublicOnly like the takeover ingress —
// it never lets a diagnosis connect back to loopback / internal
// addresses. A missing exit is an explicit egress-layer failure,
// never a silent fallback.
func (m *Manager) Probe(ctx context.Context, target string) *trace.Trace {
	p := &probe.Prober{Policy: m.Engine(), Egress: m.Registry()}
	return p.Run(egress.PublicOnly(ctx), probe.NormalizeTarget(target))
}

// TestEgress checks one exit end to end and returns the elapsed
// time (5gpn-next manage.TestEgress).
//
//   - DIRECT (or "local"): a direct TCP dial to the probe remote
//     (cp.cloudflare.com:80, 6s).
//   - A named exit: a real GET /generate_204 through its SOCKS5
//     bridge (8s), the same verification a switch runs. The bridge
//     address comes from the installed bridgeAddr resolver; with
//     no bridge visible in this process (a Bot process) the
//     switchVerifier proves it through a temporary bridge instead
//     (fix11). Only when neither is available does the test
//     report that there is no bridge to test.
func (m *Manager) TestEgress(ctx context.Context, name string) (time.Duration, error) {
	start := time.Now()
	remote := m.probeRemoteOrDefault()
	if name == "" || name == egress.Direct || name == egress.Local {
		dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		var d net.Dialer
		c, err := d.DialContext(dctx, "tcp", remote)
		if err != nil {
			return 0, err
		}
		c.Close()
		return time.Since(start), nil
	}
	if !m.ExitStore().Exists(name) {
		return 0, fmt.Errorf("unknown exit %q", name)
	}
	addr, ok := "", false
	if bridgeAddr := m.bridgeAddrResolver(); bridgeAddr != nil {
		addr, ok = bridgeAddr(name)
	}
	if ok && addr != "" {
		if err := egress.VerifyEgress(addr, 8*time.Second); err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}
	if switchVerifier := m.switchVerifierFn(); switchVerifier != nil {
		exit, err := m.ExitStore().LoadExit(name)
		if err != nil {
			return 0, err
		}
		vctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if err := switchVerifier(vctx, exit); err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}
	return 0, fmt.Errorf("exit %q has no running bridge to test", name)
}
