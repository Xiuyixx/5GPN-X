package install

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

// MihomoEngine is the production manage.ExitEngine (M13): it runs
// one mihomo SOCKS5 bridge instance per exit through
// process.Manager and keeps the TCP dialer registry in sync, so the
// Gateway can dial through the exit it was told to use.
//
//   - Up starts (or restarts) the bridge for a proxy/WireGuard exit,
//     registers its loopback SOCKS5 dialer in the registry under the
//     exit name, and registers its upstream endpoint with the
//     bridge-backed prober so --check-exits probes through the
//     bridge instead of at the bare endpoint.
//   - Down leaves systemd units running for other routes. Only Remove retires a node.
//   - Apply brings the named exit up. "local"/"direct" need no
//     bridge and are no-ops; anything else is loaded through
//     LoadExit. The policy engine itself is not a bridge (a legacy
//     router-typed exit is a no-op too).
//
// A nil registry means "no Gateway to keep in sync" (the engine
// still manages instances); a nil LoadExit means Apply only supports
// local/direct.
type MihomoEngine struct {
	mgr      *process.Manager
	registry *egress.Registry
	prober   *BridgeProber

	// Serialize bridge changes, preference changes and probe completion.
	// Published dialers are immutable; in-flight dials keep their snapshot.
	dialMu     sync.Mutex
	allowIPv6  bool // zero value: prefer_ipv4=true
	directUDP  *egress.DirectUDPDialer
	probeIPv6  func(string, time.Duration) bool
	registered map[string]struct{} // bridge names owned by this engine

	// LoadExit resolves an exit by name for Apply. The runtime
	// wires it to the exit store's loader; tests inject a stub.
	LoadExit func(ctx context.Context, name string) (*egress.Exit, error)
}

// SetPreferIPv4 records the prefer_ipv4 setting registerDialer
// applies to newly registered SOCKS5 dialers.
func (e *MihomoEngine) SetPreferIPv4(v bool) {
	e.dialMu.Lock()
	defer e.dialMu.Unlock()
	e.allowIPv6 = !v
}

func (e *MihomoEngine) ipv4Preferred() bool {
	e.dialMu.Lock()
	defer e.dialMu.Unlock()
	return !e.allowIPv6
}

// NewMihomoEngine returns an engine for mgr. registry may be nil.
func NewMihomoEngine(mgr *process.Manager, registry *egress.Registry) *MihomoEngine {
	e := &MihomoEngine{mgr: mgr, registry: registry, prober: NewBridgeProber(), probeIPv6: egress.ProbeSocks5IPv6, registered: make(map[string]struct{})}
	// M27: an adopted bridge that restarts on a new port leaves the
	// gateway dialing the old port unless the dialer is
	// re-registered — wire the manager's hook to do it.
	if mgr != nil {
		mgr.WithSocksAddrChanged(e.OnSocksAddrChanged)
	}
	return e
}

// OnSocksAddrChanged re-registers the SOCKS5 dialer for an adopted
// bridge that moved to a new address. Called via
// process.Manager.WithSocksAddrChanged. It touches only the
// registry (never the bridge manager), so it cannot deadlock with
// the watcher's lock.
func (e *MihomoEngine) OnSocksAddrChanged(name, addr string) {
	if e.registry == nil || addr == "" {
		return
	}
	e.dialMu.Lock()
	defer e.dialMu.Unlock()
	e.registerSOCKSLocked(name, addr, true)
}

func (e *MihomoEngine) registerSOCKSLocked(name, addr string, force bool) {
	e.registered[name] = struct{}{}
	if !force {
		old, _ := e.registry.Get(name)
		if d, ok := old.(*egress.SOCKS5Dialer); ok && d.Upstream() == addr && (e.allowIPv6 || !d.HasIPv6()) {
			return // same bridge and preference: reuse its probe and bad-target cache
		}
	}
	d := egress.NewSOCKS5Dialer(addr)
	_ = e.registry.Replace(name, d)
	if !e.allowIPv6 {
		return
	}
	// Up can run under both Manager.mu and ExitStore.mu. Fail fast until
	// the probe succeeds; a late answer must not resurrect a removed
	// bridge, undo a port change or override a newer preference.
	go func() {
		if !e.probeIPv6(addr, 4*time.Second) {
			return
		}
		e.dialMu.Lock()
		defer e.dialMu.Unlock()
		if current, _ := e.registry.Get(name); current != d || !e.allowIPv6 {
			return
		}
		ready := egress.NewSOCKS5Dialer(addr)
		ready.SetHasV6(true)
		_ = e.registry.Replace(name, ready)
	}()
}

var _ manage.ExitEngine = (*MihomoEngine)(nil)

// Manager returns the underlying bridge manager.
func (e *MihomoEngine) Manager() *process.Manager { return e.mgr }

// Prober returns the bridge-backed prober: install it on the exit
// store with manage.ExitStore.SetProber (or
// manage.Manager.SetExitProber) so --check-exits probes through the
// registered bridges.
func (e *MihomoEngine) Prober() *BridgeProber { return e.prober }

// SocksAddr returns the loopback SOCKS5 address of the running
// bridge for name ("", false when there is none).
func (e *MihomoEngine) SocksAddr(name string) (string, bool) {
	if e.mgr == nil {
		return "", false
	}
	inst, ok := e.mgr.Get(name)
	if !ok {
		return "", false
	}
	addr := inst.SocksAddr()
	if addr == "" {
		return "", false
	}
	return addr, true
}

// Up implements manage.ExitEngine.
func (e *MihomoEngine) Up(ctx context.Context, exit *egress.Exit) error {
	if exit == nil {
		return fmt.Errorf("exit is required")
	}
	switch exit.Type {
	case egress.TypeDirect:
		return nil
	case egress.TypeRouter:
		// A legacy router-typed exit has no bridge: the policy
		// engine lives in the gateway process, not in mihomo.
		// Up is a no-op, exactly like Down and Apply treat it.
		return nil
	}
	if e.mgr == nil {
		return fmt.Errorf("no mihomo bridge manager wired")
	}
	mapped, err := outbounds.FromExit(exit.Name, exit)
	if err != nil {
		return err
	}
	if e.mgr.Managed() {
		inst, err := e.mgr.EnsureUnit(ctx, exit.Name, mapped)
		if err != nil {
			return fmt.Errorf("ensure Mihomo node %q: %w", exit.Name, err)
		}
		e.registerDialer(exit, inst, false)
		return nil
	}
	if inst, ok := e.mgr.Get(exit.Name); ok {
		if inst.Running() {
			e.registerDialer(exit, inst, false)
			return nil
		}
		// The bridge config is a derived artifact: Add writes it
		// from the exit definition, and Start only ever reads
		// it. When the file vanished while the instance stayed
		// registered (a crash-time cleanup, a torn-down Down,
		// disk loss), Start can never succeed — it stats the
		// config and fails — so a switch back to this exit
		// fails its SIGHUP reload and silently rolls back to
		// the previous exit (the 02:56 "switch to WTT has no
		// effect" root cause: the config was gone, the reload
		// failed, the gateway kept FINAL=DIRECT while the
		// files already said WTT). Drop the stale
		// registration and re-Add, which regenerates the
		// config from the exit definition. Remove is safe
		// here: the process is not running, the config is
		// already gone (ignored), and the port is released
		// for Add to reallocate.
		if _, err := os.Stat(inst.ConfigPath()); os.IsNotExist(err) {
			if err := e.mgr.Remove(ctx, exit.Name); err != nil {
				return fmt.Errorf("drop stale mihomo bridge %q: %w", exit.Name, err)
			}
			// Fall through to Add below, which regenerates
			// the config from the exit definition.
		} else {
			if err := e.mgr.Start(ctx, exit.Name); err != nil {
				// The config may have vanished between the stat
				// above and Start (a crash-time cleanup, a
				// concurrent Add rollback): a missing config is
				// recoverable by regenerating it, so drop the
				// stale registration and fall through to Add
				// instead of failing the reload. Any other Start
				// error is still fatal.
				if _, serr := os.Stat(inst.ConfigPath()); os.IsNotExist(serr) {
					if rerr := e.mgr.Remove(ctx, exit.Name); rerr != nil {
						return fmt.Errorf("drop stale mihomo bridge %q: %w", exit.Name, rerr)
					}
					// Fall through to Add below, which
					// regenerates the config from the exit
					// definition.
				} else {
					return fmt.Errorf("start mihomo bridge %q: %w", exit.Name, err)
				}
			} else {
				e.registerDialer(exit, inst, true)
				return nil
			}
		}
	}
	inst, err := e.mgr.Add(ctx, exit.Name, mapped)
	if err != nil {
		return fmt.Errorf("add mihomo bridge %q: %w", exit.Name, err)
	}
	e.registerDialer(exit, inst, true)
	return nil
}

// Down implements manage.ExitEngine.
func (e *MihomoEngine) Down(ctx context.Context, exit *egress.Exit) error {
	_ = ctx
	if exit == nil {
		return fmt.Errorf("exit is required")
	}
	switch exit.Type {
	case egress.TypeDirect, egress.TypeRouter:
		return nil
	}
	if e.mgr == nil {
		return fmt.Errorf("no mihomo bridge manager wired")
	}
	// Switching the default must never stop an independent node used by another rule.
	if e.mgr.Managed() {
		return nil
	}
	if _, ok := e.mgr.Get(exit.Name); !ok {
		return nil
	}
	if err := e.mgr.Stop(exit.Name); err != nil {
		return fmt.Errorf("stop mihomo bridge %q: %w", exit.Name, err)
	}
	return nil
}

// Remove stops the bridge for exit and deletes its bridge config,
// so a deleted exit leaves no process and no config behind (N2).
// Down only stops the instance and keeps the config for a later
// Up; Remove is what --del-exit needs. A bridge this process
// never started is reclaimed from disk too (the manager stops
// the foreign process by config path). Removing an exit with no
// bridge at all is a no-op, and the dialer and prober entries go
// with it, so a deleted exit can never be dialed again.
func (e *MihomoEngine) Remove(ctx context.Context, exit *egress.Exit) error {
	if exit == nil {
		return fmt.Errorf("exit is required")
	}
	switch exit.Type {
	case egress.TypeDirect, egress.TypeRouter:
		return nil
	}
	if e.mgr == nil {
		return fmt.Errorf("no mihomo bridge manager wired")
	}
	if err := e.mgr.Remove(ctx, exit.Name); err != nil {
		if errors.Is(err, process.ErrInstanceNotFound) {
			return nil
		}
		return fmt.Errorf("remove mihomo bridge %q: %w", exit.Name, err)
	}
	if e.registry != nil {
		e.dialMu.Lock()
		delete(e.registered, exit.Name)
		e.registry.Remove(exit.Name)
		e.dialMu.Unlock()
	}
	if endpoint := exit.Addr(); endpoint != "" {
		e.prober.Unregister(endpoint)
	}
	return nil
}

// Apply implements manage.ExitEngine.
func (e *MihomoEngine) Apply(ctx context.Context, name string) error {
	switch name {
	case "", "local", "direct", "DIRECT":
		return nil
	}
	if e.LoadExit == nil {
		return fmt.Errorf("no exit loader wired; cannot apply exit %q", name)
	}
	exit, err := e.LoadExit(ctx, name)
	if err != nil {
		return err
	}
	return e.Up(ctx, exit)
}

func (e *MihomoEngine) registerDialer(exit *egress.Exit, inst *process.Instance, restarted bool) {
	if e.registry == nil {
		return
	}
	e.dialMu.Lock()
	addr := inst.SocksAddr()
	if addr != "" {
		e.registerSOCKSLocked(exit.Name, addr, restarted)
	}
	e.dialMu.Unlock()
	if endpoint := exit.Addr(); endpoint != "" {
		e.prober.Register(endpoint, inst)
	}
}

// BridgeProber is the engine-backed egress.Prober for
// manage.ExitStore.SetProber. Probe(host, port) dials through the
// bridge registered for that exact upstream endpoint (the exit
// whose server:port it is), so --check-exits tests the proxy tunnel
// end to end instead of the bare endpoint. Endpoints with no
// registered bridge fall back to the direct endpoint probe — the
// original exits.sh exit_reachable semantics — so unregistered exits
// still get a UP/DOWN answer instead of UNKNOWN.
type BridgeProber struct {
	mu       sync.Mutex
	byEP     map[string]*process.InstanceProber
	fallback egress.Prober
}

// NewBridgeProber returns a prober with a DirectProber fallback.
func NewBridgeProber() *BridgeProber {
	return &BridgeProber{byEP: map[string]*process.InstanceProber{}, fallback: egress.NewDirectProber()}
}

var _ egress.Prober = (*BridgeProber)(nil)

// WithFallback replaces the fallback prober (tests only). Nil
// restores the DirectProber.
func (p *BridgeProber) WithFallback(fb egress.Prober) *BridgeProber {
	p.mu.Lock()
	defer p.mu.Unlock()
	if fb == nil {
		fb = egress.NewDirectProber()
	}
	p.fallback = fb
	return p
}

// Register maps one upstream endpoint ("host:port", as
// egress.Exit.Addr renders it) to a bridge instance.
func (p *BridgeProber) Register(endpoint string, inst *process.Instance) {
	if endpoint == "" || inst == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.byEP[endpoint] = process.NewInstanceProber(inst)
}

// Unregister drops the bridge mapping for endpoint (del-exit:
// the bridge is gone, so probing through it must not be
// attempted anymore; the endpoint falls back to the direct
// prober instead of a dead SOCKS port).
func (p *BridgeProber) Unregister(endpoint string) {
	if endpoint == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.byEP, endpoint)
}

// Probe implements egress.Prober.
func (p *BridgeProber) Probe(ctx context.Context, host string, port int) egress.ProbeState {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := net.JoinHostPort(host, strconv.Itoa(port))
	p.mu.Lock()
	prober, ok := p.byEP[endpoint]
	fallback := p.fallback
	p.mu.Unlock()
	if ok && prober != nil {
		return prober.Probe(ctx, host, port)
	}
	if fallback == nil {
		return egress.ProbeUnknown
	}
	return fallback.Probe(ctx, host, port)
}

// VerifyAndStart proves the node without taking ownership of another service.
func (e *MihomoEngine) VerifyAndStart(ctx context.Context, exit *egress.Exit) error {
	if err := manage.NewAddBridgeVerifier(e.mgr).Verify(ctx, exit); err != nil {
		return err
	}
	return e.Up(ctx, exit)
}

// RenameNode validates the replacement before retiring the old unit.
func (e *MihomoEngine) RenameNode(ctx context.Context, old string, exit *egress.Exit) error {
	if e.mgr == nil || !e.mgr.Managed() {
		return nil
	}
	if err := e.Up(ctx, exit); err != nil {
		return err
	}
	if err := e.mgr.Remove(ctx, old); err != nil && !errors.Is(err, process.ErrInstanceNotFound) {
		return errors.Join(err, e.Remove(ctx, exit))
	}
	if e.registry != nil {
		e.dialMu.Lock()
		delete(e.registered, old)
		e.registry.Remove(old)
		e.dialMu.Unlock()
	}
	return nil
}
