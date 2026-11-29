package install

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/fw"
	"github.com/Xiuyixx/5GPN-X/internal/hint"
	"github.com/Xiuyixx/5GPN-X/internal/ingress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/monitor"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/quic"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// RuntimeConfig assembles one running gateway. Zero values select
// the production defaults wherever a default exists; the QUIC and
// DNS components are skipped when their listen address is empty, so
// tests can assemble a Gateway-only runtime.
type RuntimeConfig struct {
	// Manager is the management plane (policy decisions, exit
	// store). Nil means policy falls back to a default engine and
	// no exit engine/prober is registered anywhere.
	Manager *manage.Manager
	// Registry resolves policy egress names to TCP dialers. Nil
	// means a fresh registry (DIRECT is registered by assembly).
	Registry *egress.Registry
	// Gateway configures the TCP takeover ingress. Zero listen
	// addresses mean the production :80/:443.
	Gateway ingress.GatewayConfig
	// QUIC configures the UDP :443 takeover server. An empty
	// Listen skips the QUIC server.
	QUIC quic.Config
	// DNS configures the DoT server. An empty DoTListen skips DNS
	// (and with it the hint producer).
	DNS dns.Config
	// Domain is the DoT domain (the Gateway's self-connect guard
	// host). "" means no host guard.
	Domain string
	// SingBox is the base config for the per-exit bridge manager.
	// Zero means the process defaults (binary
	// /opt/5gpn/bin/sing-box, configs /opt/5gpn/etc/sing-box).
	SingBox process.Config
	// BridgeValidator replaces the bridge registration-gate
	// validation (tests only). Nil means the real end-to-end
	// probe (GET /generate_204 through the new bridge).
	BridgeValidator func(ctx context.Context, inst *process.Instance) error
	// Cert, when non-nil, gets the shared ACME challenge store
	// wired in, so cert.Manager.RegisterChallenge answers the same
	// tokens the Gateway serves on :80.
	Cert *cert.Manager
	// Services, when non-nil, is the systemd manager used to stop
	// legacy 5gpn-singbox@*.service units during a legacy
	// migration (ExitStore.SetLegacyStopper). Nil means the
	// migration leaves the units alone.
	Services *service.Manager
	// Notify receives monitor and ruleset-refresher alerts (health
	// failures, download failures/recovery). Nil means silent
	// (tests, or a gateway run without a Bot). Production wires
	// the Telegram sender in runtimeConfigFor.
	Notify func(text string)
	// MonitorPersistPath overrides where the health snapshot is
	// stored. "" means monitor.HealthFilePath() (PGW_HEALTH_FILE
	// or /var/lib/5gpn/health.json).
	MonitorPersistPath string
	// Logf receives gateway and QUIC server diagnostics. Nil
	// means log.Printf (never discard: N2 showed a nil gateway
	// Logf silently swallowing the unknown-egress line while
	// traffic fell back to DIRECT).
	Logf func(format string, args ...any)
}

// Runtime is the assembled gateway: one shared hint.Store, one
// shared ingress.ACMEChallenges, the Gateway, the QUIC server, the
// DNS server and the sing-box bridge engine, all wired to each other
// exactly once. Build it with NewRuntime; run it with Serve.
type Runtime struct {
	hints      *hint.Store
	challenges *ingress.ACMEChallenges
	gateway    *ingress.Gateway
	quicServer *quic.Server
	dnsServer  *dns.Server
	engine     *SingBoxEngine
	registry   *egress.Registry
	manager    *manage.Manager
	monitor    *monitor.Monitor
	logf       func(format string, args ...any)
	// fw* carries the firewall reconciliation inputs (P4): the
	// client CIDR and the TCP/UDP ports the fgpn table must allow
	// for clients and drop for everyone else. Empty means "no
	// firewall reconciliation" (tests that assemble a gateway-only
	// runtime).
	fwClientCIDR string
	fwTCPPorts   []int
	fwUDPPorts   []int
}

// NewRuntime assembles the gateway without starting anything. The
// wiring it performs (REWRITE_PLAN §11, "待接线 (M12)"):
//
//   - one hint.Store is created and handed to the DNS pipeline's
//     OnRewrite, the Gateway and the QUIC server — three consumers,
//     one instance, never one each;
//   - the Gateway is built for :80/:443 (exclusive; no whatsapp
//     Shim is started anywhere in this package);
//   - the QUIC server is built in-process with the shared hints and
//     an egress function that resolves proxy decisions to the
//     exit's sing-box bridge SOCKS5 UDP dialer;
//   - the sing-box bridge engine is registered as the
//     manage.ExitEngine and its bridge-backed prober as the exit
//     store prober;
//   - the legacy sing-box stopper is registered on the manager:
//     a legacy migration stops the instantiated
//     5gpn-singbox@*.service units (never the template itself);
//   - one shared ACMEChallenges is handed to the Gateway and, when
//     cfg.Cert is set, to cert.Manager as its ChallengeStore.
func NewRuntime(cfg RuntimeConfig) (*Runtime, error) {
	hints := hint.NewStore(hint.DefaultTTL)
	challenges := ingress.NewACMEChallenges()
	// P6: the webroot lane — after EnsureWebroot rewrites a lineage
	// to webroot, certbot writes its own challenge files under the
	// webroot and the Gateway answers them from there, so a renewal
	// never stops any service.
	challenges.WebrootDir = cert.DefaultWebrootDir

	registry := cfg.Registry
	if registry == nil {
		registry = egress.NewRegistry()
	}
	// D50: prefer_ipv4 is read live from the manager snapshot
	// (unset = true, the upstream default), so a SIGHUP reload
	// that changes it re-wires the dialers below.
	preferIPv4 := func() bool {
		if cfg.Manager == nil {
			return true
		}
		return cfg.Manager.Snapshot().IPv4Preferred()
	}
	newDirectDialer := func() *egress.DirectDialer {
		d := egress.NewDirectDialer()
		d.SetHasV6(!preferIPv4() && egress.ProbeLocalIPv6())
		return d
	}
	if _, ok := registry.Get(egress.Direct); !ok {
		if err := registry.Register(egress.Direct, newDirectDialer()); err != nil {
			return nil, fmt.Errorf("register DIRECT dialer: %w", err)
		}
	}

	engine := NewSingBoxEngine(process.NewManager(cfg.SingBox), registry)
	engine.SetPreferIPv4(preferIPv4())
	if cfg.BridgeValidator != nil {
		engine.Manager().WithValidator(cfg.BridgeValidator)
	}
	// B3: wire the bridge adoption / watcher diagnostics to the
	// gateway Logf, so adopt rejections and adopted-bridge deaths
	// are visible in the gateway log instead of silent. Nil
	// silences it (WithLogf treats nil as no sink).
	engine.Manager().WithLogf(cfg.Logf)
	// P5: the health monitor, built in the Manager block below
	// (it needs the bridge engine) and attached to the Runtime
	// literal after the gateway is built.
	var monitorInstance *monitor.Monitor
	// Best effort: a bridge config left on disk by an earlier
	// process reserves its port, so this process never hands the
	// same port to a second instance of the same exit (N2).
	_ = engine.Manager().ResyncPorts()
	if cfg.Manager != nil {
		// LoadExit must NOT call back into cfg.Manager: the
		// exit store invokes engine.Apply while holding its
		// own lock (ApplyCurrentExit), and Manager.LoadExit
		// takes that same lock — wiring it directly deadlocks
		// every named exit switch. A fresh store over the same
		// paths reads the same files under its own lock, so
		// the loader stays re-entrancy-safe.
		storePaths := cfg.Manager.ExitStore().Paths()
		engine.LoadExit = func(ctx context.Context, name string) (*egress.Exit, error) {
			return manage.NewExitStore(storePaths).LoadExit(name)
		}
		cfg.Manager.SetExitEngine(engine)
		cfg.Manager.SetExitProber(engine.Prober())
		// Switch-time verification (P3): before a named exit
		// becomes current, prove its bridge end-to-end with a
		// real GET /generate_204 through its SOCKS5 address
		// (verifyEgress, 8s). The verifier runs after the
		// engine brought the bridge up and before current-exit
		// is written, so a failed check refuses the switch and
		// leaves the previous exit in place. local/smart skip
		// it (the ExitStore only calls the verifier for named
		// exits).
		cfg.Manager.SetEgressVerifier(func(ctx context.Context, name string) error {
			// NOTE (P2, not P3/P7): P3's concurrent edit dropped
			// the ctx parameter from egress.VerifyEgress but left
			// this call site behind; minimal fallout fix so the
			// tree builds again (the 8s timeout is now inside
			// VerifyEgress itself).
			addr, ok := engine.SocksAddr(name)
			if !ok {
				return fmt.Errorf("exit %q has no running bridge", name)
			}
			return egress.VerifyEgress(addr, 8*time.Second)
		})
		// Add-time verification (fix10, 5gpn-next AddEgress):
		// any add through this Manager proves the exit through
		// a temporary bridge first (same verifier as the Bot
		// and ctl paths), sharing the engine's bridge manager.
		// The gateway itself never adds exits; this only covers
		// the invariant.
		cfg.Manager.SetAddVerifier(manage.NewAddBridgeVerifier(engine.Manager()).Verify)
		// P5: hand the live registry to the manager, so Probe and
		// TestEgress resolve exits against the same dialers the
		// gateway uses, and so the bridge address is resolvable
		// for switch-time verification inside the manager.
		cfg.Manager.SetRegistry(registry)
		cfg.Manager.SetBridgeAddrResolver(engine.SocksAddr)
		// P5 hot reload (Registry side): after a config save +
		// engine rebuild, re-sync the egress dialers with the
		// bridges that are actually up. DIRECT is always
		// present; each exit whose bridge has a SOCKS5 address
		// gets its dialer replaced, and an exit whose bridge is
		// gone loses its dialer (fail-closed: the probe and the
		// gateway report the exit missing instead of dialing a
		// dead bridge). Runs under Manager.mu inside
		// ReloadRuntime, so it must not call back into any
		// Manager method that takes Manager.mu — ExitStore and
		// the bridge engine take only their own locks.
		cfg.Manager.SetRuntimeReloader(func() error {
			// D50: a reload re-reads prefer_ipv4 (live) and
			// re-probes SOCKS5 IPv6 capability when it is off.
			engine.SetPreferIPv4(preferIPv4())
			if _, ok := registry.Get(egress.Direct); !ok {
				if err := registry.Register(egress.Direct, newDirectDialer()); err != nil {
					return err
				}
			}
			names, err := cfg.Manager.ExitStore().Names()
			if err != nil {
				return err
			}
			for _, name := range names {
				addr, ok := engine.SocksAddr(name)
				if !ok {
					registry.Remove(name)
					continue
				}
				// D40/D41: same probe wiring as the bridge
				// engine's registerDialer; only runs when
				// prefer_ipv4 is off.
				d := egress.NewSOCKS5Dialer(addr)
				if !preferIPv4() {
					d.SetHasV6(egress.ProbeSocks5IPv6(addr, 4*time.Second))
				}
				if err := registry.Replace(name, d); err != nil {
					return err
				}
			}
			return nil
		})
		// P5: the health monitor. DIRECT is probed as a Node
		// (direct TCP to the remote); each named exit with a
		// running bridge is probed end-to-end (SOCKS5 CONNECT +
		// real HTTP GET). Targets is re-read every round, so a
		// SIGHUP or an exit switch changes what is probed
		// without restarting the monitor. The self-guard keeps
		// probe traffic from looping back into the gateway
		// itself (a guarded remote downgrades the target to a
		// Bridge probe inside the monitor).
		mon := monitor.New()
		mon.PersistPath = cfg.MonitorPersistPath
		if mon.PersistPath == "" {
			mon.PersistPath = monitor.HealthFilePath()
		}
		mon.ProbeTarget = monitor.DefaultProbeRemote
		mon.Notify = cfg.Notify
		mon.Guard = func(addr string) error {
			if egress.IsSelfTakeover(addr) {
				return fmt.Errorf("probe target %q is the gateway itself", addr)
			}
			return nil
		}
		mon.Targets = func() []monitor.Target {
			targets := []monitor.Target{{
				Name: egress.Direct,
				Addr: monitor.DefaultProbeRemote,
				Kind: monitor.ProbeKindNode,
			}}
			names, err := cfg.Manager.ExitStore().Names()
			if err != nil {
				return targets
			}
			for _, name := range names {
				addr, ok := engine.SocksAddr(name)
				if !ok {
					continue
				}
				targets = append(targets, monitor.Target{
					Name:   name,
					Addr:   addr,
					Socks5: true,
					Remote: monitor.DefaultProbeRemote,
					Path:   monitor.DefaultProbePath,
					Kind:   monitor.ProbeKindEndToEnd,
				})
			}
			return targets
		}
		mon.Load()
		cfg.Manager.SetMonitor(mon)
		monitorInstance = mon
	}
	if cfg.Manager != nil && cfg.Services != nil {
		// Legacy migration stops the old per-exit sing-box
		// units (exits.sh: systemctl stop
		// '5gpn-singbox@*.service'). The stopper takes no exit
		// names and makes no store call: MigrateSingBoxLegacy
		// invokes it while holding the store lock, and it runs
		// after the legacy files were already moved, so neither
		// the store nor the exits dir can tell it what to stop
		// — the systemd glob is the only source that still
		// knows.
		svc := cfg.Services
		cfg.Manager.SetLegacyStopper(func(ctx context.Context) error {
			return StopLegacySingBoxUnits(ctx, svc)
		})
	}

	decider := deciderFor(cfg.Manager)

	if cfg.Manager != nil {
		// D21: load the compiled rule table (with loaded rule
		// sets) into the manager's live decider. Best-effort: a
		// fresh install has no rules file yet, and the decider
		// falls back to parsing cfg.Rules until the first rule
		// change refreshes the table through Store.Apply.
		_ = cfg.Manager.RefreshRules()
	}

	gwCfg := cfg.Gateway
	if gwCfg.HTTPListen == "" && gwCfg.TLSListen == "" {
		def := ingress.DefaultGatewayConfig()
		gwCfg.HTTPListen, gwCfg.TLSListen = def.HTTPListen, def.TLSListen
	}
	// N2: the gateway Logf is never left nil — a nil Logf used
	// to discard the unknown-egress line while traffic silently
	// fell back to DIRECT. The runtime Logf (or log.Printf when
	// none is given) feeds both the Gateway and the QUIC server.
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	if gwCfg.Logf == nil {
		gwCfg.Logf = logf
	}
	// The phone reaches the gateway from a public IP: it has no
	// carrier intranet link and no 172.22 identity, so scoping
	// the application-layer client check to the transparent-proxy
	// range would deny every phone connection (the 2026-11-28
	// outage — ClientDenied on all of them). Production therefore
	// allows all sources here; admission is enforced by the
	// layers that can tell a client from an abuser — the policy
	// decision, the SNI/Host-only dial (never an open proxy), the
	// self-connection guard, and the DoT per-IP rate limit. An
	// explicitly configured allowlist is still respected; only
	// the empty default is opened. The 172.22 default stays the
	// fail-closed default for a directly constructed Gateway
	// (ingress.NewGateway, D19).
	if len(gwCfg.ClientCIDRs) == 0 {
		gwCfg.ClientCIDRs = publicClientCIDRs()
	}
	if gwCfg.GatewayIP == nil && cfg.DNS.GatewayIP != "" {
		gwCfg.GatewayIP = net.ParseIP(cfg.DNS.GatewayIP)
	}
	if gwCfg.GatewayHost == "" {
		gwCfg.GatewayHost = cfg.Domain
	}
	gwCfg.Hints = hints
	gwCfg.Policy = decider
	gwCfg.Registry = registry
	gwCfg.ACME = challenges
	gateway, err := ingress.NewGateway(gwCfg)
	if err != nil {
		return nil, fmt.Errorf("gateway: %w", err)
	}

	rt := &Runtime{
		hints:      hints,
		challenges: challenges,
		gateway:    gateway,
		engine:     engine,
		registry:   registry,
		manager:    cfg.Manager,
		monitor:    monitorInstance,
		logf:       logf,
	}

	// P4 firewall inputs: the fgpn table must allow clients on the
	// gateway TCP ports + DoT 853, and UDP 443 for QUIC takeover.
	// The gateway/DoT ports are publicly reachable (the phone has
	// no 172.22 identity); the reconcile keeps the 172.22 client
	// accepts and deletes any stale public drop on those ports,
	// it never writes a new one. :8111 (iOS profile download,
	// fetched by the phone from its public IP) is deliberately
	// NOT in this set: it stays publicly reachable.
	rt.fwClientCIDR = dns.DefaultPrivateCIDR
	for _, addr := range []string{gwCfg.HTTPListen, gwCfg.TLSListen, cfg.DNS.DoTListen} {
		if p := listenPort(addr); p > 0 {
			rt.fwTCPPorts = append(rt.fwTCPPorts, p)
		}
	}
	if cfg.QUIC.Listen != "" {
		if p := listenPort(cfg.QUIC.Listen); p > 0 {
			rt.fwUDPPorts = append(rt.fwUDPPorts, p)
		}
	}

	if cfg.QUIC.Listen != "" {
		qcfg := cfg.QUIC
		// Same public-source admission as the TCP gateway above:
		// the phone's QUIC datagrams arrive from a public IP,
		// not from 172.22, so the 172.22 default would drop them
		// all (clientRejected) before any SNI handling.
		if len(qcfg.ClientCIDRs) == 0 {
			qcfg.ClientCIDRs = publicQUICCIDRs()
		}
		if qcfg.GatewayIP == "" {
			qcfg.GatewayIP = cfg.DNS.GatewayIP
		}
		directUDP := egress.NewDirectUDPDialer()
		directUDP.SetHasV6(!preferIPv4() && egress.ProbeLocalIPv6())
		srv, err := quic.New(qcfg, quic.Options{
			Decider: decider,
			Egress: func(action string) (egress.UDPDialer, bool) {
				if action == "" || action == egress.Direct {
					return directUDP, true
				}
				if addr, ok := engine.SocksAddr(action); ok {
					d := egress.NewSOCKS5UDPDialer(addr)
					// D40: copy the probed IPv6 capability from
					// the registered TCP dialer for the same
					// exit instead of probing per session.
					if rd, ok := registry.Get(action); ok {
						if s5, ok := rd.(*egress.SOCKS5Dialer); ok {
							d.SetHasV6(s5.HasIPv6())
						}
					}
					return d, true
				}
				return nil, false
			},
			Hints: hints,
			Logf:  logf,
		})
		if err != nil {
			return nil, fmt.Errorf("quic server: %w", err)
		}
		rt.quicServer = srv
	}

	if cfg.DNS.DoTListen != "" {
		// The DNS pipeline decides through the same live engine as
		// the gateway and QUIC server (P1): EngineFunc re-reads
		// the manager's current engine on every query, so a hot
		// reload (SIGHUP) reaches DoT without restarting it.
		// UpstreamFunc likewise re-reads the live domestic upstream
		// leg, so --set-dns takes effect without restarting DoT
		// (P4/F7). D29: it returns the domestic leg only, never
		// the merged list — the race is domestic-only.
		if cfg.Manager != nil {
			cfg.DNS.EngineFunc = func() dns.Decider { return cfg.Manager.Engine() }
			cfg.DNS.UpstreamFunc = func() []string {
				return cfg.Manager.Snapshot().DNS.LocalUpstream
			}
		}
		// P6: serve DoT through a hot-loading KeyPair so a timer
		// renewal takes effect within 30 seconds without
		// restarting the gateway (M14 gap). Best effort: if the
		// pair cannot be loaded, the DNS server falls back to its
		// one-time load at Listen, exactly as before.
		if cfg.DNS.CertFile != "" && cfg.DNS.KeyFile != "" {
			if kp, err := cert.LoadKeyPair(cfg.DNS.CertFile, cfg.DNS.KeyFile); err != nil {
				logf("cert: hot-load unavailable, DoT will use the startup certificate until restart: %v", err)
			} else {
				cfg.DNS.GetCertificate = kp.GetCertificate
				logf("cert: DoT certificate hot-load enabled (%s)", cfg.DNS.CertFile)
			}
		}
		srv, err := dns.NewServer(cfg.DNS)
		if err != nil {
			return nil, fmt.Errorf("dns server: %w", err)
		}
		// The DNS pipeline records every gateway-IP synthesis into
		// the SAME hint store the Gateway and QUIC server read.
		srv.OnRewrite = hints.Add
		// D7-02: wire the pipeline's decision/response/upstream
		// callbacks to the runtime log and the health monitor
		// (previously only OnRewrite was wired, so DoT queries
		// were invisible to both). The per-query structured line
		// itself comes from the pipeline's Logf (default on).
		srv.Logf = logf
		srv.OnDecision = func(qname, action string) {
			logf("dns: decision %s -> %s", qname, action)
		}
		srv.OnResponse = func(qname, action string) {
			logf("dns: response %s -> %s", qname, action)
		}
		if rt.monitor != nil {
			mon := rt.monitor
			srv.OnUpstream = func(ok bool, ms int64) {
				mon.RecordDNS(ok, ms*1000) // RecordDNS takes microseconds
			}
		}
		srv.OnRateLimit = func(clientIP net.IP) {
			logf("dns: public rate limit hit for %s (limited=%d)", clientIP, srv.PublicRateLimited())
		}
		rt.dnsServer = srv
	}

	if cfg.Cert != nil {
		cfg.Cert.ChallengeStore = challenges
	}

	return rt, nil
}

// StopLegacySingBoxUnits stops the legacy per-exit sing-box
// units with the same glob exits.sh used: systemctl stop
// '5gpn-singbox@*.service' (systemd expands the pattern to the
// loaded instances). A glob that matches nothing reports an error
// from systemctl; the caller (ExitStore.MigrateSingBoxLegacy)
// records it as a warning, not a fatal error, as exits.sh did
// (|| true). A nil service manager is a wiring error.
func StopLegacySingBoxUnits(ctx context.Context, svc *service.Manager) error {
	if svc == nil {
		return fmt.Errorf("no service manager wired; cannot stop legacy sing-box units")
	}
	return svc.Stop(ctx, "5gpn-singbox@*.service")
}

// reconcileFirewall applies the fw model once at startup: loopback
// accept + per-port client allow, plus removal of any stale public
// drop on a gateway/DoT port (the ports stay publicly reachable —
// the phone has no 172.22 identity), then the QUIC rule for the
// current QUIC state (accept while takeover runs, reject with ICMP
// port-unreachable while it is off). Best-effort: any failure is
// logged, never fatal.
func (r *Runtime) reconcileFirewall(ctx context.Context) {
	if r.fwClientCIDR == "" {
		return
	}
	if changed, err := fw.EnsureIngressRestrictions(ctx, r.fwClientCIDR, r.fwTCPPorts, r.fwUDPPorts); err != nil {
		r.logf("fw: ingress restrictions not applied: %v (continuing; DoT rate limit + policy gating and the gateway's SNI/policy checks still enforce the boundary)", err)
	} else if changed {
		r.logf("fw: ingress restrictions reconciled (table inet fgpn)")
	}
	if r.quicServer != nil {
		if changed, err := fw.EnsureQUICAccept(ctx, r.fwClientCIDR); err != nil {
			r.logf("fw: QUIC accept not applied: %v", err)
		} else if changed {
			r.logf("fw: QUIC accept reconciled (UDP 443)")
		}
	} else {
		if changed, err := fw.RestoreQUICReject(ctx, r.fwClientCIDR); err != nil {
			r.logf("fw: QUIC reject not applied: %v", err)
		} else if changed {
			r.logf("fw: QUIC reject reconciled (UDP 443)")
		}
	}
	if w, err := fw.LegacyFilterDropWarning(ctx, r.fwClientCIDR, r.fwTCPPorts); err != nil {
		r.logf("fw: legacy filter check failed: %v", err)
	} else if w != "" {
		r.logf("fw: WARNING: %s", w)
	}
}

// quicFirewallWatch re-checks the QUIC accept rule every 2 minutes
// while takeover runs: a host firewall reload can bring the old
// UDP 443 reject back, and the gateway would silently stop
// receiving QUIC.
func (r *Runtime) quicFirewallWatch(ctx context.Context) {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := fw.EnsureQUICAccept(ctx, r.fwClientCIDR); err != nil {
				r.logf("fw: QUIC accept re-check failed: %v", err)
			}
		}
	}
}

// publicClientCIDRs is the production inbound allowlist for the
// TCP gateway: every source (0.0.0.0/0 and ::/0). The phone
// reaches the gateway from a public IP, so no narrower range can
// admit it; see the wiring comment in NewRuntime. An explicitly
// configured allowlist is never replaced by this — it only fills
// the empty default.
func publicClientCIDRs() []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// publicQUICCIDRs is publicClientCIDRs in the string form
// quic.Config.ClientCIDRs takes.
func publicQUICCIDRs() []string {
	out := make([]string, 0, 2)
	for _, n := range publicClientCIDRs() {
		out = append(out, n.String())
	}
	return out
}

// listenPort extracts the port from a listen address ("", ":80" and
// "0.0.0.0:443" all work); 0 means "no port".
func listenPort(addr string) int {
	if addr == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// deciderFor adapts the manager (or a default policy engine when
// there is none) to the ingress/quic Decider interfaces. The
// manager's Decision reads the live compiled engine (D21/P1), so
// rule/policy changes apply without rebuilding the runtime.
func deciderFor(m *manage.Manager) interface {
	Match(appKey, domain string) policy.Decision
	MatchContext(ctx context.Context, t policy.Target) policy.Decision
} {
	if m != nil {
		return managerDecider{m: m}
	}
	// D10: the fallback engine (no manager) gets the same IPv6
	// capability wiring as the managed one (see
	// Manager.buildEngineLocked), including prefer_ipv4 (D50):
	// unset means true, so IPv6 literals fail fast by default.
	e := policy.New(config.Default())
	e.SetEgressHasV6(!config.Default().IPv4Preferred() && egress.ProbeLocalIPv6())
	return e
}

type managerDecider struct{ m *manage.Manager }

func (d managerDecider) Match(appKey, domain string) policy.Decision {
	return d.m.Decision(appKey, domain)
}

func (d managerDecider) MatchContext(ctx context.Context, t policy.Target) policy.Decision {
	return d.m.DecisionContext(ctx, t.AppKey, t.Host)
}

// Hints returns the shared hint store.
func (r *Runtime) Hints() *hint.Store { return r.hints }

// Monitor returns the health monitor (nil when no manager was
// wired, e.g. a bare gateway-only test runtime).
func (r *Runtime) Monitor() *monitor.Monitor { return r.monitor }

// Challenges returns the shared ACME challenge store.
func (r *Runtime) Challenges() *ingress.ACMEChallenges { return r.challenges }

// Gateway returns the TCP takeover ingress.
func (r *Runtime) Gateway() *ingress.Gateway { return r.gateway }

// QUICServer returns the UDP takeover server (nil when the QUIC
// listen address was empty).
func (r *Runtime) QUICServer() *quic.Server { return r.quicServer }

// DNS returns the DoT server (nil when the DoT listen address was
// empty).
func (r *Runtime) DNS() *dns.Server { return r.dnsServer }

// Engine returns the sing-box bridge engine.
func (r *Runtime) Engine() *SingBoxEngine { return r.engine }

// Registry returns the egress dialer registry.
func (r *Runtime) Registry() *egress.Registry { return r.registry }

// Logf returns the runtime's diagnostic logger (never nil:
// NewRuntime defaults it to log.Printf).
func (r *Runtime) Logf() func(format string, args ...any) { return r.logf }

// ApplyCurrentExit brings the default exit's bridge up in THIS
// process (N2): the dialer registry only exists in the process
// that called engine.Up, so a daemon that never applies its
// default exit has no dialer for it and — before the fail-closed
// change — silently sent the traffic direct. Local/direct need no
// bridge and are no-ops; an unknown default still pre-starts the
// bridges the rules reference (P1). With no manager there is no
// default exit to apply.
func (r *Runtime) ApplyCurrentExit(ctx context.Context) error {
	if r.manager == nil || r.engine == nil {
		return nil
	}
	name, err := r.manager.ExitStore().CurrentExit()
	if err != nil {
		return fmt.Errorf("read current exit: %w", err)
	}
	switch name {
	case egress.Local, egress.Direct, "direct":
		return nil
	case "":
		// Unknown default: the full chain still applies, so the
		// bridges for exits the rules reference are pre-started.
		if err := r.manager.PreStartRuleExits(ctx); err != nil {
			return fmt.Errorf("pre-start rule exits: %w", err)
		}
		return nil
	}
	if err := r.engine.Apply(ctx, name); err != nil {
		return fmt.Errorf("bring up current exit %q: %w", name, err)
	}
	addr, _ := r.engine.SocksAddr(name)
	r.logf("runtime: current exit %q bridge up (%s)", name, addr)
	return nil
}

// Serve runs the Gateway, the QUIC server and the DNS server until
// ctx ends or the first component fails, then stops the rest. It
// returns ctx.Err() when the context ends the run, mirroring
// cmd/5gpn-go's runAll. The whatsapp Shim is deliberately not
// started: the Gateway owns :443 (REWRITE_PLAN §11).
//
// Before any listener starts, Serve applies the current exit
// (ApplyCurrentExit): a named current exit with no bridge in this
// process would fail-closed on every connection, so a bridge that
// cannot be brought up is a loud startup failure, not a silently
// degraded gateway.
// startupGrace bounds the window in which a component failure is
// treated as a startup failure (F7-02/S1): an initial bind failure
// returns within milliseconds, so 2s is ample, and a component
// that ran longer before exiting is a runtime exit, not a bad
// start.
const startupGrace = 2 * time.Second

func (r *Runtime) Serve(ctx context.Context) error {
	if err := r.ApplyCurrentExit(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// P5: the health monitor probes on its own schedule (10s
	// startup delay, then every 60s) and persists its aggregate
	// snapshot every 10 minutes. Both loops end with ctx; a
	// nil monitor (no manager wired) means no monitoring.
	if r.monitor != nil {
		go r.monitor.Run(ctx)
		go r.monitor.SaveLoop(ctx)
	}

	// P4: reconcile the fgpn firewall table before any listener
	// starts (best-effort: nft missing or unprivileged must never
	// fail startup — the DoT rate limit + policy gating and the
	// gateway's SNI/policy checks still enforce the boundary).
	r.reconcileFirewall(ctx)
	if r.quicServer != nil {
		go r.quicFirewallWatch(ctx)
	}

	type runner struct {
		name string
		run  func(context.Context) error
	}
	runners := []runner{{name: "gateway", run: r.gateway.Serve}}
	if r.quicServer != nil {
		runners = append(runners, runner{name: "quic", run: r.quicServer.Serve})
	}
	if r.dnsServer != nil {
		runners = append(runners, runner{name: "dns", run: r.dnsServer.Serve})
	}
	// F7-02/S1: components are fate-decoupled — a component
	// that exits on its own (listener closed, runtime accept
	// failure) is logged and the others keep running. Only a
	// failure inside the startup grace window still ends the
	// whole runtime: an initial bind failure must fail startup
	// so systemd restarts the service instead of leaving a
	// half-running gateway behind. Serve returns when the
	// parent ctx ends (or when every component has exited).
	started := time.Now()
	type result struct {
		name string
		err  error
	}
	results := make(chan result, len(runners))
	var wg sync.WaitGroup
	for _, rn := range runners {
		wg.Add(1)
		go func(rn runner) {
			defer wg.Done()
			results <- result{name: rn.name, err: rn.run(ctx)}
		}(rn)
	}
	remaining := len(runners)
	for remaining > 0 {
		select {
		case res := <-results:
			remaining--
			if res.err != nil && res.err != context.Canceled && time.Since(started) < startupGrace {
				// Startup failure: stop everything and
				// report it (systemd restarts us).
				cancel()
				wg.Wait()
				return res.err
			}
			if res.err != nil {
				r.logf("runtime: %s exited: %v (other components keep running)", res.name, res.err)
			} else {
				r.logf("runtime: %s exited (other components keep running)", res.name)
			}
		case <-ctx.Done():
			// Parent ctx ended: wait for the components to
			// stop, then return (nil — the shutdown itself
			// is not an error).
			for remaining > 0 {
				<-results
				remaining--
			}
			return nil
		}
	}
	return nil
}
