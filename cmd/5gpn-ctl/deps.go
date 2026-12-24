package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/install"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
	"github.com/Xiuyixx/5GPN-X/internal/service"
	"github.com/Xiuyixx/5GPN-X/internal/version"
)

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// SetInstaller installs the install/upgrade backend (internal/install).
func (c *CLI) SetInstaller(in Installer) { c.Installer = in }

// NewProductionCLI builds the CLI with production paths and the real
// internal packages. It does not run anything.
func NewProductionCLI() (*CLI, error) {
	configPath := envOr("PGW_GO_CONFIG", "/opt/5gpn/etc/5gpn-go.json")
	legacy := migrate.Paths{
		ConfDir:      envOr("PGW_LEGACY_CONF", "/opt/5gpn/etc"),
		ExitsDir:     envOr("PGW_LEGACY_EXITS", "/etc/5gpn/exits"),
		Rules:        envOr("PGW_LEGACY_RULES", "/etc/5gpn/rules.conf"),
		WireGuardDir: envOr("PGW_LEGACY_WG", "/etc/wireguard"),
	}
	paths := manage.Paths{
		Config:   configPath,
		ExitsDir: envOr("PGW_EXITS_DIR", ""),
		Legacy:   legacy,
	}

	store := rules.NewStore()
	svcCfg := service.Defaults()
	svc := service.NewManager(svcCfg, nil).
		WithPortProbe(service.DefaultPortProbe).
		WithVersionFunc(func(ctx context.Context) (string, error) { return "5gpn-go " + version.Version, nil })
	certMgr := cert.New(cert.Config{Email: os.Getenv("EMAIL")})

	// Data plane (route (ii)): one mihomo SOCKS5 bridge per exit.
	// A missing binary only fails operations that start an instance;
	// listing/checking file state still works.
	dpCfg := process.Config{Systemd: true}
	if configPath != "/opt/5gpn/etc/5gpn-go.json" {
		dpCfg.ConfigDir = filepath.Join(filepath.Dir(configPath), "mihomo")
		dpCfg.BinaryPath = filepath.Join(filepath.Dir(configPath), "..", "bin", "mihomo")
	}
	dpMgr := process.NewManager(dpCfg)
	_ = dpMgr.ResyncPorts() // best effort: never fail CLI startup

	// The bridge engine owns exit lifecycle and the bridge-backed
	// prober (M12 wiring): Up/Down go through MihomoEngine, and
	// --check-exits probes through the registered bridges via the
	// engine's BridgeProber (falling back to the direct endpoint
	// probe for exits with no bridge). The registry keeps the
	// exit dialers the engine registers; the CLI itself never
	// dials through it, but the engine needs one to own.
	registry := egress.NewRegistry()
	_ = registry.Register(egress.Direct, egress.NewDirectDialer())
	engine := install.NewMihomoEngine(dpMgr, registry)

	// The installer backend (M12 wiring): no-argument install and
	// --upgrade run internal/install. FromEnv only fails on a
	// malformed numeric override, so a failure here is a real
	// configuration error, not a missing package.
	installEnv, err := install.FromEnv(os.LookupEnv)
	if err != nil {
		return nil, err
	}
	installer := install.New(installEnv, install.Paths{SourceDir: installEnv.SourceDir})

	c := &CLI{
		LookupEnv:    os.Getenv,
		AllowNonRoot: os.Getenv("PGW_CTL_ALLOW_NON_ROOT") == "1",
		Services:     svc,
		Cert:         certMgr,
		Dataplane:    dpMgr,
		PublicIP:     func(ctx context.Context) (string, error) { return dns.DefaultPublicIP() },
	}
	c.SetInstaller(installer)
	c.OpenManager = func() (*manage.Manager, error) {
		m, err := manage.Open(paths)
		if err != nil {
			return nil, err
		}
		// Wire the data plane into exit lifecycle (M12/M13
		// production registration): ExitUp/Down/Apply go through
		// the mihomo bridge engine, check-exits probes through
		// its BridgeProber. Rule changes rebuild the single
		// engine via the rules store below (no mode switch:
		// the engine always runs). Apply resolves names through
		// a fresh store over
		// the same paths — NOT through this manager: the store
		// invokes engine.Apply while holding its own lock, and
		// Manager.LoadExit takes that same lock, so wiring it
		// directly deadlocks every named exit switch.
		storePaths := m.ExitStore().Paths()
		engine.LoadExit = func(ctx context.Context, name string) (*egress.Exit, error) {
			return manage.NewExitStore(storePaths).LoadExit(name)
		}
		m.SetExitEngine(engine)
		m.SetExitProber(engine.Prober())
		// Add-time verification (fix10, 5gpn-next AddEgress):
		// --add-exit proves the node end-to-end through a
		// temporary bridge before the add lands, and rolls it
		// back on failure. Reuses this CLI's bridge manager so
		// the temp bridge shares the engine's port allocation.
		m.SetAddVerifier(engine.VerifyAndStart)
		m.SetSwitchVerifier(manage.NewAddBridgeVerifier(dpMgr).Verify)
		// D21/D16: rule changes made through this CLI refresh the
		// manager's decision table in-process (Store.Apply); the
		// running gateway picks the new table up via the N6 hot
		// reload — `systemctl reload 5gpn-go.service` (SIGHUP,
		// Manager.Reload) from cmd/5gpn-ctl/rules.go — with no
		// restart.
		m.SetRulesStore(store)
		// App splits pre-fetch their community lists (Manager.SetApp)
		// through the same ruleset Fetcher the gateway uses — the
		// ctl-process counterpart of the wiring in cmd/5gpn-go.
		m.SetFetchRuleSet(ruleset.NewFetcher(ruleset.CacheDir("")).Fetch)
		return m, nil
	}
	c.RulesStore = func() *rules.Store {
		// Keep the store's exit knowledge in sync with the exit tree.
		store.ExitExists = func(name string) bool {
			return manage.NewExitStore(manage.ExitPaths{
				// Live exits moved to /var/lib (fix10); the
				// PGW_EXITS_DIR override (empty in production,
				// so it still resolves to the new default)
				// keeps tests off the real dir.
				ExitsDir:     envOr("PGW_EXITS_DIR", ""),
				WireGuardDir: legacy.WireGuardDir,
				ConfDir:      legacy.ConfDir,
				RulesFile:    legacy.Rules,
			}).Exists(name)
		}
		// D16: proxy-domain's trailing step (lib/rules.sh:400-401)
		// used to run the rules updater in --offline mode. P2:
		// the rule lives in rules.conf now, and the running
		// gateway hot-reloads it on SIGHUP (N6); restart only
		// when the reload itself fails (e.g. the gateway is
		// not running). Store.ProxyDomain calls this after a
		// successful Regen, and on rollback.
		if store.DNSUpdater == nil {
			store.DNSUpdater = func() error {
				if err := svc.Reload(context.Background(), service.UnitGoRuntime); err == nil {
					return nil
				}
				return svc.Restart(context.Background(), service.UnitGoRuntime)
			}
		}
		return store
	}
	c.UpdateRules = func(ctx context.Context, offline, renderOnly bool) error {
		return defaultUpdateRules(ctx, svc, ruleset.CacheDir(""), offline, renderOnly)
	}
	c.RenewCert = func(ctx context.Context) error {
		return certMgr.ForceRenew(ctx)
	}
	c.SetDoTDomain = func(ctx context.Context, domain string, force bool) error {
		return defaultSetDoTDomain(ctx, certMgr, domain, force)
	}
	c.SetDNS = func(ctx context.Context, remote, local string) (dns.UpstreamResult, error) {
		return defaultSetDNS(ctx, svc, remote, local)
	}
	c.SetupTgBot = func(ctx context.Context) error {
		return defaultSetupTgBot(ctx, c, svc)
	}
	c.SetupWhatsApp = func(ctx context.Context) error {
		return defaultSetupWhatsApp(ctx, c, svc)
	}
	c.RegenerateIOS = func(ctx context.Context) (string, error) {
		return defaultRegenerateIOS(ctx, svc, dns.DefaultMosdnsDir)
	}
	c.Uninstall = func(ctx context.Context) error {
		return defaultUninstall(ctx, c, svc)
	}
	return c, nil
}

// defaultSetDoTDomain wires dns.SetDoTDomain/ForceSetDoTDomain with
// cert issuance from internal/cert (non-force path) and a 5gpn-go
// restart as the apply step.
func defaultSetDoTDomain(ctx context.Context, certMgr *cert.Manager, domain string, force bool) error {
	issuer := func(domain string) error {
		certMgr.Config.Domain = domain
		return certMgr.Install(ctx)
	}
	opts := dns.DoTDomainOptions{
		Domain:     domain,
		Force:      force,
		CertIssuer: issuer,
		OnWarn:     func(msg string) { fmt.Fprintf(os.Stderr, "! %s\n", msg) },
	}
	if force {
		return dns.ForceSetDoTDomain(opts)
	}
	return dns.SetDoTDomain(opts)
}

// defaultSetDNS wires dns.SetCustomDNS: the upstreams are written
// into the durable runtime config (5gpn-go.json) and the Go runtime
// is restarted so the new race list takes effect (P4/F7 — the old
// mosdns state files + rendered config were write-only).
func defaultSetDNS(ctx context.Context, svc *service.Manager, remote, local string) (dns.UpstreamResult, error) {
	restart := func() error { return svc.Restart(ctx, service.UnitGoRuntime) }
	return dns.SetCustomDNS(dns.CustomDNSOptions{
		Remote: remote,
		Local:  local,
		Apply:  restart,
	})
}

// defaultUninstallPaths lists the production paths the uninstaller
// removes; kept in one place so tests can substitute temp dirs.
func defaultUninstallPaths() uninstallPaths {
	return uninstallPaths{
		BaseDir:         "/opt/5gpn",
		ConfDir:         "/opt/5gpn/etc",
		MosdnsDir:       "/etc/mosdns",
		DNSDistDir:      "/etc/dnsdist",
		ExitsDir:        "/var/lib/5gpn/exits",
		LegacyExitsDir:  "/etc/5gpn/exits",
		WireGuardDir:    "/etc/wireguard",
		SystemdDir:      "/etc/systemd/system",
		SniproxyConf:    "/etc/sniproxy.conf",
		UpdateScript:    "/usr/local/bin/update-mosdns-rules.sh",
		ApplyExitScript: "/usr/local/bin/5gpn-apply-exit.sh",
		BackupsDir:      "/var/backups/5gpn",
		SysctlFile:      "/etc/sysctl.d/99-5gpn.conf",
		GoProfile:       "/etc/profile.d/go.sh",
		RenewHook:       "/etc/letsencrypt/renewal-hooks/deploy/99-reload-mosdns.sh",
		PreHook:         "/etc/letsencrypt/renewal-hooks/pre/5gpn.sh",
		PostHook:        "/etc/letsencrypt/renewal-hooks/post/5gpn.sh",
		StateDir:        "/var/lib/5gpn",
	}
}
