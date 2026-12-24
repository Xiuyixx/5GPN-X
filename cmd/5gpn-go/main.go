// Command 5gpn-go is the Go management CLI and runtime entrypoint.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/bot"
	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	gdns "github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/host"
	"github.com/Xiuyixx/5GPN-X/internal/ingress"
	"github.com/Xiuyixx/5GPN-X/internal/install"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/profile"
	"github.com/Xiuyixx/5GPN-X/internal/quic"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
	"github.com/Xiuyixx/5GPN-X/internal/service"
	"github.com/Xiuyixx/5GPN-X/internal/version"
)

const defaultConfig = "/opt/5gpn/etc/5gpn-go.json"
const legacyConf = "/opt/5gpn/etc"

// legacyExits is the PRE-fix10 exit location. It is the legacy
// migration source (LoadLegacy reads it; the store moves files
// found there into the new live dir), NOT the live dir — live
// exits live in /var/lib/5gpn/exits now (manage.DefaultExitsDir).
const legacyExits = "/etc/5gpn/exits"
const legacyRules = "/etc/5gpn/rules.conf"

func main() {
	// U1: certbot execs the renewal hooks as symlinks to this
	// binary (renewal-hooks/{pre,post}/5gpn.sh,
	// deploy/99-reload-mosdns.sh, and the legacy
	// 5gpn-acme-{auth,cleanup}-hook.sh paths). Dispatch on argv[0]
	// before anything else: the hook kind is the invocation
	// path, and no config file is needed to run it.
	if kind := hookKindFromArgv0(os.Args[0]); kind != "" {
		if err := runCertHook([]string{kind}); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	configPath := os.Getenv("PGW_GO_CONFIG")
	if configPath == "" {
		configPath = defaultConfig
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "help" || cmd == "--help" || cmd == "-h" {
		usage()
		return
	}
	if cmd == "version" {
		fmt.Printf("5gpn-go %s\n", version.Version)
		return
	}
	if err := run(cmd, args, configPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string, configPath string) error {
	// cert-hook runs before manage.Open on purpose, like migrate:
	// certbot invokes it with no config context — only the
	// challenge spool (auth/cleanup) or the production cert paths
	// (deploy/pre/post, from cert defaults).
	if cmd == "cert-hook" {
		return runCertHook(args)
	}
	// disable-thp / fw-allow are the Go replacements for the
	// retired shell units (U3/U4): systemd execs this binary
	// directly, and neither needs the runtime config.
	if cmd == "disable-thp" {
		host.DisableTransparentHugePages()
		return nil
	}
	if cmd == "fw-allow" {
		if len(args) != 2 {
			return fmt.Errorf("usage: fw-allow <ssh-ports> <client-nets>")
		}
		if err := host.New(host.Config{}).ApplyAutoAllow(context.Background(), args[0], args[1]); err != nil {
			return err
		}
		return nil
	}
	paths := manage.Paths{Config: configPath, Legacy: migrate.Paths{ConfDir: envOr("PGW_LEGACY_CONF", legacyConf), ExitsDir: envOr("PGW_LEGACY_EXITS", legacyExits), Rules: envOr("PGW_LEGACY_RULES", legacyRules)}}
	if cmd == "migrate" {
		cfg, extras, err := migrate.LoadLegacy(paths.Legacy)
		if err != nil {
			return err
		}
		if migrated, changed := config.MigrateGatewayIP(cfg); changed {
			cfg = migrated
			fmt.Fprintf(os.Stderr, "note: gateway_ip %s -> %s (one-time migration)\n", cfg.DNS.PublicGatewayIP, cfg.DNS.GatewayIP)
		}
		if err := cfg.Save(configPath); err != nil {
			return err
		}
		fmt.Printf("migrated Go config: %s\n", configPath)
		for _, missing := range extras.Missing {
			fmt.Fprintf(os.Stderr, "warning: legacy file missing: %s\n", missing)
		}
		for _, warning := range extras.Warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", warning)
		}
		return nil
	}
	// run-ios-profile is wired before manage.Open on purpose, like
	// migrate: the profile server needs no runtime config — only
	// WWW_DIR (and the optional PGW_IOS_PROFILE_* overrides) from
	// the environment. The per-connection unit
	// (5gpn-ios-profile@.service, internal/service/units.go) sets
	// Environment=WWW_DIR=... and no PGW_GO_CONFIG, passes no
	// arguments, and hands the accepted socket over as stdin/stdout
	// (StandardInput=socket, StandardOutput=socket). Requiring the
	// config here would make every connection fail when the config
	// file is absent and would create/write it as a side effect.
	if cmd == "run-ios-profile" {
		return runIOSProfile()
	}
	m, err := manage.Open(paths)
	if err != nil {
		return err
	}
	// App-list pre-fetch (5gpn-next SetAppEgress): SetApp
	// downloads the app's community lists failure-tolerated so
	// they apply immediately. Wired here (the gateway, the Bot
	// and set-app share this manager); unit tests build
	// managers via Open directly and leave it nil, so SetApp
	// never touches the network from a test.
	m.SetFetchRuleSet(ruleset.NewFetcher(ruleset.CacheDir("")).Fetch)
	if cmd == "run" {
		if configPath == defaultConfig {
			if err := install.CheckMihomoLayout(process.DefaultBinaryPath, filepath.Join(service.DefaultSystemdDir, install.UnitMihomoTemplate)); err != nil {
				return err
			}
		}
		return runAll(m)
	}
	if cmd == "run-bot" {
		return runBot(m)
	}
	if cmd == "run-dns" {
		return runDNS(m)
	}
	switch cmd {
	case "status":
		return printStatus(m.Snapshot())
	case "list-exits":
		return printExits(m.Snapshot())
	case "show-rules":
		// fix12: read the effective rules from the store (what
		// the gateway compiles), not cfg.Rules (legacy, empty in
		// production). Best-effort fallback keeps the old output
		// when the store is unreadable.
		if lines, err := rules.NewStore().RuleLines(); err == nil {
			for _, rule := range lines {
				fmt.Println(rule)
			}
			return nil
		}
		for _, rule := range m.Snapshot().Rules {
			fmt.Println(rule)
		}
		return nil
	case "set-exit":
		if len(args) != 1 {
			return fmt.Errorf("usage: set-exit <name|local>")
		}
		if err := m.SetDefault(args[0]); err != nil {
			return err
		}
		// 1.2.12: this one-shot process only saves the switch;
		// the running gateway does not pick it up until its
		// next reload, so do not claim it is live. (Use
		// 5gpn-ctl --set-exit for a live switch, which signals
		// the gateway and verifies the data plane.)
		fmt.Printf("default exit saved: %s (running gateway picks it up on its next reload)\n", m.Snapshot().DefaultExit)
		return nil
	case "set-app":
		if len(args) != 2 {
			return fmt.Errorf("usage: set-app <app-key> <target|DIRECT|->")
		}
		target := args[1]
		if target == "-" {
			target = ""
		}
		if err := m.SetApp(context.Background(), args[0], target); err != nil {
			return err
		}
		fmt.Printf("application %s: %s\n", args[0], displayTarget(target))
		return nil
	case "check":
		return check(m.Snapshot())
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// runAll runs the gateway only: the assembled install.Runtime — one
// shared hint store, the Gateway owning :80/:443, the in-process QUIC
// server and the DoT server. The WhatsApp Shim is deliberately NOT
// started (REWRITE_PLAN §11): the Gateway owns :443 exclusively, and
// the shim's WhatsApp Noise case is covered by the Gateway's hint
// fallback. The old four-goroutine assembly (bot / dns / quic-proxy
// subprocess / whatsapp shim) is replaced by this single runtime.
//
// N3 single poller: the Telegram Bot does NOT run here. `5gpn-go run`
// used to start an in-process Bot poll loop next to the standalone
// `5gpn-go run-bot` (5gpn-tgbot.service), so two processes long-polled
// getUpdates with the same token and Telegram answered both with 409
// Conflict. The Bot now polls only under 5gpn-tgbot.service; the
// gateway never polls, even when a Bot token is configured.
//
// N6 hot reload: SIGHUP re-reads the live routing state
// (Manager.Reload: current exit + compiled rule table) without
// restarting the process, so `systemctl reload 5gpn-go.service`
// (ExecReload in the unit) applies a ctl rule/exit change with
// the gateway PID — and all live connections — unchanged. A
// failed reload keeps the previous table and is logged; it never
// stops the gateway. SIGINT/SIGTERM still end the run; SIGHUP is
// deliberately NOT in the NotifyContext set, so a reload never
// cancels the run context.
func runAll(m *manage.Manager) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runAllContext(ctx, m)
}

// runAllContext is runAll with an injectable context, so tests can
// start the gateway and stop it again without signals. The gateway
// serves until ctx ends; it never starts a Bot poll loop (N3).
func runAllContext(ctx context.Context, m *manage.Manager) error {
	cfg := m.Snapshot()
	// P7: startup memory management — disable THP and derive
	// GOMEMLIMIT from the cgroup ceiling (half reserved for kernel
	// slab). Best-effort and never fatal; an operator-set
	// GOMEMLIMIT wins.
	if limit := install.ApplyStartupLimits(install.MemoryPaths{}); limit > 0 {
		log.Printf("memory: GOMEMLIMIT=%d bytes (cgroup ceiling / 2)", limit)
	}
	// P7: self-update backend (manage.Updater). The gateway has no
	// Telegram client, so a rollback notice goes to the log; the
	// Bot process (run-bot) wires the same backend with a Telegram
	// Notify below.
	m.SetUpdater(install.NewUpdater(install.UpdaterConfig{
		Notify: func(msg string) { log.Printf("update: %s", msg) },
	}))
	watchReloadSignals(ctx, m)
	// D21: attach the rules store so NewRuntime loads the compiled
	// rule table (with rule sets) into the manager's live decider,
	// and later in-process rule changes (Bot) refresh it through
	// Store.Apply. ExitExists is wired so a SIGHUP reload after a
	// switch to a named exit compiles: CompileTable synthesises
	// FINAL,<exit> from the current exit, and resolving that
	// target needs the exit to exist (N6; without it every named
	// exit switch would log a spurious reload failure even though
	// the mode itself had already applied).
	store := rules.NewStore()
	store.ExitExists = func(name string) bool { return m.ExitStore().Exists(name) }
	m.SetRulesStore(store)
	// P2: arm the builtin rule sets (BuiltinPost) from the cache
	// and migrate any legacy override-*.txt files, then refresh
	// the sets once in the background.
	refreshBuiltinSets(ctx, m, store, cfg)
	// P6: refresh the certbot renewal hooks at startup (a
	// self-update only replaces the binary, so old machines would
	// otherwise keep stale hooks) and schedule the
	// standalone->webroot rewrite. Best effort, never fatal. The
	// domain lives in the .domain file, not in 5gpn-go.json.
	domain, _ := cert.ReadDomainFile(cert.Config{}.DomainFile())
	ensureCertRenewal(ctx, domain, cfg.DNS.CertFile)
	rc := runtimeConfigFor(m, cfg)
	rt, err := install.NewRuntime(rc)
	if err != nil {
		return err
	}
	// N3: no in-process Bot here — the token in cfg.Bot is only a
	// fallback for run-bot (bot.ResolveBotConfig); the gateway
	// never calls the poll loop.
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	monitorQuality(watchCtx, rt, m, rc.QUIC.WithDefaults().MaxSessions)
	return nilOnCancel(rt.Serve(ctx))
}

// nilOnCancel turns a signal-driven shutdown into a clean exit. Every
// long-running component (Gateway, QUIC server, DNS server, Bot poll
// loop, install.Runtime) reports a cancelled context as
// context.Canceled when SIGINT/SIGTERM stops it — that is the normal
// shutdown signal, not a failure. Returning it would make main print
// "error: context canceled" and exit 1, so systemd records the unit
// as Failed on every clean stop (N7). Real errors pass through
// unchanged.
func nilOnCancel(err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// certWebrootDelay postpones the standalone->webroot rewrite after
// startup: if an upgrade's health check rolls back to an old
// version that cannot answer webroot challenges on :80, a
// rewritten renewal config would leave renewal broken. Ten minutes
// is the 5gpn-next value. A var so tests can shorten it.
var certWebrootDelay = 10 * time.Minute

// ensureCertRenewal is the P6 startup hook for certificate
// renewal. It is a variable so tests can stub it to a no-op and
// stay hermetic (production paths, no certbot/systemd in the
// sandbox) — the same pattern as runBotPoll/refreshBuiltinSets.
//
//   - EnsureHooks runs synchronously (30s cap): the renewal hooks
//     must be current before the next timer renewal, and a stale
//     pre hook (stop-only, no ACME :80 opening) would make every
//     renewal time out.
//   - EnsureWebroot runs 10 minutes later in the background (see
//     certWebrootDelay): after the rewrite, `certbot renew` answers
//     through the gateway on :80 and never stops any service.
var ensureCertRenewal = func(ctx context.Context, domain, certFile string) {
	if domain == "" && certFile == "" {
		return
	}
	cm := cert.New(cert.Config{Domain: domain})
	hookCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if changed, err := cm.EnsureHooks(hookCtx); err != nil {
		log.Printf("cert: renewal hooks not updated: %v", err)
	} else if changed {
		log.Printf("cert: renewal hooks updated (ACME :80 pre/post, deploy copies certs)")
	}
	if domain == "" {
		return
	}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(certWebrootDelay):
		}
		wctx, wcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer wcancel()
		if changed, err := cm.EnsureWebroot(wctx); err != nil {
			log.Printf("cert: webroot renewal not enabled: %v", err)
		} else if changed {
			log.Printf("cert: renewal switched to webroot; renewals no longer stop the gateway")
		}
	}()
}

// telegramNotify builds the alert sink for the monitor and the
// ruleset refresher from the Bot config (env overrides apply, via
// bot.ResolveBotConfig). Nil when no token or no admins are
// configured — alerts are then log-only. Sends are best-effort
// and never block the caller: each alert goes out in its own
// goroutine with a 10s timeout, so a slow Telegram API cannot
// stall the monitor probe loop or the refresher.
func telegramNotify(cfg config.Config) func(string) {
	token, admins := bot.ResolveBotConfig(cfg.Bot)
	if token == "" || len(admins) == 0 {
		return nil
	}
	client := bot.NewTelegramClient(token)
	return func(text string) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for _, id := range admins {
				if err := client.SendMessage(ctx, id, text, bot.Screen{}); err != nil {
					log.Printf("bot notify to %d failed: %v", id, err)
				}
			}
		}()
	}
}

// loadBuiltinSetsFromCache is the cache-only builtin-set load
// shared by the gateway startup hook (refreshBuiltinSets) and the
// Bot startup (runBotContext): read whatever the cache has, never
// touch the network. The Bot needs it because it never runs the
// gateway's startup hook — without it the Bot's engine registers
// no rule sets at all and every app detail shows "清单未下载"
// (fix14), even though the lists are downloaded and the gateway
// loads them fine. A missing list just skips its rule and the
// app's Core domains still apply.
func loadBuiltinSetsFromCache(m *manage.Manager, cfg config.Config) *ruleset.BuiltinLoad {
	fetcher := ruleset.NewFetcher(ruleset.CacheDir(""))
	// P2: the set list includes the configured apps' community
	// lists (app-<list>), so their RULE-SET rules register when
	// a cache exists; a missing list just skips its rule and the
	// app's Core domains still apply.
	setSources := ruleset.DefaultBuiltinSetsFor(cfg.Apps)
	loaded := ruleset.LoadBuiltinSetsCachedFrom(fetcher, setSources)
	m.SetBuiltinSets(loaded.Sets)
	return loaded
}

// logBuiltinSetsLoaded reports a cache-only load the way the
// gateway startup does: the loaded counts, or "not ready" when
// the cache is missing.
func logBuiltinSetsLoaded(loaded *ruleset.BuiltinLoad) {
	if loaded.Ready() {
		log.Printf("builtin rule sets loaded from cache: cn-domain %d domains, geoip:cn %d prefixes", loaded.CNDomainCount(), loaded.GeoIPCNCount())
	} else {
		log.Printf("builtin rule sets not ready from cache (cn-domain: %d domains, geoip:cn: %d prefixes); domestic fallback waits for --update-rules", loaded.CNDomainCount(), loaded.GeoIPCNCount())
	}
}

// refreshBuiltinSets is the P2 startup hook for the builtin rule
// sets. It is a variable so tests can stub it to a no-op and stay
// hermetic (production paths, no network in the sandbox) — the same
// pattern as runBotPoll.
//
// The startup load is cache-only: the gateway must never block on
// the network to start. The P5 periodic refresher then checks
// immediately and every 10 minutes, reloading only when the
// downloaded bytes really changed; a failed refresh keeps the
// cached sets and alerts via the Bot after 3 consecutive
// failures. Legacy override-*.txt files are migrated once into
// user rules (P2 §3).
var refreshBuiltinSets = func(ctx context.Context, m *manage.Manager, store *rules.Store, cfg config.Config) {
	logBuiltinSetsLoaded(loadBuiltinSetsFromCache(m, cfg))
	if migrated, pending, err := store.MigrateOverrides(gdns.DefaultMosdnsDir, defaultProxyTarget(cfg, m)); err != nil {
		log.Printf("override migration failed: %v", err)
	} else {
		if len(migrated) > 0 {
			log.Printf("override migration: %d domains moved to user rules", len(migrated))
		}
		if len(pending) > 0 {
			log.Printf("override migration: %d proxy domains pending (no proxy target configured)", len(pending))
		}
	}
	refresher := manage.NewRulesetRefresher(ruleset.NewFetcher(ruleset.CacheDir("")))
	refresher.Sets = ruleset.DefaultBuiltinSetsFor(cfg.Apps)
	refresher.Logf = log.Printf
	refresher.Notify = telegramNotify(cfg)
	refresher.OnChanged = func(load *ruleset.BuiltinLoad) {
		m.SetBuiltinSets(load.Sets)
		log.Printf("builtin rule sets refreshed: %s changed (cn-domain %d domains, geoip:cn %d prefixes)", strings.Join(load.Changed, ", "), load.CNDomainCount(), load.GeoIPCNCount())
	}
	go refresher.Run(ctx)
}

// defaultProxyTarget picks the exit override-proxy entries migrate
// to: the configured FINAL when it names an exit, else the first
// known exit; "" when there is no exit at all (proxy entries stay
// pending in their files).
func defaultProxyTarget(cfg config.Config, m *manage.Manager) string {
	if cfg.Final != "" && m.ExitStore().Exists(cfg.Final) {
		return cfg.Final
	}
	if names, err := m.ExitStore().Names(); err == nil {
		for _, n := range names {
			if n != "" {
				return n
			}
		}
	}
	return ""
}

// runtimeConfigFor maps the durable runtime config onto the
// install.Runtime assembly. Gateway listen addresses come from
// cfg.Gateway (empty means the production :80/:443, applied inside
// install.Runtime); QUIC runs in-process when enabled (its Binary
// field is legacy — the external quic-proxy subprocess is gone);
// DNS is skipped when no DoT listen address is configured, exactly
// as the old runDNSContext gate did. Services wires the systemd
// manager the runtime's legacy sing-box stopper needs.
func runtimeConfigFor(m *manage.Manager, cfg config.Config) install.RuntimeConfig {
	rc := install.RuntimeConfig{
		Mihomo:  process.Config{Systemd: true},
		Manager: m,
		Gateway: ingress.GatewayConfig{
			HTTPListen: cfg.Gateway.HTTPListen,
			TLSListen:  cfg.Gateway.TLSListen,
			// N2: the gateway Logf must be wired — a nil Logf
			// discarded the unknown-egress line while traffic
			// silently fell back to DIRECT.
			Logf: log.Printf,
		},
		DNS: gdns.Config{
			DoTListen: cfg.DNS.DoTListen,
			DNSListen: cfg.DNS.DNSListen,
			Upstream:  cfg.DNS.Upstream,
			// The --set-dns split, kept so the pipeline races
			// domestic first (P4/F7); Upstream carries the merged
			// list as a fallback. D29: the race itself is
			// domestic-only (see dns.computeUpstreams) — the
			// remote leg never enters it.
			RemoteUpstreams: cfg.DNS.RemoteUpstream,
			LocalUpstreams:  cfg.DNS.LocalUpstream,
			GatewayIP:       cfg.DNS.GatewayIP,
			PublicGatewayIP: cfg.DNS.PublicGatewayIP,
			// H1: the public-query rate limit is durable config
			// now (0 = the dns package defaults 60/min, burst 30).
			PublicRatePerMin: cfg.DNS.PublicRatePerMin,
			PublicRateBurst:  cfg.DNS.PublicRateBurst,
			CertFile:         cfg.DNS.CertFile,
			KeyFile:          cfg.DNS.KeyFile,
		},
		Services: service.NewManager(service.Defaults(), nil),
		// P5: monitor + ruleset-refresher alerts go to the Bot
		// (nil when no token/admins — log-only then).
		Notify: telegramNotify(cfg),
		// Same logger for the QUIC server diagnostics.
		Logf: log.Printf,
	}
	if cfg.QUIC.Enabled {
		rc.QUIC = quic.Config{
			Listen:    cfg.QUIC.Listen,
			DNSFile:   cfg.QUIC.DNSFile,
			GatewayIP: cfg.DNS.GatewayIP,
		}
	}
	return rc
}

// watchReloadSignals runs Manager.Reload on every SIGHUP until
// ctx ends (N6). It owns its signal channel and stops listening
// when the run ends, so a reload signal never leaks into another
// command's signal handling.
func watchReloadSignals(ctx context.Context, m *manage.Manager) {
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	go func() {
		defer signal.Stop(hupCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				if err := m.Reload(); err != nil {
					fmt.Fprintf(os.Stderr, "reload failed, keeping previous rules/exit: %v\n", err)
				} else {
					fmt.Fprintln(os.Stderr, "reloaded rules and current exit (SIGHUP, no restart)")
				}
			}
		}
	}()
}

// runBotPoll is the Bot long-poll entry point. It is used ONLY by
// the run-bot command (5gpn-tgbot.service) — the gateway (runAll)
// never polls (N3: two pollers with one token get 409 Conflict from
// Telegram). It is a variable so tests can prove runAll never starts
// a poll loop; production always calls runBotContext.
var runBotPoll = runBotContext

func runBot(m *manage.Manager) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return nilOnCancel(runBotPoll(ctx, m))
}

func runBotContext(ctx context.Context, m *manage.Manager) error {
	cfg := m.Snapshot()
	// Authority (M14 D14): the token/admins are dual-written to
	// tgbot.env and 5gpn-go.json by --setup-tgbot; at read time the
	// process environment (tgbot.env under the 5gpn-tgbot.service
	// unit) wins over config.Bot — see bot.ResolveBotConfig.
	token, admins := bot.ResolveBotConfig(cfg.Bot)
	if token == "" {
		return fmt.Errorf("bot token is not configured")
	}
	// Fix14: load the cached builtin rule sets (including the app
	// community lists) into this process's engine. The Bot never
	// ran the gateway's startup hook, so its engine registered no
	// rule sets at all and every app detail showed "清单未下载"
	// even though the lists were downloaded. Cache-only: the
	// gateway's refresher owns downloading; the Bot only reads
	// the cache. Freshness after startup is caught by the mtime
	// check in Manager.Apps, so a list the refresher (or a SetApp
	// pre-fetch) downloads later shows up on the next render.
	logBuiltinSetsLoaded(loadBuiltinSetsFromCache(m, cfg))
	// Bot and CLI manage the same independent systemd units. Probes are read-only.
	dp := process.NewManager(process.Config{Systemd: true})
	engine := install.NewMihomoEngine(dp, egress.NewRegistry())
	paths := m.ExitStore().Paths()
	engine.LoadExit = func(_ context.Context, name string) (*egress.Exit, error) {
		return manage.NewExitStore(paths).LoadExit(name)
	}
	m.SetExitEngine(engine)
	m.SetAddVerifier(engine.VerifyAndStart)
	m.SetSwitchVerifier(manage.NewAddBridgeVerifier(dp).Verify)
	adminsMap := bot.AdminMap(admins)
	client := bot.NewTelegramClient(token)
	h := &bot.Handler{Client: client, Manager: m, Admins: adminsMap}
	// P7: self-update backend (manage.Updater) for the Bot
	// process: a rollback notice goes to every admin by Telegram
	// (the gateway process wires the same backend with a log
	// Notify — it has no Telegram client).
	m.SetUpdater(install.NewUpdater(install.UpdaterConfig{
		Notify: func(msg string) {
			for id := range adminsMap {
				_ = client.SendMessage(ctx, id, msg, bot.Screen{})
			}
		},
	}))
	// P6: the certificate expiry/renewal watcher lives in the Bot
	// process (the gateway has no Telegram client): first check
	// after 20s, then every 12h; renewal outcomes every 30min.
	// The state files dedup each alert for 20 hours across
	// restarts, so a failing renewal does not spam the admins.
	if certFile := cfg.DNS.CertFile; certFile != "" {
		notify := func(text string) {
			for id := range adminsMap {
				_ = client.SendMessage(ctx, id, text, bot.Screen{})
			}
		}
		w := &cert.ExpiryWatcher{CertFile: certFile, StateFile: cert.AlertStateFile, Notify: notify}
		go w.Run(ctx, 20*time.Second, 12*time.Hour)
		go w.RunRenewal(ctx, 30*time.Minute)
	}
	store := bot.NewStateStore(bot.StateFilePath(), bot.OffsetFilePath())
	// Load the persisted state up front (PollState loads it again
	// and fails hard there if unreadable) and wire it into the
	// Handler, so the live-panel message id survives a restart:
	// without it a new process cannot replace the old console
	// and a self-update leaves the stale "updating…" text and
	// the previous notification behind.
	if err := store.Load(); err != nil {
		return fmt.Errorf("load Bot state: %w", err)
	}
	h.State = store
	h.ResumeCleanup(ctx)
	notified := notifyUpdateComplete(ctx, h, install.UpdateNotifyPath())
	// First run (fresh install): proactively push the control
	// panel to every admin, so nobody has to find the Bot and
	// type /menu first. The flag persists in the state file, so
	// restarts never resend it; a state file from before this
	// flag existed sends it once after upgrade. A send failure
	// is logged, not fatal — the panel stays available via /menu.
	if !notified && !store.WelcomeSent() {
		sent := false
		for id := range adminsMap {
			if mid, err := client.SendMessageID(ctx, id, bot.MainMenuText(), bot.MainMenu()); err == nil && mid != 0 {
				if err := store.SetConsole(id, mid); err != nil {
					log.Printf("save welcome panel: %v", err)
				}
				sent = true
			} else {
				log.Printf("bot: welcome panel to admin %d failed: %v", id, err)
			}
		}
		if sent {
			_ = store.MarkWelcomeSent()
		}
	}
	return bot.Run(ctx, client, store, h.Handle)
}

// Older releases wrote only version. Persist failures separately so restarting
// never replays a successful notification to another administrator.
type updateNotice struct {
	Version   string  `json:"version"`
	ChatID    int64   `json:"chat_id,omitempty"`
	MessageID int64   `json:"message_id,omitempty"`
	Pending   []int64 `json:"pending,omitempty"`
}

func notifyUpdateComplete(ctx context.Context, h *bot.Handler, markerPath string) bool {
	data, err := os.ReadFile(markerPath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("read update notice: %v", err)
		}
		return false
	}
	var marker updateNotice
	if err := json.Unmarshal(data, &marker); err != nil || marker.Version == "" {
		log.Print("invalid update notice")
		return false
	}
	targets := marker.Pending
	if len(targets) == 0 {
		for id, enabled := range h.Admins {
			if enabled {
				targets = append(targets, id)
			}
		}
	}
	marker.Pending = nil
	for _, id := range targets {
		if !h.Authorized(id) {
			continue
		}
		var source int64
		if id == marker.ChatID && marker.MessageID > 0 {
			source = marker.MessageID
		}
		if !h.RestoreUpdatePanel(ctx, id, source, marker.Version) {
			marker.Pending = append(marker.Pending, id)
		}
	}
	if len(marker.Pending) < len(targets) && h.State != nil && !h.State.WelcomeSent() {
		if err := h.State.MarkWelcomeSent(); err != nil {
			log.Printf("persist welcome flag: %v", err)
		}
	}
	if len(marker.Pending) == 0 {
		if err := os.Remove(markerPath); err != nil {
			log.Printf("consume update notice: %v", err)
		}
		return true
	}
	if err := savePendingNotice(markerPath, marker); err != nil {
		log.Printf("retain update notice: %v", err)
	}
	return true
}

func savePendingNotice(path string, m updateNotice) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".update-notify-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(m)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func runDNS(m *manage.Manager) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return nilOnCancel(runDNSContext(ctx, m))
}

func runDNSContext(ctx context.Context, m *manage.Manager) error {
	cfg := m.Snapshot()
	// P4: the standalone run-dns command decides through the same
	// live engine and upstream list as the full runtime — without
	// this it ran with no engine at all (unconditional remote
	// resolve, never synthesise).
	srvCfg := gdns.Config{
		DoTListen: cfg.DNS.DoTListen, DNSListen: cfg.DNS.DNSListen,
		Upstream:        cfg.DNS.Upstream,
		RemoteUpstreams: cfg.DNS.RemoteUpstream,
		LocalUpstreams:  cfg.DNS.LocalUpstream,
		GatewayIP:       cfg.DNS.GatewayIP, PublicGatewayIP: cfg.DNS.PublicGatewayIP,
		PublicRatePerMin: cfg.DNS.PublicRatePerMin,
		PublicRateBurst:  cfg.DNS.PublicRateBurst,
		CertFile:         cfg.DNS.CertFile, KeyFile: cfg.DNS.KeyFile,
		EngineFunc: func() gdns.Decider { return m.Engine() },
		// D29: the live domestic leg only, never the merged list.
		UpstreamFunc: func() []string { return m.LocalDNSUpstreams() },
	}
	// P6: standalone run-dns serves through the same hot-loading
	// KeyPair as the full runtime (see install.NewRuntime).
	if cfg.DNS.CertFile != "" && cfg.DNS.KeyFile != "" {
		if kp, err := cert.LoadKeyPair(cfg.DNS.CertFile, cfg.DNS.KeyFile); err != nil {
			log.Printf("cert: hot-load unavailable, DoT will use the startup certificate until restart: %v", err)
		} else {
			srvCfg.GetCertificate = kp.GetCertificate
		}
	}
	srv, err := gdns.NewServer(srvCfg)
	if err != nil {
		return err
	}
	// D7-02: same DoT observability wiring as the full runtime,
	// log-only here (the standalone run-dns path has no monitor).
	srv.Logf = log.Printf
	srv.OnDecision = func(qname, action string) {
		log.Printf("dns: decision %s -> %s", qname, action)
	}
	srv.OnResponse = func(qname, action string) {
		log.Printf("dns: response %s -> %s", qname, action)
	}
	srv.OnRateLimit = func(clientIP net.IP) {
		log.Printf("dns: public rate limit hit for %s (limited=%d)", clientIP, srv.PublicRateLimited())
	}
	return srv.Serve(ctx)
}

// runIOSProfile serves the iOS DoT configuration profile, the Go
// replacement for lib/ios-http.py (internal/profile). Configuration
// comes from the environment via profile.ConfigFromEnv:
//
//	WWW_DIR                  static directory (default /opt/5gpn/www)
//	PGW_IOS_PROFILE_INETD    "1"/"true" forces inetd mode,
//	                         "0"/"false" forces listen mode,
//	                         unset means auto-detect stdin
//	PGW_IOS_PROFILE_LISTEN   listen address for listen mode
//
// Under systemd socket activation (5gpn-ios-profile@.service,
// Accept=yes) stdin is the accepted socket, so auto-detect picks
// inetd mode: exactly one request is served over stdin/stdout and
// the process exits. Standalone use sets PGW_IOS_PROFILE_LISTEN
// (for example ":8111") to run in listen mode instead. No arguments
// are accepted; the unit passes none.
func runIOSProfile() error {
	return profile.NewFromEnv().Run(profile.ConfigFromEnv())
}

func printStatus(cfg config.Config) error {
	// D7-08: show the public synthesis address explicitly (and
	// whether it fell back to GatewayIP), so "which IP do
	// phones get for foreign domains" is answerable from status.
	publicGW := cfg.DNS.PublicGatewayIP
	fallback := false
	if publicGW == "" {
		publicGW = cfg.DNS.GatewayIP
		fallback = true
	}
	// fix12: "rules" counts the effective rules from the rules
	// store (what the gateway actually compiles), not len(cfg.Rules)
	// — cfg.Rules is a legacy field the engine only reads when no
	// rules store is attached, so it reported 0 in production
	// while the store held real rules. Best-effort: an unreadable
	// store falls back to the legacy count.
	ruleCount := len(cfg.Rules)
	if lines, err := rules.NewStore().RuleLines(); err == nil {
		ruleCount = len(lines)
	}
	return printJSON(map[string]any{"default_exit": config.DefaultExitForFinal(cfg.Final), "final": cfg.Final, "egress": len(cfg.Egress), "apps": len(cfg.Apps), "rules": ruleCount, "public_gateway_ip": publicGW, "public_gateway_ip_fallback": fallback})
}
func printExits(cfg config.Config) error {
	def := cfg.DefaultExit
	if def == "" {
		def = config.DefaultExitForFinal(cfg.Final)
	}
	for _, e := range cfg.Egress {
		mark := "○"
		if e.Name == def || (e.Name == "DIRECT" && def == "local") {
			mark = "●"
		}
		fmt.Printf("%s %s\t%s\n", mark, e.Name, e.Type)
	}
	return nil
}
func check(cfg config.Config) error {
	if cfg.Final == "" {
		return fmt.Errorf("default egress is empty")
	}
	for app, target := range cfg.Apps {
		if err := validateTarget(cfg, target); err != nil {
			return fmt.Errorf("app %s: %w", app, err)
		}
	}
	fmt.Println("configuration OK")
	return nil
}
func validateTarget(cfg config.Config, target string) error {
	if target == "" || target == "DIRECT" {
		return nil
	}
	for _, e := range cfg.Egress {
		if e.Name == target {
			return nil
		}
	}
	return fmt.Errorf("unknown target %q", target)
}
func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func displayTarget(target string) string {
	if target == "" {
		return "follow default"
	}
	return target
}
func printJSON(value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}
func usage() {
	fmt.Printf("5gpn-go: Go gateway management CLI\n\ncommands: run, run-bot, run-dns, run-ios-profile, status, list-exits, set-exit, set-app, show-rules, migrate, check, version, cert-hook <auth|cleanup|deploy|pre|post> [challenge-dir], disable-thp, fw-allow <ssh-ports> <client-nets>\nconfig: PGW_GO_CONFIG (default %s)\n", defaultConfig)
}

// hookKindFromArgv0 maps a certbot hook invocation path to the hook
// kind, for the symlink lane (U1): certbot execs the file, and the
// binary is reached through the link, so argv[0] is the hook path.
// "" means this is a normal 5gpn-go invocation, not a hook.
func hookKindFromArgv0(argv0 string) string {
	base := filepath.Base(argv0)
	parent := filepath.Base(filepath.Dir(argv0))
	switch {
	case base == "5gpn-acme-auth-hook.sh":
		return "auth"
	case base == "5gpn-acme-cleanup-hook.sh":
		return "cleanup"
	case base == "99-reload-mosdns.sh":
		return "deploy"
	case base == "5gpn.sh" && parent == "pre":
		return "pre"
	case base == "5gpn.sh" && parent == "post":
		return "post"
	}
	return ""
}

// runCertHook runs one certbot hook as a Go function (U1). auth /
// cleanup publish / remove one http-01 challenge response in the
// spool directory (positional arg, PGW_ACME_CHALLENGE_DIR, or the
// default); deploy / pre / post run the cert Manager against the
// production defaults. No shell script is involved at any step.
func runCertHook(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: cert-hook <auth|cleanup|deploy|pre|post> [challenge-dir]")
	}
	kind := args[0]
	dir := ""
	if len(args) > 1 {
		dir = args[1]
	}
	if dir == "" {
		dir = os.Getenv("PGW_ACME_CHALLENGE_DIR")
	}
	if dir == "" {
		dir = cert.DefaultChallengeDir
	}
	ctx := context.Background()
	switch kind {
	case "auth":
		token := os.Getenv("CERTBOT_TOKEN")
		validation := os.Getenv("CERTBOT_VALIDATION")
		if token == "" || validation == "" {
			return fmt.Errorf("cert-hook auth needs CERTBOT_TOKEN and CERTBOT_VALIDATION")
		}
		return cert.PublishChallenge(dir, token, validation)
	case "cleanup":
		return cert.RemoveChallenge(dir, os.Getenv("CERTBOT_TOKEN"))
	case "deploy":
		return cert.New(cert.Config{}).RunRenewHook(ctx)
	case "pre":
		return cert.New(cert.Config{}).RunPreHook(ctx)
	case "post":
		return cert.New(cert.Config{}).RunPostHook(ctx)
	default:
		return fmt.Errorf("unknown cert-hook %q", kind)
	}
}
