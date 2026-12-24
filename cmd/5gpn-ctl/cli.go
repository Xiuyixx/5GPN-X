// Package main: argument parsing and dispatch for 5gpn-ctl.
//
// Exit codes (per the task, matching the original's intent): 0 success,
// 2 usage error, 1 execution failure (any other non-zero from a delegate
// is preserved as 1 with a diagnosable error on stderr).
package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/service"
	"github.com/Xiuyixx/5GPN-X/internal/version"
)

const (
	// exitOK is success.
	exitOK = 0
	// exitErr is an execution failure.
	exitErr = 1
	// exitUsage is a usage error (unknown option, missing/extra argument).
	exitUsage = 2
)

// Installer is the install/upgrade backend: internal/install's
// Installer, installed on the CLI with SetInstaller by
// NewProductionCLI. The interface keeps the CLI testable with a
// fake; production always wires the real installer.
type Installer interface {
	Install(ctx context.Context) error
	Upgrade(ctx context.Context) error
}

// DataplaneManager is the subset of process.Manager the CLI needs:
// bridge registration, removal, lookup and end-to-end health.
type DataplaneManager interface {
	Add(ctx context.Context, name string, mapped outbounds.Mapped) (*process.Instance, error)
	Remove(ctx context.Context, name string) error
	Get(name string) (*process.Instance, bool)
	// BridgeLive reports whether a bridge for name is actually
	// listening (on-disk config + SOCKS probe), even when this
	// process never registered the instance (fix12). (live,
	// known): known is false when the state cannot be determined.
	BridgeLive(name string) (live, known bool)
	HealthAll(ctx context.Context) map[string]process.HealthStatus
}

// CLI is one 5gpn-ctl invocation. Every side effect goes through a
// field so tests can substitute fakes or point the real internal
// packages at temporary directories; production wiring fills them in
// NewProductionCLI (deps.go).
type CLI struct {
	Out    io.Writer
	ErrOut io.Writer
	Stdin  io.Reader

	LookupEnv func(string) string
	// AllowNonRoot skips the root check (test seam; production sets it
	// from PGW_CTL_ALLOW_NON_ROOT=1).
	AllowNonRoot bool
	// LiveExitPoll overrides the live-exit verification poll after
	// --set-exit (test seam; zero means
	// manage.DefaultLiveExitPoll).
	LiveExitPoll manage.LiveExitPoll

	// OpenManager opens the manage.Manager for this invocation.
	OpenManager func() (*manage.Manager, error)
	// RulesStore returns the rules.Store for this invocation.
	RulesStore func() *rules.Store

	Services  *service.Manager
	Cert      *cert.Manager
	Dataplane DataplaneManager

	Installer Installer

	// Delegated operations with production defaults in deps.go; tests
	// replace them with recording fakes.
	UpdateRules   func(ctx context.Context, offline, renderOnly bool) error
	RenewCert     func(ctx context.Context) error
	SetDoTDomain  func(ctx context.Context, domain string, force bool) error
	SetDNS        func(ctx context.Context, remote, local string) (dns.UpstreamResult, error)
	SetupTgBot    func(ctx context.Context) error
	SetupWhatsApp func(ctx context.Context) error
	// RegenerateIOS regenerates the iOS profile and returns its URL.
	RegenerateIOS func(ctx context.Context) (string, error)
	Uninstall     func(ctx context.Context) error
	// PublicIP is a best-effort public-IP lookup for --status / -ios.
	PublicIP func(ctx context.Context) (string, error)
}

func (c *CLI) out() io.Writer {
	if c.Out != nil {
		return c.Out
	}
	return os.Stdout
}

func (c *CLI) errOut() io.Writer {
	if c.ErrOut != nil {
		return c.ErrOut
	}
	return os.Stderr
}

func (c *CLI) stdin() io.Reader {
	if c.Stdin != nil {
		return c.Stdin
	}
	return os.Stdin
}

func (c *CLI) getenv(name string) string {
	if c.LookupEnv != nil {
		return c.LookupEnv(name)
	}
	return os.Getenv(name)
}

// log helpers mirror lib/common.sh: info "  msg", ok "✓ msg",
// warn "! msg" (stdout), err "✗ msg" (stderr). No colour codes: the
// shell only coloured when its colour variables were set.
func (c *CLI) infof(format string, args ...any) {
	fmt.Fprintf(c.out(), "  "+format+"\n", args...)
}
func (c *CLI) okf(format string, args ...any) {
	fmt.Fprintf(c.out(), "✓ "+format+"\n", args...)
}
func (c *CLI) warnf(format string, args ...any) {
	fmt.Fprintf(c.out(), "! "+format+"\n", args...)
}
func (c *CLI) errf(format string, args ...any) {
	fmt.Fprintf(c.errOut(), "✗ "+format+"\n", args...)
}

func (c *CLI) manager() (*manage.Manager, error) {
	if c.OpenManager == nil {
		return nil, fmt.Errorf("manage manager is not wired")
	}
	return c.OpenManager()
}

func (c *CLI) rulesStore() (*rules.Store, error) {
	if c.RulesStore == nil {
		return nil, fmt.Errorf("rules store is not wired")
	}
	return c.RulesStore(), nil
}

func (c *CLI) services() (*service.Manager, error) {
	if c.Services == nil {
		return nil, fmt.Errorf("service manager is not wired")
	}
	return c.Services, nil
}

func (c *CLI) requireRoot() error {
	if c.AllowNonRoot || os.Geteuid() == 0 {
		return nil
	}
	return fmt.Errorf("this operation requires root (run as root or with sudo)")
}

// usageError prints the error plus usage to stderr and reports exit 2.
func (c *CLI) usageError(format string, args ...any) int {
	c.errf(format, args...)
	fmt.Fprint(c.errOut(), usageText)
	return exitUsage
}

// Run dispatches one invocation. args is os.Args[1:].
func (c *CLI) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.cmdInstall(ctx)
	}
	opt, rest := args[0], args[1:]
	// -h/--help/help and --version are the only options that never
	// touch state.
	switch opt {
	case "-h", "--help", "help":
		if len(rest) != 0 {
			return c.usageError("usage: 5gpn-ctl --help")
		}
		fmt.Fprint(c.out(), usageText)
		return exitOK
	case "version", "--version":
		// The self-update backend verifies the swapped-in 5gpn-ctl
		// by running `<binary> version` (same shape as `5gpn-go
		// version`); without this the post-update version check
		// cannot see 5gpn-ctl at all.
		if len(rest) != 0 {
			return c.usageError("usage: 5gpn-ctl version")
		}
		fmt.Fprintf(c.out(), "5gpn-ctl %s\n", version.Version)
		return exitOK
	}

	// Exact-arity table: every option takes a fixed number of
	// arguments (a range where the original accepted an optional one).
	// Anything else is a usage error, exit 2.
	need := func(n int, usage string) (bool, int) {
		if len(rest) != n {
			return false, c.usageError("usage: 5gpn-ctl %s", usage)
		}
		return true, 0
	}
	needRange := func(min, max int, usage string) (bool, int) {
		if len(rest) < min || len(rest) > max {
			return false, c.usageError("usage: 5gpn-ctl %s", usage)
		}
		return true, 0
	}

	var err error
	switch opt {
	case "--prepare-mihomo":
		if ok, code := need(0, "--prepare-mihomo"); !ok {
			return code
		}
		if err := c.requireRoot(); err != nil {
			c.errf("%v", err)
			return exitErr
		}
		prep, ok := c.Installer.(interface{ PrepareMihomo(context.Context) error })
		if !ok {
			return exitErr
		}
		err = prep.PrepareMihomo(ctx)
		if err == nil {
			c.okf("Mihomo core and unit prepared; existing gateway unchanged. Continue with the Bot update.")
		}
	case "--upgrade":
		if ok, code := need(0, "--upgrade"); !ok {
			return code
		}
		return c.cmdUpgrade(ctx)
	case "--status":
		if ok, code := need(0, "--status"); !ok {
			return code
		}
		err = c.cmdStatus(ctx)
	case "--update-rules":
		// One optional mode flag, mirroring update-rules.sh:304
		// ("" | --offline | --render-only); anything else is a
		// usage error, exit 2.
		offline, renderOnly := false, false
		switch len(rest) {
		case 0:
		case 1:
			switch rest[0] {
			case "--offline":
				offline = true
			case "--render-only":
				renderOnly = true
			default:
				return c.usageError("usage: 5gpn-ctl --update-rules [--offline | --render-only]")
			}
		default:
			return c.usageError("usage: 5gpn-ctl --update-rules [--offline | --render-only]")
		}
		err = c.cmdUpdateRules(ctx, offline, renderOnly)
	case "--renew-cert":
		if ok, code := need(0, "--renew-cert"); !ok {
			return code
		}
		err = c.cmdRenewCert(ctx)
	case "--set-dot-domain":
		if ok, code := need(1, "--set-dot-domain <domain>"); !ok {
			return code
		}
		err = c.cmdSetDoTDomain(ctx, rest[0], false)
	case "--set-dot-domain-force":
		if ok, code := need(1, "--set-dot-domain-force <domain>"); !ok {
			return code
		}
		err = c.cmdSetDoTDomain(ctx, rest[0], true)
	case "--set-dns":
		if ok, code := needRange(1, 2, "--set-dns <remote-dns> [local-dns]"); !ok {
			return code
		}
		local := ""
		if len(rest) == 2 {
			local = rest[1]
		}
		err = c.cmdSetDNS(ctx, rest[0], local)
	case "--list-exits":
		if ok, code := need(0, "--list-exits"); !ok {
			return code
		}
		err = c.cmdListExits(ctx)
	case "--check-exits":
		if ok, code := need(0, "--check-exits"); !ok {
			return code
		}
		err = c.cmdCheckExits(ctx)
	case "--add-exit":
		if ok, code := needRange(1, 2, "--add-exit <name> [wg.conf | proxy-uri]"); !ok {
			return code
		}
		src := ""
		if len(rest) == 2 {
			src = rest[1]
		}
		err = c.cmdAddExit(ctx, rest[0], src)
	case "--rename-exit":
		if ok, code := need(2, "--rename-exit <old> <new>"); !ok {
			return code
		}
		err = c.cmdRenameExit(ctx, rest[0], rest[1])
	case "--set-exit":
		if ok, code := need(1, "--set-exit <name|local>"); !ok {
			return code
		}
		err = c.cmdSetExit(ctx, rest[0])
	case "--del-exit":
		if ok, code := need(1, "--del-exit <name>"); !ok {
			return code
		}
		err = c.cmdDelExit(ctx, rest[0])
	case "--set-rules":
		if ok, code := needRange(0, 1, "--set-rules [file]"); !ok {
			return code
		}
		src := ""
		if len(rest) == 1 {
			src = rest[0]
		}
		err = c.cmdSetRules(ctx, src)
	case "--show-rules":
		if ok, code := need(0, "--show-rules"); !ok {
			return code
		}
		err = c.cmdShowRules(ctx)
	case "--add-rule":
		if ok, code := need(1, "--add-rule <rule>"); !ok {
			return code
		}
		err = c.cmdAddRule(ctx, rest[0])
	case "--add-ruleset":
		if ok, code := need(2, "--add-ruleset <url|path> <exit|direct|block>"); !ok {
			return code
		}
		err = c.cmdAddRuleSet(ctx, rest[0], rest[1])
	case "--import-rules":
		if ok, code := need(1, "--import-rules <rule-list-file>"); !ok {
			return code
		}
		err = c.cmdImportRules(ctx, rest[0])
	case "--proxy-domain":
		if ok, code := need(2, "--proxy-domain <domain> <exit|direct|block>"); !ok {
			return code
		}
		err = c.cmdProxyDomain(ctx, rest[0], rest[1])
	case "--setup-tgbot":
		if ok, code := need(0, "--setup-tgbot"); !ok {
			return code
		}
		err = c.cmdSetupTgBot(ctx)
	case "--setup-whatsapp":
		if ok, code := need(0, "--setup-whatsapp"); !ok {
			return code
		}
		err = c.cmdSetupWhatsApp(ctx)
	case "--probe":
		if ok, code := need(1, "--probe <target>"); !ok {
			return code
		}
		err = c.cmdProbe(ctx, rest[0])
	case "--uninstall":
		if ok, code := need(0, "--uninstall"); !ok {
			return code
		}
		err = c.cmdUninstall(ctx)
	case "-ios":
		if ok, code := need(0, "-ios"); !ok {
			return code
		}
		err = c.cmdIOS(ctx)
	default:
		// The shell original treated any unknown $1 as "install".
		// That is unsafe for a management CLI (a typo would start a
		// full install), so an unknown option is a usage error here.
		return c.usageError("unknown option %q", opt)
	}
	if err != nil {
		c.errf("%v", err)
		return exitErr
	}
	return exitOK
}

// cmdInstall runs a full install (no arguments). The installer itself
// lives in internal/install (another workstream); see Installer.
func (c *CLI) cmdInstall(ctx context.Context) int {
	if c.Installer == nil {
		c.errf("installer is not wired on this CLI: no-argument install is unavailable")
		return exitErr
	}
	if err := c.requireRoot(); err != nil {
		c.errf("%v", err)
		return exitErr
	}
	if err := c.Installer.Install(ctx); err != nil {
		c.errf("%v", err)
		return exitErr
	}
	return exitOK
}

func (c *CLI) cmdUpgrade(ctx context.Context) int {
	if c.Installer == nil {
		c.errf("installer is not wired on this CLI: --upgrade is unavailable")
		return exitErr
	}
	if err := c.requireRoot(); err != nil {
		c.errf("%v", err)
		return exitErr
	}
	if err := c.Installer.Upgrade(ctx); err != nil {
		c.errf("%v", err)
		return exitErr
	}
	return exitOK
}

// stdinIsTerminal reports whether the CLI's stdin is a character
// device (a real terminal), mirroring the shell's [[ -t 0 ]] checks.
func (c *CLI) stdinIsTerminal() bool {
	if f, ok := c.stdin().(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			return st.Mode()&os.ModeCharDevice != 0
		}
	}
	return false
}

// readPastedInput reads all of stdin. When stdin is a terminal the
// prompt is printed first, mirroring the shell's "paste ... end with
// Ctrl-D" path.
func (c *CLI) readPastedInput(prompt string) ([]byte, error) {
	if c.stdinIsTerminal() && prompt != "" {
		fmt.Fprintln(c.out(), prompt)
	}
	return io.ReadAll(c.stdin())
}

const usageText = `Usage: 5gpn-ctl [OPTION]

Options:
  (none)         Full interactive installation
  --prepare-mihomo  Prepare core and systemd template before migrating a legacy Bot
  --upgrade      Upgrade deployed code, preserving configuration/data
  --status       Show service status
  --update-rules [--offline | --render-only]
                 Update the builtin rule sets (Loyalsoldier
                 direct-list.txt / geoip/cn.txt) and restart the
                 gateway. --offline validates the cached lists
                 without downloading; --render-only validates
                 without downloading and without restarting the
                 runtime.
  --renew-cert   Force renew certificates and reload services
  --set-dot-domain <domain>
                 Change DoT domain, issue certificate, reload gateway
  --set-dot-domain-force <domain>
                 Force-change DoT domain without issuing a certificate first
  --set-dns <remote-dns> [local-dns]
                 Set DNS upstreams (written to 5gpn-go.json) and restart
                 the gateway. remote is raced after local; local
                 defaults to 223.5.5.5 + 119.29.29.29.
  --list-exits   List configured egress exits and which one is the default
  --check-exits  Test reachability of each exit's upstream node (UP/DOWN)
  --add-exit <name> [wg.conf | proxy-uri]
                 Register an egress exit. Accepts a WireGuard client config
                 (file/stdin/paste) OR ss/vmess/trojan/vless/hysteria2/tuic/
                 anytls/socks/http URI. URI types use the locked mihomo
                 SOCKS5 bridge (auto-installed).
  --rename-exit <old> <new>
                 Rename a configured exit safely, including references in the
                 default exit and routing policy/rules when needed.
  --set-exit <name|local>
                 Set the default exit to <name>, or 'local' for direct
                 egress. Unmatched foreign traffic leaves through the
                 default exit; custom rules, app overrides and the
                 domestic direct fallback always apply first.
  --del-exit <name>
                 Remove a configured exit.
  --set-rules [file]
                 Install routing rules (file/stdin/paste): route domains
                 to exits / direct / block, with local lists, remote
                 rule-set URLs, geosite/geoip.
  --show-rules   Print the current routing rules.
  --add-rule <rule>
                 Add one top-priority rule and rebuild atomically.
  --add-ruleset <url|path> <exit|direct|block>
                 Add a Go rule-set source (URL or local file) and rebuild atomically.
  --import-rules <rule-list-file>
                 Convert a rule list into canonical rules
                 (direct / block / proxy) and rebuild.
  --proxy-domain <domain> <exit|direct|block>
                 One-click: hijack a domain into the gateway AND route it.
  --setup-tgbot  Install/enable the Telegram control bot (uses TG_BOT_TOKEN /
                 TG_ADMIN_IDS env vars, or prompts interactively).
  --setup-whatsapp
                 Ensure the gateway owns :443 and register WhatsApp domains.
  --probe <target>
                 Layered diagnosis of one target (ingress → policy →
                 egress → connect → app); exit 1 when any layer fails.
  --uninstall    Remove all installed components
  -ios          Regenerate iOS DoT profile and QR code
  version       Print the 5gpn-ctl version
  -h, --help     Show this help

Environment variables (for non-interactive use):
  DOMAIN         Your own fully-qualified domain (e.g. dns.example.com).
                 When set, the interactive domain prompt is skipped.
                 You must point its A record at this host's public IP.
  REMOTE_DNS     International/proxy-side DNS upstreams, IP[:port] list
  LOCAL_DNS      Domestic ChinaList DNS upstreams, IP[:port] list
  DNS_UPSTREAMS / OVERSEAS_DNS / PRIVATE_OVERSEAS_DNS / SNIPROXY_DNS
                 Backward-compatible aliases for REMOTE_DNS
  EMAIL          Email for Let's Encrypt
  TG_BOT_TOKEN   Telegram bot token; enables the control bot when set
  TG_ADMIN_IDS   Comma-separated Telegram numeric IDs allowed to operate the bot
  TG_STATE_FILE   tgbot getUpdates offset state file (default: /var/lib/5gpn/tgbot-state.json)
  FIREWALL_MODE  preserve (default) | auto | managed.
                 preserve keeps the existing host firewall untouched and only
                 logs the ports that must be open (SSH, 80/443, 853, 8111);
                 the egress-marking rules are still applied.
                 auto adds allow rules to the firewall that is already
                 there — active UFW first, then running firewalld, then
                 the nft fgpn table, then iptables — and leaves the
                 rest of the ruleset alone.
                 managed takes over the firewall ruleset: it installs
                 the full generated ruleset (nftables.conf, or the
                 iptables equivalent) and replaces what was there.
                 An unknown value warns and falls back to preserve.
  LOWMEM         "" (default) auto-detects by RAM; "1"/"yes"/"true"/"on"
                 force low-memory mode on, any other value forces it off.
  PGW_TUNING     essential (default) | performance. essential applies
                 only the safe system tuning (IP forwarding, BBR when
                 available); performance adds the aggressive throughput
                 tuning on top.
  PGW_COMMIT     40-hex commit on main to bootstrap from; "" (default)
                 resolves the tip of main from the remote.
  PGW_NODE       Initial landing-node proxy URI (e.g. ss://...) at
                 install time; "" (default) installs with no node —
                 one can be added later in the Bot.
  PGW_SRC_DIR    Source directory to build from; "" (default) uses the
                 default source dir.
  FGPN_NONINTERACTIVE
                 1 skips the installer's prompts (non-interactive
                 install); DOMAIN must then be set, or the install
                 fails with a clear message instead of waiting for
                 input that can never arrive.
`
