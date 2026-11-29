// Package cert ports lib/cert.sh and lib/renew-hook.sh: domain validation and
// DNS checks, Let's Encrypt issuance/renewal via the certbot CLI, certbot
// pre/post hook scripts, and the renewal deploy hook that syncs certificates
// into /etc/mosdns/certs/.
//
// Challenge validation goes through the Gateway, never through a
// certbot standalone server: the Gateway owns :80 permanently, so a
// standalone certbot could not bind it. Renewal runs certbot in
// --manual mode with --preferred-challenges http; its auth hook
// publishes each token into the ACME spool directory
// (DefaultChallengeDir) and the Gateway answers
// /.well-known/acme-challenge/<token> from there (or from the
// shared in-memory ACMEChallenges when the Manager runs in the
// same process as the Gateway). No service is ever stopped for a
// renewal and the Gateway keeps serving throughout. A lineage that
// still stores `authenticator = standalone` is rewritten to webroot
// (EnsureWebroot, P6) so the certbot.timer renewal takes the same
// Gateway path without a re-issuance.
//
// The deploy hook only copies the renewed certificates into
// /etc/mosdns/certs/; it never restarts the gateway. The DoT server
// serves through a KeyPair (keypair.go) that hot-loads the new
// certificate within 30 seconds of the copy — this closes the M14
// gap where a timer renewal never took effect until a restart.
//
// Behaviour that must stay identical to the shell originals:
//   - paths (/etc/letsencrypt/, /etc/mosdns/certs/, /opt/5gpn/etc/.domain),
//   - certbot invocation and arguments,
//   - the certbot.timer trigger relationship (certbot owns renewal timing;
//     this package only installs the hooks it calls),
//   - copy-then-hot-load semantics after renewal.
//
// certbot is never executed directly by this package's tests: every subprocess
// goes through the Executor interface, and tests inject a fake.
package cert

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Paths kept identical to the shell originals.
const (
	// DefaultConfDir is CONF_DIR in install.sh ($BASE_DIR/etc).
	DefaultConfDir = "/opt/5gpn/etc"
	// DefaultLiveBaseDir is /etc/letsencrypt/live.
	DefaultLiveBaseDir = "/etc/letsencrypt/live"
	// DefaultMosdnsCertDir is where mosdns reads its DoT certificate.
	DefaultMosdnsCertDir = "/etc/mosdns/certs"
	// DefaultRenewalHooksDir is the certbot renewal-hooks directory.
	DefaultRenewalHooksDir = "/etc/letsencrypt/renewal-hooks"
	// DefaultMosdnsDomainFile is the fallback domain file read by renew-hook.sh.
	DefaultMosdnsDomainFile = "/etc/mosdns/.domain"
	// AuthHookPath is the legacy generated --manual-auth-hook
	// script path. No script is installed there any more (U1):
	// certbot is given AuthHookCommand instead, and InstallACMEHooks
	// only removes a stale file left by an older install.
	AuthHookPath = "/usr/local/bin/5gpn-acme-auth-hook.sh"
	// CleanupHookPath is the legacy generated --manual-cleanup-hook
	// script path (same status as AuthHookPath).
	CleanupHookPath = "/usr/local/bin/5gpn-acme-cleanup-hook.sh"
	// DefaultGoBinary is the 5gpn-go binary certbot's hooks invoke.
	DefaultGoBinary = "/opt/5gpn/bin/5gpn-go"
	// DefaultRenewStatePath is the state file the pre hook writes
	// when it stops the gateway for a standalone renewal, so the
	// post hook knows to start it again.
	DefaultRenewStatePath = "/run/5gpn-cert-renew.state"
	// DefaultChallengeDir is the spool directory the auth hook writes
	// and the Gateway reads for http-01 challenge responses. It must
	// match ingress.DefaultChallengeDir: the hook and the Gateway are
	// separate processes and this directory is their rendezvous.
	DefaultChallengeDir = "/run/5gpn/acme-challenges"
	// DeployHookName is the deploy hook filename under renewal-hooks/deploy.
	DeployHookName = "99-reload-mosdns.sh"
	// DefaultCertbotBinary is the certbot executable name.
	DefaultCertbotBinary = "certbot"
	// DefaultRenewalDir holds one <domain>.conf per lineage.
	DefaultRenewalDir = "/etc/letsencrypt/renewal"
)

// Config holds the certificate settings for one Manager.
//
// These fields live in this package (not internal/config) because certbot,
// mosdns certificate paths and the hook locations are cert-specific; the
// shared runtime config in internal/config is intentionally untouched.
type Config struct {
	// Domain is the DoT domain, e.g. dns.example.com.
	Domain string
	// Email is the ACME contact address. Empty means admin@<domain>,
	// exactly as ${EMAIL:-admin@${DOMAIN}} in cert.sh.
	Email string
	// PublicIP is this host's public IPv4 address, used by DNS checks.
	PublicIP string
	// ConfDir holds the .domain file. Default /opt/5gpn/etc.
	ConfDir string
	// LiveBaseDir holds one live directory per domain. Default /etc/letsencrypt/live.
	LiveBaseDir string
	// MosdnsCertDir receives copies of fullchain.pem/privkey.pem.
	// Default /etc/mosdns/certs.
	MosdnsCertDir string
	// RenewalHooksDir holds certbot's pre/post/deploy hooks.
	// Default /etc/letsencrypt/renewal-hooks.
	RenewalHooksDir string
	// MosdnsDomainFile is the fallback domain file. Default /etc/mosdns/.domain.
	MosdnsDomainFile string
	// AuthHookPath is the legacy generated --manual-auth-hook
	// script path. Default AuthHookPath (removed, never written).
	AuthHookPath string
	// CleanupHookPath is the legacy generated --manual-cleanup-hook
	// script path. Default CleanupHookPath (removed, never written).
	CleanupHookPath string
	// GoBinary is the 5gpn-go binary certbot's hooks invoke.
	// Default /opt/5gpn/bin/5gpn-go.
	GoBinary string
	// RenewStatePath is the pre/post hook state file. Default
	// /run/5gpn-cert-renew.state.
	RenewStatePath string
	// ChallengeDir is the spool directory the auth hook writes and the
	// Gateway reads for http-01 challenge responses.
	// Default DefaultChallengeDir.
	ChallengeDir string
	// CertbotBinary is the certbot executable. Default "certbot".
	CertbotBinary string
	// RenewalDir holds one <domain>.conf per lineage.
	// Default /etc/letsencrypt/renewal.
	RenewalDir string
	// WebrootDir is the certbot webroot for http-01 renewals
	// (EnsureWebroot). Default DefaultWebrootDir (/var/lib/5gpn/acme).
	WebrootDir string
	// StateDir holds the P6 runtime state (cert-alert and
	// cert-renew timestamps) and the staging directory for
	// privileged writes. Default DefaultStateDir (/var/lib/5gpn).
	StateDir string
}

func (c Config) withDefaults() Config {
	// Domains are case-insensitive and certbot always creates the
	// live directory under the lowercased domain; normalizing here
	// keeps LiveDir (and every other domain-derived path) pointing
	// at the directory certbot actually created, even when the
	// domain arrived in mixed case (e.g. DOMAIN=X17.us.kg).
	c.Domain = NormalizeDomain(c.Domain)
	if c.ConfDir == "" {
		c.ConfDir = DefaultConfDir
	}
	if c.LiveBaseDir == "" {
		c.LiveBaseDir = DefaultLiveBaseDir
	}
	if c.MosdnsCertDir == "" {
		c.MosdnsCertDir = DefaultMosdnsCertDir
	}
	if c.RenewalHooksDir == "" {
		c.RenewalHooksDir = DefaultRenewalHooksDir
	}
	if c.MosdnsDomainFile == "" {
		c.MosdnsDomainFile = DefaultMosdnsDomainFile
	}
	if c.AuthHookPath == "" {
		c.AuthHookPath = AuthHookPath
	}
	if c.CleanupHookPath == "" {
		c.CleanupHookPath = CleanupHookPath
	}
	if c.GoBinary == "" {
		c.GoBinary = DefaultGoBinary
	}
	if c.RenewStatePath == "" {
		c.RenewStatePath = DefaultRenewStatePath
	}
	if c.ChallengeDir == "" {
		c.ChallengeDir = DefaultChallengeDir
	}
	if c.CertbotBinary == "" {
		c.CertbotBinary = DefaultCertbotBinary
	}
	if c.RenewalDir == "" {
		c.RenewalDir = DefaultRenewalDir
	}
	if c.WebrootDir == "" {
		c.WebrootDir = DefaultWebrootDir
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	return c
}

// EmailOrDefault returns the ACME contact address, defaulting to
// admin@<domain> as in cert.sh.
func (c Config) EmailOrDefault() string {
	if c.Email != "" {
		return c.Email
	}
	return "admin@" + c.Domain
}

// AuthHookCommand returns the certbot --manual-auth-hook command:
// the Go binary publishing one challenge response per token (see
// PublishChallenge). Certbot executes the command string, so the
// subcommand and the spool directory travel in the renewal config.
// No script file is involved.
func (c Config) AuthHookCommand() string {
	cfg := c.withDefaults()
	return cfg.GoBinary + " cert-hook auth " + cfg.ChallengeDir
}

// CleanupHookCommand returns the certbot --manual-cleanup-hook
// command: the Go binary removing the published token file.
func (c Config) CleanupHookCommand() string {
	cfg := c.withDefaults()
	return cfg.GoBinary + " cert-hook cleanup " + cfg.ChallengeDir
}

// DomainFile returns the path of the .domain file (CONF_DIR/.domain).
func (c Config) DomainFile() string {
	return filepath.Join(c.withDefaults().ConfDir, ".domain")
}

// LiveDir returns /etc/letsencrypt/live/<domain>.
func (c Config) LiveDir() string {
	cfg := c.withDefaults()
	return filepath.Join(cfg.LiveBaseDir, cfg.Domain)
}

// RenewalConfPath returns /etc/letsencrypt/renewal/<domain>.conf,
// the file certbot persists the issuance-time authenticator and
// hooks into. `certbot renew` (the timer) re-reads it, so it is
// the ground truth for which path a timer renewal will take.
func (c Config) RenewalConfPath() string {
	cfg := c.withDefaults()
	return filepath.Join(cfg.RenewalDir, cfg.Domain+".conf")
}

// domainPattern is a verbatim port of is_valid_domain in cert.sh:
// ^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$
var domainPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$`)

// IsValidDomain reports whether d is a fully-qualified domain name per
// is_valid_domain in cert.sh (at least one dot, labels start and end
// alphanumeric, interior may contain '_' or '-').
func IsValidDomain(d string) bool {
	return domainPattern.MatchString(d)
}

// NormalizeDomain lowercases a domain, as certbot does and as generate_domain
// does (DOMAIN="${DOMAIN,,}").
func NormalizeDomain(d string) string {
	return strings.ToLower(d)
}

// CleanDomainInput mirrors the input cleanup in generate_domain's interactive
// loop: trim surrounding spaces, strip a leading http:// or https://, strip
// one trailing slash.
func CleanDomainInput(input string) string {
	input = strings.TrimSpace(input)
	input = strings.TrimPrefix(input, "http://")
	input = strings.TrimPrefix(input, "https://")
	input = strings.TrimSuffix(input, "/")
	return input
}

// PromptDomain reads domains from r until a valid one is entered, mirroring
// the interactive loop in generate_domain. The prompt and the invalid-domain
// warning are written to w. The returned domain is lowercased.
func PromptDomain(ctx context.Context, r io.Reader, w io.Writer) (string, error) {
	scanner := newLineScanner(r)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		fmt.Fprint(w, "域名（如 dns.example.com）: ")
		line, err := scanner.next()
		if err != nil {
			return "", err
		}
		input := CleanDomainInput(line)
		if IsValidDomain(input) {
			return NormalizeDomain(input), nil
		}
		fmt.Fprintln(w, "无效域名，请输入形如 dns.example.com 的完整域名")
	}
}

// ReadDomainFile reads a .domain file and returns its trimmed contents.
func ReadDomainFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// WriteDomainFile writes the (lowercased) domain to the .domain file,
// creating the parent directory, as generate_domain does.
func WriteDomainFile(path, domain string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(NormalizeDomain(domain)+"\n"), 0o644)
}

// CertbotGatewayIssueArgs builds the certbot argv for issuance through
// the Gateway: certbot certonly --manual --preferred-challenges http
// --manual-auth-hook <auth> --manual-cleanup-hook <cleanup>
// -d <domain> --agree-tos -n --keep-until-expiring -m <email>.
//
// --manual is what makes the Gateway the validator: certbot never
// binds :80 itself, it only asks the auth hook to publish each
// challenge (CERTBOT_TOKEN/CERTBOT_VALIDATION) where the Gateway
// answers it. There is deliberately no --manual-public-ip-logging-ok
// here: certbot removed that flag in 2.0, and Debian 13's certbot
// rejects it as an unrecognized argument (the 2026-11-29 fresh
// install failed on exactly that). certbot persists these flags
// into /etc/letsencrypt/renewal/<domain>.conf, so `certbot renew`
// (the timer) reuses the same Gateway path.
func CertbotGatewayIssueArgs(domain, email, authHook, cleanupHook string) []string {
	return []string{
		"certonly", "--manual", "--preferred-challenges", "http",
		"--manual-auth-hook", authHook, "--manual-cleanup-hook", cleanupHook,
		"-d", domain,
		"--agree-tos", "-n", "--keep-until-expiring", "-m", email,
	}
}

// CertbotRenewArgs builds the certbot argv used by force_renew_cert:
// the Gateway manual form (see CertbotGatewayIssueArgs). When a live
// directory already exists the command gains --force-renewal;
// otherwise it is the plain issue form (without --keep-until-expiring,
// exactly as in the shell original).
func CertbotRenewArgs(domain, email, authHook, cleanupHook string, liveDirExists bool) []string {
	args := []string{
		"certonly", "--manual", "--preferred-challenges", "http",
		"--manual-auth-hook", authHook, "--manual-cleanup-hook", cleanupHook,
		"-d", domain,
	}
	if liveDirExists {
		args = append(args, "--force-renewal")
	}
	args = append(args, "--agree-tos", "-n", "-m", email)
	return args
}

// Manager runs the certificate workflows. All subprocesses go through Exec,
// all service operations through Services, and DNS through Resolver, so
// tests can inject fakes and no test ever runs certbot, systemctl or dig.
// ChallengeStore is the sink for ACME http-01 challenge responses.
// It is satisfied by ingress.ACMEChallenges (Set has exactly this
// signature); the runtime assembly wires the single shared instance
// here so the certificate flow and the :80 Gateway answer the same
// tokens. A nil store means "no Gateway is serving challenges".
// Note the store is only the in-process lane: certbot itself runs
// as a separate process, so its auth hook reaches the Gateway
// through the spool directory (Config.ChallengeDir) instead —
// see PublishChallenge and ingress.ACMEChallenges.Get.
type ChallengeStore interface {
	Set(token, keyAuth string) error
}

type Manager struct {
	Config Config
	// Exec runs subprocesses (certbot, nft, iptables, useradd, ip, ss).
	Exec Executor
	// Services controls systemd units. The only unit the certificate
	// flow touches is 5gpn-go, and only to START it when it is down
	// before a renewal (the Gateway must be up to answer the ACME
	// http-01 challenge on :80). No service is ever stopped or
	// restarted for a renewal: the Gateway answers the challenge
	// itself, and the DoT KeyPair hot-loads the renewed certificate
	// (P6). RunRenewHook and ForceRenew used to restart 5gpn-go
	// after copying the new certificates; that restart is gone.
	Services ServiceManager
	// Runner executes privileged file installs outside the caller's
	// sandbox (systemd-run). Nil selects runOutsideSandbox. Tests
	// inject a direct argv runner; unsandboxed callers never reach it
	// because writePrivileged tries the direct write first.
	Runner runFunc
	// Resolver resolves A records for DNS checks.
	Resolver Resolver
	// Log receives info/warn/error messages. Nil means discard.
	Log Logger
	// ChallengeStore receives http-01 challenge tokens registered by
	// RegisterChallenge. Nil means challenge registration is
	// unavailable (the Gateway is not running in this process).
	ChallengeStore ChallengeStore
	// PublicIPDetector detects the host public IPv4 address. Nil selects the
	// default detector (curl-equivalent HTTPS lookups, then `ip route get`).
	PublicIPDetector func(ctx context.Context, exec Executor) (string, error)
	// ConfirmContinue, when set, is called by ValidateDomainDNS when the
	// domain resolves to a different IP; it must report whether the user
	// chose to continue. Nil means decline, matching the shell behaviour
	// when stdin is not a terminal (no prompt, no continuation).
	ConfirmContinue func(ctx context.Context) (bool, error)
	// Chown changes ownership of the copied certificates to mosdns:mosdns.
	// Nil selects the default implementation. Tests override it with a no-op.
	Chown func(dir string) error

	// LastCertbotOutput holds the combined output of the most recent certbot
	// run (CERTBOT_LAST_OUTPUT in cert.sh).
	LastCertbotOutput string

	// tempChallengeAddr is the listen address for the temporary
	// ACME challenge responder Install starts when the Gateway is
	// not running yet. "" means ":80" (production). Tests set it
	// to a loopback ephemeral address.
	tempChallengeAddr string
}

// New builds a Manager with the real executor, systemd services, DNS
// resolver and a stderr logger.
func New(cfg Config) *Manager {
	exec := &RealExecutor{}
	return &Manager{
		Config:   cfg.withDefaults(),
		Exec:     exec,
		Services: &SystemdServiceManager{Exec: exec},
		Resolver: NewDNSResolver(),
		Log:      &StdLogger{Writer: os.Stderr},
	}
}

func (m *Manager) log() Logger {
	if m.Log == nil {
		return NopLogger{}
	}
	return m.Log
}

func (m *Manager) exec() Executor {
	if m.Exec == nil {
		return &RealExecutor{}
	}
	return m.Exec
}

func (m *Manager) services() ServiceManager {
	if m.Services == nil {
		return &SystemdServiceManager{Exec: m.exec()}
	}
	return m.Services
}

func (m *Manager) resolver() Resolver {
	if m.Resolver == nil {
		return NewDNSResolver()
	}
	return m.Resolver
}

func (m *Manager) chown() func(dir string) error {
	if m.Chown != nil {
		return m.Chown
	}
	return chownMosdns
}

// RegisterChallenge registers one ACME http-01 challenge response
// (token -> key authorization) with the wired ChallengeStore — the
// shared ingress.ACMEChallenges the Gateway answers on :80. The
// token/keyAuth validation lives in the store (ACMEChallenges.Set
// rejects empty values and malformed tokens). With no store wired
// this fails closed: a token nobody answers must never be reported
// as registered.
//
// This is the in-process lane, for callers that share the store
// with the Gateway. The renewal flow itself does not call it:
// certbot runs as a separate process, so its auth hook publishes
// the token through the spool directory (Config.ChallengeDir)
// instead, which the Gateway reads in ACMEChallenges.Get.
func (m *Manager) RegisterChallenge(token, keyAuth string) error {
	if m.ChallengeStore == nil {
		return errors.New("no ACME challenge store wired; the Gateway is not serving http-01 challenges")
	}
	return m.ChallengeStore.Set(token, keyAuth)
}

// EnsureMosdnsUser mirrors ensure_mosdns_user in common.sh: if the mosdns
// user does not exist, create it as a system user.
func (m *Manager) EnsureMosdnsUser(ctx context.Context) error {
	if _, err := user.Lookup("mosdns"); err == nil {
		return nil
	}
	_, err := m.exec().Run(ctx, "useradd",
		"--system", "--home-dir", "/etc/mosdns", "--shell", "/usr/sbin/nologin", "mosdns")
	return err
}

// ValidateDomainDNS mirrors validate_domain_dns in cert.sh: the domain must
// resolve, and if it resolves to an address other than the public IP the
// user must explicitly confirm continuation.
func (m *Manager) ValidateDomainDNS(ctx context.Context) error {
	cfg := m.Config.withDefaults()
	records, _ := ResolveDomainARecords(ctx, cfg.Domain, m.resolver())
	if len(records) == 0 {
		return fmt.Errorf("域名 %s 无法解析。请先添加 A 记录指向本机（Cloudflare 须使用仅 DNS/灰云）。", cfg.Domain)
	}
	if !DomainResolvesToPublicIP(ctx, cfg.Domain, cfg.PublicIP, m.resolver()) {
		m.log().Warn(fmt.Sprintf("域名解析到 %s，与本机 %s 不一致。", records[0], cfg.PublicIP))
		m.log().Warn("若使用 Cloudflare，请确认已关闭橙云代理。")
		if m.ConfirmContinue == nil {
			return errDomainCheckAborted
		}
		ok, err := m.ConfirmContinue(ctx)
		if err != nil {
			return err
		}
		if !ok {
			m.log().Warn("已取消使用该域名。")
			return errDomainCheckAborted
		}
		return nil
	}
	m.log().OK(fmt.Sprintf("域名 %s -> %s", cfg.Domain, cfg.PublicIP))
	return nil
}

var errDomainCheckAborted = errors.New("domain check aborted by user")

// Install mirrors install_cert in cert.sh.
func (m *Manager) Install(ctx context.Context) error {
	cfg := m.Config.withDefaults()
	if err := m.EnsureMosdnsUser(ctx); err != nil {
		return err
	}
	if err := InstallACMEHooks(cfg); err != nil {
		return err
	}
	liveDir := cfg.LiveDir()
	if resolved, ok := resolveLiveDir(liveDir); ok {
		liveDir = resolved
	}
	if fileNonEmpty(filepath.Join(liveDir, "fullchain.pem")) &&
		fileNonEmpty(filepath.Join(liveDir, "privkey.pem")) {
		m.log().Info("已存在证书，跳过签发。")
		// A lineage issued the old standalone way still has
		// `authenticator = standalone` stored: repair it now so
		// the certbot.timer renewal takes the Gateway path (N4).
		if _, err := m.RepairRenewalConfig(ctx); err != nil {
			return err
		}
	} else {
		m.log().Info(fmt.Sprintf("申请 Let's Encrypt 证书 for %s...", cfg.Domain))
		// Issuance always goes through the Gateway's http-01
		// path (see CertbotGatewayIssueArgs): the authenticator
		// certbot persists decides what `certbot renew` does,
		// and a standalone authenticator can never bind :80
		// once the Gateway owns it (N4). When the Gateway is
		// already up it answers the challenge; on a fresh
		// install the temporary responder below answers from
		// the same spool directory until the Gateway exists.
		// There is no standalone issuance path anymore.
		if !m.services().IsActive(ctx, "5gpn-go") {
			addr := m.tempChallengeAddr
			if addr == "" {
				addr = ":80"
			}
			shutdown, err := serveTempChallengeResponder(addr, cfg.ChallengeDir)
			if err != nil {
				return err
			}
			defer shutdown()
		}
		args := CertbotGatewayIssueArgs(cfg.Domain, cfg.EmailOrDefault(), cfg.AuthHookCommand(), cfg.CleanupHookCommand())
		if _, err := m.runCertbot(ctx, args); err != nil {
			if strings.Contains(m.LastCertbotOutput, "AttributeError") {
				m.log().Warn("Certbot Python dependency mismatch. Repair certbot using your OS package manager or a dedicated isolated environment; no root pip upgrade was attempted.")
			}
			m.log().Error("证书申请失败。请检查:")
			m.log().Error(fmt.Sprintf("  1. 域名 %s 是否正确解析到本机 (%s)", cfg.Domain, cfg.PublicIP))
			m.log().Error("  2. 网关是否正常监听 :80（ACME 质询由网关应答，续期不再停服或释放端口）")
			m.log().Error("  3. 防火墙是否放行 80")
			m.log().Error("  4. 是否触发了 Let's Encrypt 速率限制 (同一域名 7 天内限 5 次)")
			if m.LastCertbotOutput != "" {
				m.log().Error("certbot 最后输出:")
				m.log().Error(lastLines(m.LastCertbotOutput, 30))
			}
			return err
		}
		// Issuance created the live directory; resolve it again
		// in case certbot lowercased a mixed-case domain.
		if resolved, ok := resolveLiveDir(cfg.LiveDir()); ok {
			liveDir = resolved
		}
	}
	m.log().Info("Copying certificates to /etc/mosdns/certs/ ...")
	if ok, err := m.copyCertificates(liveDir); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("certificate copy produced nothing: no live certificate found under %s", liveDir)
	}
	if err := InstallRenewHook(cfg); err != nil {
		m.log().Warn(fmt.Sprintf("renew-hook deploy failed: %v; keeping existing renewal hook", err))
		m.log().OK("证书已就绪")
		return nil
	}
	// P6: refresh the pre/post renewal hooks as well (temporary
	// ACME :80 opening, standalone-only gateway stop). Best
	// effort: a stale hook set is healed again at gateway startup,
	// and the install must not fail for it.
	if _, err := m.EnsureHooks(ctx); err != nil {
		m.log().Warn(fmt.Sprintf("renewal pre/post hooks not updated: %v; gateway startup will retry", err))
	}
	m.log().OK("证书已就绪，自动续期 Hook 已部署")
	return nil
}

// ForceRenew mirrors force_renew_cert in cert.sh.
func (m *Manager) ForceRenew(ctx context.Context) error {
	cfg := m.Config.withDefaults()
	if err := m.EnsureMosdnsUser(ctx); err != nil {
		return err
	}
	if domain, err := ReadDomainFile(cfg.DomainFile()); err == nil && domain != "" {
		cfg.Domain = domain
		m.Config.Domain = domain
	}
	if cfg.Domain == "" {
		return errors.New("No domain found. Cannot renew.")
	}
	ip, err := m.detectPublicIP(ctx)
	if err != nil {
		return err
	}
	cfg.PublicIP = ip
	m.Config.PublicIP = ip
	m.log().Info(m.Diagnostics(ctx))
	if _, err := m.exec().LookPath(cfg.CertbotBinary); err != nil {
		return errors.New("certbot 不存在，无法签发/续期证书。请重新运行安装脚本安装依赖。")
	}
	// The Gateway answers the http-01 challenge on :80, so it must
	// be running before certbot asks Let's Encrypt to validate.
	// Start it when it is down; a gateway that cannot start fails
	// fast here with a clear cause instead of a cryptic validation
	// failure. No service is ever stopped for a renewal, and the
	// gateway is NOT restarted afterwards — its DoT KeyPair
	// hot-loads the renewed certificate (P6).
	if !m.services().IsActive(ctx, "5gpn-go") {
		if err := m.services().Start(ctx, "5gpn-go"); err != nil {
			return fmt.Errorf("gateway 5gpn-go is not running and could not be started (it answers the ACME http-01 challenge on :80): %w", err)
		}
	}
	liveExists := dirExists(cfg.LiveDir())
	args := CertbotRenewArgs(cfg.Domain, cfg.EmailOrDefault(), cfg.AuthHookCommand(), cfg.CleanupHookCommand(), liveExists)
	out, err := m.runCertbot(ctx, args)
	m.log().Info(out)
	if err != nil {
		if strings.Contains(out, "AttributeError") {
			m.log().Warn("Certbot Python dependency mismatch. Repair with OS packages or a dedicated isolated environment; no root pip upgrade was attempted.")
		}
		m.log().Error("证书续期/签发失败。certbot 最后输出:")
		if out != "" {
			m.log().Error(lastLines(out, 30))
		} else {
			m.log().Error("certbot 没有输出；请检查 TCP/80 是否可达、端口监听和 DNS。")
		}
		return err
	}
	if liveDir, ok := resolveLiveDir(cfg.LiveDir()); ok {
		if _, err := m.copyCertificates(liveDir); err != nil {
			return err
		}
	}
	// No restart after renewal: the gateway serves DoT through a
	// KeyPair that hot-loads the copied certificate within 30
	// seconds (P6 — this is the M14 gap the old restart papered
	// over). A stopped gateway stays stopped and loads the new
	// certificate at its next start.
	m.log().OK("Certificate renewed (gateway hot-loads the new certificate, no restart)")
	return nil
}

// runCertbot runs certbot and records the combined output in
// LastCertbotOutput.
//
// The Gateway owns :80 permanently, so renewal never stops any
// service and certbot never binds :80 itself (the renewal argv is
// the --manual form: the auth hook publishes each challenge where
// the Gateway answers it). The only preparation left is the
// temporary TCP/80 firewall opening: the permanent rules admit
// only the transparent-proxy client range, so without it the
// public Let's Encrypt validator could not reach the Gateway's
// ACME answer. The rule is removed again right after certbot
// exits, success or failure.
func (m *Manager) runCertbot(ctx context.Context, args []string) (string, error) {
	if err := m.OpenCertHTTPPort(ctx); err != nil {
		m.log().Warn("TCP/80 preparation failed; aborting certbot.")
		return "", err
	}
	defer m.CloseCertHTTPPort(ctx)
	out, err := m.exec().Run(ctx, m.Config.withDefaults().CertbotBinary, args...)
	m.LastCertbotOutput = out
	return out, err
}

func (m *Manager) detectPublicIP(ctx context.Context) (string, error) {
	if m.PublicIPDetector != nil {
		return m.PublicIPDetector(ctx, m.exec())
	}
	return detectPublicIP(ctx, m.exec())
}

// resolveLiveDir returns the on-disk live directory for want: the
// exact path when it exists, otherwise a case-insensitive match
// under the same parent (certbot always creates the directory
// under the lowercased domain, while the configured domain may
// have arrived in mixed case). ok is false when neither exists.
func resolveLiveDir(want string) (string, bool) {
	if dirExists(want) {
		return want, true
	}
	parent := filepath.Dir(want)
	base := filepath.Base(want)
	entries, err := os.ReadDir(parent)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if e.IsDir() && strings.EqualFold(e.Name(), base) {
			return filepath.Join(parent, e.Name()), true
		}
	}
	return "", false
}

// RenewalAuthenticator reads the stored authenticator for this
// domain from its certbot renewal config
// (<RenewalDir>/<domain>.conf, [renewalparams] authenticator).
// It returns "" when the file is missing or names no
// authenticator: unknown, not standalone, so callers must not
// repair on that basis.
func (m *Manager) RenewalAuthenticator() (string, error) {
	data, err := os.ReadFile(m.Config.withDefaults().RenewalConfPath())
	if err != nil {
		return "", err
	}
	inParams := false
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inParams = strings.EqualFold(trimmed, "[renewalparams]")
			continue
		}
		if !inParams {
			continue
		}
		if key, value, ok := strings.Cut(trimmed, "="); ok && strings.EqualFold(strings.TrimSpace(key), "authenticator") {
			return strings.ToLower(strings.TrimSpace(value)), nil
		}
	}
	return "", nil
}

// RepairRenewalConfig heals a lineage whose stored renewal config
// still says `authenticator = standalone` (issued before the
// Gateway http-01 fix, N4): it rewrites the config to webroot
// (EnsureWebroot), so the certbot.timer renewal answers its
// challenge through the Gateway on :80 and never stops any service.
// It returns true when a rewrite ran. A missing renewal config, or
// any authenticator other than standalone, means there is nothing
// to repair.
//
// The N4 original re-issued the certificate once through the
// Gateway manual path to achieve the same healing. The rewrite
// supersedes it (P6): it costs no Let's Encrypt duplicate-
// certificate rate-limit slot, needs no running gateway, and takes
// effect before the next timer renewal.
func (m *Manager) RepairRenewalConfig(ctx context.Context) (bool, error) {
	auth, err := m.RenewalAuthenticator()
	if err != nil || auth == "" {
		return false, nil
	}
	if auth != "standalone" {
		return false, nil
	}
	m.log().Warn(fmt.Sprintf("stored renewal authenticator for %s is standalone; rewriting to webroot so certbot.timer renewals go through the Gateway (no re-issuance, no restart)", m.Config.withDefaults().Domain))
	return m.EnsureWebroot(ctx)
}

// copyCertificates copies fullchain.pem and privkey.pem from liveDir into
// /etc/mosdns/certs/, sets mosdns:mosdns ownership and 0600 permissions,
// mirroring the copy blocks in install_cert and force_renew_cert.
// The live directory is resolved case-insensitively (see
// resolveLiveDir): a missing directory is now an error, never a
// silent skip — callers used to print "证书已就绪" after a copy
// that copied nothing.
func (m *Manager) copyCertificates(liveDir string) (bool, error) {
	cfg := m.Config.withDefaults()
	resolved, ok := resolveLiveDir(liveDir)
	if !ok {
		return false, fmt.Errorf("certificate live directory not found: %s (certbot creates it under the lowercased domain; check the domain spelling)", liveDir)
	}
	if err := os.MkdirAll(cfg.MosdnsCertDir, 0o755); err != nil {
		return false, err
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		data, err := os.ReadFile(filepath.Join(resolved, name))
		if err != nil {
			return false, err
		}
		// L27: write to a temp file in the same directory and
		// rename over the live pair — os.WriteFile truncated
		// the live cert in place, so a crash or power loss
		// mid-write left a half-written cert that DoT would
		// then fail to load. The temp file is chmod 0600
		// before the rename, so the live pair is never
		// world-readable even briefly.
		dst := filepath.Join(cfg.MosdnsCertDir, name)
		tmp, err := os.CreateTemp(cfg.MosdnsCertDir, "."+name+".tmp-*")
		if err != nil {
			return false, err
		}
		failed := true
		defer func() {
			if failed {
				_ = os.Remove(tmp.Name())
			}
		}()
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return false, err
		}
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return false, err
		}
		if err := tmp.Close(); err != nil {
			return false, err
		}
		if err := os.Rename(tmp.Name(), dst); err != nil {
			return false, err
		}
		failed = false
	}
	if err := m.chown()(cfg.MosdnsCertDir); err != nil {
		return false, err
	}
	if err := os.Chmod(filepath.Join(cfg.MosdnsCertDir, "fullchain.pem"), 0o600); err != nil {
		return false, err
	}
	if err := os.Chmod(filepath.Join(cfg.MosdnsCertDir, "privkey.pem"), 0o600); err != nil {
		return false, err
	}
	m.log().OK("Certificates copied to /etc/mosdns/certs/")
	return true, nil
}

// chownMosdns recursively changes ownership of dir to mosdns:mosdns,
// mirroring `chown -R mosdns:mosdns /etc/mosdns/certs/`.
func chownMosdns(dir string) error {
	u, err := user.Lookup("mosdns")
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	return filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(p, uid, gid)
	})
}

func fileNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// lineScanner is a small bufio-free line reader used by PromptDomain so the
// prompt loop can stop cleanly at EOF.
type lineScanner struct {
	r   io.Reader
	buf []byte
	eof bool
}

func newLineScanner(r io.Reader) *lineScanner { return &lineScanner{r: r} }

func (s *lineScanner) next() (string, error) {
	for {
		for i, b := range s.buf {
			if b == '\n' {
				line := string(s.buf[:i])
				s.buf = s.buf[i+1:]
				return strings.TrimSuffix(line, "\r"), nil
			}
		}
		if s.eof {
			if len(s.buf) == 0 {
				return "", io.EOF
			}
			line := string(s.buf)
			s.buf = nil
			return strings.TrimSuffix(line, "\r"), nil
		}
		tmp := make([]byte, 4096)
		n, err := s.r.Read(tmp)
		if n > 0 {
			s.buf = append(s.buf, tmp[:n]...)
		}
		if err != nil {
			if err == io.EOF {
				s.eof = true
				continue
			}
			return "", err
		}
	}
}
