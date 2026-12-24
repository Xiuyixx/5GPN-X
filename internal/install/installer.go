package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/host"
	"github.com/Xiuyixx/5GPN-X/internal/logx"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/profile"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// Paths are the filesystem locations the installer manages. Every
// field has the production default from install.sh; tests point an
// Installer at a temporary tree instead.
type Paths struct {
	// BaseDir is BASE_DIR (/opt/5gpn).
	BaseDir string
	// SourceDir is the git checkout (/opt/5gpn-source).
	SourceDir string
	// BackupDir holds upgrade backups (/var/backups/5gpn).
	BackupDir string
	// LogPath is the install log (/var/log/5gpn-install.log).
	LogPath string
	// MosdnsDir is the DNS state dir (/etc/mosdns).
	MosdnsDir string
	// ExitsDir holds one exit per file (/var/lib/5gpn/exits).
	// Runtime state, not config: it moved out of /etc in fix10
	// (5gpn-next), because ProtectSystem=full mounts /etc
	// read-only for both services.
	ExitsDir string
	// WireGuardDir holds pgw-*.conf (/etc/wireguard).
	WireGuardDir string
	// RulesFile is the smart-routing rules (/etc/5gpn/rules.conf).
	RulesFile string
	// RulesDefault is the builtin default rules
	// (/etc/5gpn/rules-default.conf).
	RulesDefault string
	// QUICDNSFile is quic-proxy's -dns-file
	// (/var/lib/5gpn-quic/remote-dns).
	QUICDNSFile string
	// SystemdDir holds installed units (/etc/systemd/system).
	SystemdDir string
	// GoToolchainDir is the Go install (/usr/local/go).
	GoToolchainDir string
	// GoProfileFile is the login shell PATH snippet.
	GoProfileFile string
	// StateDir is the runtime state dir (/var/lib/5gpn: the Bot
	// offset and state files the gateway unit declares writable).
	StateDir string
}

// WithDefaults fills every empty field with its production default.
func (p Paths) WithDefaults() Paths {
	if p.BaseDir == "" {
		p.BaseDir = DefaultRuntimeDir
	}
	if p.SourceDir == "" {
		p.SourceDir = DefaultSourceDir
	}
	if p.BackupDir == "" {
		p.BackupDir = "/var/backups/5gpn"
	}
	if p.LogPath == "" {
		p.LogPath = logx.InstallLogPath()
	}
	if p.MosdnsDir == "" {
		p.MosdnsDir = dns.DefaultMosdnsDir
	}
	if p.ExitsDir == "" {
		p.ExitsDir = "/var/lib/5gpn/exits"
	}
	if p.WireGuardDir == "" {
		p.WireGuardDir = "/etc/wireguard"
	}
	if p.RulesFile == "" {
		p.RulesFile = "/etc/5gpn/rules.conf"
	}
	if p.RulesDefault == "" {
		p.RulesDefault = "/etc/5gpn/rules-default.conf"
	}
	if p.QUICDNSFile == "" {
		p.QUICDNSFile = "/var/lib/5gpn-quic/remote-dns"
	}
	if p.SystemdDir == "" {
		p.SystemdDir = service.DefaultSystemdDir
	}
	if p.GoToolchainDir == "" {
		p.GoToolchainDir = "/usr/local/go"
	}
	if p.GoProfileFile == "" {
		p.GoProfileFile = "/etc/profile.d/go.sh"
	}
	if p.StateDir == "" {
		p.StateDir = DefaultStateDir
	}
	return p
}

// BinDir returns $BASE_DIR/bin.
func (p Paths) BinDir() string { return filepath.Join(p.BaseDir, "bin") }

// ConfDir returns $BASE_DIR/etc.
func (p Paths) ConfDir() string { return filepath.Join(p.BaseDir, "etc") }

// WWWDir returns $BASE_DIR/www (iOS profile static files).
func (p Paths) WWWDir() string { return filepath.Join(p.BaseDir, "www") }

// EnvironmentState is what install_stage_environment records (the
// shell's $INSTALL_STATE file, kept in memory here).
type EnvironmentState struct {
	OS          logx.OSInfo
	Memory      logx.MemoryProfile
	PublicIP    string
	RemoteDNS   []string
	LocalDNS    []string
	PacketCache int
	Domain      string
	LowMem      bool
}

// Installer runs the install / upgrade / uninstall flows. All host
// effects go through its injected managers and function hooks, so
// tests run entirely against a temporary directory tree with fake
// systemctl / fake downloads / fake binaries.
type Installer struct {
	Env   Env
	Paths Paths

	// Commit is the target commit (PGW_COMMIT, resolved by the
	// bootstrap). "" means "resolve main" when Git is set, error
	// otherwise.
	Commit string
	// Git runs the git operations bootstrap needs. Nil means no
	// git access (tests set Commit explicitly).
	Git GitRunner

	// Services orchestrates systemd units and binary installs.
	Services *service.Manager
	// ServiceConfig is the config Services was built with.
	ServiceConfig service.Config
	// Cert manages the ACME certificate.
	Cert *cert.Manager
	// Host manages sysctl / nftables / firewall.
	Host *host.Manager
	// Mihomo is the base config for the bridge manager (binary /
	// config / log dirs). Zero means the process defaults.
	Mihomo process.Config

	// Logger receives info/warn/error messages. Nil means
	// logx.Default().
	Logger *logx.Logger
	// TTY reports whether stdin/stdout are a terminal (domain
	// retry loop, swap prompts). False means non-interactive.
	TTY bool
	// Stdin / Stdout are the interactive streams. Nil means
	// os.Stdin / os.Stdout.
	Stdin  io.Reader
	Stdout io.Writer

	// Download fetches release archives. Nil means
	// service.DefaultDownloader.
	Download service.Downloader
	// GoBuild builds Go binaries from the source tree. Nil means
	// DefaultGoBuilder.
	GoBuild GoBuilder
	// CtlSource / GoBinary are prebuilt binaries to
	// copy instead of building from source ("" = build).
	CtlSource string
	GoBinary  string
	// MihomoInstall installs the mihomo binary. Nil means
	// process.Install (pinned SHA256, spike §5).
	MihomoInstall func(ctx context.Context, arch, dest string, download service.Downloader) error
	// ConfigureDNS renders the DNS upstreams into the state files.
	// Nil means dns.ConfigureUpstreams.
	ConfigureDNS func(opts dns.UpstreamOptions) (dns.UpstreamResult, error)
	// InstallPackages installs system packages for pkgMgr
	// ("apt-get" / "dnf" / "yum"). Nil means the default exec
	// implementation. A failure is warned about, not fatal (the
	// shell continued to the required-tool checks).
	InstallPackages func(ctx context.Context, pkgMgr string, pkgs []string) error
	// InstallGoToolchain installs the locked Go toolchain. Nil
	// means the default (spec + InstallTarGzip).
	InstallGoToolchain func(ctx context.Context) error
	// SwapSystem is the swap backend for low-memory hosts. Nil
	// means logx.OSSwapSystem.
	SwapSystem logx.SwapSystem
	// PublicIP detects the host public IPv4 address. Nil means
	// logx.GetPublicIP.
	PublicIP func(ctx context.Context) (string, error)
	// ApplyLowMem applies the low-memory systemd drop-ins. Nil
	// means logx.ApplyLowMemGoLimits with the OS store.
	ApplyLowMem func(lowMem bool) error
	// CheckRoot enforces root. Nil means logx.CheckRoot.
	CheckRoot func() error
	// LookPath resolves executables. Nil means exec.LookPath.
	LookPath func(name string) (string, error)
	// RunCmd runs a subprocess, returning combined output. Nil
	// means os/exec. Used for certbot --version, wg-quick,
	// userdel, ip rules and daemon-reload in rollback.
	RunCmd func(ctx context.Context, name string, args ...string) (string, error)
	// Confirm asks the user to confirm uninstall. Nil means
	// decline. (The shell read the answer from stdin.)
	Confirm func() (bool, error)
	// HealthCheck verifies the gateway is actually serving after
	// a start/restart (unit active + TCP dial :853). Nil means
	// the production check. Tests set it to return nil (nothing
	// listens on :853 in the sandbox). HealthTimeout bounds the
	// wait; 0 means the default (30s).
	HealthCheck   func(ctx context.Context) error
	HealthTimeout time.Duration

	// reuseConfig is set by collectParams when a previous install
	// was detected and FGPN_FORCE_RECONFIG is unset: the run only
	// updates binaries and units, and the config-generating steps
	// (certificate issuance, DNS state seeding, iOS profile) are
	// skipped so a re-run cannot destroy a working gateway.
	reuseConfig bool

	state EnvironmentState
}

func (ins *Installer) log() *logx.Logger {
	if ins.Logger != nil {
		return ins.Logger
	}
	return logx.Default()
}

func (ins *Installer) stdin() io.Reader {
	if ins.Stdin != nil {
		return ins.Stdin
	}
	return os.Stdin
}

func (ins *Installer) stdout() io.Writer {
	if ins.Stdout != nil {
		return ins.Stdout
	}
	return os.Stdout
}

// installDownloadTimeout bounds one installer download (Go toolchain
// ~70MB, mihomo ~22MB). The default 120s is far too short on a slow
// link — 70MB needs ~35 minutes at ~35KB/s — so the installer uses a
// generous timeout instead of failing a download that is merely slow.
const installDownloadTimeout = 60 * time.Minute

func (ins *Installer) download() service.Downloader {
	if ins.Download != nil {
		return ins.Download
	}
	return service.DownloaderWithTimeout(installDownloadTimeout)
}

func (ins *Installer) lookPath(name string) (string, error) {
	if ins.LookPath != nil {
		return ins.LookPath(name)
	}
	return exec.LookPath(name)
}

func (ins *Installer) runCmd(ctx context.Context, name string, args ...string) (string, error) {
	if ins.RunCmd != nil {
		return ins.RunCmd(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (ins *Installer) checkRoot() error {
	if ins.CheckRoot != nil {
		return ins.CheckRoot()
	}
	return logx.CheckRoot(ins.log())
}

// updateLock serializes Install / Upgrade with any other
// in-flight update (the Bot's self-update, a CLI --upgrade, a
// second admin): without it two installers interleave their
// binary swaps and backups. Best-effort on the flock (see
// acquireUpdateLock): on hosts where the state dir is not
// writable only the in-process mutex applies.
func (ins *Installer) updateLock() (func(), error) {
	return acquireUpdateLock(filepath.Join(ins.Paths.StateDir, "update.lock"))
}

// healthTimeout returns the gateway health wait, default 30s.
func (ins *Installer) healthTimeout() time.Duration {
	if ins.HealthTimeout > 0 {
		return ins.HealthTimeout
	}
	return 30 * time.Second
}

// gatewayHealthy reports whether the gateway unit is active AND
// the DoT port accepts a TCP connection — the same check the
// self-update backend uses after a binary swap. IsActive alone
// only says systemd started the process, not that it is serving.
func (ins *Installer) gatewayHealthy(ctx context.Context) error {
	if ins.HealthCheck != nil {
		return ins.HealthCheck(ctx)
	}
	if !service.IsActive(ctx, ins.ServicesCtl(), UnitGateway) {
		return fmt.Errorf("%s is not active", UnitGateway)
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:853")
	if err != nil {
		return fmt.Errorf("dial 127.0.0.1:853: %w", err)
	}
	_ = conn.Close()
	return nil
}

// waitGatewayHealthy polls gatewayHealthy until it succeeds or
// the timeout expires (one probe per second, ctx-aware). A
// process that just restarted needs a moment to bind :853.
func (ins *Installer) waitGatewayHealthy(ctx context.Context) error {
	deadline := time.Now().Add(ins.healthTimeout())
	for {
		if err := ins.gatewayHealthy(ctx); err == nil {
			return nil
		} else if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (ins *Installer) swapSystem() logx.SwapSystem {
	if ins.SwapSystem != nil {
		return ins.SwapSystem
	}
	return logx.OSSwapSystem{}
}

func (ins *Installer) configureDNS(opts dns.UpstreamOptions) (dns.UpstreamResult, error) {
	if ins.ConfigureDNS != nil {
		return ins.ConfigureDNS(opts)
	}
	return dns.ConfigureUpstreams(opts)
}

// New builds an Installer for env and paths, wiring the production
// service / cert / host managers. Callers that need fakes replace
// the exported manager fields after New returns.
//
// TTY is detected from the process stdin (a character device means
// a terminal): it gates the interactive retry loops (domain,
// swap). Callers that redirect stdin must set TTY explicitly —
// New can only see the process stdin, not a later Stdin override.
func New(env Env, paths Paths) *Installer {
	paths = paths.WithDefaults()
	svcCfg := service.Config{BaseDir: paths.BaseDir, SystemdDir: paths.SystemdDir}.WithDefaults()
	tty := false
	if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		tty = true
	}
	return &Installer{
		Env:    env,
		Paths:  paths,
		Commit: env.Commit,
		// The installer builds from the source tree, so it must own
		// the git runner that stages it: without one, Upgrade()
		// resolved the target commit but rebuilt whatever stale
		// checkout happened to be in /opt/5gpn-source and still
		// reported success (1.2.3). Callers that need fakes replace
		// Git after New returns, as they do the other managers.
		Git:           RealGitRunner{},
		TTY:           tty,
		Services:      service.NewManager(svcCfg, nil),
		ServiceConfig: svcCfg,
		Cert: cert.New(cert.Config{
			Domain:  env.Domain,
			Email:   env.Email,
			ConfDir: paths.ConfDir(),
		}),
		Host: host.New(host.Config{
			Tuning:       env.Tuning,
			FirewallMode: env.FirewallMode,
		}),
	}
}

func now() time.Time { return time.Now() }

// runner builds the install-step runner for this installer's log.
func (ins *Installer) runner() *logx.Runner {
	return logx.NewRunner(ins.Paths.LogPath, ins.TTY)
}

// Install runs main_install in the 8-segment shape of 5gpn-next's
// install.sh (0. environment check → 1. parameter collection → 2.
// system dependencies → 3. binaries → 4. certificate → 5. nodes +
// config → 6. firewall + tuning → 7. services + self-check).
// Completed stages are NOT rolled back on a later failure
// (install.sh behaviour); the .install-attempt marker is left
// behind and the log path is named in the error.
//
// A re-run over an existing install (step 1, collectParams) only
// updates the program and the units: FGPN_FORCE_RECONFIG=1 is
// required to re-generate the configuration.
func (ins *Installer) Install(ctx context.Context) error {
	if err := ins.checkRoot(); err != nil {
		return err
	}
	// Serialize with any other in-flight install / upgrade /
	// self-update (see updateLock).
	release, err := ins.updateLock()
	if err != nil {
		return err
	}
	defer release()
	if _, err := logx.InitInstallLogAt(ins.Paths.LogPath, now()); err != nil {
		return err
	}
	// Only the static options are validated up front. DOMAIN is
	// NOT checked here: collectParams (step 1) prompts for it on a
	// terminal, and an early DOMAIN check made that prompt
	// unreachable — a fresh install without DOMAIN died before it
	// could ask. DOMAIN is enforced after collectParams below.
	if err := ins.Env.ValidateOptions(); err != nil {
		return err
	}
	target, err := ins.resolveTargetCommit(ctx)
	if err != nil {
		return err
	}
	// Stage the target commit's source tree before any build:
	// without this, a stale checkout is rebuilt and the install
	// reports success on the old version (1.2.3).
	if err := ins.prepareSource(ctx, target); err != nil {
		return fmt.Errorf("prepare source at %s: %w", target, err)
	}
	if err := WriteAttempt(ins.Paths.BaseDir, ModeInstall, target); err != nil {
		return err
	}
	ins.log().Info("5GPN-X 安装")
	r := ins.runner()

	if err := r.RunStep("检查运行环境", func(w io.Writer) error {
		return ins.StageEnvironment(ctx, w)
	}); err != nil {
		return ins.stageFailed("检查运行环境", err)
	}
	if err := r.RunStep("收集参数", func(w io.Writer) error {
		_ = w
		return ins.collectParams(ctx)
	}); err != nil {
		return ins.stageFailed("收集参数", err)
	}
	// DOMAIN is enforced here, after the prompt loop has had its
	// chance to fill it in. A non-interactive run without DOMAIN
	// fails with the same clear error Validate used to give — the
	// prompt fails fast on EOF (see promptDomainLoop) instead of
	// reaching this, but the check guards the invariant either way.
	if err := ins.Env.ValidateDomain(); err != nil {
		return err
	}
	if err := r.RunStep("安装系统依赖", func(w io.Writer) error {
		return ins.StageDependencies(ctx, w)
	}); err != nil {
		return ins.stageFailed("安装系统依赖", err)
	}
	if err := r.RunStep("安装二进制", func(w io.Writer) error {
		return ins.installBinaries(ctx, w)
	}); err != nil {
		return ins.stageFailed("安装二进制", err)
	}
	if err := r.RunStep("配置域名与 TLS 证书", func(w io.Writer) error {
		return ins.StageCertificate(ctx, w)
	}); err != nil {
		return ins.stageFailed("配置域名与 TLS 证书", err)
	}
	if err := r.RunStep("落地节点与写配置", func(w io.Writer) error {
		return ins.installNodesAndConfig(ctx, w)
	}); err != nil {
		return ins.stageFailed("落地节点与写配置", err)
	}
	if err := r.RunStep("防火墙与系统调优", func(w io.Writer) error {
		return ins.applyFirewallAndTuning(ctx)
	}); err != nil {
		return ins.stageFailed("防火墙与系统调优", err)
	}
	if err := r.RunStep("启动服务与自检", func(w io.Writer) error {
		return ins.startServices(ctx, w)
	}); err != nil {
		return ins.stageFailed("启动服务与自检", err)
	}

	if err := WriteInstalledCommit(ins.Paths.BaseDir, target); err != nil {
		return err
	}
	if err := RemoveAttempt(ins.Paths.BaseDir, ModeInstall); err != nil {
		return err
	}
	ins.log().OK("安装完成")
	ins.log().Info(fmt.Sprintf("  DNS:  %s", ins.Env.Domain))
	ins.log().Info(fmt.Sprintf("  iOS:  http://%s:%d/ios-dot.mobileconfig", ins.Env.Domain, service.IOSProfilePort))
	ins.log().Info(fmt.Sprintf("  管理: %s --status", filepath.Join(ins.Paths.BinDir(), "5gpn-ctl")))
	return nil
}

// collectParams is install step 1 (5gpn-next read_existing_config):
// with an existing runtime config and no FGPN_FORCE_RECONFIG, the
// run reuses it — the domain and final egress come from the file,
// the domain prompt is skipped, and ins.reuseConfig makes the
// later config-generating steps no-ops. With no existing config
// (or a forced reconfiguration) the domain prompt / validation
// loop runs as before. A present-but-unparseable config refuses
// the run instead of overwriting it.
//
// The public IP is detected first (cached by detectPublicIP):
// promptDomainLoop validates the domain against it, and the old
// order (dependencies before the prompt) only worked because the
// detection happened to run first.
func (ins *Installer) collectParams(ctx context.Context) error {
	if !forceReconfig() {
		if _, err := os.Stat(ins.runtimeConfigPath()); err == nil {
			existing, err := ReadExistingConfig(ins.runtimeConfigPath())
			if err != nil {
				return fmt.Errorf("已有配置无法解析，拒绝覆盖。修复 %s，或设 FGPN_FORCE_RECONFIG=1 强制重写: %w", ins.runtimeConfigPath(), err)
			}
			ins.reuseConfig = true
			ins.Env.Domain = existing.Domain
			ins.Cert.Config.Domain = existing.Domain
			ins.log().Info(fmt.Sprintf("检测到已有配置，将保留 %s（只更新程序与服务）；如需重新生成配置：FGPN_FORCE_RECONFIG=1", ins.runtimeConfigPath()))
			return nil
		}
	}
	if err := ins.detectPublicIP(ctx); err != nil {
		return err
	}
	return ins.promptDomainLoop(ctx)
}

// detectPublicIP detects the host public IPv4 address once and
// caches it in ins.state (StageDependencies used to own this;
// collectParams needs it earlier for domain validation).
func (ins *Installer) detectPublicIP(ctx context.Context) error {
	if ins.state.PublicIP != "" {
		return nil
	}
	publicIP := ""
	if ins.PublicIP != nil {
		ip, err := ins.PublicIP(ctx)
		if err != nil {
			return fmt.Errorf("detect public IP: %w", err)
		}
		publicIP = ip
	} else {
		ip, err := logx.GetPublicIP(ctx, ins.log())
		if err != nil {
			return fmt.Errorf("detect public IP: %w", err)
		}
		publicIP = ip
	}
	ins.state.PublicIP = publicIP
	return nil
}

func (ins *Installer) stageFailed(stage string, err error) error {
	ins.log().Warn(fmt.Sprintf("安装阶段失败：%s。已完成阶段未自动回滚；请检查安装日志和现有配置备份后重试。", stage))
	return err
}

func (ins *Installer) resolveTargetCommit(ctx context.Context) (string, error) {
	if ins.Commit != "" {
		return ResolveCommit(ins.Commit)
	}
	if ins.Git == nil {
		return "", fmt.Errorf("no target commit: set PGW_COMMIT or wire a git runner")
	}
	commit, err := ins.Git.ResolveMain(ctx, RepoURL)
	if err != nil {
		return "", err
	}
	ins.Commit = commit
	return commit, nil
}

// prepareSource stages the target commit's source tree before any
// build. A nil Git runner is a loud error, never a silent skip:
// the 1.2.3 upgrade rebuilt the stale checkout in
// /opt/5gpn-source and printed "升级完成" while still running the
// old version, because nothing verified the source was at the
// target commit. PrepareSource fetches + checks out the target in
// a clean tree, or replaces a dirty / non-git / missing tree with a
// clean clone (the old tree is archived, never deleted).
func (ins *Installer) prepareSource(ctx context.Context, target string) error {
	if ins.Git == nil {
		return fmt.Errorf("no git runner: cannot verify the source tree is at %s", target)
	}
	// ValidateSourceDir is the symlink / traversal / ownership
	// guard for the source tree; it was dead in production
	// (only tests called it) — run it before building from the
	// tree so a hostile or mis-owned /opt/5gpn-source cannot be
	// built and installed.
	if err := ValidateSourceDir(ins.Paths.SourceDir, ins.Paths.BaseDir); err != nil {
		return err
	}
	return PrepareSource(ctx, ins.Git, ins.Paths.SourceDir, target)
}

// StageEnvironment ports install_stage_environment: OS detection,
// memory profile (LOWMEM + RAM档位) and the low-memory flag for the
// host manager. The stage records its outcome in w (the install
// log): the OS / memory profile line, so the log shows more than the
// Runner's stage markers.
func (ins *Installer) StageEnvironment(ctx context.Context, w io.Writer) error {
	_ = ctx
	osInfo, err := logx.DetectOS(ins.log())
	if err != nil {
		return err
	}
	mem, err := logx.DetectMemoryProfile(ins.log())
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "environment: OS %s %s, memory %d MB, low-memory %v\n", osInfo.ID, osInfo.VersionID, mem.MemTotalMB, mem.LowMem)
	ins.state.OS = osInfo
	ins.state.Memory = mem
	ins.state.LowMem = mem.LowMem
	ins.state.PacketCache = mem.PacketCacheSize
	ins.Host.Config.LowMem = mem.LowMem
	return nil
}

// StageDependencies ports install_stage_dependencies: swap (lowmem
// only), public IP detection, system packages, the locked Go
// toolchain (1.23.12, SHA256 pinned) and the certbot requirement.
// Each key sub-step records one line in w (the install log).
func (ins *Installer) StageDependencies(ctx context.Context, w io.Writer) error {
	prefs := logx.CollectSwapPreferences(ins.state.LowMem, ins.swapSystem(), ins.TTY, ins.prompter(), ins.Env.SwapEnable, ins.Env.SwapSize)
	if err := logx.EnsureSwap(logx.SwapRequest{
		LowMem: ins.state.LowMem, Enable: prefs.Enable, Size: prefs.Size,
		TTY: ins.TTY, Prompter: ins.prompter(),
	}, ins.swapSystem(), ins.log()); err != nil {
		return err
	}
	// Public-IP detection is shared with collectParams (which runs
	// first on a fresh install); detectPublicIP caches, so this is
	// a no-op when the params step already detected it.
	if err := ins.detectPublicIP(ctx); err != nil {
		return err
	}
	if err := ins.installPackages(ctx); err != nil {
		return err
	}
	pkgMgr := ins.state.OS.PackageManager
	if pkgMgr == "" {
		pkgMgr = "apt-get"
	}
	fmt.Fprintf(w, "system packages: %s\n", pkgMgr)
	if err := ins.ensureGoToolchain(ctx); err != nil {
		return err
	}
	fmt.Fprintln(w, "Go toolchain ready")
	if _, err := ins.lookPath("certbot"); err != nil {
		return fmt.Errorf("required package 'certbot' was not installed successfully")
	}
	if _, err := ins.runCmd(ctx, "certbot", "--version"); err != nil {
		return fmt.Errorf("certbot is installed but cannot run; reinstall certbot with the system package manager, then rerun the installer")
	}
	// Fail closed on an unusable toolchain (N5): a `go version`
	// that cannot be determined is an install failure, not a
	// "Go version: unknown" success line followed by a `go build`
	// failure in the deploy stage.
	ver, err := ins.verifyGoToolchain(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Go version: %s\n", ver)
	ins.log().OK(fmt.Sprintf("Go version: %s", ver))
	return nil
}

func (ins *Installer) prompter() logx.Prompter {
	if !ins.TTY {
		return nil
	}
	return logx.StdinPrompter{In: ins.stdin(), Out: os.Stderr}
}

// goCandidates returns the go binaries worth trusting, in order:
// the installed toolchain first (it is the one the installer owns
// and the builds use), then go from PATH. A binary only appears
// here when it exists and is executable.
func (ins *Installer) goCandidates(ctx context.Context) []string {
	_ = ctx
	var out []string
	if bin := GoBinaryPath(ins.Paths.GoToolchainDir); bin != "go" {
		out = append(out, bin)
	}
	if path, err := ins.lookPath("go"); err == nil {
		out = append(out, path)
	}
	return out
}

// goBinaryUsable reports whether binary runs and reports a go
// version >= DefaultGoToolchainVersion. An unparseable version is
// not trusted.
func (ins *Installer) goBinaryUsable(ctx context.Context, binary string) bool {
	out, err := ins.runCmd(ctx, binary, "version")
	return err == nil && goVersionAtLeast(out, DefaultGoToolchainVersion)
}

// verifyGoToolchain checks the toolchain the builds will actually
// use and returns its `go version` output. It fails closed (N5):
// a version that cannot be determined, or a toolchain older than
// the lock on every candidate, is an install failure — never a
// "Go version: unknown" success line.
func (ins *Installer) verifyGoToolchain(ctx context.Context) (string, error) {
	var stale string
	for _, bin := range ins.goCandidates(ctx) {
		out, err := ins.runCmd(ctx, bin, "version")
		if err != nil {
			continue
		}
		if goVersionAtLeast(out, DefaultGoToolchainVersion) {
			return strings.TrimSpace(out), nil
		}
		if stale == "" {
			stale = fmt.Sprintf("go toolchain at %s reports %q, which is older than the required %s", bin, strings.TrimSpace(out), DefaultGoToolchainVersion)
		}
	}
	if stale != "" {
		return "", fmt.Errorf("%s", stale)
	}
	return "", fmt.Errorf("no usable go toolchain found (need go >= %s on PATH or at %s)", DefaultGoToolchainVersion, filepath.Join(ins.Paths.GoToolchainDir, "bin", "go"))
}

var defaultAptPackages = []string{
	"build-essential", "git", "wget", "curl", "ca-certificates",
	"certbot", "nftables", "qrencode", "wireguard-tools", "jq", "libcap2-bin",
}

var defaultDnfPackages = []string{
	"gcc", "gcc-c++", "make", "git", "wget", "curl", "ca-certificates",
	"certbot", "nftables", "qrencode", "wireguard-tools", "jq", "libcap-ng-utils",
}

// installPackages runs the package manager for the detected OS.
// A package failure only warns (the shell continued to the
// required-tool checks); a missing certbot afterwards is fatal.
func (ins *Installer) installPackages(ctx context.Context) error {
	pkgMgr := ins.state.OS.PackageManager
	if pkgMgr == "" {
		pkgMgr = "apt-get"
	}
	pkgs := defaultAptPackages
	if pkgMgr == "dnf" || pkgMgr == "yum" {
		pkgs = defaultDnfPackages
	}
	install := ins.InstallPackages
	if install == nil {
		install = defaultInstallPackages
	}
	if err := install(ctx, pkgMgr, pkgs); err != nil {
		ins.log().Warn("Some system packages could not be installed; continuing with required-tool checks.")
	}
	return nil
}

func defaultInstallPackages(ctx context.Context, pkgMgr string, pkgs []string) error {
	// Tell the user this step is running before the long silent
	// part: on a fresh host apt downloads a lot, and on a slow link
	// that takes a long while with no other output — without this
	// line the install looks stuck right after the swap step.
	fmt.Fprintln(os.Stdout, "  正在安装系统包（apt-get update + install）…")
	switch pkgMgr {
	case "apt-get":
		env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		update := exec.CommandContext(ctx, "apt-get", "-o", "DPkg::Lock::Timeout=300", "update", "-q")
		update.Env = env
		if err := runStreaming(update); err != nil {
			return fmt.Errorf("apt-get update: %w", err)
		}
		args := append([]string{"-o", "DPkg::Lock::Timeout=300", "install", "-y", "-q"}, pkgs...)
		install := exec.CommandContext(ctx, "apt-get", args...)
		install.Env = env
		if err := runStreaming(install); err != nil {
			return fmt.Errorf("apt-get install: %w", err)
		}
		return nil
	case "dnf", "yum":
		args := append([]string{"install", "-y", "-q"}, pkgs...)
		cmd := exec.CommandContext(ctx, pkgMgr, args...)
		if err := runStreaming(cmd); err != nil {
			return fmt.Errorf("%s install: %w", pkgMgr, err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported package manager: %s", pkgMgr)
	}
}

// runStreaming runs cmd with its output streamed to the terminal
// (so a long download shows progress instead of looking stuck)
// while capturing it for the error message. The caller wraps the
// returned error with the step name; the captured output is
// included only when the command fails.
func runStreaming(cmd *exec.Cmd) error {
	var buf bytes.Buffer
	cmd.Stdout = io.MultiWriter(os.Stdout, &buf)
	cmd.Stderr = io.MultiWriter(os.Stderr, &buf)
	if err := cmd.Run(); err != nil {
		out := strings.TrimSpace(buf.String())
		if out == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// ensureGoToolchain installs the locked Go 1.23.12 toolchain when
// no usable go is present. A usable toolchain is never deleted or
// reinstalled (N5): the installed toolchain at GoToolchainDir is
// checked first, then go on PATH — a non-interactive SSH run has
// no go on PATH even when /usr/local/go works fine, and
// reinstalling over it is what destroyed the toolchain during the
// 1.2.0 acceptance. A stale toolchain must not be trusted: go.mod
// requires go 1.23, and with GOTOOLCHAIN=auto (the default) a 1.22
// toolchain would try to download a newer one at build time —
// which fails on an offline or weak-network host. Checking the
// version here means an offline install works whenever any go >=
// 1.23 is already present, and otherwise the pinned tarball is the
// only download needed.
func (ins *Installer) ensureGoToolchain(ctx context.Context) error {
	for _, bin := range ins.goCandidates(ctx) {
		if ins.goBinaryUsable(ctx, bin) {
			return nil
		}
	}
	install := ins.InstallGoToolchain
	if install == nil {
		install = ins.defaultInstallGoToolchain
	}
	if err := install(ctx); err != nil {
		return err
	}
	// Login-shell convenience, as in install_deps (best effort).
	if err := writeFileAtomic(ins.Paths.GoProfileFile,
		[]byte("export PATH=$PATH:/usr/local/go/bin\n"), 0o644); err != nil {
		ins.log().Warn(fmt.Sprintf("write %s: %v", ins.Paths.GoProfileFile, err))
	}
	return nil
}

func (ins *Installer) defaultInstallGoToolchain(ctx context.Context) error {
	spec, err := service.GoToolchainSpec(DefaultGoToolchainVersion, runtime.GOARCH)
	if err != nil {
		return err
	}
	// Say this is starting before the long silent download: the Go
	// toolchain is ~70MB, and on a slow link it takes a long while
	// with no other output — without this line the install looks
	// stuck right after the system packages step.
	fmt.Fprintln(os.Stdout, "  正在下载 Go "+DefaultGoToolchainVersion+"（约 70MB）…")
	spec.DestPath = ins.Paths.GoToolchainDir
	return service.InstallTarGzip(ctx, spec, ins.download())
}

// goVersionRe matches the version in `go version` output
// ("go version go1.23.12 linux/amd64", "go version devel
// go1.24-...", "go version go1.23 linux/amd64"). The patch
// component is optional and defaults to 0.
var goVersionRe = regexp.MustCompile(`go(\d+)\.(\d+)(?:\.(\d+))?`)

// goVersionAtLeast reports whether the `go version` output describes
// a toolchain >= want ("1.23.12"). Unparseable output is false, so
// ensureGoToolchain installs the locked toolchain instead of
// trusting an unknown binary.
func goVersionAtLeast(out, want string) bool {
	got := goVersionRe.FindStringSubmatch(out)
	w := goVersionRe.FindStringSubmatch("go" + want)
	if got == nil || w == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		g, _ := strconv.Atoi(got[i])
		n, _ := strconv.Atoi(w[i])
		if g != n {
			return g > n
		}
	}
	return true
}

// promptDomainLoop ports main_install's domain loop: prompt when
// DOMAIN is unset, validate DNS, and (only on a terminal) retry with
// a new domain on failure.
//
// On EOF (stdin closed — e.g. the installer was piped in without a
// domain and there is no terminal to ask on) the prompt fails fast
// with the clear DOMAIN-required error instead of spinning: the
// line scanner returns io.EOF and the loop does not retry it.
func (ins *Installer) promptDomainLoop(ctx context.Context) error {
	for {
		if ins.Env.Domain == "" {
			domain, err := cert.PromptDomain(ctx, ins.stdin(), ins.stdout())
			if err != nil {
				if errors.Is(err, io.EOF) {
					return errors.New("DOMAIN is required: set the DOMAIN environment variable to your fully-qualified domain")
				}
				return err
			}
			ins.Env.Domain = domain
			ins.Cert.Config.Domain = domain
		}
		ins.Cert.Config.Domain = ins.Env.Domain
		ins.Cert.Config.PublicIP = ins.state.PublicIP
		if err := ins.Cert.ValidateDomainDNS(ctx); err != nil {
			if !ins.TTY {
				return err
			}
			ins.log().Warn("请重新输入域名（Ctrl+C 退出）。")
			ins.Env.Domain = ""
			ins.Cert.Config.Domain = ""
			continue
		}
		return nil
	}
}

// StageCertificate ports install_stage_certificate: the mosdns user,
// the certbot issuance, and the DNS upstream rendering. The
// certificate outcome is recorded in w (the install log). On a
// re-run that reuses the existing config, issuance and upstream
// re-rendering are skipped: the certificate and the DNS state are
// configuration, and re-generating them would destroy a working
// gateway (renewal stays the certbot timer's job).
func (ins *Installer) StageCertificate(ctx context.Context, w io.Writer) error {
	if err := ins.Cert.EnsureMosdnsUser(ctx); err != nil {
		return err
	}
	if ins.reuseConfig {
		fmt.Fprintf(w, "certificate kept (existing config reused; FGPN_FORCE_RECONFIG=1 to re-issue)\n")
		return nil
	}
	if err := ins.Cert.Install(ctx); err != nil {
		return err
	}
	fmt.Fprintf(w, "certificate ready for %s\n", ins.Env.Domain)
	result, err := ins.configureDNS(dns.UpstreamOptions{
		ConfDir:   ins.Paths.ConfDir(),
		MosdnsDir: ins.Paths.MosdnsDir,
		LookupEnv: ins.dnsLookupEnv,
	})
	if err != nil {
		return err
	}
	ins.state.RemoteDNS = result.Remote
	ins.state.LocalDNS = result.Local
	return nil
}

// dnsLookupEnv answers REMOTE_DNS / LOCAL_DNS from the parsed Env
// (already defaulted) and delegates everything else to the process
// environment, so ConfigureUpstreams sees the installer's values.
func (ins *Installer) dnsLookupEnv(name string) string {
	switch name {
	case "REMOTE_DNS":
		return strings.Join(ins.Env.RemoteDNS, ",")
	case "LOCAL_DNS":
		return strings.Join(ins.Env.LocalDNS, ",")
	default:
		return os.Getenv(name)
	}
}

// installBinaries is install step 3 (5gpn-next §2): the mihomo
// bridge (SHA256-pinned) and the 5gpn-go runtime binary. The 5gpn-ctl
// entrypoint is installed with the service step (StageFinalize):
// it is only needed once the units exist.
func (ins *Installer) installBinaries(ctx context.Context, w io.Writer) error {
	if err := ins.installMihomo(ctx); err != nil {
		return err
	}
	fmt.Fprintf(w, "mihomo installed: %s\n", filepath.Join(ins.Paths.BinDir(), "mihomo"))
	if err := ins.InstallGoRuntimeBinary(ctx); err != nil {
		return err
	}
	fmt.Fprintf(w, "built 5gpn-go: %s\n", filepath.Join(ins.Paths.BinDir(), "5gpn-go"))
	// quic-proxy.service is retired (M12) and its binary retired
	// (P3): the gateway's in-process QUIC server owns UDP :443,
	// so no binary is built and no unit is installed or enabled.
	// A leftover unit from an older install is retired by the
	// upgrade path (retireQUICProxy), not here.
	return nil
}

// installNodesAndConfig is install step 5 (5gpn-next §4–§5):
// the DNS state files, the exit layout (current-exit + exits dir)
// and the iOS profile. On a re-run that reuses the existing
// config the DNS state and the iOS profile are skipped — they are
// configuration — while the exit layout (idempotent directory
// creation) still runs.
func (ins *Installer) installNodesAndConfig(ctx context.Context, w io.Writer) error {
	_ = w
	if !ins.reuseConfig {
		if err := ins.writeDNSState(ctx); err != nil {
			return err
		}
	}
	if err := ins.installExitsAndProfile(ctx); err != nil {
		return err
	}
	// An existing config that still lacks public_gateway_ip gets
	// it from the detected public IP (fresh installs get it from
	// the migration instead, see migrate.loadMosDNS).
	return ins.ensurePublicGatewayIP()
}

// ensurePublicGatewayIP fills the runtime config's
// dns.public_gateway_ip from the detected public IP when it is
// empty, and never clobbers an operator-set value. The installer
// used to detect the public IP but only write it to the
// /etc/mosdns/.public_ip state file, so an existing install left
// the config field empty and public DoT synthesised the
// unreachable 172.22.0.1. A missing config file is left alone:
// the gateway's first Open migrates the state file into the
// config (migrate.LoadLegacy), so there is nothing to fill yet.
func (ins *Installer) ensurePublicGatewayIP() error {
	publicIP := ins.state.PublicIP
	if publicIP == "" {
		return nil
	}
	configPath := filepath.Join(ins.Paths.ConfDir(), "5gpn-go.json")
	cfg, err := config.Load(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if cfg.DNS.PublicGatewayIP != "" {
		return nil
	}
	cfg.DNS.PublicGatewayIP = publicIP
	return cfg.Save(configPath)
}

// installExitsAndProfile lays out the exit tree and (fresh install
// only) regenerates the iOS profile from the domain + public IP.
// A PGW_NODE landing-node URI given at install time is added as
// the "node1" exit (best effort: a bad link only warns — the
// install must not die over it, the node can be added later in the
// Bot). The store is the disk truth, so the file is enough for the
// gateway and the Bot to see the exit; it is not made the default
// (the default stays local until the user switches in the Bot).
func (ins *Installer) installExitsAndProfile(ctx context.Context) error {
	exits := manage.NewExitStore(manage.ExitPaths{
		ExitsDir:       ins.Paths.ExitsDir,
		LegacyExitsDir: filepath.Join(filepath.Dir(ins.Paths.RulesFile), "exits"),
		WireGuardDir:   ins.Paths.WireGuardDir,
		ConfDir:        ins.Paths.ConfDir(),
		RulesFile:      ins.Paths.RulesFile,
	})
	if err := exits.EnsureLayout(); err != nil {
		return err
	}
	if ins.reuseConfig {
		return nil
	}
	if ins.Env.NodeURI != "" {
		if _, err := exits.AddExitURI("node1", ins.Env.NodeURI); err != nil {
			ins.log().Warn(fmt.Sprintf("落地节点添加失败（%v），已跳过；装完后可在 Bot 里添加", err))
		} else {
			ins.log().Info("落地节点已添加为出口 node1（默认出口仍为本机直出，可在 Bot 里切换）")
		}
	}
	return ins.installIOSProfile(ctx)
}

// applyFirewallAndTuning is install step 6 (5gpn-next §6): host
// tuning, the WireGuard exit nft table, the ingress firewall and
// the low-memory drop-ins.
func (ins *Installer) applyFirewallAndTuning(ctx context.Context) error {
	if err := ins.Host.ApplyTuning(ctx); err != nil {
		return err
	}
	if err := ins.Host.WriteExitNFT(); err != nil {
		return err
	}
	if err := ins.Host.SetupFirewall(ctx); err != nil {
		return err
	}
	applyLowMem := ins.ApplyLowMem
	if applyLowMem == nil {
		applyLowMem = func(lowMem bool) error {
			return logx.ApplyLowMemGoLimits(lowMem, logx.OSDropInStore{})
		}
	}
	return applyLowMem(ins.state.LowMem)
}

// Retire only 5GPN-owned names. Historical replacement lists also name
// generic third-party services and may include the live Mihomo template.
var retiredGatewayUnits = []string{"5gpn-ios-profile.service", "5gpn-exit.service"}

func (ins *Installer) removeLegacyUnits(ctx context.Context) error {
	for _, name := range retiredGatewayUnits {
		if !ins.ServicesCtl().UnitFileExists(ctx, name) {
			continue
		}
		if err := ins.Services.Disable(ctx, name, true); err != nil {
			return err
		}
		if err := ins.Services.RemoveUnit(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// startServices is install step 7 (5gpn-next §7–§8): install the
// units, drop legacy units, run the finalize step (5gpn-ctl,
// enable, restart, schedules, Bot) and self-check that the
// gateway is active afterwards.
func (ins *Installer) startServices(ctx context.Context, w io.Writer) error {
	if err := ins.installUnits(ctx); err != nil {
		return err
	}
	fmt.Fprintf(w, "systemd units installed: %s, %s\n", UnitGateway, UnitMihomoTemplate)
	if err := ins.removeLegacyUnits(ctx); err != nil {
		return err
	}
	if err := ins.StageFinalize(ctx, w); err != nil {
		return err
	}
	// IsActive alone only says systemd started the process; verify
	// the gateway actually serves DoT before reporting success
	// (same check the self-update backend and UpgradeCode use).
	if err := ins.waitGatewayHealthy(ctx); err != nil {
		return fmt.Errorf("%s failed to start after install: %w", UnitGateway, err)
	}
	fmt.Fprintln(w, "self-check: 5gpn-go.service is active and serving DoT")
	return nil
}

func (ins *Installer) installMihomo(ctx context.Context) error {
	install := ins.MihomoInstall
	if install == nil {
		install = func(ctx context.Context, arch, dest string, download service.Downloader) error {
			return process.Install(ctx, arch, dest, download)
		}
	}
	// Say this is starting before the silent download: the
	// mihomo archive is ~22MB, and on a slow link it takes a
	// while with no other output.
	fmt.Fprintln(os.Stdout, "  正在下载 mihomo（约 22MB）…")
	return install(ctx, runtime.GOARCH, filepath.Join(ins.Paths.BinDir(), "mihomo"), ins.download())
}

// writeDNSState writes the DNS state files install_mosdns wrote
// (.domain, .public_ip, .cache_size, the upstream mirrors and the
// quic remote-dns file).
//
// P7: the empty domain-list seeding is gone (P2 legacy): the
// gfwlist/chinalist/override-*.txt files are read by no live
// process any more — the builtin rule sets (Loyalsoldier) live in
// the ruleset cache, and override-*.txt is migrated once at
// gateway startup (rules.Store.MigrateOverrides). Seeding empty
// files only kept dead paths alive.
//
// P7: the mosdns config render is gone too (RenderMosdnsConfig
// deleted): no process reads the rendered config.yaml any more —
// the Go DoT pipeline reads the state files + the JSON config
// directly.
func (ins *Installer) writeDNSState(ctx context.Context) error {
	_ = ctx
	mosdnsDir := ins.Paths.MosdnsDir
	if err := os.MkdirAll(mosdnsDir, 0o750); err != nil {
		return err
	}
	if err := cert.WriteDomainFile(filepath.Join(ins.Paths.ConfDir(), ".domain"), ins.Env.Domain); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(mosdnsDir, ".public_ip"),
		[]byte(ins.state.PublicIP+"\n"), 0o644); err != nil {
		return err
	}
	cacheSize := ins.state.PacketCache
	if cacheSize == 0 {
		cacheSize = dns.DefaultCacheSize
	}
	if err := writeFileAtomic(filepath.Join(mosdnsDir, ".cache_size"),
		[]byte(fmt.Sprintf("%d\n", cacheSize)), 0o644); err != nil {
		return err
	}
	remote := strings.Join(ins.state.RemoteDNS, " ")
	if remote == "" {
		remote = strings.Join(ins.Env.RemoteDNS, " ")
	}
	if err := writeQUICDNSFile(ins.Paths.QUICDNSFile, remote); err != nil {
		return err
	}
	// The shell kept the upstream state in both CONF_DIR (where
	// ConfigureUpstreams wrote it) and /etc/mosdns (where the
	// upgrade dns-preflight reads it): mirror the files into
	// MosdnsDir. P7: .sniproxy_dns is no longer mirrored — the
	// sniproxy is retired and nothing reads that file.
	local := strings.Join(ins.state.LocalDNS, " ")
	if local == "" {
		local = strings.Join(ins.Env.LocalDNS, " ")
	}
	for _, name := range []string{".remote_dns", ".overseas_dns", ".overseas_private_dns", ".overseas_public_dns"} {
		if err := writeFileAtomic(filepath.Join(mosdnsDir, name), []byte(remote+"\n"), 0o644); err != nil {
			return err
		}
	}
	if err := writeFileAtomic(filepath.Join(mosdnsDir, ".local_dns"), []byte(local+"\n"), 0o644); err != nil {
		return err
	}
	return nil
}

// writeQUICDNSFile writes the overseas DNS list for quic-proxy
// (space-separated, one line, 0644, atomic), as write_quic_dns_file
// did in dns.sh.
func writeQUICDNSFile(path, value string) error {
	return writeFileAtomic(path, []byte(value+"\n"), 0o644)
}

func (ins *Installer) installIOSProfile(ctx context.Context) error {
	if err := ins.Services.InstallIOSProfile(ctx); err != nil {
		return err
	}
	profileBytes, err := profile.IOSDoT(ins.Env.Domain, ins.state.PublicIP)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(ins.Paths.WWWDir(), "ios-dot.mobileconfig"), profileBytes, 0o644)
}

func (ins *Installer) mihomoConfigDir() string {
	if ins.Mihomo.ConfigDir != "" {
		return ins.Mihomo.ConfigDir
	}
	return filepath.Join(ins.Paths.ConfDir(), "mihomo")
}

// ensureRuntimeDirs creates the runtime directories the gateway
// unit declares writable (DefaultGatewayReadWritePaths): the Bot
// state dir and the mihomo log dir. ProtectSystem=full mounts
// the filesystem read-only except for ReadWritePaths, and a
// ReadWritePaths entry that does not exist makes the unit fail
// with status=226/NAMESPACE and restart forever — so the
// installer must create them; the unit alone cannot.
func (ins *Installer) ensureRuntimeDirs() error {
	dir := ins.mihomoConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("not a Mihomo config directory: %s", dir)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	logDir := ins.Mihomo.LogDir
	if logDir == "" {
		logDir = process.DefaultLogDir
	}
	for _, dir := range []string{ins.Paths.StateDir, logDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create runtime directory %s: %w", dir, err)
		}
	}
	return nil
}

// installUnits installs the two M12 units: the main gateway service
// and the per-exit mihomo template. The gateway unit is the M12
// successor to service.Unit — it is NOT installed through
// InstallGoRuntimeUnit, which would overwrite it with the older,
// unhardened text.
func (ins *Installer) installUnits(ctx context.Context) error {
	if err := ins.ensureRuntimeDirs(); err != nil {
		return err
	}
	gwCfg := GatewayUnitConfig{
		Binary:     filepath.Join(ins.Paths.BinDir(), "5gpn-go"),
		ConfigPath: filepath.Join(ins.Paths.ConfDir(), "5gpn-go.json"),
		OffsetPath: ins.ServiceConfig.GoOffsetPath,
		User:       ins.ServiceConfig.GoUser,
	}
	if err := ins.Services.InstallUnit(ctx, UnitGateway, GatewayUnit(gwCfg)); err != nil {
		return err
	}
	cfg := MihomoUnitConfig{Binary: filepath.Join(ins.Paths.BinDir(), "mihomo"), ConfigDir: ins.mihomoConfigDir()}
	return ins.Services.InstallUnit(ctx, UnitMihomoTemplate, MihomoUnit(cfg))
}

// StageFinalize ports install_stage_finalize: the 5gpn-ctl
// entrypoint, service start, schedules and the Telegram Bot. The
// service start is recorded in w (the install log).
func (ins *Installer) StageFinalize(ctx context.Context, w io.Writer) error {
	if err := ins.InstallCtl(ctx); err != nil {
		return err
	}
	fmt.Fprintf(w, "built 5gpn-ctl: %s\n", filepath.Join(ins.Paths.BinDir(), "5gpn-ctl"))
	if err := ins.Services.Enable(ctx, UnitGateway, true); err != nil {
		return err
	}
	if err := ins.Services.RestartServices(ctx); err != nil {
		return err
	}
	fmt.Fprintln(w, "services started")
	if err := ins.Services.SetupSchedules(ctx); err != nil {
		return err
	}
	return ins.Services.InstallTgBot(ctx, ins.Env.TgBotToken, ins.Env.TgAdminIDs)
}
