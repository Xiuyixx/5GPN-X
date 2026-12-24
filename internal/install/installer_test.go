package install

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/host"
	"github.com/Xiuyixx/5GPN-X/internal/logx"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// fakeSystemctl records systemctl operations against a temp
// SystemdDir; Status answers from the active set (Restart/Start
// mark a unit active, Stop marks it inactive).
type fakeSystemctl struct {
	mu         sync.Mutex
	systemdDir string
	active     map[string]bool
	calls      []string
}

func (f *fakeSystemctl) record(op, unit string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, op+":"+unit)
}

func (f *fakeSystemctl) DaemonReload(ctx context.Context) error {
	f.record("daemon-reload", "")
	return nil
}
func (f *fakeSystemctl) Enable(ctx context.Context, unit string, now bool) error {
	f.record("enable", unit)
	if now {
		f.mu.Lock()
		f.active[unit] = true
		f.mu.Unlock()
	}
	return nil
}
func (f *fakeSystemctl) Disable(ctx context.Context, unit string, now bool) error {
	f.record("disable", unit)
	return nil
}
func (f *fakeSystemctl) Start(ctx context.Context, unit string) error {
	f.record("start", unit)
	f.mu.Lock()
	f.active[unit] = true
	f.mu.Unlock()
	return nil
}
func (f *fakeSystemctl) Stop(ctx context.Context, unit string) error {
	f.record("stop", unit)
	f.mu.Lock()
	f.active[unit] = false
	f.mu.Unlock()
	return nil
}
func (f *fakeSystemctl) Restart(ctx context.Context, unit string) error {
	f.record("restart", unit)
	f.mu.Lock()
	f.active[unit] = true
	f.mu.Unlock()
	return nil
}
func (f *fakeSystemctl) Reload(ctx context.Context, unit string) error {
	f.record("reload", unit)
	return nil
}
func (f *fakeSystemctl) Status(ctx context.Context, unit string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active[unit] {
		return "active"
	}
	return "inactive"
}
func (f *fakeSystemctl) UnitFileExists(ctx context.Context, unit string) bool {
	_, err := os.Stat(filepath.Join(f.systemdDir, unit))
	return err == nil
}
func (f *fakeSystemctl) saw(op, unit string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == op+":"+unit {
			return true
		}
	}
	return false
}

// fakeSwapSystem answers the swap backend without touching the host.
type fakeSwapSystem struct {
	lines    int
	exists   bool
	freeMB   int64
	allocate error
}

func (f *fakeSwapSystem) SwapLineCount() (int, error) { return f.lines, nil }
func (f *fakeSwapSystem) SwapfileExists() bool        { return f.exists }
func (f *fakeSwapSystem) FreeDiskMB(path string) (int64, error) {
	return f.freeMB, nil
}
func (f *fakeSwapSystem) AllocateSwapfile(sizeBytes int64) error { return f.allocate }
func (f *fakeSwapSystem) MakeSwap() error                        { return nil }
func (f *fakeSwapSystem) EnableSwap() error                      { return nil }
func (f *fakeSwapSystem) EnsureFstabEntry() error                { return nil }
func (f *fakeSwapSystem) RemoveSwapfile() error                  { return nil }

// fakeCertExecutor answers cert subprocess calls; nothing runs.
type fakeCertExecutor struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeCertExecutor) Run(ctx context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	return "", nil
}
func (f *fakeCertExecutor) LookPath(name string) (string, error) {
	switch name {
	case "certbot", "useradd", "nft", "iptables", "ss", "ip":
		return "/usr/bin/" + name, nil
	}
	return "", fmt.Errorf("exec: %q not found", name)
}

// fakeCertServices records cert's systemd operations.
type fakeCertServices struct {
	mu     sync.Mutex
	active map[string]bool
}

func (f *fakeCertServices) IsActive(ctx context.Context, unit string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active[unit]
}
func (f *fakeCertServices) Start(ctx context.Context, unit string) error {
	f.mu.Lock()
	f.active[unit] = true
	f.mu.Unlock()
	return nil
}
func (f *fakeCertServices) Stop(ctx context.Context, unit string) error {
	f.mu.Lock()
	f.active[unit] = false
	f.mu.Unlock()
	return nil
}
func (f *fakeCertServices) Restart(ctx context.Context, unit string) error {
	f.mu.Lock()
	f.active[unit] = true
	f.mu.Unlock()
	return nil
}

// fakeResolver answers the domain's A record with the public IP.
type fakeResolver struct{ ip net.IP }

func (f fakeResolver) ResolveA(ctx context.Context, domain string) ([]net.IP, error) {
	return []net.IP{f.ip}, nil
}

// fakeHostExecutor answers host subprocess calls; LookPath reports
// no firewall tooling, so the preserve-mode paths stay inert.
type fakeHostExecutor struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeHostExecutor) Run(ctx context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	return "", nil
}
func (f *fakeHostExecutor) RunStdin(ctx context.Context, name string, stdin io.Reader, args ...string) (string, error) {
	return f.Run(ctx, name, args...)
}
func (f *fakeHostExecutor) LookPath(name string) (string, error) {
	return "", fmt.Errorf("exec: %q not found", name)
}

type testInstallerFixture struct {
	ins    *Installer
	ctl    *fakeSystemctl
	git    *fakeGit  // the Git runner New wires (fake: no git binary)
	events *[]string // ordered stage seam events
	root   string
}

func testInstaller(t *testing.T) *testInstallerFixture {
	t.Helper()
	root := t.TempDir()
	events := []string{}
	record := func(ev string) { events = append(events, ev) }

	paths := Paths{
		BaseDir:        filepath.Join(root, "opt", "5gpn"),
		SourceDir:      filepath.Join(root, "opt", "5gpn-source"),
		BackupDir:      filepath.Join(root, "var", "backups", "5gpn"),
		LogPath:        filepath.Join(root, "var", "log", "5gpn-install.log"),
		MosdnsDir:      filepath.Join(root, "etc", "mosdns"),
		ExitsDir:       filepath.Join(root, "etc", "5gpn", "exits"),
		WireGuardDir:   filepath.Join(root, "etc", "wireguard"),
		RulesFile:      filepath.Join(root, "etc", "5gpn", "rules.conf"),
		RulesDefault:   filepath.Join(root, "etc", "5gpn", "rules-default.conf"),
		QUICDNSFile:    filepath.Join(root, "var", "lib", "5gpn-quic", "remote-dns"),
		SystemdDir:     filepath.Join(root, "etc", "systemd", "system"),
		GoToolchainDir: filepath.Join(root, "usr", "local", "go"),
		GoProfileFile:  filepath.Join(root, "etc", "profile.d", "go.sh"),
		StateDir:       filepath.Join(root, "var", "lib", "5gpn"),
	}
	env, err := FromEnv(envLookup(map[string]string{
		"DOMAIN":     "dns.example.com",
		"EMAIL":      "ops@example.com",
		"PGW_COMMIT": testCommit,
	}))
	if err != nil {
		t.Fatal(err)
	}
	ins := New(env, paths)

	// --- fake systemctl + service manager ---
	ctl := &fakeSystemctl{systemdDir: paths.SystemdDir, active: map[string]bool{}}
	svcCfg := service.Config{
		BaseDir:         paths.BaseDir,
		SystemdDir:      paths.SystemdDir,
		QUICDNSFile:     paths.QUICDNSFile,
		RenewalHooksDir: filepath.Join(root, "etc", "letsencrypt", "renewal-hooks"),
	}.WithDefaults()
	ins.Services = service.NewManager(svcCfg, ctl)
	ins.ServiceConfig = svcCfg

	// --- fake cert manager (certs pre-exist: issuance is skipped) ---
	liveDir := filepath.Join(root, "etc", "letsencrypt", "live", "dns.example.com")
	writeFile(t, filepath.Join(liveDir, "fullchain.pem"), "FAKE-CERT\n")
	writeFile(t, filepath.Join(liveDir, "privkey.pem"), "FAKE-KEY\n")
	cm := cert.New(cert.Config{
		Domain:           "dns.example.com",
		Email:            "ops@example.com",
		PublicIP:         "203.0.113.7",
		ConfDir:          paths.ConfDir(),
		LiveBaseDir:      filepath.Join(root, "etc", "letsencrypt", "live"),
		MosdnsCertDir:    filepath.Join(paths.MosdnsDir, "certs"),
		RenewalHooksDir:  filepath.Join(root, "etc", "letsencrypt", "renewal-hooks"),
		MosdnsDomainFile: filepath.Join(paths.MosdnsDir, ".domain"),
		AuthHookPath:     filepath.Join(root, "usr", "local", "bin", "5gpn-acme-auth-hook.sh"),
		CleanupHookPath:  filepath.Join(root, "usr", "local", "bin", "5gpn-acme-cleanup-hook.sh"),
		ChallengeDir:     filepath.Join(root, "run", "5gpn", "acme-challenges"),
		CertbotBinary:    "certbot",
		RenewalDir:       filepath.Join(root, "etc", "letsencrypt", "renewal"),
	})
	cm.Exec = &fakeCertExecutor{}
	cm.Services = &fakeCertServices{active: map[string]bool{}}
	cm.Resolver = fakeResolver{ip: net.ParseIP("203.0.113.7")}
	cm.Chown = func(string) error { return nil }
	ins.Cert = cm

	// --- fake host manager (all paths under the temp root) ---
	bbrFile := filepath.Join(root, "proc", "tcp_available_congestion_control")
	writeFile(t, bbrFile, "reno cubic bbr\n")
	memFile := filepath.Join(root, "proc", "meminfo")
	writeFile(t, memFile, "MemTotal:        8192000 kB\n")
	// The host manager writes its files without creating parents
	// (production parents like /etc/sysctl.d already exist); the
	// fixture pre-creates them.
	for _, dir := range []string{
		filepath.Join(root, "etc", "sysctl.d"),
		filepath.Join(root, "etc", "modules-load.d"),
		filepath.Join(root, "etc", "security"),
		filepath.Join(root, "etc", "systemd", "journald.conf.d"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ins.Host = host.New(host.Config{
		Tuning:           "",
		FirewallMode:     "preserve",
		LowMem:           false,
		SysctlFile:       filepath.Join(root, "etc", "sysctl.d", "99-5gpn.conf"),
		SysctlConf:       filepath.Join(root, "etc", "sysctl.conf"),
		ModulesLoadFile:  filepath.Join(root, "etc", "modules-load.d", "5gpn-net.conf"),
		LimitsFile:       filepath.Join(root, "etc", "security", "limits.conf"),
		THPUnitFile:      filepath.Join(paths.SystemdDir, "disable-transparent-huge-pages.service"),
		JournaldFile:     filepath.Join(root, "etc", "systemd", "journald.conf.d", "99-5gpn.conf"),
		ExitNFTFile:      filepath.Join(root, "etc", "5gpn", "pgw-exit.nft"),
		NFTConf:          filepath.Join(root, "etc", "nftables.conf"),
		IPTRules:         filepath.Join(root, "etc", "iptables.rules"),
		FirewallMarkFile: filepath.Join(root, "etc", "5gpn", ".firewall-managed"),
		AutoAllowScript:  filepath.Join(root, "usr", "local", "bin", "5gpn-fw-allow.sh"),
		AutoAllowUnit:    filepath.Join(paths.SystemdDir, "5gpn-firewall-allow.service"),
		BBRControlFile:   bbrFile,
		MemInfoFile:      memFile,
	})
	ins.Host.Exec = &fakeHostExecutor{}

	// --- mihomo log dir under the temp root (ensureRuntimeDirs
	// creates it; the production default is /var/log/5gpn) ---
	ins.Mihomo = process.Config{LogDir: filepath.Join(root, "var", "log", "5gpn")}

	// --- seams ---
	ins.CheckRoot = func() error { return nil }
	// Nothing listens on :853 in the sandbox, so the production
	// gateway-health check (unit active + TCP dial :853) would
	// always fail here; the fixture stubs it out. A dedicated
	// test covers the real check against a local listener.
	ins.HealthCheck = func(ctx context.Context) error { return nil }
	// The installer stages the target commit's source tree before
	// any build (fix (a)): the fake pretends the tree is already
	// a clean checkout at the target commit, so no git binary or
	// network is ever touched.
	git := &fakeGit{head: testCommit, status: ""}
	ins.Git = git
	ins.PublicIP = func(ctx context.Context) (string, error) { return "203.0.113.7", nil }
	ins.InstallPackages = func(ctx context.Context, pkgMgr string, pkgs []string) error {
		record("packages:" + pkgMgr)
		return nil
	}
	ins.InstallGoToolchain = func(ctx context.Context) error {
		record("go-toolchain")
		return nil
	}
	ins.LookPath = func(name string) (string, error) {
		switch name {
		case "certbot", "go":
			return "/usr/bin/" + name, nil
		}
		return "", fmt.Errorf("exec: %q not found", name)
	}
	ins.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 1 && args[0] == "show" && args[len(args)-1] == UnitQUICProxy {
			if !ctl.UnitFileExists(ctx, UnitQUICProxy) {
				return "LoadState=not-found\nActiveState=inactive\n", nil
			}
			return "LoadState=loaded\nUnitFileState=enabled\nActiveState=" + ctl.Status(ctx, UnitQUICProxy), nil
		}
		record("runcmd:" + name)
		if strings.HasSuffix(name, "/go") {
			return "go version go1.23.12 linux/amd64", nil
		}
		if name == "certbot" {
			return "Certbot 2.0.0", nil
		}
		return "", nil
	}
	ins.GoBuild = func(ctx context.Context, goBinary, sourceDir, pkg, dest string) error {
		record("build:" + filepath.Base(dest))
		return writeFileAtomic(dest, []byte("#!/bin/sh\necho stub "+filepath.Base(dest)+"\n"), 0o755)
	}
	ins.MihomoInstall = func(ctx context.Context, arch, dest string, download service.Downloader) error {
		record("mihomo")
		return writeFileAtomic(dest, []byte("#!/bin/sh\necho mihomo stub\n"), 0o755)
	}
	ins.SwapSystem = &fakeSwapSystem{lines: 1, exists: false, freeMB: 100000}
	ins.ApplyLowMem = func(lowMem bool) error {
		record("lowmem")
		return nil
	}
	ins.Logger = logx.New(io.Discard, io.Discard, false)

	return &testInstallerFixture{ins: ins, ctl: ctl, git: git, events: &events, root: root}
}

func eventIndex(events []string, prefix string) int {
	for i, e := range events {
		if strings.HasPrefix(e, prefix) {
			return i
		}
	}
	return -1
}

func TestInstallerInstallFullFlow(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	if err := ins.Install(context.Background()); err != nil {
		t.Fatalf("Install = %v", err)
	}
	// Markers: installed commit written, attempt removed.
	got, ok := ReadInstalledCommit(ins.Paths.BaseDir)
	if !ok || got != testCommit {
		t.Errorf("installed commit = %q, %v", got, ok)
	}
	if _, ok := ReadAttempt(ins.Paths.BaseDir, ModeInstall); ok {
		t.Error("install attempt marker should be removed on success")
	}
	// Binaries (5gpn-ctl is the other subagent's CLI, but the
	// installer must place it in the bin dir).
	for _, name := range []string{"5gpn-ctl", "5gpn-go", "mihomo"} {
		p := filepath.Join(ins.Paths.BinDir(), name)
		if !isExecutable(p) {
			t.Errorf("binary %s missing or not executable", p)
		}
	}
	// Units: gateway + mihomo template + iOS + rules timer.
	// No quic-proxy.service: the unit is retired (M12).
	for _, unit := range []string{
		UnitGateway, UnitMihomoTemplate,
		"5gpn-ios-profile.socket", "5gpn-ios-profile@.service",
		"update-mosdns-rules.timer", "update-mosdns-rules.service",
	} {
		if _, err := os.Stat(filepath.Join(ins.Paths.SystemdDir, unit)); err != nil {
			t.Errorf("unit %s missing: %v", unit, err)
		}
	}
	// Gateway unit text is the hardened M12 text.
	gwUnit, err := os.ReadFile(filepath.Join(ins.Paths.SystemdDir, UnitGateway))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gwUnit), "ProtectSystem=full") {
		t.Error("installed gateway unit lacks ProtectSystem=full")
	}
	// DNS state.
	if data, err := os.ReadFile(filepath.Join(ins.Paths.ConfDir(), ".domain")); err != nil || strings.TrimSpace(string(data)) != "dns.example.com" {
		t.Errorf(".domain = %q, %v", data, err)
	}
	for _, want := range []string{".remote_dns", ".local_dns", ".public_ip", ".cache_size"} {
		if _, err := os.Stat(filepath.Join(ins.Paths.MosdnsDir, want)); err != nil {
			t.Errorf("mosdns state %s missing: %v", want, err)
		}
	}
	// P7: the mosdns config render is retired — no config.yaml is
	// produced any more (no process reads it), and the empty
	// domain lists are no longer seeded either.
	if _, err := os.Stat(filepath.Join(ins.Paths.MosdnsDir, "config.yaml")); !os.IsNotExist(err) {
		t.Error("mosdns config.yaml must not be rendered any more")
	}
	for _, want := range []string{"gfwlist.txt", "chinalist.txt", "gfwlist-extra-local.txt", "override-direct.txt"} {
		if _, err := os.Stat(filepath.Join(ins.Paths.MosdnsDir, want)); !os.IsNotExist(err) {
			t.Errorf("empty domain list %s must not be seeded any more", want)
		}
	}
	if data, err := os.ReadFile(filepath.Join(ins.Paths.MosdnsDir, ".remote_dns")); err != nil || !strings.Contains(string(data), "1.1.1.1") {
		t.Errorf(".remote_dns = %q, %v", data, err)
	}
	// The shell kept the upstream state in both CONF_DIR and
	// /etc/mosdns; the installer must mirror it.
	if data, err := os.ReadFile(filepath.Join(ins.Paths.ConfDir(), ".remote_dns")); err != nil || !strings.Contains(string(data), "1.1.1.1") {
		t.Errorf("conf .remote_dns = %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(ins.Paths.MosdnsDir, ".local_dns")); err != nil || !strings.Contains(string(data), "101.226.4.6") {
		t.Errorf(".local_dns = %q, %v", data, err)
	}
	if data, err := os.ReadFile(ins.Paths.QUICDNSFile); err != nil || !strings.Contains(string(data), "1.1.1.1") {
		t.Errorf("quic dns file = %q, %v", data, err)
	}
	// Exit layout + iOS profile.
	if data, err := os.ReadFile(filepath.Join(ins.Paths.ConfDir(), "current-exit")); err != nil || strings.TrimSpace(string(data)) != "local" {
		t.Errorf("current-exit = %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.WWWDir(), "ios-dot.mobileconfig")); err != nil {
		t.Errorf("mobileconfig missing: %v", err)
	}
	// Service calls: gateway enabled --now and restarted; the
	// retired quic-proxy unit is never enabled or restarted.
	if !fx.ctl.saw("enable", UnitGateway) {
		t.Error("gateway was not enabled --now")
	}
	if !fx.ctl.saw("restart", UnitGateway) {
		t.Error("gateway was not restarted in finalize")
	}
	if fx.ctl.saw("enable", UnitQUICProxy) || fx.ctl.saw("restart", UnitQUICProxy) {
		t.Error("retired quic-proxy must not be enabled or restarted in finalize")
	}
	// Stage order through the seams: packages (deps) before the
	// mihomo install and the Go builds (binaries step), ctl last
	// (services step).
	ev := *fx.events
	packages, mihomo := eventIndex(ev, "packages:"), eventIndex(ev, "mihomo")
	buildGo, buildCtl := eventIndex(ev, "build:5gpn-go"), eventIndex(ev, "build:5gpn-ctl")
	if packages < 0 || mihomo < 0 || buildGo < 0 || buildCtl < 0 {
		t.Fatalf("missing stage events: %v", ev)
	}
	if !(packages < mihomo && mihomo < buildGo && buildGo < buildCtl) {
		t.Errorf("stage order wrong: %v", ev)
	}
	// N7: the install log must record more than the header line —
	// one stage marker per stage plus one line per key sub-step
	// (environment, packages, Go toolchain, certificate, builds,
	// units, service start).
	logData, err := os.ReadFile(ins.Paths.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"5GPN-X installation started",
		"stage started: 检查运行环境", "stage completed: 检查运行环境",
		"stage started: 收集参数", "stage completed: 收集参数",
		"stage started: 安装系统依赖", "stage completed: 安装系统依赖",
		"stage started: 安装二进制", "stage completed: 安装二进制",
		"stage started: 配置域名与 TLS 证书", "stage completed: 配置域名与 TLS 证书",
		"stage started: 落地节点与写配置", "stage completed: 落地节点与写配置",
		"stage started: 防火墙与系统调优", "stage completed: 防火墙与系统调优",
		"stage started: 启动服务与自检", "stage completed: 启动服务与自检",
		"environment: OS ",
		"system packages: ",
		"Go toolchain ready",
		"certificate ready for dns.example.com",
		"mihomo installed: ",
		"built 5gpn-go: ",
		"built 5gpn-ctl: ",
		"systemd units installed: ",
		"services started",
	} {
		if !strings.Contains(string(logData), want) {
			t.Errorf("install log missing %q:\n%s", want, logData)
		}
	}
}

// TestInstallerInstallRetiresQUICProxy pins the P3 retirement:
// a fresh install builds no quic-proxy binary and never installs
// or enables its systemd unit — the gateway's in-process QUIC
// server owns UDP :443.
func TestInstallerInstallRetiresQUICProxy(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	if err := ins.Install(context.Background()); err != nil {
		t.Fatalf("Install = %v", err)
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.SystemdDir, UnitQUICProxy)); !os.IsNotExist(err) {
		t.Error("fresh install must not install quic-proxy.service")
	}
	if fx.ctl.saw("enable", UnitQUICProxy) {
		t.Error("fresh install must not enable quic-proxy.service")
	}
	if fx.ctl.saw("restart", UnitQUICProxy) {
		t.Error("fresh install must not restart quic-proxy.service")
	}
	// The binary itself is retired too: no build, no file.
	if _, err := os.Stat(filepath.Join(ins.Paths.BinDir(), "quic-proxy")); !os.IsNotExist(err) {
		t.Error("fresh install must not build a quic-proxy binary")
	}
}

func TestInstallerInstallFailureKeepsAttempt(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	ins.GoBuild = func(ctx context.Context, goBinary, sourceDir, pkg, dest string) error {
		return fmt.Errorf("go build failed (injected)")
	}
	err := ins.Install(context.Background())
	if err == nil {
		t.Fatal("Install with a failing GoBuild should fail")
	}
	if _, ok := ReadAttempt(ins.Paths.BaseDir, ModeInstall); !ok {
		t.Error("failed install must leave the .install-attempt marker")
	}
	if _, ok := ReadInstalledCommit(ins.Paths.BaseDir); ok {
		t.Error("failed install must not write .installed-commit")
	}
	// N7: the failure is recorded in the install log — the
	// binaries stage failed, and the earlier stages completed.
	logData, readErr := os.ReadFile(ins.Paths.LogPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, want := range []string{
		"stage completed: 检查运行环境",
		"stage completed: 收集参数",
		"stage completed: 安装系统依赖",
		"stage failed: 安装二进制: go build failed (injected)",
	} {
		if !strings.Contains(string(logData), want) {
			t.Errorf("install log missing %q:\n%s", want, logData)
		}
	}
}

func TestInstallerInstallMissingDomain(t *testing.T) {
	fx := testInstaller(t)
	fx.ins.Env.Domain = ""
	fx.ins.Cert.Config.Domain = ""
	// Stdin is an immediate EOF (a piped-in run with no terminal):
	// the prompt must fail fast with the clear DOMAIN error, not
	// block or spin. The fixture leaves Stdin nil (os.Stdin), which
	// would make this test depend on how `go test` was invoked.
	fx.ins.Stdin = strings.NewReader("")
	fx.ins.Stdout = io.Discard
	err := fx.ins.Install(context.Background())
	if err == nil {
		t.Fatal("Install without DOMAIN should fail (non-interactive)")
	}
	if !strings.Contains(err.Error(), "DOMAIN is required") {
		t.Errorf("Install without DOMAIN err = %v, want the clear DOMAIN-required error", err)
	}
}

// TestInstallerInstallPromptsForDomain: with DOMAIN unset and a
// terminal-like stdin providing the domain, Install reaches the
// prompt (the early Validate no longer rejects the empty DOMAIN
// before collectParams) and completes with the prompted domain.
func TestInstallerInstallPromptsForDomain(t *testing.T) {
	fx := testInstaller(t)
	fx.ins.Env.Domain = ""
	fx.ins.Cert.Config.Domain = ""
	fx.ins.Stdin = strings.NewReader("dns.example.com\n")
	fx.ins.Stdout = io.Discard
	if err := fx.ins.Install(context.Background()); err != nil {
		t.Fatalf("Install with a prompted domain = %v", err)
	}
	if fx.ins.Env.Domain != "dns.example.com" {
		t.Errorf("Env.Domain = %q, want dns.example.com (the prompted domain)", fx.ins.Env.Domain)
	}
	if data, err := os.ReadFile(filepath.Join(fx.ins.Paths.ConfDir(), ".domain")); err != nil || strings.TrimSpace(string(data)) != "dns.example.com" {
		t.Errorf(".domain = %q, %v", data, err)
	}
}

// TestInstallerInstallNodeURI adds the PGW_NODE landing node as the
// "node1" exit on a fresh install; a bad node URI only warns (the
// install must not die over it — the node can be added later in
// the Bot); without PGW_NODE no exit is added.
func TestInstallerInstallNodeURI(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	// installIOSProfile (called after the node add) needs the
	// public IP collectParams would have detected.
	ins.state.PublicIP = "203.0.113.7"
	ins.Env.NodeURI = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388#Tokyo"
	if err := ins.installExitsAndProfile(context.Background()); err != nil {
		t.Fatalf("installExitsAndProfile with PGW_NODE = %v", err)
	}
	exits := manage.NewExitStore(manage.ExitPaths{
		ExitsDir:       ins.Paths.ExitsDir,
		LegacyExitsDir: manage.LegacyExitsDir,
		WireGuardDir:   ins.Paths.WireGuardDir,
		ConfDir:        ins.Paths.ConfDir(),
		RulesFile:      ins.Paths.RulesFile,
	})
	names, err := exits.Names()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range names {
		if n == "node1" {
			found = true
		}
	}
	if !found {
		t.Errorf("exit names after PGW_NODE install = %v, want node1 present", names)
	}

	// A bad node URI warns and continues (no exit, no error).
	fx2 := testInstaller(t)
	fx2.ins.state.PublicIP = "203.0.113.7"
	fx2.ins.Env.NodeURI = "not a proxy uri"
	if err := fx2.ins.installExitsAndProfile(context.Background()); err != nil {
		t.Fatalf("installExitsAndProfile with a bad PGW_NODE must not fail: %v", err)
	}

	// No PGW_NODE: no exit is added.
	fx3 := testInstaller(t)
	fx3.ins.state.PublicIP = "203.0.113.7"
	if err := fx3.ins.installExitsAndProfile(context.Background()); err != nil {
		t.Fatalf("installExitsAndProfile without PGW_NODE = %v", err)
	}
}

func TestInstallerUpgradeAfterInstall(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	if err := ins.Install(context.Background()); err != nil {
		t.Fatalf("Install = %v", err)
	}
	// The fake systemctl reports the restarted units active, so
	// the upgrade restarts exactly those.
	if err := ins.Upgrade(context.Background()); err != nil {
		t.Fatalf("Upgrade = %v", err)
	}
	if _, ok := ReadAttempt(ins.Paths.BaseDir, ModeUpgrade); ok {
		t.Error("upgrade attempt marker should be removed on success")
	}
	got, ok := ReadInstalledCommit(ins.Paths.BaseDir)
	if !ok || got != testCommit {
		t.Errorf("installed commit after upgrade = %q, %v", got, ok)
	}
	// A backup was written under the temp backup dir.
	entries, err := os.ReadDir(ins.Paths.BackupDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("upgrade backup missing: %v", err)
	}
	found := false
	for _, e := range entries {
		if _, err := os.Stat(filepath.Join(ins.Paths.BackupDir, e.Name(), "config-code.tar.gz")); err == nil {
			found = true
		}
		if _, err := os.Stat(filepath.Join(ins.Paths.BackupDir, e.Name(), "upgrade.log")); err == nil {
			found = found && true
		}
	}
	if !found {
		t.Errorf("no config-code.tar.gz in upgrade backup: %v", entries)
	}
	// Active units were restarted by the upgrade. No quic-proxy
	// unit exists after a fresh install, so the upgrade must not
	// touch it at all.
	if !fx.ctl.saw("restart", UnitGateway) {
		t.Error("upgrade should restart the previously-active gateway")
	}
	for _, op := range []string{"disable", "stop", "restart", "enable"} {
		if fx.ctl.saw(op, UnitQUICProxy) {
			t.Errorf("upgrade without a leftover quic-proxy unit must not %s it", op)
		}
	}
	// Binaries were rebuilt.
	if !isExecutable(filepath.Join(ins.Paths.BinDir(), "5gpn-ctl")) {
		t.Error("5gpn-ctl missing after upgrade")
	}
}

// TestUpgradeRetiresLegacyQUICProxyUnit pins the M12 upgrade
// behaviour: a leftover quic-proxy.service from an older install
// (unit file present and running) is disabled + stopped so it can
// no longer grab UDP :443 from the gateway's in-process QUIC
// server, and is never restarted or re-enabled.
func TestUpgradeRetiresLegacyQUICProxyUnit(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	if err := ins.Install(context.Background()); err != nil {
		t.Fatalf("Install = %v", err)
	}
	// Simulate an older install's leftover unit: unit file present
	// and the service running.
	unitPath := filepath.Join(ins.Paths.SystemdDir, UnitQUICProxy)
	if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=old quic-proxy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fx.ctl.active[UnitQUICProxy] = true
	if err := ins.Upgrade(context.Background()); err != nil {
		t.Fatalf("Upgrade = %v", err)
	}
	if !fx.ctl.saw("disable", UnitQUICProxy) {
		t.Error("upgrade should disable the leftover quic-proxy.service")
	}
	if !fx.ctl.saw("stop", UnitQUICProxy) {
		t.Error("upgrade should stop the leftover quic-proxy.service")
	}
	if fx.ctl.saw("restart", UnitQUICProxy) {
		t.Error("upgrade must not restart the retired quic-proxy.service")
	}
	if fx.ctl.saw("enable", UnitQUICProxy) {
		t.Error("upgrade must not re-enable the retired quic-proxy.service")
	}
	// disable + stop only: the unit file itself is left in place
	// for uninstall to remove.
	if _, err := os.Stat(unitPath); err != nil {
		t.Errorf("retire must leave the unit file in place: %v", err)
	}
}

// TestRetireQUICProxyRestore (M6): a failed upgrade must put a
// retired quic-proxy back — re-enabled, and restarted when it was
// active before retiring (otherwise the upgrade failure leaves
// nothing on UDP :443).
func TestRetireQUICProxyRestore(t *testing.T) {
	ctx := context.Background()
	// No leftover unit: retire is a no-op.
	fx := testInstaller(t)
	if state, err := fx.ins.retireQUICProxy(ctx); err != nil || state != (quicProxyState{}) {
		t.Fatalf("retire with no unit = %+v, %v", state, err)
	}
	// Leftover unit, active: retire disables + stops it.
	unitPath := filepath.Join(fx.ins.Paths.SystemdDir, UnitQUICProxy)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fx.ctl.active[UnitQUICProxy] = true
	state, err := fx.ins.retireQUICProxy(ctx)
	if err != nil || !state.enabled || !state.active {
		t.Fatalf("retire with an active unit = %+v, %v", state, err)
	}
	if !fx.ctl.saw("disable", UnitQUICProxy) || !fx.ctl.saw("stop", UnitQUICProxy) {
		t.Error("retire should disable + stop the unit")
	}
	if fx.ctl.active[UnitQUICProxy] {
		t.Error("retire should leave the unit inactive")
	}
	// Restore: re-enable + restart (it was active).
	if err := fx.ins.restoreQUICProxy(ctx, state); err != nil {
		t.Fatalf("restoreQUICProxy = %v", err)
	}
	if !fx.ctl.saw("enable", UnitQUICProxy) {
		t.Error("restore should re-enable the unit")
	}
	if !fx.ctl.saw("restart", UnitQUICProxy) {
		t.Error("restore should restart a previously-active unit")
	}
	if !fx.ctl.active[UnitQUICProxy] {
		t.Error("restore should leave the unit active")
	}
	// A previously-inactive unit is re-enabled but not restarted.
	fx2 := testInstaller(t)
	unitPath2 := filepath.Join(fx2.ins.Paths.SystemdDir, UnitQUICProxy)
	if err := os.MkdirAll(filepath.Dir(unitPath2), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unitPath2, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	state, err = fx2.ins.retireQUICProxy(ctx)
	if err != nil || !state.enabled || state.active {
		t.Fatalf("retire with an inactive unit = %+v, %v", state, err)
	}
	if err := fx2.ins.restoreQUICProxy(ctx, state); err != nil {
		t.Fatalf("restoreQUICProxy (inactive) = %v", err)
	}
	if !fx2.ctl.saw("enable", UnitQUICProxy) {
		t.Error("restore should re-enable an inactive unit")
	}
	if fx2.ctl.saw("restart", UnitQUICProxy) {
		t.Error("restore must not restart a previously-inactive unit")
	}
}

func TestInstallerUpgradePrereqs(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	// No .domain / DNS state yet: upgrade refuses.
	if err := ins.CheckUpgradePrereqs(); err == nil {
		t.Error("CheckUpgradePrereqs should fail on a fresh tree")
	}
	if err := ins.Upgrade(context.Background()); err == nil {
		t.Error("Upgrade should fail on a fresh tree")
	}
}

func TestInstallerUninstall(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	if err := ins.Install(context.Background()); err != nil {
		t.Fatalf("Install = %v", err)
	}
	// Refused confirmation: nothing is touched.
	ins.Confirm = func() (bool, error) { return false, nil }
	if err := ins.Uninstall(context.Background()); err != nil {
		t.Fatalf("Uninstall(declined) = %v", err)
	}
	if _, err := os.Stat(ins.Paths.BaseDir); err != nil {
		t.Error("declined uninstall must not remove the runtime dir")
	}
	// P6/P7: the certbot pre/post hooks and the runtime state
	// dir must be cleaned up too.
	hooksDir := ins.ServiceConfig.RenewalHooksDir
	writeFile(t, filepath.Join(hooksDir, "pre", "5gpn.sh"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(hooksDir, "post", "5gpn.sh"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(ins.Paths.StateDir, "acme", "challenge"), "x\n")
	writeFile(t, filepath.Join(ins.mihomoConfigDir(), "tokyo.yaml"), "{}")
	writeFile(t, filepath.Join(ins.mihomoConfigDir(), "*.yaml"), "{}")
	unrelated := []string{"mihomo.service", "mihomo@.service", "5gpn-mihomo-other.service", "mosdns.service", "dnsdist.service", "sniproxy.service", "5gpn-singbox@.service"}
	for _, unit := range unrelated {
		writeFile(t, filepath.Join(ins.Paths.SystemdDir, unit), "untouched")
	}
	// Confirmed: the runtime tree and the units go away.
	ins.Confirm = func() (bool, error) { return true, nil }
	if err := ins.Uninstall(context.Background()); err != nil {
		t.Fatalf("Uninstall = %v", err)
	}
	if _, err := os.Stat(ins.Paths.BaseDir); !os.IsNotExist(err) {
		t.Error("uninstall should remove the runtime dir")
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.SystemdDir, UnitGateway)); !os.IsNotExist(err) {
		t.Error("uninstall should remove the gateway unit")
	}
	if !fx.ctl.saw("stop", MihomoUnitName("tokyo")) || !fx.ctl.saw("disable", MihomoUnitName("tokyo")) || fx.ctl.saw("stop", MihomoUnitName("*")) {
		t.Errorf("wrong bridge cleanup: %v", fx.ctl.calls)
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.SystemdDir, UnitMihomoTemplate)); !os.IsNotExist(err) {
		t.Error("Mihomo template left behind")
	}
	for _, unit := range unrelated {
		if readFile(t, filepath.Join(ins.Paths.SystemdDir, unit)) != "untouched" || fx.ctl.saw("stop", unit) || fx.ctl.saw("disable", unit) {
			t.Errorf("modified unrelated service %s", unit)
		}
	}
	if _, err := os.Stat(ins.Host.Config.SysctlFile); !os.IsNotExist(err) {
		t.Error("uninstall should remove the sysctl file")
	}
	for _, p := range []string{
		filepath.Join(hooksDir, "pre", "5gpn.sh"),
		filepath.Join(hooksDir, "post", "5gpn.sh"),
		ins.Paths.StateDir,
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("uninstall should remove %s", p)
		}
	}
}

// TestStageFinalizeEnablesTgBot pins the N3 installer half: with a
// Bot token configured, a fresh install enables (and starts) the
// standalone 5gpn-tgbot.service, so removing the in-process Bot from
// `5gpn-go run` cannot leave a fresh install without a Bot —
// run-bot under that unit is the sole getUpdates poller.
func TestStageFinalizeEnablesTgBot(t *testing.T) {
	fx := testInstaller(t)
	fx.ins.Env.TgBotToken = "123456:ABC-def"
	fx.ins.Env.TgAdminIDs = "111"
	if err := fx.ins.StageFinalize(context.Background(), io.Discard); err != nil {
		t.Fatalf("StageFinalize = %v", err)
	}
	if !fx.ctl.saw("enable", UnitTgBot) {
		t.Errorf("tgbot service was not enabled during finalize; calls = %v", fx.ctl.calls)
	}
	if _, err := os.Stat(filepath.Join(fx.ins.Paths.SystemdDir, UnitTgBot)); err != nil {
		t.Errorf("tgbot unit not installed: %v", err)
	}
	if !fx.ctl.saw("restart", UnitTgBot) {
		t.Errorf("tgbot service was not started during finalize; calls = %v", fx.ctl.calls)
	}
}

// TestInstallPreparesSourceBeforeBuild pins fix (a): Install must
// stage the target commit's source tree before any build. The
// 1.2.3 upgrade rebuilt whatever stale checkout was in the source
// dir and reported success while still running the old version,
// because nothing verified the source was at the target commit.
func TestInstallPreparesSourceBeforeBuild(t *testing.T) {
	fx := testInstaller(t)
	if err := fx.ins.Install(context.Background()); err != nil {
		t.Fatalf("Install = %v", err)
	}
	if len(fx.git.clones) == 0 && len(fx.git.fetches) == 0 {
		t.Fatalf("Install never prepared the source tree (no clone/fetch recorded); the stale-checkout bug is back")
	}
	if _, err := os.Stat(fx.ins.Paths.SourceDir); err != nil {
		t.Fatalf("source dir was not staged: %v", err)
	}
}

// TestInstallFailsWhenSourcePreparationFails pins the loud-failure
// half of fix (a): when the source tree cannot be staged at the
// target commit, Install must fail instead of rebuilding the stale
// tree and reporting success.
func TestInstallFailsWhenSourcePreparationFails(t *testing.T) {
	fx := testInstaller(t)
	fx.ins.Git = &fakeGit{
		head:     testCommit,
		status:   "",
		cloneErr: errFake("clone failed"),
		fetchErr: errFake("fetch failed"),
	}
	if err := fx.ins.Install(context.Background()); err == nil {
		t.Fatal("Install with an unpreparable source should fail, not report success")
	} else if !strings.Contains(err.Error(), "prepare source") {
		t.Fatalf("Install error = %v, want it to name the source preparation", err)
	}
}

// TestEnsurePublicGatewayIPFillsExistingConfig pins fix (b): an
// existing runtime config that still lacks public_gateway_ip gets
// it from the detected public IP, so public DoT stops synthesising
// the unreachable 172.22.0.1.
func TestEnsurePublicGatewayIPFillsExistingConfig(t *testing.T) {
	fx := testInstaller(t)
	configPath := filepath.Join(fx.ins.Paths.ConfDir(), "5gpn-go.json")
	cfg := config.Default()
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	fx.ins.state.PublicIP = "203.0.113.7"
	if err := fx.ins.ensurePublicGatewayIP(); err != nil {
		t.Fatalf("ensurePublicGatewayIP = %v", err)
	}
	got, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.DNS.PublicGatewayIP != "203.0.113.7" {
		t.Fatalf("PublicGatewayIP = %q, want 203.0.113.7", got.DNS.PublicGatewayIP)
	}
	// An already-set value is never clobbered.
	cfg.DNS.PublicGatewayIP = "198.51.100.5"
	if err := cfg.Save(configPath); err != nil {
		t.Fatal(err)
	}
	if err := fx.ins.ensurePublicGatewayIP(); err != nil {
		t.Fatalf("ensurePublicGatewayIP = %v", err)
	}
	got, err = config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.DNS.PublicGatewayIP != "198.51.100.5" {
		t.Fatalf("PublicGatewayIP = %q, want 198.51.100.5 (operator value kept)", got.DNS.PublicGatewayIP)
	}
	// A missing config file is left alone: the gateway's first
	// Open migrates the state file into the config.
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if err := fx.ins.ensurePublicGatewayIP(); err != nil {
		t.Fatalf("ensurePublicGatewayIP = %v", err)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("ensurePublicGatewayIP created a config file it should not have: %v", err)
	}
}
