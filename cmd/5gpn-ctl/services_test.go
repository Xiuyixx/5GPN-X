package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/host"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

func TestStatusFormat(t *testing.T) {
	e := newTestEnv(t)
	e.ctl.states["5gpn-go.service"] = "active"
	e.ctl.states["quic-proxy.service"] = "failed"
	e.ctl.states["5gpn-ios-profile.socket"] = "active"
	e.ctl.unitFiles["5gpn-tgbot.service"] = true
	e.ctl.states["5gpn-tgbot.service"] = "active"
	e.writeFile(t, filepath.Join(e.confDir, ".domain"), "dns.example.com\n")
	e.writeFile(t, filepath.Join(e.confDir, "current-exit"), "node1\n")
	if code := e.run("--status"); code != exitOK {
		t.Fatalf("status: exit %d: %s", code, e.errOut.String())
	}
	out := e.out.String()
	for _, want := range []string{
		"Proxy Gateway Status",
		"5gpn-go.service: \x1b[0;32mrunning\x1b[0m",
		"5gpn-ios-profile.socket: \x1b[0;32mlistening\x1b[0m",
		// NOTE: the shell printed the bare "5gpn-tgbot:" here; the
		// Go service package prints the full unit name
		// ("5gpn-tgbot.service:"). That is internal/service's
		// documented format (locked in by its own tests); the CLI
		// renders whatever it returns.
		"5gpn-tgbot.service: \x1b[0;32mrunning\x1b[0m",
		"Domain: dns.example.com",
		"Public IP: 1.2.3.4",
		"Egress exit: node1",
		"Version: 5gpn-go dev",
		// D05: TCP :443 is the Gateway TLS listener.
		"Port 443/tcp (Gateway): \x1b[0;32mlistening\x1b[0m",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
	// D04: the retired quic-proxy.service must not appear even
	// though the fake systemctl still reports it as failed, and no
	// port line may still call TCP :443 a WhatsApp shim.
	for _, unwanted := range []string{"quic-proxy.service", "WhatsApp shim"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("status output must not contain %q:\n%s", unwanted, out)
		}
	}
}

func TestSetupTgBotReal(t *testing.T) {
	e := newTestEnv(t)
	// Use the real defaultSetupTgBot (not the recording fake).
	e.cli.SetupTgBot = func(ctx context.Context) error {
		return defaultSetupTgBot(ctx, e.cli, e.svc)
	}
	e.cli.LookupEnv = func(name string) string {
		switch name {
		case "TG_BOT_TOKEN":
			return "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
		case "TG_ADMIN_IDS":
			return "111,222"
		}
		return ""
	}
	e.ctl.states["5gpn-tgbot.service"] = "active"
	if code := e.run("--setup-tgbot"); code != exitOK {
		t.Fatalf("setup-tgbot: exit %d: %s", code, e.errOut.String())
	}
	envData, err := os.ReadFile(filepath.Join(e.confDir, "tgbot.env"))
	if err != nil {
		t.Fatalf("tgbot.env missing: %v", err)
	}
	if !strings.Contains(string(envData), "TG_BOT_TOKEN=123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11") {
		t.Fatalf("tgbot.env %q", string(envData))
	}
	if !strings.Contains(string(envData), "TG_ADMIN_IDS=111,222") {
		t.Fatalf("tgbot.env admin ids %q", string(envData))
	}
	if info, err := os.Stat(filepath.Join(e.confDir, "tgbot.env")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("tgbot.env mode %v, err %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(e.systemdDir, "5gpn-tgbot.service")); err != nil {
		t.Fatalf("5gpn-tgbot.service unit missing: %v", err)
	}
	calls := strings.Join(e.ctl.callList(), "\n")
	if !strings.Contains(calls, "restart 5gpn-tgbot.service") {
		t.Fatalf("systemctl calls missing restart: %s", calls)
	}
	// Empty token skips the install (exit 0, no unit).
	e2 := newTestEnv(t)
	e2.cli.SetupTgBot = func(ctx context.Context) error {
		return defaultSetupTgBot(ctx, e2.cli, e2.svc)
	}
	e2.cli.LookupEnv = func(string) string { return "" }
	if code := e2.run("--setup-tgbot"); code != exitOK {
		t.Fatalf("setup-tgbot empty token: exit %d: %s", code, e2.errOut.String())
	}
	if !strings.Contains(e2.out.String(), "跳过 tgbot") {
		t.Fatalf("setup-tgbot empty token output %q", e2.out.String())
	}
}

func TestSetupTgBotInvalidToken(t *testing.T) {
	e := newTestEnv(t)
	e.cli.SetupTgBot = func(ctx context.Context) error {
		return defaultSetupTgBot(ctx, e.cli, e.svc)
	}
	e.cli.LookupEnv = func(name string) string {
		if name == "TG_BOT_TOKEN" {
			return "not-a-token"
		}
		return ""
	}
	if code := e.run("--setup-tgbot"); code != exitErr {
		t.Fatalf("setup-tgbot invalid token: exit %d, want %d", code, exitErr)
	}
}

func TestIOSReal(t *testing.T) {
	e := newTestEnv(t)
	e.cli.RegenerateIOS = func(ctx context.Context) (string, error) {
		return defaultRegenerateIOS(ctx, e.svc, e.mosdnsDir)
	}
	e.writeFile(t, filepath.Join(e.confDir, ".domain"), "dns.example.com\n")
	e.writeFile(t, filepath.Join(e.mosdnsDir, ".public_ip"), "1.2.3.4\n")
	if code := e.run("-ios"); code != exitOK {
		t.Fatalf("-ios: exit %d: %s", code, e.errOut.String())
	}
	if !strings.Contains(e.out.String(), "iOS profile ready: http://dns.example.com:8111/ios-dot.mobileconfig") {
		t.Fatalf("-ios output %q", e.out.String())
	}
	mobileconfig, err := os.ReadFile(filepath.Join(e.wwwDir, "ios-dot.mobileconfig"))
	if err != nil {
		t.Fatalf("mobileconfig missing: %v", err)
	}
	if !strings.Contains(string(mobileconfig), "<string>dns.example.com</string>") ||
		!strings.Contains(string(mobileconfig), "<string>1.2.3.4</string>") {
		t.Fatalf("mobileconfig content wrong: %q", string(mobileconfig))
	}
	for _, name := range []string{"index.html", "ios-profile-url.txt", "ios-dot.qr.txt"} {
		if _, err := os.Stat(filepath.Join(e.wwwDir, name)); err != nil {
			t.Fatalf("%s missing: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(e.systemdDir, "5gpn-ios-profile.socket")); err != nil {
		t.Fatalf("ios socket unit missing: %v", err)
	}
	// No domain: execution failure.
	e2 := newTestEnv(t)
	e2.cli.RegenerateIOS = func(ctx context.Context) (string, error) {
		return defaultRegenerateIOS(ctx, e2.svc, e2.mosdnsDir)
	}
	if code := e2.run("-ios"); code != exitErr {
		t.Fatalf("-ios without domain: exit %d, want %d", code, exitErr)
	}
}

func TestSetupWhatsAppDispatch(t *testing.T) {
	e := newTestEnv(t)
	// defaultSetupWhatsApp touches the host user and the production
	// mosdns dir, so it is not run here; dispatch is covered here
	// and in TestDispatchAll26.
	if code := e.run("--setup-whatsapp"); code != exitOK {
		t.Fatalf("setup-whatsapp: exit %d", code)
	}
	if e.setupWACalls != 1 {
		t.Fatalf("setup-whatsapp calls %d", e.setupWACalls)
	}
}

// TestUninstallCancelAndConfirm exercises the real uninstaller
// against a temporary tree (fake systemctl, no host manager).
func TestUninstallCancelAndConfirm(t *testing.T) {
	e := newTestEnv(t)
	// Build a fake install tree.
	e.writeFile(t, filepath.Join(e.dir, "opt/5gpn/etc/.domain"), "dns.example.com\n")
	e.writeFile(t, filepath.Join(e.dir, "opt/5gpn/bin/5gpn-ctl"), "#!/bin/sh\n")
	e.writeFile(t, filepath.Join(e.dir, "etc/mosdns/config.yaml"), "x\n")
	e.writeFile(t, filepath.Join(e.dir, "etc/5gpn/rules.conf"), "FINAL,direct\n")
	e.writeFile(t, filepath.Join(e.dir, "etc/systemd/system/5gpn-go.service"), "[Unit]\n")
	// P6/P7: certbot pre/post hooks and the runtime state dir
	// must be cleaned up too.
	e.writeFile(t, filepath.Join(e.dir, "etc/letsencrypt/renewal-hooks/pre/5gpn.sh"), "#!/bin/sh\n")
	e.writeFile(t, filepath.Join(e.dir, "etc/letsencrypt/renewal-hooks/post/5gpn.sh"), "#!/bin/sh\n")
	e.writeFile(t, filepath.Join(e.dir, "var/lib/5gpn/acme/challenge"), "x\n")
	backupDir := filepath.Join(e.dir, "var/backups/5gpn")
	e.writeFile(t, filepath.Join(backupDir, "upgrade.1.tar"), "backup\n")

	u := &uninstaller{
		paths: uninstallPaths{
			SysRoot:         e.dir,
			BaseDir:         filepath.Join(e.dir, "opt/5gpn"),
			ConfDir:         filepath.Join(e.dir, "opt/5gpn/etc"),
			MosdnsDir:       filepath.Join(e.dir, "etc/mosdns"),
			DNSDistDir:      filepath.Join(e.dir, "etc/dnsdist"),
			ExitsDir:        e.exitsDir,
			WireGuardDir:    e.wgDir,
			SystemdDir:      e.systemdDir,
			SniproxyConf:    filepath.Join(e.dir, "etc/sniproxy.conf"),
			UpdateScript:    filepath.Join(e.dir, "usr/local/bin/update-mosdns-rules.sh"),
			ApplyExitScript: filepath.Join(e.dir, "usr/local/bin/5gpn-apply-exit.sh"),
			BackupsDir:      backupDir,
			SysctlFile:      filepath.Join(e.dir, "etc/sysctl.d/99-5gpn.conf"),
			GoProfile:       filepath.Join(e.dir, "etc/profile.d/go.sh"),
			RenewHook:       filepath.Join(e.dir, "etc/letsencrypt/renewal-hooks/deploy/99-reload-mosdns.sh"),
			PreHook:         filepath.Join(e.dir, "etc/letsencrypt/renewal-hooks/pre/5gpn.sh"),
			PostHook:        filepath.Join(e.dir, "etc/letsencrypt/renewal-hooks/post/5gpn.sh"),
			StateDir:        filepath.Join(e.dir, "var/lib/5gpn"),
		},
		services: e.svc,
		host:     nil, // firewall cleanup is best-effort; skip in tests
		manager:  func() (*manage.Manager, error) { return e.mgr, nil },
		stdin:    strings.NewReader("n\n"),
		out:      e.out,
	}
	if err := u.run(context.Background()); err != nil {
		t.Fatalf("uninstall (cancel): %v", err)
	}
	if !strings.Contains(e.out.String(), "Uninstall cancelled") {
		t.Fatalf("cancel output %q", e.out.String())
	}
	if _, err := os.Stat(filepath.Join(e.dir, "opt/5gpn/etc/.domain")); err != nil {
		t.Fatal("cancelled uninstall removed files")
	}

	// Confirm: everything is removed except the backups dir.
	e.out.Reset()
	u.stdin = strings.NewReader("y\n")
	if err := u.run(context.Background()); err != nil {
		t.Fatalf("uninstall (confirm): %v", err)
	}
	if !strings.Contains(e.out.String(), "Uninstall completed") {
		t.Fatalf("confirm output %q", e.out.String())
	}
	for _, p := range []string{
		filepath.Join(e.dir, "opt/5gpn"),
		filepath.Join(e.dir, "etc/mosdns"),
		filepath.Join(e.dir, "etc/5gpn"),
		filepath.Join(e.systemdDir, "5gpn-go.service"),
		filepath.Join(e.dir, "etc/letsencrypt/renewal-hooks/pre/5gpn.sh"),
		filepath.Join(e.dir, "etc/letsencrypt/renewal-hooks/post/5gpn.sh"),
		filepath.Join(e.dir, "var/lib/5gpn"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("uninstall left %s behind", p)
		}
	}
	if _, err := os.Stat(filepath.Join(backupDir, "upgrade.1.tar")); err != nil {
		t.Fatalf("upgrade backup was removed: %v", err)
	}
	calls := strings.Join(e.ctl.callList(), "\n")
	if !strings.Contains(calls, "stop 5gpn-go") {
		t.Fatalf("systemctl calls missing stops: %s", calls)
	}
}

func TestHostCleanupOnUninstall(t *testing.T) {
	// host.CleanupOnUninstall with a temp nftables conf: the pgw-exit
	// include is stripped and the file stays valid.
	dir := t.TempDir()
	nftConf := filepath.Join(dir, "nftables.conf")
	_ = os.WriteFile(nftConf, []byte("include \"/etc/5gpn/pgw-exit.nft\"\n"), 0o644)
	hm := host.New(host.Config{NFTConf: nftConf, ExitNFTFile: "/etc/5gpn/pgw-exit.nft"})
	if err := hm.CleanupOnUninstall(context.Background()); err != nil {
		t.Fatalf("CleanupOnUninstall: %v", err)
	}
	data, _ := os.ReadFile(nftConf)
	if strings.Contains(string(data), "pgw-exit") {
		t.Fatalf("nftables conf still mentions pgw-exit: %q", string(data))
	}
}

// TestEnsureWhatsAppRules pins the P7 conversion of the WhatsApp
// dead write: whatsapp.net/whatsapp.com become DOMAIN-SUFFIX
// direct user rules in rules.conf (not gfwlist-extra-local.txt),
// and a second run adds nothing.
func TestEnsureWhatsAppRules(t *testing.T) {
	e := newTestEnv(t)
	// Seed a valid rules file first: AddRule regens, and the
	// builtin default RULE-SET (Speedtest) is canonical now, so
	// no policy map is needed to compile the table.
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	if err := ensureWhatsAppRules(e.store); err != nil {
		t.Fatalf("ensureWhatsAppRules: %v", err)
	}
	data, err := os.ReadFile(e.rulesFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DOMAIN-SUFFIX,whatsapp.net,direct", "DOMAIN-SUFFIX,whatsapp.com,direct"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("rules.conf missing %q:\n%s", want, data)
		}
	}
	if _, err := os.Stat(filepath.Join(e.mosdnsDir, "gfwlist-extra-local.txt")); !os.IsNotExist(err) {
		t.Error("gfwlist-extra-local.txt must not be written any more")
	}
	before := string(data)
	if err := ensureWhatsAppRules(e.store); err != nil {
		t.Fatalf("second ensureWhatsAppRules: %v", err)
	}
	after, err := os.ReadFile(e.rulesFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != before {
		t.Errorf("second run must be a no-op:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
