package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/bot"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/host"
	"github.com/Xiuyixx/5GPN-X/internal/profile"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// cmdStatus shows the service status (show_status in
// lib/services.sh, rendered by service.FormatStatusReport). The
// public IP is filled in best-effort, as the shell's get_public_ip
// call before show_status.
func (c *CLI) cmdStatus(ctx context.Context) error {
	svc, err := c.services()
	if err != nil {
		return err
	}
	report := svc.CollectStatus(ctx)
	if c.PublicIP != nil {
		if ip, err := c.PublicIP(ctx); err == nil && ip != "" {
			report.PublicIP = ip
		}
	}
	fmt.Fprint(c.out(), service.FormatStatusReport(report))
	return nil
}

// cmdSetupTgBot installs/enables the Telegram control bot
// (setup_tgbot in lib/services.sh, via service.InstallTgBot). The
// token/admin IDs come from TG_BOT_TOKEN/TG_ADMIN_IDS, prompting
// interactively on a terminal when unset; an empty token skips the
// install, as in the shell.
func (c *CLI) cmdSetupTgBot(ctx context.Context) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	if c.SetupTgBot == nil {
		return fmt.Errorf("Telegram bot setup is not wired")
	}
	if err := c.SetupTgBot(ctx); err != nil {
		return err
	}
	c.okf("Telegram bot 已安装。在 Telegram 给你的 Bot 发送 /start 开始操作。")
	return nil
}

// defaultSetupTgBot collects the token/admin IDs (env first, prompt
// on a terminal), validates them, persists them in the Go config and
// installs the unit via the service manager.
func defaultSetupTgBot(ctx context.Context, c *CLI, svc *service.Manager) error {
	token := c.getenv("TG_BOT_TOKEN")
	ids := c.getenv("TG_ADMIN_IDS")
	if token == "" && c.stdinIsTerminal() {
		fmt.Fprint(c.out(), "Telegram Bot Token（留空跳过）: ")
		token = readPromptLine(c.stdin())
	}
	if token == "" {
		c.infof("未提供 Telegram Bot Token，跳过 tgbot。以后可运行: 5gpn-ctl --setup-tgbot")
		return nil
	}
	if err := service.ValidateBotToken(token); err != nil {
		return err
	}
	if ids == "" && c.stdinIsTerminal() {
		fmt.Fprint(c.out(), "管理员 Telegram ID: ")
		ids = readPromptLine(c.stdin())
	}
	normalized, err := service.NormalizeAdminIDs(ids)
	if err != nil {
		return err
	}
	// Persist in the Go runtime config as well as tgbot.env, so the
	// Bot's own config and the unit's EnvironmentFile agree.
	// (N3: config.Bot is only the run-bot fallback — the gateway
	// no longer polls — but --setup-tgbot still writes both copies
	// so a manual run-bot without the unit finds the token.)
	if m, err := c.manager(); err == nil {
		var adminNums []int64
		for _, part := range strings.FieldsFunc(normalized, func(r rune) bool { return r == ',' || r == ' ' }) {
			if n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
				adminNums = append(adminNums, n)
			}
		}
		_ = m.SetBot(token, adminNums)
	}
	if err := svc.InstallTgBot(ctx, token, normalized); err != nil {
		return err
	}
	if ids == "" {
		c.warnf("尚未设置授权 ID。给 Bot 发送 /id 获取数字 ID，填入 tgbot.env 的 TG_ADMIN_IDS，然后:")
		c.warnf("  systemctl restart 5gpn-tgbot")
	}
	return nil
}

func readPromptLine(r interface{ Read([]byte) (int, error) }) string {
	scanner := bufio.NewScanner(r)
	if scanner.Scan() {
		return strings.TrimSpace(scanner.Text())
	}
	return ""
}

// cmdSetupWhatsApp installs/repairs the WhatsApp no-SNI shim. The
// shim itself is retired by REWRITE_PLAN §11: the Gateway
// (5gpn-go, internal/ingress) owns :443 and its hint handling covers
// the WhatsApp Noise case, and the old fail-open target
// (sniproxy 127.0.0.1:8443) no longer exists. So this command now
// ensures the proxy user, records whatsapp.net/whatsapp.com as
// direct user rules (as install_whatsapp_shim did, via the rules
// store instead of the dead gfwlist-extra-local.txt), and restarts
// the Go runtime instead of installing a wa-shim unit.
func (c *CLI) cmdSetupWhatsApp(ctx context.Context) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	if c.SetupWhatsApp == nil {
		return fmt.Errorf("WhatsApp setup is not wired")
	}
	if err := c.SetupWhatsApp(ctx); err != nil {
		return err
	}
	c.okf("WhatsApp ready: Gateway (5gpn-go) owns :443 and handles WhatsApp traffic.")
	return nil
}

func defaultSetupWhatsApp(ctx context.Context, c *CLI, svc *service.Manager) error {
	hm := host.New(host.Config{})
	hm.EnsureProxyUser(ctx)
	// P7: the old gfwlist-extra-local.txt write is dead — no live
	// process reads that file any more (P2). The WhatsApp direct
	// route now lives where rules live: DOMAIN-SUFFIX user rules
	// in rules.conf, added through the store (which validates,
	// regens and rolls back on a bad rule).
	store, err := c.rulesStore()
	if err != nil {
		return err
	}
	// Best-effort: the shim's core job (proxy user + gateway
	// restart) still happens below; warn and continue instead of
	// failing the whole setup.
	if err := ensureWhatsAppRules(store); err != nil {
		c.warnf("could not add WhatsApp rules: %v", err)
	}
	return svc.RestartServices(ctx)
}

// ensureWhatsAppRules adds the WhatsApp direct-route user rules to
// the rules store. Already-present rules are skipped, so a re-run
// is a no-op for the rules.
func ensureWhatsAppRules(store *rules.Store) error {
	existing, err := rules.LoadFile(store.RulesPath)
	if err != nil {
		return err
	}
	for _, domain := range []string{"whatsapp.net", "whatsapp.com"} {
		rule := "DOMAIN-SUFFIX," + domain + ",direct"
		present := false
		for _, line := range existing {
			if strings.TrimSpace(line) == rule {
				present = true
				break
			}
		}
		if present {
			continue
		}
		if err := store.AddRule(rule); err != nil {
			return err
		}
		existing = append(existing, rule)
	}
	return nil
}

// cmdIOS regenerates the iOS DoT profile and QR code
// (regenerate_ios_profile in lib/services.sh).
func (c *CLI) cmdIOS(ctx context.Context) error {
	if c.RegenerateIOS == nil {
		return fmt.Errorf("iOS profile regeneration is not wired")
	}
	url, err := c.RegenerateIOS(ctx)
	if err != nil {
		return err
	}
	c.okf("iOS profile ready: %s", url)
	return nil
}

// defaultRegenerateIOS reads the domain/public IP from the state
// files (falling back to a live public-IP lookup), writes the
// mobileconfig + index.html + QR code into the www dir, installs the
// socket-activated units, and returns the profile URL
// (http://<domain>:8111/ios-dot.mobileconfig). mosdnsDir holds the
// .domain/.public_ip state files (production: dns.DefaultMosdnsDir).
func defaultRegenerateIOS(ctx context.Context, svc *service.Manager, mosdnsDir string) (string, error) {
	if mosdnsDir == "" {
		mosdnsDir = dns.DefaultMosdnsDir
	}
	cfg := svc.Config()
	domain := readTrimmedFile(cfg.DomainFile)
	if domain == "" {
		if d, err := os.ReadFile(filepath.Join(mosdnsDir, ".domain")); err == nil {
			domain = strings.TrimSpace(string(d))
		}
	}
	if domain == "" {
		return "", fmt.Errorf("no domain found. Cannot generate iOS profile")
	}
	publicIP := ""
	if data, err := os.ReadFile(filepath.Join(mosdnsDir, ".public_ip")); err == nil {
		publicIP = strings.TrimSpace(string(data))
	}
	if publicIP == "" {
		if ip, err := dns.DefaultPublicIP(); err == nil {
			publicIP = ip
		}
	}
	if publicIP == "" {
		return "", fmt.Errorf("no public IP found. Cannot generate iOS profile")
	}
	content, err := profile.IOSDoT(domain, publicIP)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(cfg.WWWDir, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(cfg.WWWDir, "ios-dot.mobileconfig"), content, 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(cfg.WWWDir, "index.html"), []byte(iosIndexHTML), 0o644); err != nil {
		return "", err
	}
	url := fmt.Sprintf("http://%s:%d/ios-dot.mobileconfig", domain, cfg.IOSProfilePort)
	if err := os.WriteFile(filepath.Join(cfg.WWWDir, "ios-profile-url.txt"), []byte(url+"\n"), 0o644); err != nil {
		return "", err
	}
	// QR code (ANSI, as the shell's qrencode -t ANSIUTF8 output).
	if qr, err := bot.RenderQRCodeANSI(url); err == nil {
		_ = os.WriteFile(filepath.Join(cfg.WWWDir, "ios-dot.qr.txt"), []byte(qr), 0o644)
	}
	if err := svc.InstallIOSProfile(ctx); err != nil {
		return "", err
	}
	return url, nil
}

const iosIndexHTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>5GPN-X 蜂窝网络加密 DNS</title>
</head>
<body>
  <h1>5GPN-X</h1>
  <p>此描述文件仅在蜂窝网络启用加密 DNS（DoT），连接 Wi-Fi 时自动停用。</p>
  <p><a href="/ios-dot.mobileconfig">下载 5GPN-X 描述文件</a></p>
</body>
</html>
`

func readTrimmedFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
