package main

import (
	"context"
	"fmt"
	"strings"
)

func (c *CLI) cmdRenewCert(ctx context.Context) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	if c.RenewCert == nil {
		return fmt.Errorf("certificate renewal is not wired")
	}
	if err := c.RenewCert(ctx); err != nil {
		return err
	}
	c.okf("Certificate renewed (gateway hot-loads the new certificate, no restart)")
	return nil
}

func (c *CLI) cmdSetDoTDomain(ctx context.Context, domain string, force bool) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	if c.SetDoTDomain == nil {
		return fmt.Errorf("DoT domain change is not wired")
	}
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return fmt.Errorf("usage: --set-dot-domain <domain>")
	}
	if err := c.SetDoTDomain(ctx, domain, force); err != nil {
		return err
	}
	if force {
		c.warnf("DoT domain forcibly updated without issuing a new certificate. Run --renew-cert after fixing certbot/port 80 issues.")
	}
	c.okf("DoT domain set to %s", domain)
	return nil
}

func (c *CLI) cmdSetDNS(ctx context.Context, remote, local string) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	if c.SetDNS == nil {
		return fmt.Errorf("DNS upstream change is not wired")
	}
	if strings.TrimSpace(remote) == "" {
		return fmt.Errorf("usage: --set-dns <remote-dns> [local-dns]")
	}
	result, err := c.SetDNS(ctx, remote, local)
	if err != nil {
		return err
	}
	c.okf("DNS upstreams set: remote %s; local %s", result.RemoteString(), result.LocalString())
	return nil
}

func (c *CLI) cmdUpdateRules(ctx context.Context, offline, renderOnly bool) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	if c.UpdateRules == nil {
		return fmt.Errorf("rules update is not wired")
	}
	if err := c.UpdateRules(ctx, offline, renderOnly); err != nil {
		return err
	}
	if renderOnly {
		c.okf("Rule sets validated from cache (no restart)")
		return nil
	}
	c.okf("Builtin rule sets updated (cn-domain / geoip:cn) and gateway restarted")
	return nil
}
