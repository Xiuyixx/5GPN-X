package cert

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Go implementations of the certbot hooks (U1). The shell scripts
// these replace are gone: certbot invokes the 5gpn-go binary
// directly (see hooks.go), and these are the functions the
// `5gpn-go cert-hook` subcommands call. Behaviour is identical to
// the retired scripts, including the best-effort stamps and the
// standalone-only gateway stop.

// acmeTokenValid reports whether token is safe to use as a file
// name under the challenge spool: [A-Za-z0-9_-]+ only, so it can
// never escape the spool directory as a path.
func acmeTokenValid(token string) bool {
	if token == "" {
		return false
	}
	for _, r := range token {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// PublishChallenge is the auth hook: publish one http-01 challenge
// response as <dir>/<token> for the Gateway to answer on :80. It
// stops no service and binds no port. The spool is root-only
// (0700, files 0600).
func PublishChallenge(dir, token, validation string) error {
	if !acmeTokenValid(token) {
		return fmt.Errorf("invalid ACME token %q", token)
	}
	if validation == "" {
		return errors.New("missing CERTBOT_VALIDATION")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, token)
	if err := os.WriteFile(path, []byte(validation), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// RemoveChallenge is the cleanup hook: remove the token file the
// auth hook wrote, once validation is over. A missing token or an
// empty token is a no-op.
func RemoveChallenge(dir, token string) error {
	if token == "" {
		return nil
	}
	if !acmeTokenValid(token) {
		return fmt.Errorf("invalid ACME token %q", token)
	}
	if err := os.Remove(filepath.Join(dir, token)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// acmeTmpComment is the nft comment marking the temporary ACME
// :80 opening the pre hook inserts and the post hook removes.
const acmeTmpComment = "5gpn-acme-tmp"

// acmeTmpTables are the nft tables the pre/post hooks manage: the
// current fgpn table and the legacy inet filter table.
var acmeTmpTables = []string{"fgpn", "filter"}

// parseACMETmpHandles extracts the handles of the temporary ACME
// rules from an `nft -a list chain` listing: on each line carrying
// the 5gpn-acme-tmp comment, the field after the `handle` token.
func parseACMETmpHandles(listing string) []string {
	var handles []string
	for _, line := range strings.Split(listing, "\n") {
		if !strings.Contains(line, acmeTmpComment) {
			continue
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "handle" && i+1 < len(fields) {
				handles = append(handles, fields[i+1])
			}
		}
	}
	return handles
}

// removeACMETmpRules deletes every temporary ACME :80 rule from
// both tables. Failures are ignored (best-effort, as in the shell:
// every delete carried `|| true`).
func (m *Manager) removeACMETmpRules(ctx context.Context) {
	for _, tbl := range acmeTmpTables {
		out, err := m.exec().Run(ctx, "nft", "-a", "list", "chain", "inet", tbl, "input")
		if err != nil {
			continue
		}
		for _, h := range parseACMETmpHandles(out) {
			_, _ = m.exec().Run(ctx, "nft", "delete", "rule", "inet", tbl, "input", "handle", h)
		}
	}
}

// stampRenewFile writes the current unix time to path, best-effort
// (the shell's `date +%s > file 2>/dev/null || true`).
func stampRenewFile(path string) {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"), 0o644)
}

// hasStandaloneRenewal reports whether any stored renewal config
// still says `authenticator = standalone` — the only case where
// the pre hook stops the gateway to free :80 for certbot.
func hasStandaloneRenewal(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if m := authenticatorLine.FindSubmatch(raw); m != nil && string(m[1]) == "standalone" {
			return true
		}
	}
	return false
}

// RunPreHook is the certbot renewal pre hook, in Go: stamp the
// attempt file, remove any leftover temporary ACME rules, stop the
// gateway only while a standalone renewal config still exists
// (recording that in the renew state file so the post hook can
// restore it), then insert a temporary `tcp dport 80 accept` rule
// ahead of the public drop in both tables so the Let's Encrypt
// validator can reach the gateway's :80 challenge answer. On an
// insert failure the rules are removed again, a stopped gateway
// is restarted, the state file is cleared, and the error is
// returned — certbot then aborts the renewal instead of timing
// out against a closed :80.
func (m *Manager) RunPreHook(ctx context.Context) error {
	cfg := m.Config.withDefaults()
	stampRenewFile(filepath.Join(cfg.StateDir, "cert-renew-attempt"))
	m.removeACMETmpRules(ctx)
	stopped := false
	if hasStandaloneRenewal(cfg.RenewalDir) && m.services().IsActive(ctx, "5gpn-go") {
		_ = os.MkdirAll(filepath.Dir(cfg.RenewStatePath), 0o755)
		if err := os.WriteFile(cfg.RenewStatePath, []byte("stopped-by-certbot\n"), 0o644); err == nil {
			if err := m.services().Stop(ctx, "5gpn-go"); err == nil {
				stopped = true
			} else {
				_ = os.Remove(cfg.RenewStatePath)
			}
		}
	} else {
		_ = os.Remove(cfg.RenewStatePath)
	}
	restore := func() {
		m.removeACMETmpRules(ctx)
		if stopped {
			_ = m.services().Start(ctx, "5gpn-go")
		}
		_ = os.Remove(cfg.RenewStatePath)
	}
	for _, tbl := range acmeTmpTables {
		if _, err := m.exec().Run(ctx, "nft", "list", "chain", "inet", tbl, "input"); err != nil {
			continue
		}
		if _, err := m.exec().Run(ctx, "nft", "insert", "rule", "inet", tbl, "input",
			"tcp", "dport", "80", "accept", "comment", `"5gpn-acme-tmp"`); err != nil {
			restore()
			return fmt.Errorf("insert temporary ACME :80 rule in inet %s: %w", tbl, err)
		}
	}
	return nil
}

// RunPostHook is the certbot renewal post hook, in Go: stamp the
// finished file, remove the temporary ACME opening, and restart
// the gateway only if the pre hook stopped it — plus the fallback
// start when the service is down but no state file says why. It
// always returns nil: the shell exited 0 unconditionally, and a
// post hook failure must not mask the renewal outcome.
func (m *Manager) RunPostHook(ctx context.Context) error {
	cfg := m.Config.withDefaults()
	stampRenewFile(filepath.Join(cfg.StateDir, "cert-renew-finished"))
	m.removeACMETmpRules(ctx)
	if _, err := os.Stat(cfg.RenewStatePath); err == nil {
		_ = os.Remove(cfg.RenewStatePath)
		_ = m.services().Start(ctx, "5gpn-go")
	}
	if !m.services().IsActive(ctx, "5gpn-go") {
		_ = m.services().Start(ctx, "5gpn-go")
	}
	return nil
}

// RunRenewHook is the deploy hook, in Go (see hooks.go): resolve
// the live directory (domain file first, then the first live
// subdirectory) and copy fullchain.pem/privkey.pem to
// /etc/mosdns/certs/. It does NOT restart the gateway: the DoT
// KeyPair hot-loads the copied certificate within 30 seconds
// (P6). A restart here would drop live connections for no reason.
func (m *Manager) RunRenewHook(ctx context.Context) error {
	cfg := m.Config.withDefaults()
	liveDir := ""
	if domain, err := ReadDomainFile(cfg.DomainFile()); err == nil && domain != "" {
		if d, ok := resolveLiveDir(filepath.Join(cfg.LiveBaseDir, domain)); ok {
			liveDir = d
		}
	}
	if liveDir == "" {
		if domain, err := ReadDomainFile(cfg.MosdnsDomainFile); err == nil && domain != "" {
			if d, ok := resolveLiveDir(filepath.Join(cfg.LiveBaseDir, domain)); ok {
				liveDir = d
			}
		}
	}
	if liveDir == "" {
		entries, err := os.ReadDir(cfg.LiveBaseDir)
		if err == nil {
			for _, e := range entries {
				if e.IsDir() {
					liveDir = filepath.Join(cfg.LiveBaseDir, e.Name())
					break
				}
			}
		}
	}
	if liveDir == "" {
		return errors.New("No certificate live directory found")
	}
	if ok, err := m.copyCertificates(liveDir); err != nil {
		return err
	} else if !ok {
		return errors.New("certificate copy produced nothing")
	}
	// No restart: the DoT KeyPair hot-loads the new certificate
	// within 30 seconds (P6). A restart here would drop live
	// connections for no reason.
	return nil
}
