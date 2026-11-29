package dns

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// This file ports the management functions of lib/dns.sh:
// configure_dns_upstreams, set_custom_dns, set_dot_domain and
// force_set_dot_domain. Filesystem roots are injectable (ConfDir /
// MosdnsDir) so tests can run against temp dirs; the production
// defaults are /opt/5gpn/etc and /etc/mosdns. External side effects
// (certificate issuance, iOS profile regeneration, gateway restart)
// are hooks: nil hooks run the production behaviour (systemctl
// restart 5gpn-go), tests inject fakes. Certificate issuance is
// owned by internal/cert (M8); SetDoTDomain requires a CertIssuer
// hook and refuses to run without one.
//
// P4 (F7): --set-dns no longer writes the mosdns state files
// (.remote_dns / .local_dns / .overseas_* / .sniproxy_dns), the
// sniproxy.conf resolver block, the QUIC remote-dns snapshot, or a
// rendered /etc/mosdns/config.yaml — no live process ever read any
// of them, so a --set-dns that "succeeded" changed nothing. It now
// writes the upstreams into the durable runtime config
// (5gpn-go.json: DNS.local_upstream / remote_upstream, plus the
// merged DNS.upstream the pipeline races over) and restarts the
// gateway, so the write path and the read path are the same file.

const (
	defaultDNSDistDir = "/etc/dnsdist"
)

var validDomainRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$`)

// IsValidDomain ports cert.sh is_valid_domain.
func IsValidDomain(domain string) bool { return validDomainRe.MatchString(domain) }

func defaultConfDir(dir string) string {
	if dir == "" {
		return DefaultConfDir
	}
	return dir
}

func defaultMosdnsDir(dir string) string {
	if dir == "" {
		return DefaultMosdnsDir
	}
	return dir
}

func writeStateFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content+"\n"), 0o644)
}

func readStateFileOrEmpty(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func restoreOrRemoveFile(path, old string) {
	if old != "" {
		_ = writeStateFile(path, old)
		return
	}
	_ = os.Remove(path)
}

func systemctlRestart(unit string) error {
	// Bounded: a wedged systemctl used to hang the --set-dns /
	// --set-dot-domain caller forever (no timeout at all).
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "restart", unit).Run()
}

// DefaultConfigPath is the durable runtime config --set-dns writes
// (the same file the gateway loads at startup).
const DefaultConfigPath = "/opt/5gpn/etc/5gpn-go.json"

// MergeUpstreams merges the domestic (local) and overseas (remote)
// lists into the single list the durable config keeps as
// DNS.upstream: domestic first, de-duplicated, order preserved.
// D29: the DoT race no longer reads this merged list (it races the
// domestic leg only); the merged list is kept for --set-dns
// display / diagnosis and for older binaries that still read it.
func MergeUpstreams(local, remote []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range append(append([]string{}, local...), remote...) {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

// ApplyUpstreamsToConfig writes remote + local upstreams into the
// durable runtime config at path: DNS.local_upstream /
// DNS.remote_upstream keep the split (so --set-dns and the Bot keep
// their two-field interface), and DNS.upstream is the merged list
// kept for display / older readers. D29: the DoT race reads the
// domestic leg (DNS.local_upstream), not the merged list. The
// config file must already exist (a missing file is an error, never
// silently invented — the installer owns first creation). The
// previous file bytes are returned so the caller can roll back if
// the apply step fails.
func ApplyUpstreamsToConfig(path string, remote, local []string) ([]byte, error) {
	if path == "" {
		path = DefaultConfigPath
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read runtime config %s: %w", path, err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("read runtime config %s: %w", path, err)
	}
	cfg.DNS.LocalUpstream = append([]string(nil), local...)
	cfg.DNS.RemoteUpstream = append([]string(nil), remote...)
	cfg.DNS.Upstream = MergeUpstreams(local, remote)
	if err := cfg.Save(path); err != nil {
		return nil, fmt.Errorf("write runtime config %s: %w", path, err)
	}
	return old, nil
}

// ReadUpstreamsFromConfig reads the upstream split back out of the
// durable runtime config. Missing lists fall back to the merged
// upstream list, then to the defaults, so a config written before
// the split existed still displays sensibly.
func ReadUpstreamsFromConfig(path string) (remote, local []string, err error) {
	if path == "" {
		path = DefaultConfigPath
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, nil, err
	}
	remote, local = cfg.DNS.RemoteUpstream, cfg.DNS.LocalUpstream
	if len(remote) == 0 && len(local) == 0 {
		if len(cfg.DNS.Upstream) > 0 {
			remote = append([]string(nil), cfg.DNS.Upstream...)
		} else {
			remote = append([]string(nil), DefaultRemoteUpstreams...)
			local = append([]string(nil), DefaultLocalUpstreams...)
		}
	}
	if len(local) == 0 {
		local = append([]string(nil), DefaultLocalUpstreams...)
	}
	if len(remote) == 0 {
		remote = append([]string(nil), DefaultRemoteUpstreams...)
	}
	return remote, local, nil
}

// ---------------------------------------------------------------------------
// configure_dns_upstreams
// ---------------------------------------------------------------------------

// UpstreamOptions configures ConfigureUpstreams. LookupEnv defaults
// to os.Getenv; Stdin defaults to os.Stdin (only consulted when
// PROMPT_DNS=1, mirroring the shell's -t 0 prompt).
type UpstreamOptions struct {
	ConfDir   string
	MosdnsDir string
	LookupEnv func(string) string
	Stdin     io.Reader
}

// UpstreamResult is the normalized upstream selection.
type UpstreamResult struct {
	Remote []string // bare IPs
	Local  []string // bare IPs
}

func (r UpstreamResult) RemoteString() string { return strings.Join(r.Remote, " ") }
func (r UpstreamResult) LocalString() string  { return strings.Join(r.Local, " ") }

// ConfigureUpstreams ports lib/dns.sh configure_dns_upstreams.
// Precedence for remote: REMOTE_DNS, DNS_UPSTREAMS, OVERSEAS_DNS,
// PRIVATE_OVERSEAS_DNS, SNIPROXY_DNS, then $MOSDNS_DIR/.remote_dns,
// then /etc/dnsdist/.remote_dns, then the default remote list.
// Local: LOCAL_DNS, then $MOSDNS_DIR/.local_dns, then
// /etc/dnsdist/.local_dns, then the default local list. With
// PROMPT_DNS=1 and a terminal stdin, an empty selection is prompted
// for. The result is written to five state files under ConfDir:
// .remote_dns, .local_dns, .overseas_dns, .overseas_private_dns and
// .overseas_public_dns (all holding the remote list except
// .local_dns). P7: the sixth file, .sniproxy_dns, is no longer
// written — the sniproxy is retired and nothing reads it. The
// SNIPROXY_DNS env name stays in the precedence list: an old
// operator's env still resolves, it just no longer lands in a
// sniproxy file.
func ConfigureUpstreams(opts UpstreamOptions) (UpstreamResult, error) {
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.Getenv
	}
	confDir := defaultConfDir(opts.ConfDir)
	mosdnsDir := defaultMosdnsDir(opts.MosdnsDir)

	remoteSelected := firstNonEmptyEnv(lookup, "REMOTE_DNS", "DNS_UPSTREAMS", "OVERSEAS_DNS", "PRIVATE_OVERSEAS_DNS", "SNIPROXY_DNS")
	if remoteSelected == "" {
		remoteSelected = readStateFileOrEmpty(filepath.Join(mosdnsDir, ".remote_dns"))
	}
	if remoteSelected == "" {
		remoteSelected = readStateFileOrEmpty(filepath.Join(defaultDNSDistDir, ".remote_dns"))
	}
	localSelected := lookup("LOCAL_DNS")
	if localSelected == "" {
		localSelected = readStateFileOrEmpty(filepath.Join(mosdnsDir, ".local_dns"))
	}
	if localSelected == "" {
		localSelected = readStateFileOrEmpty(filepath.Join(defaultDNSDistDir, ".local_dns"))
	}
	if remoteSelected == "" && lookup("PROMPT_DNS") == "1" {
		if v, err := promptLine(opts.Stdin, "国际 DNS remote [1.1.1.1,8.8.8.8,9.9.9.9]: "); err == nil {
			remoteSelected = v
		}
	}
	if localSelected == "" && lookup("PROMPT_DNS") == "1" {
		if v, err := promptLine(opts.Stdin, "国内 DNS local [101.226.4.6,218.30.118.6,180.76.76.76,119.29.29.29]: "); err == nil {
			localSelected = v
		}
	}
	if remoteSelected == "" {
		remoteSelected = strings.Join(DefaultRemoteUpstreams, " ")
	}
	if localSelected == "" {
		localSelected = strings.Join(DefaultLocalUpstreams, " ")
	}
	remote, err := NormalizeUpstreamIPs(remoteSelected)
	if err != nil {
		return UpstreamResult{}, err
	}
	local, err := NormalizeUpstreamIPs(localSelected)
	if err != nil {
		return UpstreamResult{}, err
	}
	result := UpstreamResult{Remote: remote, Local: local}
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		return UpstreamResult{}, err
	}
	remoteStr := result.RemoteString()
	for _, name := range []string{".remote_dns", ".overseas_dns", ".overseas_private_dns", ".overseas_public_dns"} {
		if err := writeStateFile(filepath.Join(confDir, name), remoteStr); err != nil {
			return UpstreamResult{}, err
		}
	}
	if err := writeStateFile(filepath.Join(confDir, ".local_dns"), result.LocalString()); err != nil {
		return UpstreamResult{}, err
	}
	return result, nil
}

func firstNonEmptyEnv(lookup func(string) string, names ...string) string {
	for _, name := range names {
		if v := lookup(name); v != "" {
			return v
		}
	}
	return ""
}

func promptLine(stdin io.Reader, prompt string) (string, error) {
	if stdin == nil {
		stdin = os.Stdin
	}
	if f, ok := stdin.(*os.File); ok {
		if st, err := f.Stat(); err != nil || st.Mode()&os.ModeCharDevice == 0 {
			return "", fmt.Errorf("stdin is not a terminal")
		}
	}
	fmt.Fprint(os.Stderr, prompt)
	var buf strings.Builder
	tmp := make([]byte, 1)
	for {
		n, err := stdin.Read(tmp)
		if n > 0 {
			if tmp[0] == '\n' {
				break
			}
			buf.WriteByte(tmp[0])
		}
		if err != nil {
			break
		}
	}
	return strings.TrimSpace(buf.String()), nil
}

// ---------------------------------------------------------------------------
// set_custom_dns
// ---------------------------------------------------------------------------

// CustomDNSOptions configures SetCustomDNS. ConfigPath is the
// durable runtime config to write ("" = DefaultConfigPath).
// Apply, when set, replaces the gateway restart that makes the new
// upstreams live; when nil, the production behaviour is
// `systemctl restart 5gpn-go`. There is no wa-shim hook:
// wa-shim.service is retired (REWRITE_PLAN §11) and nothing reads
// wa-shim.env any more (D15), so SetCustomDNS neither writes that
// file nor restarts that unit. There is also no mosdns/sniproxy
// step any more (P4/F7): the state files, the sniproxy.conf
// resolver block, the QUIC remote-dns snapshot and the rendered
// mosdns config.yaml were write-only — no live process read them.
type CustomDNSOptions struct {
	ConfDir    string
	MosdnsDir  string
	ConfigPath string
	Remote     string // required, comma/space separated
	Local      string // optional; empty = existing local list or default
	Apply      func() error
}

// SetCustomDNS ports lib/dns.sh set_custom_dns for the Go runtime:
// normalize both lists, write them into the durable runtime config
// (ApplyUpstreamsToConfig), then apply (restart the gateway) so the
// new upstreams take effect. If the apply step fails, the previous
// config file is restored and the error is reported.
func SetCustomDNS(opts CustomDNSOptions) (UpstreamResult, error) {
	if strings.TrimSpace(opts.Remote) == "" {
		return UpstreamResult{}, fmt.Errorf("usage: --set-dns <remote-dns> [local-dns]")
	}
	remote, err := NormalizeUpstreamIPs(opts.Remote)
	if err != nil {
		return UpstreamResult{}, err
	}
	configPath := opts.ConfigPath
	if configPath == "" {
		configPath = DefaultConfigPath
	}
	localInput := opts.Local
	if strings.TrimSpace(localInput) == "" {
		if _, local, err := ReadUpstreamsFromConfig(configPath); err == nil && len(local) > 0 {
			localInput = strings.Join(local, " ")
		}
		if localInput == "" {
			localInput = strings.Join(DefaultLocalUpstreams, " ")
		}
	}
	local, err := NormalizeUpstreamIPs(localInput)
	if err != nil {
		return UpstreamResult{}, err
	}
	result := UpstreamResult{Remote: remote, Local: local}

	old, err := ApplyUpstreamsToConfig(configPath, result.Remote, result.Local)
	if err != nil {
		return UpstreamResult{}, err
	}
	apply := opts.Apply
	if apply == nil {
		apply = func() error { return systemctlRestart("5gpn-go") }
	}
	if err := apply(); err != nil {
		// Roll back the config file; the gateway keeps running
		// with the old upstreams.
		_ = os.WriteFile(configPath, old, 0o600)
		return UpstreamResult{}, fmt.Errorf("gateway restart failed; DNS upstreams rolled back: %w", err)
	}
	return result, nil
}

// ---------------------------------------------------------------------------
// set_dot_domain / force_set_dot_domain
// ---------------------------------------------------------------------------

// DoTDomainOptions configures SetDoTDomain / ForceSetDoTDomain.
// CertIssuer is required for the non-force path (it is install_cert,
// owned by internal/cert in M8); Force skips issuance entirely.
// Apply, when set, replaces the gateway restart that makes the new
// domain live; when nil, the production behaviour is
// `systemctl restart 5gpn-go`. (P4: no mosdns re-render —
// /etc/mosdns/config.yaml is read by no process.)
// IOSRegenerator failures only warn (via OnWarn), never roll back.
type DoTDomainOptions struct {
	ConfDir        string
	MosdnsDir      string
	Domain         string
	Force          bool
	PublicIP       string
	LookupPublicIP func() (string, error)
	Resolve        func(domain string) ([]string, error)
	CertIssuer     func(domain string) error
	Apply          func() error
	IOSRegenerator func() error
	OnWarn         func(string)
}

// SetDoTDomain ports lib/dns.sh set_dot_domain: validate the domain,
// require it to resolve to this host's public IP, issue a certificate,
// write .domain under both ConfDir and MosdnsDir, drop
// .cert_basename, and restart the gateway (rollback on failure).
func SetDoTDomain(opts DoTDomainOptions) error {
	opts.Force = false
	return setDoTDomain(opts)
}

// ForceSetDoTDomain ports lib/dns.sh force_set_dot_domain: same as
// SetDoTDomain but the reachability check only warns and no new
// certificate is issued.
func ForceSetDoTDomain(opts DoTDomainOptions) error {
	opts.Force = true
	return setDoTDomain(opts)
}

func setDoTDomain(opts DoTDomainOptions) error {
	warn := opts.OnWarn
	if warn == nil {
		warn = func(string) {}
	}
	domain := strings.TrimSpace(opts.Domain)
	if domain == "" {
		return fmt.Errorf("usage: --set-dot-domain <domain>")
	}
	if !IsValidDomain(domain) {
		return fmt.Errorf("invalid domain: '%s'. Provide a fully-qualified domain like dns.example.com", domain)
	}
	publicIP := opts.PublicIP
	if publicIP == "" {
		lookup := opts.LookupPublicIP
		if lookup == nil {
			lookup = DefaultPublicIP
		}
		ip, err := lookup()
		if err != nil {
			return err
		}
		publicIP = ip
	}
	resolve := opts.Resolve
	if resolve == nil {
		resolve = DefaultResolveDomainA
	}
	resolved, _ := resolve(domain)
	resolves := false
	for _, ip := range resolved {
		if ip == publicIP {
			resolves = true
		}
	}
	if !resolves {
		joined := strings.Join(resolved, ",")
		if joined == "" {
			joined = "无"
		}
		if opts.Force {
			warn(fmt.Sprintf("%s 当前解析到 %s，不是本机 %s；按强制模式继续。", domain, joined, publicIP))
		} else {
			return fmt.Errorf("%s 当前解析到 %s，不是本机 %s\n请先把 A 记录指向本机公网 IP 后重试。", domain, joined, publicIP)
		}
	}
	if !opts.Force && opts.CertIssuer == nil {
		return fmt.Errorf("no CertIssuer configured: certificate issuance is owned by internal/cert (M8); wire it in before calling SetDoTDomain")
	}

	confDir := defaultConfDir(opts.ConfDir)
	mosdnsDir := defaultMosdnsDir(opts.MosdnsDir)
	confDomain := filepath.Join(confDir, ".domain")
	mosdnsDomain := filepath.Join(mosdnsDir, ".domain")
	certBasename := filepath.Join(confDir, ".cert_basename")
	oldConf := readStateFileOrEmpty(confDomain)
	oldMosdns := readStateFileOrEmpty(mosdnsDomain)
	oldBasename := readStateFileOrEmpty(certBasename)

	if !opts.Force {
		if err := opts.CertIssuer(domain); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(mosdnsDir, 0o755); err != nil {
		return err
	}
	if err := writeStateFile(confDomain, domain); err != nil {
		return err
	}
	if err := writeStateFile(mosdnsDomain, domain); err != nil {
		restoreOrRemoveFile(confDomain, oldConf)
		return err
	}
	_ = os.Remove(certBasename)

	apply := func() error {
		if opts.Apply != nil {
			return opts.Apply()
		}
		return systemctlRestart("5gpn-go")
	}
	if err := apply(); err != nil {
		restoreOrRemoveFile(confDomain, oldConf)
		restoreOrRemoveFile(mosdnsDomain, oldMosdns)
		restoreOrRemoveFile(certBasename, oldBasename)
		return fmt.Errorf("gateway restart failed; DoT domain rolled back: %w", err)
	}
	if opts.IOSRegenerator != nil {
		if err := opts.IOSRegenerator(); err != nil {
			warn("iOS profile regeneration failed")
		}
	}
	if opts.Force {
		warn("DoT domain forcibly updated without issuing a new certificate. Run --renew-cert after fixing certbot/port 80 issues.")
	}
	return nil
}

// DefaultResolveDomainA ports cert.sh resolve_domain_a_records: ask
// each public resolver for the A records, then fall back to the system
// resolver (getent ahostsv4 equivalent), de-duplicated, IPv4 only.
func DefaultResolveDomainA(domain string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(ip string) {
		if ip == "" || seen[ip] {
			return
		}
		if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}
	client := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	for _, resolver := range DefaultPublicResolvers {
		req := new(mdns.Msg)
		req.SetQuestion(mdns.Fqdn(domain), mdns.TypeA)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		resp, _, err := client.ExchangeContext(ctx, req, resolver+":53")
		cancel()
		if err != nil || resp == nil {
			continue
		}
		for _, rr := range resp.Answer {
			if a, ok := rr.(*mdns.A); ok {
				add(a.A.String())
			}
		}
	}
	if ips, err := net.LookupIP(domain); err == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				add(v4.String())
			}
		}
	}
	return out, nil
}

// DefaultPublicIP ports common.sh get_public_ip: ipify / ifconfig.me /
// icanhazip.com, then the local source address as a last resort.
func DefaultPublicIP() (string, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	for _, url := range []string{"https://api.ipify.org", "https://ifconfig.me", "https://icanhazip.com"} {
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if err != nil {
			continue
		}
		if ip := strings.TrimSpace(string(body)); net.ParseIP(ip) != nil && strings.Contains(ip, ".") {
			return ip, nil
		}
	}
	if ip := localSourceIP(); ip != "" {
		return ip, nil
	}
	return "", fmt.Errorf("failed to detect public IPv4 address. Please set PUBLIC_IP manually")
}

// localSourceIP is the address this host would use to reach the
// internet (the Go equivalent of `ip route get 1.1.1.1 ... src`).
// Moved here from the deleted render.go; DefaultPublicIP uses it
// as the last-resort fallback.
func localSourceIP() string {
	conn, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	return ""
}
