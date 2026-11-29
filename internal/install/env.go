package install

import (
	"fmt"
	"os"
	"strings"
)

// Locked versions. SINGBOX_VERSION is the live lock (spike §5,
// SHA256 pinned in internal/dataplane/process). The mihomo /
// mosdns locks are gone (U6): the Go installer never downloaded
// them, nothing installs or runs them, and keeping the constants
// only kept a monthly CI check watching two dead upstreams.
const (
	// (services.sh). The Go toolchain is still installed by the
	// installer because quic-proxy / 5gpn-go / 5gpn-ctl are built
	// from source on the host. It must satisfy go.mod's `go 1.23`
	// line (D29): 1.22.4 made `go build` try to download a newer
	// toolchain at build time (GOTOOLCHAIN=auto), which fails on an
	// offline or weak-network host. Keep in sync with
	// service.GoToolchainVersion.
	DefaultGoToolchainVersion = "1.23.12"
	// SingBoxVersion is the locked sing-box version (spike §5).
	SingBoxVersion = "1.14.5"
)

// Default upstream lists, identical to install.sh
// (DEFAULT_REMOTE_DNS / DEFAULT_LOCAL_DNS).
var (
	DefaultRemoteDNS = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}
	DefaultLocalDNS  = []string{"101.226.4.6", "218.30.118.6", "180.76.76.76", "119.29.29.29"}
)

// Env is the installer's environment, with the exact variable names
// install.sh documents. Lookup defaults to os.LookupEnv; tests pass
// a map-backed lookup instead of mutating process state.
type Env struct {
	// Domain is DOMAIN (required for install; the DoT domain).
	Domain string
	// CertExtraDomains is PGW_CERT_EXTRA_DOMAINS (comma or space
	// separated extra SANs on the same certificate; see
	// cert.Config.ExtraDomains).
	CertExtraDomains []string
	// Email is EMAIL (ACME contact; "" means admin@<domain>).
	Email string
	// NodeURI is PGW_NODE (an initial landing-node proxy URI,
	// e.g. ss://...; "" means no node at install time — one can
	// be added later in the Bot).
	NodeURI string
	// RemoteDNS / LocalDNS are REMOTE_DNS / LOCAL_DNS (comma or
	// space separated upstreams; empty means the defaults).
	RemoteDNS []string
	LocalDNS  []string
	// LowMem is LOWMEM ("" = unset, auto-detect by RAM; "1"/"yes"/
	// "true"/"on" force on, anything else forces off — see
	// internal/logx ResolveLowMem for the exact rule).
	LowMem    string
	LowMemSet bool
	// KeepCategories / DirectCategories are PGW_KEEP_CATEGORIES /
	// PGW_DIRECT_CATEGORIES (rules-import category folding inputs).
	KeepCategories   []string
	DirectCategories []string
	// TgBotToken / TgAdminIDs / TgStateFile are TG_BOT_TOKEN /
	// TG_ADMIN_IDS / TG_STATE_FILE.
	TgBotToken  string
	TgAdminIDs  string
	TgStateFile string
	// FirewallMode is FIREWALL_MODE (preserve | auto | managed;
	// "" = preserve).
	FirewallMode string
	// Tuning is PGW_TUNING (essential | performance; "" = essential).
	Tuning string
	// Commit is PGW_COMMIT (40-hex main commit for bootstrap; ""
	// means resolve main from the remote).
	Commit string
	// SourceDir is PGW_SRC_DIR ("" = DefaultSourceDir).
	SourceDir string
	// GoPrefix / GoConfig / GoOffset / GoEnable are PGW_GO_PREFIX /
	// PGW_GO_CONFIG / PGW_GO_OFFSET / PGW_GO_ENABLE (go-install.sh).
	GoPrefix string
	GoConfig string
	GoOffset string
	GoEnable bool
	// SwapEnable / SwapSize are SWAP_ENABLE / SWAP_SIZE.
	SwapEnable string
	SwapSize   string
}

// EmailOrDefault returns the ACME contact address, defaulting to
// admin@<domain> exactly as ${EMAIL:-admin@${DOMAIN}} in cert.sh.
func (e Env) EmailOrDefault() string {
	if e.Email != "" {
		return e.Email
	}
	return "admin@" + e.Domain
}

// Validate reports a missing DOMAIN and malformed option values.
// DOMAIN is required for a fresh install; non-interactive installs
// fail without it. The interactive prompt fills it in first —
// Installer.Install enforces DOMAIN after collectParams, not
// here — so this stays the full check for callers that need it.
func (e Env) Validate() error {
	if err := e.ValidateDomain(); err != nil {
		return err
	}
	return e.ValidateOptions()
}

// ValidateDomain reports a missing DOMAIN.
func (e Env) ValidateDomain() error {
	if e.Domain == "" {
		return fmt.Errorf("DOMAIN is required: set the DOMAIN environment variable to your fully-qualified domain")
	}
	return nil
}

// ValidateOptions reports malformed install option values
// (firewall mode, tuning). It does not check DOMAIN: Install
// enforces DOMAIN after the parameter-collection prompt has had
// its chance to fill it in, so an interactive run is not rejected
// before it can ask.
func (e Env) ValidateOptions() error {
	switch e.FirewallMode {
	case "", "preserve", "auto", "managed":
	default:
		return fmt.Errorf("FIREWALL_MODE must be preserve, auto or managed, got %q", e.FirewallMode)
	}
	switch e.Tuning {
	case "", "essential", "performance":
	default:
		return fmt.Errorf("PGW_TUNING must be essential or performance, got %q", e.Tuning)
	}
	return nil
}

type lookupFunc func(string) (string, bool)

// FromEnv reads the installer environment through lookup (nil means
// os.LookupEnv). It never fails on a missing DOMAIN — call
// Env.Validate for that — so callers can distinguish "no domain
// configured" from a malformed value.
func FromEnv(lookup lookupFunc) (Env, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	get := func(name string) string {
		v, _ := lookup(name)
		return v
	}
	env := Env{
		Domain:       get("DOMAIN"),
		Email:        get("EMAIL"),
		NodeURI:      get("PGW_NODE"),
		LowMem:       get("LOWMEM"),
		TgBotToken:   get("TG_BOT_TOKEN"),
		TgAdminIDs:   get("TG_ADMIN_IDS"),
		TgStateFile:  get("TG_STATE_FILE"),
		FirewallMode: get("FIREWALL_MODE"),
		Tuning:       get("PGW_TUNING"),
		Commit:       get("PGW_COMMIT"),
		SourceDir:    get("PGW_SRC_DIR"),
		GoPrefix:     get("PGW_GO_PREFIX"),
		GoConfig:     get("PGW_GO_CONFIG"),
		GoOffset:     get("PGW_GO_OFFSET"),
		SwapEnable:   get("SWAP_ENABLE"),
		SwapSize:     get("SWAP_SIZE"),
	}
	if _, ok := lookup("LOWMEM"); ok {
		env.LowMemSet = true
	}
	if v := get("REMOTE_DNS"); v != "" {
		env.RemoteDNS = splitList(v)
	} else {
		env.RemoteDNS = append([]string(nil), DefaultRemoteDNS...)
	}
	if v := get("LOCAL_DNS"); v != "" {
		env.LocalDNS = splitList(v)
	} else {
		env.LocalDNS = append([]string(nil), DefaultLocalDNS...)
	}
	if v := get("PGW_KEEP_CATEGORIES"); v != "" {
		env.KeepCategories = splitList(v)
	}
	if v := get("PGW_CERT_EXTRA_DOMAINS"); v != "" {
		env.CertExtraDomains = splitList(v)
	}
	if v := get("PGW_DIRECT_CATEGORIES"); v != "" {
		env.DirectCategories = splitList(v)
	}
	if v := get("PGW_GO_ENABLE"); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "yes", "true", "on":
			env.GoEnable = true
		}
	}
	return env, nil
}

func splitList(v string) []string {
	v = strings.ReplaceAll(v, ",", " ")
	return strings.Fields(v)
}
