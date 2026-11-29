// Re-run protection (P7, 5gpn-next install.sh §1 + FGPN_FORCE_RECONFIG).
//
// A second run of the installer must only update the program and the
// systemd units: the runtime config is the operator's data, and
// re-generating it (new certificate, new DNS state, new iOS profile)
// would destroy a working gateway. read_existing_config() is the
// gate: it reads the key fields of the existing 5gpn-go.json, and a
// failure refuses to overwrite — exactly like 5gpn-next, which dies
// with "已有 config.json 但无法解析，拒绝覆盖" instead of guessing.
//
// FGPN_FORCE_RECONFIG=1 opts back into a full re-generation.
package install

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// ExistingConfig is the key fields read_existing_config() recovers
// from a previous install. A zero Domain means "no usable existing
// config" and the caller must not reuse it.
type ExistingConfig struct {
	Domain        string
	GatewayIP     string
	Final         string
	RemoteDNS     []string
	LocalDNS      []string
	BotConfigured bool
}

// runtimeConfigPath is the durable runtime config the installer
// owns (/opt/5gpn/etc/5gpn-go.json by default).
func (ins *Installer) runtimeConfigPath() string {
	return filepath.Join(ins.Paths.ConfDir(), "5gpn-go.json")
}

// forceReconfig reports whether FGPN_FORCE_RECONFIG=1 asks for a
// full re-generation of the configuration on a re-run.
func forceReconfig() bool {
	return os.Getenv("FGPN_FORCE_RECONFIG") == "1"
}

// ReadExistingConfig reads the key fields of an existing runtime
// config. It fails — and the caller must refuse to overwrite —
// when the file is missing, unparseable, or lacks the fields a
// re-run needs (a domain and a final egress). The domain lives in
// the sibling .domain file, not in the JSON; a missing .domain is
// the same failure. User input is never trusted over the file:
// the values returned here are what the re-run keeps.
func ReadExistingConfig(configPath string) (ExistingConfig, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return ExistingConfig{}, fmt.Errorf("read existing config %s: %w", configPath, err)
	}
	domain := ""
	if data, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), ".domain")); err == nil {
		domain = strings.TrimSpace(string(data))
	}
	if domain == "" {
		return ExistingConfig{}, fmt.Errorf("existing config %s has no domain (.domain is missing or empty); refusing to reuse", configPath)
	}
	if strings.TrimSpace(cfg.Final) == "" {
		return ExistingConfig{}, fmt.Errorf("existing config %s has no final egress; refusing to reuse", configPath)
	}
	return ExistingConfig{
		Domain:        domain,
		GatewayIP:     cfg.DNS.GatewayIP,
		Final:         cfg.Final,
		RemoteDNS:     append([]string(nil), cfg.DNS.RemoteUpstream...),
		LocalDNS:      append([]string(nil), cfg.DNS.LocalUpstream...),
		BotConfigured: cfg.Bot.Token != "",
	}, nil
}
