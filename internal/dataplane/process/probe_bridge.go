package process

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
)

// ProbeBridge borrows a matching listener without adoption or supervision.
// If unavailable, use a private namespace: Add/Remove in the production
// directory can adopt, terminate and unlink another process's live bridge.
func (m *Manager) ProbeBridge(ctx context.Context, name string, mapped outbounds.Mapped) (string, func(), error) {
	if err := ValidateInstanceName(name); err != nil {
		return "", nil, err
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	m.mu.Lock()
	validate := m.validate
	m.mu.Unlock()
	if data, err := os.ReadFile(ConfigPathFor(m.ConfigDir(), name)); err == nil {
		if port := bridgeConfigPort(data); port > 0 {
			want, err := BridgeConfig([]outbounds.Mapped{mapped}, mapped.Tag(), port)
			if err != nil {
				return "", nil, err
			}
			if same, _ := bridgeConfigsEquivalent(want, data); same {
				cfg := m.base
				cfg.Name = name
				cfg.SocksPort = port
				cfg.ConfigPath = ConfigPathFor(m.ConfigDir(), name)
				inst, err := NewInstance(cfg)
				if err != nil {
					return "", nil, err
				}
				if probeSOCKS5(inst.SocksAddr()) {
					check, cancel := context.WithTimeout(ctx, 12*time.Second)
					defer cancel()
					if validate == nil {
						validate = func(c context.Context, i *Instance) error { return i.Validate(c) }
					}
					if err := validate(check, inst); err != nil {
						return "", nil, fmt.Errorf("verify live bridge %q: %w", name, err)
					}
					return inst.SocksAddr(), func() {}, nil
				}
			}
		}
	}
	dir, err := os.MkdirTemp("", "5gpn-probe-*")
	if err != nil {
		return "", nil, err
	}
	cfg := m.base
	cfg.Systemd = false
	cfg.ConfigDir = dir
	cfg.ConfigPath = ""
	cfg.LogDir = dir
	probe := NewManager(cfg).WithValidator(validate).WithIPv6Prober(func(context.Context, *Instance) bool { return false })
	probe.ports = m.ports
	inst, err := probe.Add(ctx, name, mapped)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	cleanup := sync.OnceFunc(func() { _ = probe.Remove(context.Background(), name); _ = os.RemoveAll(dir) })
	return inst.SocksAddr(), cleanup, nil
}
