package egress

import (
	"fmt"
	"sync"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// Registry owns runtime dialers for all configured egresses, plus
// the metadata layer (node.Parsed / WireGuard) that M13 builds
// dialers and data-plane outbounds from. Dialers and metadata are
// tracked separately on purpose: metadata exists for all 13 URI
// schemes + WireGuard today, while Go dialers exist only for direct
// and SOCKS5 until M13 implements the rest.
type Registry struct {
	mu      sync.RWMutex
	dialers map[string]Dialer
	exits   map[string]*Exit
}

func NewRegistry() *Registry {
	return &Registry{dialers: map[string]Dialer{}, exits: map[string]*Exit{}}
}
func (r *Registry) Register(name string, dialer Dialer) error {
	if name == "" || dialer == nil {
		return fmt.Errorf("egress name and dialer are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.dialers[name]; exists {
		return fmt.Errorf("egress %q already registered", name)
	}
	r.dialers[name] = dialer
	return nil
}
func (r *Registry) Replace(name string, dialer Dialer) error {
	if name == "" || dialer == nil {
		return fmt.Errorf("egress name and dialer are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dialers[name] = dialer
	return nil
}
func (r *Registry) Remove(name string) { r.mu.Lock(); defer r.mu.Unlock(); delete(r.dialers, name) }
func (r *Registry) Get(name string) (Dialer, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.dialers[name]
	return d, ok
}

// Direct returns the DIRECT dialer, or a fresh direct dialer when
// none is registered (probe / diagnostics must never fail for lack
// of a registered DIRECT entry).
func (r *Registry) Direct() Dialer {
	if d, ok := r.Get(Direct); ok {
		return d
	}
	return NewDirectDialer()
}

// HasProxy reports whether any non-DIRECT dialer is registered —
// i.e. whether a proxy decision can actually land on a node, as
// opposed to falling back to the gateway host.
func (r *Registry) HasProxy() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for name := range r.dialers {
		if name != Direct {
			return true
		}
	}
	return false
}
func (r *Registry) Sync(cfg config.Config) error {
	for _, e := range cfg.Egress {
		if _, ok := r.Get(e.Name); !ok {
			return fmt.Errorf("egress %q has no runtime dialer", e.Name)
		}
	}
	return nil
}
