package egress

import (
	"fmt"
	"net"
	"sort"
	"strconv"

	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

// Exit is the metadata record for one egress exit: everything the
// management plane knows about it without running the data plane.
// Dialers themselves are NOT here: only direct and SOCKS5 have Go
// dialers today (see dial.go); the other 11 protocol dialers are
// M13's data-plane job. This record is what M13 will build dialers
// and sing-box outbounds from.
//
// The key is the exit name (the file basename under /var/lib/5gpn/exits
// and the current-exit value). It is NOT node.Parsed.Name: that is
// the URI fragment / hostname the share link carried, which may
// differ from the exit name the user chose at add time.
type Exit struct {
	// Name is the exit name (1-16 chars, see ValidateExitName).
	Name string
	// Type is the exits.sh .type vocabulary: shadowsocks, vmess,
	// trojan, vless, hysteria2, tuic, anytls, socks, http,
	// wireguard, router, direct.
	Type string
	// Server is the bare node hostname (URI exits) or the WireGuard
	// endpoint host.
	Server string
	// Port is the node port (0 when unknown, e.g. legacy entries).
	Port int
	// URI is the original proxy share URI, when the exit came from
	// one (also stored on disk as <name>.uri, 0600, as before).
	URI string
	// Parsed is the node.Parse result for URI exits; nil for
	// WireGuard / router exits. Serialised as JSON, it is exactly
	// what the new-format <name>.yaml file holds (see
	// internal/manage: the .yaml file no longer holds a mihomo
	// config, it holds this Parsed JSON).
	Parsed *node.Parsed
	// WireGuard is the parsed pgw-<name>.conf for WireGuard exits;
	// nil otherwise. It carries secrets (PrivateKey, PresharedKey):
	// never log an Exit wholesale.
	WireGuard *migrate.WireGuardExit
}

// Addr returns "host:port" for the exit, or "" when the endpoint is
// unknown.
func (e *Exit) Addr() string {
	if e.Server == "" || e.Port < 1 || e.Port > 65535 {
		return ""
	}
	return net.JoinHostPort(e.Server, strconv.Itoa(e.Port))
}

// InterfaceName returns the TUN device name for the exit
// (pgw-<name>, or pgw-<sha256[:11]> for long/Unicode names).
func (e *Exit) InterfaceName() string { return InterfaceName(e.Name) }

// Clone returns a shallow copy (Parsed / WireGuard pointers shared).
func (e *Exit) Clone() *Exit {
	if e == nil {
		return nil
	}
	out := *e
	return &out
}

// TypeForParsed maps a node.Parsed type (mihomo proxy vocabulary) to
// the exits.sh .type vocabulary: ss:// becomes "shadowsocks" and
// socks5:// becomes "socks"; every other scheme keeps its name.
func TypeForParsed(p *node.Parsed) string {
	if p == nil {
		return ""
	}
	switch p.Type {
	case "ss":
		return TypeShadowsocks
	case "socks5":
		return TypeSOCKS
	default:
		return p.Type
	}
}

// ExitFromParsed builds the metadata record for a URI exit named
// name from its parsed URI.
func ExitFromParsed(name string, p *node.Parsed) *Exit {
	if p == nil {
		return nil
	}
	return &Exit{
		Name:   name,
		Type:   TypeForParsed(p),
		Server: p.Server,
		Port:   p.Port,
		URI:    p.URI,
		Parsed: p,
	}
}

// ExitFromWireGuard builds the metadata record for a WireGuard exit
// from its parsed pgw-*.conf.
func ExitFromWireGuard(wg migrate.WireGuardExit) *Exit {
	return &Exit{
		Name:      wg.Name,
		Type:      TypeWireGuard,
		Server:    wg.Server,
		Port:      wg.Port,
		WireGuard: &wg,
	}
}

// RegisterParsed registers (or, via ReplaceParsed, replaces) the
// node.Parsed metadata for the exit named name. Registering metadata
// does NOT install a dialer: dialers for protocols other than direct
// and SOCKS5 do not exist yet (M13). Registering the same name twice
// is an error; use ReplaceParsed to update.
func (r *Registry) RegisterParsed(name string, p *node.Parsed) error {
	if p == nil {
		return fmt.Errorf("egress %q: parsed node is required", name)
	}
	return r.RegisterExit(ExitFromParsed(name, p))
}

// ReplaceParsed stores parsed node metadata for name, replacing any
// previous metadata (and any previous Parsed) for that name.
func (r *Registry) ReplaceParsed(name string, p *node.Parsed) error {
	if p == nil {
		return fmt.Errorf("egress %q: parsed node is required", name)
	}
	return r.ReplaceExit(ExitFromParsed(name, p))
}

// GetParsed returns the parsed node metadata for name.
func (r *Registry) GetParsed(name string) (*node.Parsed, bool) {
	e, ok := r.GetExit(name)
	if !ok || e.Parsed == nil {
		return nil, false
	}
	return e.Parsed, true
}

// RemoveParsed drops the parsed node metadata for name. If the exit
// record was a URI exit it is removed entirely; a WireGuard record
// keeps its WireGuard metadata but loses nothing (it never had a
// Parsed), so it is left untouched.
func (r *Registry) RemoveParsed(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.exits[name]; ok && e.Parsed != nil && e.WireGuard == nil {
		delete(r.exits, name)
	}
}

// RegisterWireGuard registers the parsed WireGuard metadata for a
// WireGuard exit. Registering the same name twice is an error; use
// ReplaceExit to update.
func (r *Registry) RegisterWireGuard(wg migrate.WireGuardExit) error {
	return r.RegisterExit(ExitFromWireGuard(wg))
}

// GetWireGuard returns the parsed WireGuard metadata for name.
func (r *Registry) GetWireGuard(name string) (migrate.WireGuardExit, bool) {
	e, ok := r.GetExit(name)
	if !ok || e.WireGuard == nil {
		return migrate.WireGuardExit{}, false
	}
	return *e.WireGuard, true
}

// RegisterExit registers metadata for one exit. The name must be a
// valid exit name (ValidateExitName) and must not already have
// metadata; use ReplaceExit to update.
func (r *Registry) RegisterExit(e *Exit) error {
	if e == nil || e.Name == "" {
		return fmt.Errorf("egress name and metadata are required")
	}
	if err := ValidateExitName(e.Name); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.exits[e.Name]; exists {
		return fmt.Errorf("egress %q already registered", e.Name)
	}
	r.exits[e.Name] = e.Clone()
	return nil
}

// ReplaceExit stores metadata for one exit, replacing any previous
// metadata for that name.
func (r *Registry) ReplaceExit(e *Exit) error {
	if e == nil || e.Name == "" {
		return fmt.Errorf("egress name and metadata are required")
	}
	if err := ValidateExitName(e.Name); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exits[e.Name] = e.Clone()
	return nil
}

// RemoveExit drops the metadata for name (dialer untouched; use
// Remove to drop a dialer).
func (r *Registry) RemoveExit(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.exits, name)
}

// GetExit returns a copy of the metadata for name.
func (r *Registry) GetExit(name string) (*Exit, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.exits[name]
	if !ok {
		return nil, false
	}
	return e.Clone(), true
}

// ListExits returns copies of all registered metadata, sorted by
// name.
func (r *Registry) ListExits() []*Exit {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.exits))
	for name := range r.exits {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]*Exit, 0, len(names))
	for _, name := range names {
		out = append(out, r.exits[name].Clone())
	}
	return out
}

// SyncMetadata replaces the whole metadata layer with exits (a
// snapshot typically taken from the on-disk exit store, e.g. after
// an add/delete/rename). Dialers are untouched. Passing nil clears
// the metadata layer.
func (r *Registry) SyncMetadata(exits []*Exit) error {
	next := make(map[string]*Exit, len(exits))
	for _, e := range exits {
		if e == nil || e.Name == "" {
			return fmt.Errorf("egress name and metadata are required")
		}
		if err := ValidateExitName(e.Name); err != nil {
			return err
		}
		if _, dup := next[e.Name]; dup {
			return fmt.Errorf("egress %q listed twice", e.Name)
		}
		next[e.Name] = e.Clone()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exits = next
	return nil
}
