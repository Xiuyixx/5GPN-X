package process

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Port allocation (NEXT_ALIGNMENT.md §2.4, 5gpn-next AddEgress):
// take the maximum port already in use + 1 — never derive from a
// count, because deleting an exit and re-adding it would then
// collide with a surviving instance — and then probe the candidate
// for actual idleness on 127.0.0.1, because a port that looks free
// in our own bookkeeping may be held by a process we do not own
// (e.g. an old instance that was never stopped: connecting to it
// would "validate" while traffic goes to the old node).

// PortAllocator hands out loopback SOCKS5 ports. It is safe for
// concurrent use.
type PortAllocator struct {
	mu    sync.Mutex
	base  int
	used  map[int]string // port -> instance name
	probe func(port int) bool
}

// NewPortAllocator returns an allocator starting at base (<=0
// means DefaultSocksPortBase, 7891).
func NewPortAllocator(base int) *PortAllocator {
	if base <= 0 {
		base = DefaultSocksPortBase
	}
	return &PortAllocator{base: base, used: map[int]string{}, probe: defaultPortProbe}
}

// defaultPortProbe reports whether port is free on 127.0.0.1 by
// briefly listening on it (5gpn-next freeLocalPort).
func defaultPortProbe(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// Allocate returns the next free port for name: max(used)+1 (or
// base when nothing is used), then the first actually-idle port
// from there, scanning at most 200 candidates. The port is marked
// used on return; Release frees it.
//
// The listen-probe runs outside the lock (L33): probing holds the
// allocator mutex while doing network I/O, serialising every
// concurrent Add. The candidate is re-checked under the lock
// before claiming, so a port taken by a concurrent Allocate in
// the meantime is skipped instead of double-allocated. A port
// stolen by a foreign process between probe and claim is still
// possible; Manager.Add's validation gate and Manager.Start's
// verifyListening catch that (a started bridge must answer
// SOCKS5 on its registered address).
func (a *PortAllocator) Allocate(name string) (int, error) {
	a.mu.Lock()
	start := a.base
	for p := range a.used {
		if p >= start {
			start = p + 1
		}
	}
	a.mu.Unlock()
	for p := start; p < start+200 && p <= 65535; p++ {
		if a.probe != nil && !a.probe(p) {
			continue
		}
		a.mu.Lock()
		if _, taken := a.used[p]; taken {
			a.mu.Unlock()
			continue
		}
		a.used[p] = name
		a.mu.Unlock()
		return p, nil
	}
	return 0, fmt.Errorf("no free SOCKS port from %d", start)
}

// Release frees port (a no-op when it was not allocated).
func (a *PortAllocator) Release(port int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.used, port)
}

// MarkUsed records port as used by name without probing (used when
// re-reading ports from on-disk configs, see ScanConfigDir).
func (a *PortAllocator) MarkUsed(port int, name string) {
	if port < 1 || port > 65535 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.used[port] = name
}

// Used returns a copy of the allocated ports.
func (a *PortAllocator) Used() map[int]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[int]string, len(a.used))
	for p, n := range a.used {
		out[p] = n
	}
	return out
}

// MaxUsed returns the highest allocated port, or 0 when none.
func (a *PortAllocator) MaxUsed() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	max := 0
	for p := range a.used {
		if p > max {
			max = p
		}
	}
	return max
}

// bridgeConfigPorts is the JSON shape ScanConfigDir reads: only the
// socks inbound listen_port matters.
type bridgeConfigPorts struct {
	Inbounds []struct {
		ListenPort int `json:"listen_port"`
	} `json:"inbounds"`
}

// ScanConfigDir returns the SOCKS listen ports found in the
// <name>.json bridge configs under dir, keyed by instance name
// (the file stem). Files that do not parse as bridge configs are
// skipped: they may belong to another tool, and a stale port
// reservation is safer than failing a resync. A missing directory
// yields no ports and no error.
func ScanConfigDir(dir string) (map[string]int, error) {
	out := map[string]int{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	names := []string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var cfg bridgeConfigPorts
		if err := json.Unmarshal(data, &cfg); err != nil {
			continue
		}
		for _, inb := range cfg.Inbounds {
			if inb.ListenPort >= 1 && inb.ListenPort <= 65535 {
				out[strings.TrimSuffix(name, ".json")] = inb.ListenPort
				break
			}
		}
	}
	return out, nil
}
