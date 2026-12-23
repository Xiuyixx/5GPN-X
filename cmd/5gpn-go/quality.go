package main

import (
	"context"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/install"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/netquality"
	"log"
	"path/filepath"
	"time"
)

// Attach callbacks before listeners start. Never persist domains or client IPs.
func monitorQuality(ctx context.Context, rt *install.Runtime, m *manage.Manager, limit int) {
	var dns netquality.Window
	if server := rt.DNS(); server != nil {
		server.OnUpstream = dns.Record
	}
	store := m.ExitStore()
	path := filepath.Join(filepath.Dir(store.Paths().LiveExitFile()), netquality.FileName)
	go func() {
		t := time.NewTicker(netquality.Interval)
		defer t.Stop()
		logged := false
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				total, breakdown := rt.Gateway().DialQuality()
				s := netquality.Snapshot{At: now, TCP: total, Breakdown: breakdown, DNS: dns.Summary()}
				s.Active, s.Capacity = rt.Gateway().ConnectionSlots()
				if server := rt.DNS(); server != nil {
					s.DNSOn = true
					s.Hits, s.Misses = server.CacheCounts()
				}
				if q := rt.QUICServer(); q != nil {
					v := q.Stats()
					s.QUICOn = true
					s.Sessions = v.SessionsActive
					s.Limit = limit
					s.DialErrors = v.DialError
					s.OverLimit = v.SessionLimit
					s.Truncated = v.Truncated
				}
				s.Exit, _ = store.LiveExit()
				name := s.Exit
				if name == egress.Local {
					name = egress.Direct
				}
				d, exists := rt.Registry().Get(name)
				s.Registered = exists
				if v, ok := d.(interface{ HasIPv6() bool }); ok {
					s.IPv6 = v.HasIPv6()
				}
				if err := s.Write(path); err != nil {
					if !logged {
						log.Printf("network quality: %v", err)
					}
					logged = true
				} else {
					logged = false
				}
			}
		}
	}()
}
