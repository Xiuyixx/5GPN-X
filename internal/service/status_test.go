package service

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormatStatusReportGolden(t *testing.T) {
	report := StatusReport{
		Services: []ServiceStatus{
			{Unit: "5gpn-go.service", State: "active"},
			{Unit: "quic-proxy.service", State: "inactive"},
			{Unit: "5gpn-ios-profile.socket", State: "active"},
			{Unit: "5gpn-tgbot.service", State: "failed"},
		},
		TgBotPresent: true,
		Domain:       "dns.example.com",
		PublicIP:     "203.0.113.7",
		CurrentExit:  "smart",
		CacheSizeRaw: "40000",
		Version:      "5gpn-go dev",
		Ports: []PortStatus{
			{Port: 853, Proto: "tcp", Label: "DoT", State: "listening"},
			{Port: 443, Proto: "udp", Label: "QUIC", State: "unknown"},
		},
	}
	want := "==========================================\n" +
		"      Proxy Gateway Status\n" +
		"==========================================\n" +
		"5gpn-go.service: \x1b[0;32mrunning\x1b[0m\n" +
		"quic-proxy.service: \x1b[0;31minactive\x1b[0m\n" +
		"5gpn-ios-profile.socket: \x1b[0;32mlistening\x1b[0m\n" +
		"5gpn-tgbot.service: \x1b[0;31mfailed\x1b[0m\n" +
		"\n" +
		"Domain: dns.example.com\n" +
		"Public IP: 203.0.113.7\n" +
		"Egress exit: smart\n" +
		"Version: 5gpn-go dev\n" +
		"Mem profile: low-memory (mosdns cache=40000)\n" +
		"Port 853/tcp (DoT): \x1b[0;32mlistening\x1b[0m\n" +
		"Port 443/udp (QUIC): unknown\n" +
		"==========================================\n"
	if got := FormatStatusReport(report); got != want {
		t.Fatalf("status output differs:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestFormatStatusReportDefaultsMatchOriginal(t *testing.T) {
	// With no domain file, no public IP, no current-exit and no cache
	// file, the output is the shell original's shape: Domain omitted,
	// "Public IP: N/A", "Egress exit: local", no Mem profile line.
	got := FormatStatusReport(StatusReport{
		Services: []ServiceStatus{{Unit: "5gpn-go.service", State: "unknown"}},
	})
	if strings.Contains(got, "Domain:") {
		t.Fatalf("domain line should be omitted when unset:\n%s", got)
	}
	for _, want := range []string{
		"5gpn-go.service: \x1b[0;31munknown\x1b[0m\n",
		"Public IP: N/A\n",
		"Egress exit: local\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("status missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Mem profile:") || strings.Contains(got, "Version:") {
		t.Fatalf("optional lines should be omitted when unset:\n%s", got)
	}
	// Cache above the 50000 threshold is "standard", as in the shell.
	got = FormatStatusReport(StatusReport{CacheSizeRaw: "500000"})
	if !strings.Contains(got, "Mem profile: standard (mosdns cache=500000)") {
		t.Fatalf("mem profile wrong:\n%s", got)
	}
}

func TestCollectStatus(t *testing.T) {
	fake := newFakeSystemctl()
	fake.states[UnitGoRuntime] = "active"
	// A legacy quic-proxy unit may still report a state on an
	// upgraded host; status must not list it (D04).
	fake.states[UnitQUICProxy] = "active"
	fake.states[UnitIOSSocket] = "active"
	fake.states[UnitTgBot] = "inactive"
	fake.unitFiles[UnitTgBot] = true
	m, root := testManager(t, fake)
	if err := os.MkdirAll(filepath.Join(root, "5gpn", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "5gpn", "etc", ".domain"), []byte("dns.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "5gpn", "etc", "current-exit"), []byte("smart\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cache_size"), []byte("500000"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.WithVersionFunc(func(ctx context.Context) (string, error) { return "5gpn-go dev", nil })
	m.WithPortProbe(func(ctx context.Context, proto, address string) (string, error) {
		if proto == "udp" {
			return "unknown", nil
		}
		return "listening", nil
	})
	report := m.CollectStatus(context.Background())
	if len(report.Services) != 3 {
		t.Fatalf("services = %d, want 3 (go, ios socket, tgbot)", len(report.Services))
	}
	for _, s := range report.Services {
		// D04: the retired quic-proxy.service must never appear,
		// even when systemctl still reports a state for it.
		if s.Unit == UnitQUICProxy {
			t.Fatalf("retired %s must not be listed in status", UnitQUICProxy)
		}
	}
	if report.Domain != "dns.example.com" || report.CurrentExit != "smart" || report.Version != "5gpn-go dev" {
		t.Fatalf("report = %+v", report)
	}
	if report.CacheSizeRaw != "500000" {
		t.Fatalf("cache = %q", report.CacheSizeRaw)
	}
	if len(report.Ports) != 4 {
		t.Fatalf("ports = %d, want 4", len(report.Ports))
	}
	// D05: TCP :443 is the Gateway TLS listener, not the retired
	// WhatsApp shim; UDP :443 stays QUIC.
	for _, p := range report.Ports {
		if p.Port == QUICPort && p.Proto == "tcp" && p.Label != "Gateway" {
			t.Fatalf("TCP :443 label = %q, want Gateway", p.Label)
		}
		if strings.Contains(p.Label, "WhatsApp") {
			t.Fatalf("port label still mentions WhatsApp: %+v", p)
		}
	}
	out := FormatStatusReport(report)
	for _, want := range []string{
		"5gpn-go.service: \x1b[0;32mrunning\x1b[0m",
		"5gpn-ios-profile.socket: \x1b[0;32mlistening\x1b[0m",
		"5gpn-tgbot.service: \x1b[0;31minactive\x1b[0m",
		"Mem profile: standard (mosdns cache=500000)",
		"Port 443/tcp (Gateway): \x1b[0;32mlistening\x1b[0m",
		"Port 443/udp (QUIC): unknown",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestDefaultPortProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	state, err := DefaultPortProbe(context.Background(), "tcp", addr)
	if err != nil || state != "listening" {
		t.Fatalf("open tcp port = %q, %v, want listening", state, err)
	}
	ln.Close()
	// Re-probe the now-closed port.
	state, err = DefaultPortProbe(context.Background(), "tcp", addr)
	if err != nil || state != "not listening" {
		t.Fatalf("closed tcp port = %q, %v, want not listening", state, err)
	}
	state, err = DefaultPortProbe(context.Background(), "udp", addr)
	if err != nil || state != "unknown" {
		t.Fatalf("udp port = %q, %v, want unknown", state, err)
	}
}

func TestFormatStatusReportBorderLength(t *testing.T) {
	// The shell original's border is 42 '=' characters.
	if len(statusBorder) != 42 {
		t.Fatalf("border length = %d, want 42", len(statusBorder))
	}
}
