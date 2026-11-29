package service

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ANSI colours from install.sh: GREEN \033[0;32m, RED \033[0;31m, NC \033[0m.
// show_status used echo -e with these exact codes.
const (
	colorGreen = "\x1b[0;32m"
	colorRed   = "\x1b[0;31m"
	colorReset = "\x1b[0m"
)

const statusBorder = "=========================================="

// ServiceStatus is one unit's raw `systemctl is-active` state.
type ServiceStatus struct {
	// Unit is the unit name, e.g. "quic-proxy.service".
	Unit string
	// State is the raw is-active output ("active", "inactive", "failed",
	// "unknown", ...).
	State string
}

// PortStatus is one port's listening state as shown by show_status.
type PortStatus struct {
	// Port is the numeric port, e.g. 853.
	Port int
	// Proto is "tcp" or "udp".
	Proto string
	// Label is the human-readable purpose, e.g. "DoT".
	Label string
	// State is "listening", "not listening" or "unknown". UDP ports are
	// "unknown" under the default probe: UDP has no handshake, so a dial
	// cannot prove a listener exists.
	State string
}

// StatusReport is everything show_status prints.
type StatusReport struct {
	// Services are printed in order; socket units show "listening" when
	// active, services show "running".
	Services []ServiceStatus
	// TgBotPresent mirrors the shell check: the 5gpn-tgbot line is only
	// printed when list-unit-files contains 5gpn-tgbot.service. The Bot
	// status itself is the last entry of Services when present.
	TgBotPresent bool
	// Version is the 5gpn-go version string, e.g. "5gpn-go dev". Empty
	// omits the Version line (the shell original had no version line).
	Version string
	// Domain is printed only when non-empty (file ${CONF_DIR}/.domain).
	Domain string
	// PublicIP defaults to "N/A" when empty, as in the shell original.
	PublicIP string
	// CurrentExit defaults to "local" when empty.
	CurrentExit string
	// CacheSizeRaw is the raw /etc/mosdns/.cache_size content; empty means
	// the file is absent and the Mem profile line is omitted, as in the
	// shell original.
	CacheSizeRaw string
	// Ports is printed only when non-empty.
	Ports []PortStatus
}

// FormatStatusReport renders a StatusReport in the exact layout of
// show_status in services.sh: 42-'=' border, "Proxy Gateway Status"
// header, one "<unit>: <coloured state>" line per service, a blank line,
// Domain / Public IP / Egress exit, the optional Version and Mem profile
// lines, optional Port lines, and the closing border.
//
// Original lines are preserved verbatim:
//   - active service  -> "<unit>: \x1b[0;32mrunning\x1b[0m"
//   - active socket   -> "<unit>: \x1b[0;32mlistening\x1b[0m"
//   - other state     -> "<unit>: \x1b[0;31m<state>\x1b[0m"
//   - "Mem profile: low-memory (mosdns cache=<n>)" when cache <= 50000,
//     otherwise "standard".
func FormatStatusReport(r StatusReport) string {
	var b strings.Builder
	b.WriteString(statusBorder + "\n")
	b.WriteString("      Proxy Gateway Status\n")
	b.WriteString(statusBorder + "\n")
	for _, s := range r.Services {
		activeWord := "running"
		if strings.HasSuffix(s.Unit, ".socket") {
			activeWord = "listening"
		}
		if s.State == "active" {
			fmt.Fprintf(&b, "%s: %s%s%s\n", s.Unit, colorGreen, activeWord, colorReset)
		} else {
			fmt.Fprintf(&b, "%s: %s%s%s\n", s.Unit, colorRed, s.State, colorReset)
		}
	}
	b.WriteString("\n")
	if r.Domain != "" {
		fmt.Fprintf(&b, "Domain: %s\n", r.Domain)
	}
	publicIP := r.PublicIP
	if publicIP == "" {
		publicIP = "N/A"
	}
	fmt.Fprintf(&b, "Public IP: %s\n", publicIP)
	currentExit := r.CurrentExit
	if currentExit == "" {
		currentExit = "local"
	}
	fmt.Fprintf(&b, "Egress exit: %s\n", currentExit)
	if r.Version != "" {
		fmt.Fprintf(&b, "Version: %s\n", r.Version)
	}
	if r.CacheSizeRaw != "" {
		profile := "standard"
		if n, err := strconv.ParseInt(strings.TrimSpace(r.CacheSizeRaw), 10, 64); err == nil && n <= 50000 {
			profile = "low-memory"
		}
		fmt.Fprintf(&b, "Mem profile: %s (mosdns cache=%s)\n", profile, strings.TrimSpace(r.CacheSizeRaw))
	}
	for _, p := range r.Ports {
		switch p.State {
		case "listening":
			fmt.Fprintf(&b, "Port %d/%s (%s): %s%s%s\n", p.Port, p.Proto, p.Label, colorGreen, p.State, colorReset)
		case "not listening":
			fmt.Fprintf(&b, "Port %d/%s (%s): %s%s%s\n", p.Port, p.Proto, p.Label, colorRed, p.State, colorReset)
		default:
			fmt.Fprintf(&b, "Port %d/%s (%s): %s\n", p.Port, p.Proto, p.Label, p.State)
		}
	}
	b.WriteString(statusBorder + "\n")
	return b.String()
}

// PortProbeFunc reports one port's listening state. It returns
// ("listening"|"not listening"|"unknown", nil); an error is treated as
// "unknown" by the caller.
type PortProbeFunc func(ctx context.Context, proto, address string) (string, error)

// DefaultPortProbe dials TCP ports with a 200ms timeout. UDP ports return
// "unknown": without a handshake a dial cannot tell whether anything is
// listening, and this package must not claim otherwise.
func DefaultPortProbe(ctx context.Context, proto, address string) (string, error) {
	if proto != "tcp" {
		return "unknown", nil
	}
	d := net.Dialer{Timeout: 200 * time.Millisecond}
	conn, err := d.DialContext(ctx, proto, address)
	if err != nil {
		return "not listening", nil
	}
	conn.Close()
	return "listening", nil
}

// VersionFunc returns the 5gpn-go version string for the status report.
type VersionFunc func(ctx context.Context) (string, error)
