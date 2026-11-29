package manage

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// ipEchoURLs are the public IP-echo services, in try order (the
// same three the Bot's old direct probe used).
var ipEchoURLs = []string{"https://api.ipify.org", "https://ifconfig.me/ip", "https://ipinfo.io/ip"}

// ExitIP probes the current default exit's real egress IP (fix11).
// The old Bot probe dialed the echo service directly from the Bot
// process, so it always returned the server's own IP even
// while a proxy exit was the default -- the display lied about
// which egress the traffic actually used. ExitIP dials through
// the CURRENT exit instead:
//
//   - local: direct dial (the server IP is the egress IP).
//   - named exit with a running bridge in this process
//     (bridgeAddr, gateway/ctl): dial through that bridge.
//   - named exit without a running bridge (Bot process): start a
//     temporary bridge (the fix10 AddBridgeVerifier pattern),
//     dial through it, tear it down.
//
// It returns "" (undetermined) plus an error when the egress IP
// could not be determined. Callers must display "未确定" in that
// case and must NOT fall back to the server IP: a silent server
// IP next to a proxy default is exactly the lie fix11 removes.
func (m *Manager) ExitIP(ctx context.Context) (string, error) {
	cur, _ := m.ExitStore().CurrentExit()
	switch cur {
	case "", egress.Local, egress.Direct, "direct":
		return probeIPEchoDirect(ctx)
	}
	if bridgeAddr := m.bridgeAddrResolver(); bridgeAddr != nil {
		if addr, ok := bridgeAddr(cur); ok && addr != "" {
			return probeIPEchoViaSocks(ctx, addr)
		}
	}
	exit, err := m.ExitStore().LoadExit(cur)
	if err != nil {
		return "", err
	}
	addr, teardown, err := tempBridgeSOCKS(ctx, exit)
	if err != nil {
		return "", err
	}
	defer teardown()
	return probeIPEchoViaSocks(ctx, addr)
}

// probeIPEchoDirect fetches the egress IP with a plain HTTPS GET
// (no proxy): correct only when the current exit is local.
func probeIPEchoDirect(ctx context.Context) (string, error) {
	client := &http.Client{Timeout: 2 * time.Second}
	for _, u := range ipEchoURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		ip := readIPBody(resp)
		resp.Body.Close()
		if ip != "" {
			return ip, nil
		}
	}
	return "", fmt.Errorf("no IP-echo service answered directly")
}

// probeIPEchoViaSocks fetches the egress IP through the SOCKS5
// bridge at addr: the echo service sees the exit's egress IP,
// not the server IP.
func probeIPEchoViaSocks(ctx context.Context, addr string) (string, error) {
	dialer := egress.NewSOCKS5Dialer(addr)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
			return dialer.DialContext(ctx, target)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	for _, u := range ipEchoURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		ip := readIPBody(resp)
		resp.Body.Close()
		if ip != "" {
			return ip, nil
		}
	}
	return "", fmt.Errorf("no IP-echo service answered through %s", addr)
}

// readIPBody reads an IP-echo response body and returns the IP it
// carries, or "" when it is not a parseable IPv4 address.
func readIPBody(resp *http.Response) string {
	buf := make([]byte, 64)
	n, _ := io.ReadFull(resp.Body, buf)
	_, _ = io.Copy(io.Discard, resp.Body)
	if ip := net.ParseIP(strings.TrimSpace(string(buf[:n]))); ip != nil && ip.To4() != nil {
		return ip.String()
	}
	return ""
}

// tempBridgeSOCKS starts a temporary sing-box bridge for exit and
// returns its loopback SOCKS5 address plus a teardown function
// (same pattern as fix10 AddBridgeVerifier, but returning the
// address so the caller can dial through the bridge). The
// manager's registration gate already proved real data flow, so a
// returned address is a proven-working bridge. The caller must
// call teardown; it is best-effort.
func tempBridgeSOCKS(ctx context.Context, exit *egress.Exit) (addr string, teardown func(), err error) {
	mapped, err := outbounds.FromExit(exit.Name, exit)
	if err != nil {
		return "", nil, fmt.Errorf("exit %q cannot be bridged (no bridge mapping): %w", exit.Name, err)
	}
	mgr := process.NewManager(process.Config{})
	inst, err := mgr.Add(ctx, exit.Name, mapped)
	if err != nil {
		return "", nil, err
	}
	addr = inst.SocksAddr()
	if addr == "" {
		_ = mgr.Remove(ctx, exit.Name)
		return "", nil, fmt.Errorf("temp bridge for %q has no SOCKS5 address", exit.Name)
	}
	return addr, func() { _ = mgr.Remove(ctx, exit.Name) }, nil
}
