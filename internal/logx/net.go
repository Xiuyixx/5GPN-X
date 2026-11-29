package logx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// DefaultPublicIPServices are the three endpoints get_public_ip tries in
// order, each with a 10s timeout, exactly as in common.sh.
var DefaultPublicIPServices = []string{
	"https://api.ipify.org",
	"https://ifconfig.me",
	"https://icanhazip.com",
}

// PublicIPTimeout mirrors curl's --max-time 10 in get_public_ip.
const PublicIPTimeout = 10 * time.Second

// IPFetcher fetches the host's public IPv4 address from one service URL.
// It returns the trimmed response body; a non-200 status or an invalid
// (non-IPv4) body is an error so the caller moves on to the next service.
type IPFetcher interface {
	FetchIP(ctx context.Context, url string) (string, error)
}

// HTTPIPFetcher is the production IPFetcher: a plain HTTP GET with a 10s
// timeout, forced onto IPv4 (curl -4) via a tcp4-only dialer.
type HTTPIPFetcher struct {
	Client *http.Client
}

// NewHTTPIPFetcher builds an HTTPIPFetcher with PublicIPTimeout.
func NewHTTPIPFetcher() *HTTPIPFetcher {
	dialer := &net.Dialer{Timeout: PublicIPTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	return &HTTPIPFetcher{Client: &http.Client{Transport: transport, Timeout: PublicIPTimeout}}
}

// FetchIP implements IPFetcher.
func (f *HTTPIPFetcher) FetchIP(ctx context.Context, url string) (string, error) {
	client := f.Client
	if client == nil {
		client = NewHTTPIPFetcher().Client
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(body))
	if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
		return "", fmt.Errorf("%s: invalid IPv4 address %q", url, ip)
	}
	return ip, nil
}

var routeSrcRe = regexp.MustCompile(`\bsrc\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`)

// ParseRouteSrcIP extracts the source address from `ip route get 1.1.1.1`
// output, mirroring `grep -oP 'src \K[\d.]+'`. It returns "" when no src
// address is present.
func ParseRouteSrcIP(output string) string {
	m := routeSrcRe.FindStringSubmatch(output)
	if m == nil {
		return ""
	}
	return m[1]
}

// RouteSrcIPFallback is the get_public_ip fallback: the source address of
// the route to 1.1.1.1.
func RouteSrcIPFallback() (string, error) {
	out, err := exec.Command("ip", "route", "get", "1.1.1.1").Output()
	if err != nil {
		return "", err
	}
	return ParseRouteSrcIP(string(out)), nil
}

// GetPublicIPFrom mirrors get_public_ip: it tries each service URL in order
// through fetcher, then the fallback (normally RouteSrcIPFallback), and
// logs "Public IP detected: <ip>" on success. When nothing yields an
// address it logs the Shell version's error message and returns an error
// (the Shell version exits 1 there).
func GetPublicIPFrom(ctx context.Context, services []string, fetcher IPFetcher, fallback func() (string, error), logger *Logger) (string, error) {
	log := orDefault(logger)
	for _, url := range services {
		if ip, err := fetcher.FetchIP(ctx, url); err == nil && ip != "" {
			log.Infof("Public IP detected: %s", ip)
			return ip, nil
		}
	}
	if fallback != nil {
		if ip, err := fallback(); err == nil && ip != "" {
			log.Infof("Public IP detected: %s", ip)
			return ip, nil
		}
	}
	msg := "Failed to detect public IPv4 address. Please set PUBLIC_IP manually."
	log.Error(msg)
	return "", errors.New(msg)
}

// GetPublicIP is GetPublicIPFrom with the default services, a production
// HTTP fetcher and the `ip route` fallback.
func GetPublicIP(ctx context.Context, logger *Logger) (string, error) {
	return GetPublicIPFrom(ctx, DefaultPublicIPServices, NewHTTPIPFetcher(), RouteSrcIPFallback, logger)
}
