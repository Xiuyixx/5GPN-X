package egress

import (
	"net"
	"net/netip"
	"testing"
)

func TestIsSelfTakeover(t *testing.T) {
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	SetGatewayIP(net.ParseIP("203.0.113.10"))
	SetGatewayHost("gw.example.test")
	for _, addr := range []string{
		"203.0.113.10:80", "203.0.113.10:443", "203.0.113.10:853",
		"gw.example.test:443", "GW.Example.Test.:80",
	} {
		if !IsSelfTakeover(addr) {
			t.Errorf("IsSelfTakeover(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{
		// Other ports cannot loop back into the takeover path.
		"203.0.113.10:8443", "203.0.113.10:22", "gw.example.test:8080",
		// Other hosts are not the gateway.
		"198.51.100.1:443", "example.com:443",
		// Unparseable / missing port.
		"203.0.113.10", "203.0.113.10:notaport",
	} {
		if IsSelfTakeover(addr) {
			t.Errorf("IsSelfTakeover(%q) = true, want false", addr)
		}
	}
}

func TestIsPublicAddr(t *testing.T) {
	public := []string{"8.8.8.8", "2001:4860:4860::8888", "93.184.216.34"}
	for _, s := range public {
		if !IsPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("IsPublicAddr(%s) = false, want true", s)
		}
	}
	nonPublic := []string{
		"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "172.16.0.1",
		"169.254.169.254", "0.0.0.0", "224.0.0.1", "100.64.0.1",
		"198.18.0.1", "240.0.0.1", "fe80::1",
	}
	for _, s := range nonPublic {
		if IsPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("IsPublicAddr(%s) = true, want false", s)
		}
	}
}
