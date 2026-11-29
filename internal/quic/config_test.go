package quic

import (
	"testing"
	"time"
)

// ValidateServer is the only validation the in-process server
// needs (the old Validate, which required a DNSFile, belonged to
// the retired quic-proxy subprocess supervisor).
func TestConfigValidation(t *testing.T) {
	if err := (Config{Listen: ":443", MaxSessions: 512, IdleTimeout: time.Minute, MaxInitialPackets: 8, PendingTimeout: time.Second, ClientCIDRs: []string{"172.22.0.0/16"}}).ValidateServer(); err != nil {
		t.Fatal(err)
	}
	if err := (Config{}).ValidateServer(); err == nil {
		t.Fatal("empty config accepted")
	}
}
