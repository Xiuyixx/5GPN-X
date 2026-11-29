package install

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestWaitGatewayHealthy (M7): the gateway health check requires
// the unit active AND a TCP listener on :853 — IsActive alone is
// not enough (a started-but-not-serving gateway used to pass the
// install / upgrade self-check).
func TestWaitGatewayHealthy(t *testing.T) {
	fx := testInstaller(t)
	fx.ins.HealthCheck = nil // use the real check, not the fixture stub
	fx.ins.HealthTimeout = 100 * time.Millisecond
	ctx := context.Background()
	// The unit is not active and nothing listens: unhealthy.
	if err := fx.ins.waitGatewayHealthy(ctx); err == nil {
		t.Fatal("waitGatewayHealthy should fail when the unit is inactive")
	}
	// Mark the unit active (as a successful Restart would).
	if err := fx.ctl.Restart(ctx, UnitGateway); err != nil {
		t.Fatal(err)
	}
	// Still nothing on :853: unhealthy.
	if err := fx.ins.waitGatewayHealthy(ctx); err == nil {
		t.Fatal("waitGatewayHealthy should fail when nothing listens on :853")
	}
	// A listener on :853: healthy.
	ln, err := net.Listen("tcp", "127.0.0.1:853")
	if err != nil {
		t.Skipf("cannot bind :853 in this environment: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	if err := fx.ins.waitGatewayHealthy(ctx); err != nil {
		t.Fatalf("waitGatewayHealthy with an active unit and a :853 listener: %v", err)
	}
	// Listener gone again: unhealthy.
	ln.Close()
	if err := fx.ins.waitGatewayHealthy(ctx); err == nil {
		t.Fatal("waitGatewayHealthy should fail after the :853 listener closes")
	}
}
