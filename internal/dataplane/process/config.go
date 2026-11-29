package process

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/bridge"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
)

// BridgeConfig renders the sing-box configuration for one SOCKS5
// bridge instance: a loopback socks inbound on 127.0.0.1:<port> plus
// the mapped outbound/endpoint, with the route final pointing at
// the exit's tag. It delegates to bridge.Config
// (internal/dataplane/bridge), the canonical per-exit bridge config
// renderer — no TUN inbound, no sniff rule, no route rules, no
// rule-set (route (ii): routing lives in the Go layer and sing-box
// only dials what the SOCKS inbound hands it).
//
// The socks inbound is deliberately loopback-only (listen
// 127.0.0.1): the bridge must never be reachable from the LAN —
// only the Go takeover on this host dials it.
func BridgeConfig(mapped []outbounds.Mapped, final string, socksPort int) ([]byte, error) {
	if len(mapped) != 1 {
		return nil, fmt.Errorf("bridge config takes exactly one mapped exit, got %d", len(mapped))
	}
	if final == "" {
		return nil, fmt.Errorf("route final tag is required")
	}
	if tag := mapped[0].Tag(); tag != "" && tag != final {
		return nil, fmt.Errorf("route final %q does not match mapped tag %q", final, tag)
	}
	return bridge.Config(final, mapped[0], socksPort)
}

// BackupPath returns the rollback backup path for a config file.
func BackupPath(configPath string) string { return configPath + ".bak" }

// ApplyConfig atomically publishes newConfig for this instance,
// with the upgrade transaction semantics of main_upgrade /
// regen_smart: a failure must not destroy the running state.
//
//  1. newConfig must be valid JSON (sing-box configs are JSON);
//     an invalid blob is rejected before anything is touched.
//  2. The new config is written to a temp file in the same
//     directory and validated with `sing-box check`. On failure
//     the temp file is removed and the old config and the running
//     process are untouched.
//  3. On success the old config is backed up to <config>.bak and
//     the temp file is renamed into place (atomic), then the
//     instance is restarted (the SOCKS port is unchanged — only
//     the config file moves).
//  4. After the restart the instance must stay Running through a
//     grace period. If it crashes or the restart itself fails,
//     the backup is restored atomically and the instance is
//     restarted on the old config; the returned error reports
//     both the new-config failure and the rollback outcome.
//
// When the instance is not running, ApplyConfig only swaps the
// file (steps 1-3 without the restart): the next Start uses it.
func (in *Instance) ApplyConfig(ctx context.Context, newConfig []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(newConfig) == 0 {
		return fmt.Errorf("instance %q: new config is empty", in.cfg.Name)
	}
	if !json.Valid(newConfig) {
		return fmt.Errorf("instance %q: new config is not valid JSON; keeping running config", in.cfg.Name)
	}
	configPath := in.cfg.ConfigPath
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	oldConfig, oldExists := readIfExists(configPath)

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(newConfig); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := CheckConfig(ctx, in.cfg.BinaryPath, tmpName); err != nil {
		return fmt.Errorf("instance %q: new config failed sing-box check; keeping running config and process: %w", in.cfg.Name, err)
	}
	// Publish: back up the old config first, then rename in.
	if oldExists {
		if err := writeFileAtomic(BackupPath(configPath), oldConfig, 0o600); err != nil {
			return fmt.Errorf("instance %q: back up old config: %w", in.cfg.Name, err)
		}
	}
	if err := os.Rename(tmpName, configPath); err != nil {
		return fmt.Errorf("instance %q: publish new config: %w", in.cfg.Name, err)
	}
	if !in.Running() && in.State() != StateRestarting {
		// Not running: file swap is the whole update.
		return nil
	}
	if err := in.Restart(ctx); err != nil {
		return in.rollbackAfterRestartFailure(ctx, oldConfig, oldExists,
			fmt.Errorf("instance %q: restart with new config failed: %w", in.cfg.Name, err))
	}
	select {
	case <-time.After(in.cfg.GracePeriod):
	case <-ctx.Done():
		return in.rollbackAfterRestartFailure(ctx, oldConfig, oldExists,
			fmt.Errorf("instance %q: restart with new config cancelled", in.cfg.Name))
	}
	if in.State() != StateRunning {
		return in.rollbackAfterRestartFailure(ctx, oldConfig, oldExists,
			fmt.Errorf("instance %q: new config did not stay up (state %s, last exit: %v)", in.cfg.Name, in.State(), in.LastExit()))
	}
	return nil
}

// rollbackAfterRestartFailure restores the backed-up config file
// and restarts the instance on it. The returned error always
// reports the original failure and the rollback outcome, so the
// caller knows whether the old config is back in service.
func (in *Instance) rollbackAfterRestartFailure(ctx context.Context, oldConfig []byte, oldExists bool, cause error) error {
	configPath := in.cfg.ConfigPath
	if oldExists {
		if err := writeFileAtomic(configPath, oldConfig, 0o600); err != nil {
			return fmt.Errorf("%v; rollback failed to restore old config: %w", cause, err)
		}
	} else if err := os.Remove(configPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("%v; rollback failed to remove new config: %w", cause, err)
	}
	// The instance may be stopped or in a crash loop; Stop is
	// idempotent, then Start on the restored config.
	_ = in.Stop()
	if err := in.Start(ctx); err != nil {
		return fmt.Errorf("%v; rollback restarted old config but start failed: %w", cause, err)
	}
	return fmt.Errorf("%v; rolled back to previous config", cause)
}

func readIfExists(path string) ([]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}
