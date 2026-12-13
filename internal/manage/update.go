package manage

import (
	"context"
	"fmt"
)

// Self-update seam (P5, 5gpn-next manage.CheckUpdate / ApplyUpdate /
// Rollback). The Manager only defines the interface and the
// transaction semantics; P7 implements the backend against
// internal/install (GitHub Release download + SHA check + health
// check with automatic rollback). With no backend wired, every
// method reports that updates are not enabled — the Manager never
// pretends an update happened.

// Release is one available release.
type Release struct {
	Tag   string `json:"tag"`
	Notes string `json:"notes,omitempty"`
	URL   string `json:"url,omitempty"`
}

// Updater is the self-update backend.
type Updater interface {
	// HasUpdate reports whether a newer release exists.
	HasUpdate(ctx context.Context) (bool, *Release, error)
	// Apply installs the given release tag and returns a human
	// readable result (the new version, or the rollback note).
	Apply(ctx context.Context, tag string) (string, error)
	// UpgradeSingBox upgrades only the sing-box binary to the
	// latest upstream release, for when 5GPN-X itself is already
	// current: sing-box ships on its own cadence, so a check for
	// updates must still be able to move it. Returns a human
	// readable result (the new version, the already-latest note,
	// or the rollback note).
	UpgradeSingBox(ctx context.Context) (string, error)
	// Rollback restores the given release tag.
	Rollback(ctx context.Context, tag string) (string, error)
	// Versions lists the releases that can be rolled back to,
	// newest first.
	Versions() []string
}

// SetUpdater installs the self-update backend (P7). Nil clears it.
func (m *Manager) SetUpdater(u Updater) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updater = u
}

func (m *Manager) updaterOrNil() Updater {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.updater
}

// CheckUpdate queries whether a new version exists.
func (m *Manager) CheckUpdate(ctx context.Context) (bool, *Release, error) {
	u := m.updaterOrNil()
	if u == nil {
		return false, nil, fmt.Errorf("update is not enabled")
	}
	return u.HasUpdate(ctx)
}

// ApplyUpdate installs the given release tag.
func (m *Manager) ApplyUpdate(ctx context.Context, tag string) (string, error) {
	u := m.updaterOrNil()
	if u == nil {
		return "", fmt.Errorf("update is not enabled")
	}
	return u.Apply(ctx, tag)
}

// UpgradeSingBox upgrades only the sing-box binary to the latest
// upstream release (5GPN-X itself is already current).
func (m *Manager) UpgradeSingBox(ctx context.Context) (string, error) {
	u := m.updaterOrNil()
	if u == nil {
		return "", fmt.Errorf("update is not enabled")
	}
	return u.UpgradeSingBox(ctx)
}

// Rollback restores the given release tag.
func (m *Manager) Rollback(ctx context.Context, tag string) (string, error) {
	u := m.updaterOrNil()
	if u == nil {
		return "", fmt.Errorf("update is not enabled")
	}
	return u.Rollback(ctx, tag)
}

// RollbackVersions lists the releases that can be rolled back to.
// Nil when no updater is wired.
func (m *Manager) RollbackVersions() []string {
	u := m.updaterOrNil()
	if u == nil {
		return nil
	}
	return u.Versions()
}
