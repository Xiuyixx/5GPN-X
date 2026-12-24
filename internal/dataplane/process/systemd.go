package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

func (m *Manager) Managed() bool { return m.base.Systemd }
func (m *Manager) ctl() service.Systemctl {
	if m.systemctl != nil {
		return m.systemctl
	}
	return service.RealSystemctl{}
}
func unitFor(name string) string { return "5gpn-mihomo@" + InstanceID(name) + ".service" }

// Serialize configuration and port allocation across gateway, Bot and CLI.
func (m *Manager) lockUnits(ctx context.Context) (func(), error) {
	if err := os.MkdirAll(m.ConfigDir(), 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(m.ConfigDir())
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("invalid Mihomo config directory")
	}
	f, err := os.OpenFile(filepath.Join(m.ConfigDir(), ".units.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// EnsureUnit never adopts a foreign process. Systemd owns the node even when
// the gateway exits; a healthy unchanged node is not bounced on reload.
func (m *Manager) EnsureUnit(ctx context.Context, name string, mapped outbounds.Mapped) (*Instance, error) {
	if !m.Managed() {
		return nil, fmt.Errorf("systemd supervision disabled")
	}
	if err := ValidateInstanceName(name); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	unlock, err := m.lockUnits(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	path := ConfigPathFor(m.ConfigDir(), name)
	if info, e := os.Lstat(path); e == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular node config: %s", path)
	}
	old, err := os.ReadFile(path)
	exists := err == nil
	if !exists && !os.IsNotExist(err) {
		return nil, err
	}
	port := bridgeConfigPort(old)
	if exists && port == 0 {
		return nil, fmt.Errorf("invalid managed config %s", path)
	}
	if err := m.ResyncPorts(); err != nil {
		return nil, err
	}
	if !exists {
		port, err = m.ports.Allocate(name)
		if err != nil {
			return nil, err
		}
	}
	committed := false
	defer func() {
		if !exists && !committed {
			m.ports.Release(port)
		}
	}()
	data, err := BridgeConfig([]outbounds.Mapped{mapped}, mapped.Tag(), port)
	if err != nil {
		return nil, err
	}
	cfg := m.base
	cfg.Name = name
	cfg.ConfigPath = path
	cfg.SocksPort = port
	inst, err := NewInstance(cfg)
	if err != nil {
		return nil, err
	}
	ctl := m.ctl()
	unit := unitFor(name)
	active := ctl.Status(ctx, unit) == "active"
	if !exists && active {
		return nil, fmt.Errorf("%s active without managed configuration", unit)
	}
	same, _ := bridgeConfigsEquivalent(data, old)
	if !same {
		tmp, err := os.CreateTemp(m.ConfigDir(), ".candidate-*.yaml")
		if err != nil {
			return nil, err
		}
		defer os.Remove(tmp.Name())
		_, err = tmp.Write(data)
		closeErr := tmp.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if !cfg.SkipCheck {
			if err := CheckConfig(ctx, cfg.BinaryPath, tmp.Name()); err != nil {
				return nil, fmt.Errorf("mihomo rejected configuration for %s", name)
			}
		}
		if err := os.Rename(tmp.Name(), path); err != nil {
			return nil, err
		}
	}
	rollback := func(cause error) error {
		rb, stop := context.WithTimeout(context.Background(), 12*time.Second)
		defer stop()
		if !exists {
			if e := ctl.Disable(rb, unit, true); e != nil {
				return errors.Join(cause, e)
			}
			return errors.Join(cause, os.Remove(path))
		}
		if !same {
			if e := writeFileAtomic(path, old, 0600); e != nil {
				return errors.Join(cause, e)
			}
			if active {
				if err := ctl.Restart(rb, unit); err != nil {
					return errors.Join(cause, err)
				}
				if !probeSOCKS5WithRetry(inst.SocksAddr(), 3*time.Second) || ctl.Status(rb, unit) != "active" {
					return errors.Join(cause, errors.New("rollback listener not ready"))
				}
				return cause
			}
		}
		if !active {
			return errors.Join(cause, ctl.Stop(rb, unit))
		}
		return cause
	}
	if !active && !defaultPortProbe(port) {
		return nil, rollback(fmt.Errorf("node %s port %d already occupied", name, port))
	}
	if !active {
		err = ctl.Start(ctx, unit)
	} else if !same {
		err = ctl.Restart(ctx, unit)
	}
	if err != nil {
		return nil, rollback(fmt.Errorf("start %s: %w", unit, err))
	}
	if !probeSOCKS5WithRetry(inst.SocksAddr(), 3*time.Second) || ctl.Status(ctx, unit) != "active" {
		return nil, rollback(fmt.Errorf("%s SOCKS5 not ready", unit))
	}
	if !exists || !active || !same {
		if err = ctl.Enable(ctx, unit, false); err != nil {
			return nil, rollback(err)
		}
	}
	inst.state = StateRunning
	inst.startedAt = time.Now()
	inst.done = make(chan struct{})
	close(inst.done)
	inst.doneClosed = true
	m.mu.Lock()
	m.instances[name] = inst
	m.external[name] = true
	m.mu.Unlock()
	committed = true
	return inst, nil
}
func (m *Manager) removeUnit(ctx context.Context, name string) error {
	if err := ValidateInstanceName(name); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	unlock, err := m.lockUnits(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	path := ConfigPathFor(m.ConfigDir(), name)
	port := diskBridgePort(path)
	if port == 0 {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return ErrInstanceNotFound
		}
		return fmt.Errorf("invalid managed config %s", path)
	}
	if err := m.ctl().Disable(ctx, unitFor(name), true); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	m.ports.Release(port)
	m.mu.Lock()
	delete(m.instances, name)
	delete(m.external, name)
	m.mu.Unlock()
	return nil
}
