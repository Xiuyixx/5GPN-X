package install

import (
	"context"
	"fmt"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/bridge"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"os"
	"path/filepath"
	"strings"
)

// PrepareMihomo is run by the NEW ctl before a legacy Bot swaps binaries.
// Stage only the core and template: the old gateway remains the sole owner
// of its existing ports until the operator explicitly triggers the upgrade.
func (ins *Installer) PrepareMihomo(ctx context.Context) error {
	if err := ins.checkRoot(); err != nil {
		return err
	}
	release, err := ins.updateLock()
	if err != nil {
		return err
	}
	defer release()
	if err := ins.CheckUpgradePrereqs(); err != nil {
		return err
	}
	binary := filepath.Join(ins.Paths.BinDir(), "mihomo")
	unit := MihomoUnit(MihomoUnitConfig{Binary: binary, ConfigDir: ins.mihomoConfigDir()})
	path := filepath.Join(ins.Paths.SystemdDir, UnitMihomoTemplate)
	if old, err := os.ReadFile(path); err == nil && string(old) != unit {
		return fmt.Errorf("existing template differs: %s; review before migration", path)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Lstat(binary); os.IsNotExist(err) {
		if err := ins.installMihomo(ctx); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	v, err := process.InstalledVersion(ctx, binary)
	if err != nil {
		return err
	}
	if cmp, err := compareVersions(v, process.MihomoVersion); err != nil || cmp < 0 {
		return fmt.Errorf("Mihomo %s or newer is required", process.MihomoVersion)
	}
	if err := ins.checkNodeConfigs(ctx, binary); err != nil {
		return err
	}
	if err := ins.ensureRuntimeDirs(); err != nil {
		return err
	}
	return ins.Services.InstallUnit(ctx, UnitMihomoTemplate, unit)
}

func (ins *Installer) checkNodeConfigs(ctx context.Context, binary string) error {
	store := manage.NewExitStore(manage.ExitPaths{ConfDir: ins.Paths.ConfDir(), ExitsDir: ins.Paths.ExitsDir, WireGuardDir: ins.Paths.WireGuardDir})
	names, err := store.Names()
	if err != nil {
		return err
	}
	current, err := store.CurrentExit()
	if err != nil {
		return err
	}
	found := false
	dir, err := os.MkdirTemp("", "5gpn-check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, name := range names {
		if name == current {
			found = true
		}
		if name == "local" {
			continue
		}
		if err := process.ValidateInstanceName(name); err != nil {
			return err
		}
		e, err := store.LoadExit(name)
		if err != nil {
			return fmt.Errorf("read exit %q: %w", name, err)
		}
		data, warnings, err := bridge.ConfigForExit(name, e, process.DefaultSocksPortBase)
		if err != nil {
			return fmt.Errorf("map exit %q: %w", name, err)
		}
		if len(warnings) > 0 {
			ins.log().Warn(fmt.Sprintf("%s: %s", name, strings.Join(warnings, "; ")))
		}
		p := process.ConfigPathFor(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			return err
		}
		if err := process.CheckConfig(ctx, binary, p); err != nil {
			return fmt.Errorf("Mihomo rejected exit %q; migration stopped", name)
		}
	}
	if !found {
		return fmt.Errorf("current exit %q missing; migration stopped", current)
	}
	return nil
}
