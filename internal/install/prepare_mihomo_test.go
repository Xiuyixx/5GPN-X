package install

import (
	"context"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPrepareMihomoWithoutSwitch(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	p := ins.Paths
	writeFile(t, filepath.Join(p.ConfDir(), ".domain"), "dns.example.test")
	writeFile(t, ins.runtimeConfigPath(), "{}")
	s := manage.NewExitStore(manage.ExitPaths{ConfDir: p.ConfDir(), ExitsDir: p.ExitsDir, WireGuardDir: p.WireGuardDir})
	if err := s.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddExitURI("tokyo", testSSURI); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.BinDir(), 0755); err != nil {
		t.Fatal(err)
	}
	binary := writeStub(t, p.BinDir())
	if err := ins.PrepareMihomo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fx.ctl.active) != 0 {
		t.Fatal("preparation started services")
	}
	if _, err := os.Stat(filepath.Join(p.SystemdDir, UnitMihomoTemplate)); err != nil {
		t.Fatal(err)
	}
	if err := CheckMihomoLayout(binary, filepath.Join(p.SystemdDir, "missing")); err == nil {
		t.Fatal("missing template accepted")
	}
	if err := os.WriteFile(filepath.Join(p.SystemdDir, UnitMihomoTemplate), []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ins.PrepareMihomo(context.Background()); err == nil {
		t.Fatal("overwrote foreign template")
	}
}

func TestMihomoTemplateVerify(t *testing.T) {
	tool, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze unavailable")
	}
	dir := t.TempDir()
	unit := filepath.Join(dir, UnitMihomoTemplate)
	if err := os.WriteFile(unit, []byte(MihomoUnit(MihomoUnitConfig{Binary: "/bin/true", ConfigDir: dir})), 0644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(tool, "verify", unit).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
}
