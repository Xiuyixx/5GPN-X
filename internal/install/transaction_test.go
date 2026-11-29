package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/service"
)

func TestUpgradeTransactionRollbackRestores(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "5gpn")
	conf := filepath.Join(base, "etc")
	bin := filepath.Join(base, "bin")
	keep := filepath.Join(conf, "5gpn.yaml")
	writeFile(t, keep, "version: old\n")
	writeFile(t, filepath.Join(conf, "delete-me"), "gone after upgrade\n")
	writeFile(t, filepath.Join(bin, "5gpn-go"), "old binary\n")

	txn, err := NewUpgradeTransaction(base, []string{conf, bin})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the upgrade: modify a file, delete a file, add a file.
	writeFile(t, keep, "version: new\n")
	if err := os.Remove(filepath.Join(conf, "delete-me")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(conf, "added"), "new file\n")

	var reloaded []string
	var restarted []string
	err = txn.Rollback(context.Background(),
		func(ctx context.Context) error { reloaded = append(reloaded, "daemon-reload"); return nil },
		func(ctx context.Context, unit string) error { restarted = append(restarted, unit); return nil },
	)
	if err != nil {
		t.Fatalf("Rollback = %v", err)
	}
	if data, _ := os.ReadFile(keep); string(data) != "version: old\n" {
		t.Errorf("modified file not restored: %q", data)
	}
	if _, err := os.Stat(filepath.Join(conf, "delete-me")); err != nil {
		t.Errorf("deleted file not restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(conf, "added")); !os.IsNotExist(err) {
		t.Error("added file should be removed by rollback")
	}
	// Rollback is idempotent.
	if err := txn.Rollback(context.Background(), nil, nil); err != nil {
		t.Errorf("second Rollback = %v", err)
	}
	// A successful rollback removes the snapshot (it is only
	// retained when the rollback itself fails).
	if _, err := os.Stat(txn.Dir()); !os.IsNotExist(err) {
		t.Errorf("snapshot should be removed after a successful rollback")
	}
}

func TestUpgradeTransactionCommitDeletesSnapshot(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "5gpn")
	writeFile(t, filepath.Join(base, "etc", "5gpn.yaml"), "v: 1\n")
	txn, err := NewUpgradeTransaction(base, []string{filepath.Join(base, "etc")})
	if err != nil {
		t.Fatal(err)
	}
	dir := txn.Dir()
	if err := txn.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("snapshot should be removed by Commit")
	}
	// Rollback after commit is a no-op.
	if err := txn.Rollback(context.Background(), nil, nil); err != nil {
		t.Errorf("Rollback after Commit = %v", err)
	}
}

func TestUpgradeTransactionRollbackFailureKeepsSnapshot(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "5gpn")
	writeFile(t, filepath.Join(base, "etc", "5gpn.yaml"), "v: 1\n")
	txn, err := NewUpgradeTransaction(base, []string{filepath.Join(base, "etc")})
	if err != nil {
		t.Fatal(err)
	}
	err = txn.Rollback(context.Background(),
		func(ctx context.Context) error { return errors.New("daemon-reload failed") },
		func(ctx context.Context, unit string) error { return nil },
	)
	if err == nil {
		t.Fatal("expected rollback to report the daemon-reload failure")
	}
	if _, statErr := os.Stat(txn.Dir()); statErr != nil {
		t.Errorf("snapshot must be kept when rollback fails: %v", statErr)
	}
}

func TestUpgradeSnapshotPathsDedup(t *testing.T) {
	p := Paths{BaseDir: "/opt/5gpn", MosdnsDir: "/etc/mosdns"}
	// ConfDir defaults to BaseDir/etc; the quic DNS file and the
	// gateway unit live under the same trees, so the list must not
	// contain duplicates.
	paths := UpgradeSnapshotPaths(p, "/etc/sysctl.d/99-5gpn.conf")
	seen := map[string]bool{}
	for _, path := range paths {
		if seen[path] {
			t.Errorf("duplicate snapshot path %q in %v", path, paths)
		}
		seen[path] = true
	}
	if len(paths) == 0 {
		t.Error("snapshot path list is empty")
	}
}

// TestUpgradeSnapshotPathsCoversLegacyUnits pins U5's rollback
// half: the units RemoveLegacyUnits deletes during the upgrade
// must be snapshotted, or a failed upgrade could not restore them.
func TestUpgradeSnapshotPathsCoversLegacyUnits(t *testing.T) {
	p := Paths{BaseDir: "/opt/5gpn", MosdnsDir: "/etc/mosdns", SystemdDir: "/etc/systemd/system"}
	paths := UpgradeSnapshotPaths(p, "/etc/sysctl.d/99-5gpn.conf")
	for _, unit := range service.RemovedUnits() {
		want := "/etc/systemd/system/" + unit
		found := false
		for _, got := range paths {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("snapshot paths missing legacy unit %s: %v", want, paths)
		}
	}
}
