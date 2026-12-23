package install

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/updatectx"
)

func TestUpdaterApplyPanel(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	bin, backup := testUpdaterEnv(t)
	u, _, _, path := newTestUpdater(t, srv, bin, backup, nil)
	var stages []string
	ctx := updatectx.With(context.Background(), -1001234567890, 12345678901, func(s string) { stages = append(stages, s) })
	if _, err := u.Apply(ctx, ""); err != nil {
		t.Fatal(err)
	}
	rest := strings.Join(stages, "\n")
	if strings.ContainsAny(rest, "<>") {
		t.Fatalf("HTML in progress: %s", rest)
	}
	for _, stage := range []string{"下载更新包", "校验更新包", "安装新版本", "重启网关", "重启 Bot"} {
		var found bool
		_, rest, found = strings.Cut(rest, stage)
		if !found {
			t.Fatalf("missing or out of order %s: %v", stage, stages)
		}
	}
	var marker struct {
		Version   string `json:"version"`
		ChatID    int64  `json:"chat_id"`
		MessageID int64  `json:"message_id"`
	}
	if err := json.Unmarshal([]byte(readFile(t, path)), &marker); err != nil {
		t.Fatal(err)
	}
	if marker.Version != "v1.3.1" || marker.ChatID != -1001234567890 || marker.MessageID != 12345678901 {
		t.Fatalf("marker = %+v", marker)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("marker permissions = %v", info.Mode())
	}
}

type failingBotRestart struct {
	*fakeUpdaterSystemctl
	err error
}

func (f failingBotRestart) Restart(ctx context.Context, unit string) error {
	if unit == UnitTgBot {
		return f.err
	}
	return f.fakeUpdaterSystemctl.Restart(ctx, unit)
}

func TestUpdaterBotRestartPartialSuccess(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	bin, backup := testUpdaterEnv(t)
	u, ctl, _, path := newTestUpdater(t, srv, bin, backup, nil)
	cause := errors.New("restart denied")
	u.cfg.Systemctl = failingBotRestart{ctl, cause}
	ctx := context.Background()
	msg, err := u.Apply(ctx, "")
	if !errors.Is(err, cause) || !strings.Contains(msg, "已更新到 v1.3.1") || !strings.Contains(err.Error(), "Bot 重启失败") {
		t.Fatalf("Apply = %q, %v", msg, err)
	}
	if got := readFile(t, filepath.Join(bin, "5gpn-go")); got != "new-go\n" {
		t.Fatalf("gateway = %q", got)
	}
	if got := readFile(t, path); got != `{"version":"v1.3.1"}` {
		t.Fatalf("marker = %s", got)
	}
	u.cfg.VersionOf = func(context.Context, string) (string, error) { return "1.3.0", nil }
	msg, err = u.Rollback(ctx, "1.3.0")
	if !errors.Is(err, cause) || !strings.Contains(msg, "已回退到 1.3.0") {
		t.Fatalf("Rollback = %q, %v", msg, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale marker after rollback: %v", err)
	}
}
