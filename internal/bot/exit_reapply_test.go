package bot

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

func TestExitDetailReapplyDefault(t *testing.T) {
	for _, name := range []string{"node1", "local"} {
		menu := ExitDetailMenu(name, name)
		if len(menu.Rows) == 0 || len(menu.Rows[0]) != 1 || menu.Rows[0][0].Data != "exit_set:"+name || !strings.Contains(menu.Rows[0][0].Text, "重新应用") {
			t.Errorf("missing reapply callback for %s: %+v", name, menu.Rows)
		}
	}
}

func TestDeleteExitRequiresLiveFallback(t *testing.T) {
	for _, tc := range []struct{ scenario, want string }{
		{"reload error", "网关未重载"}, {"wrong", "网关仍在用 node1"}, {"missing", "未上报当前出口"}, {"stale", "未重新上报"}, {"fresh", "已自动回落本机直出"},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			ctx := context.Background()
			m := fix11Manager(t)
			if err := m.SetExit(ctx, "node1"); err != nil {
				t.Fatal(err)
			}
			if tc.scenario == "stale" {
				if err := m.PublishLiveExit("local"); err != nil {
					t.Fatal(err)
				}
				old := time.Now().Add(-time.Hour)
				if err := os.Chtimes(m.ExitStore().Paths().LiveExitFile(), old, old); err != nil {
					t.Fatal(err)
				}
			}
			ops := NewLiveOps(LiveOpsOptions{
				Manager: m, Systemctl: &fakeCtl{}, LiveExitPoll: manage.LiveExitPoll{Interval: time.Millisecond, Timeout: 30 * time.Millisecond, Freshness: time.Second},
				ReloadGateway: func(context.Context) error {
					switch tc.scenario {
					case "reload error":
						return errors.New("reload failed")
					case "wrong":
						return m.PublishLiveExit("node1")
					case "fresh":
						return m.PublishLiveExit("local")
					}
					return nil
				},
			})
			got := ops.DeleteExit(ctx, "node1")
			if !strings.Contains(got, "已删除") || !strings.Contains(got, tc.want) {
				t.Fatalf("DeleteExit = %q, want deletion + %s", got, tc.want)
			}
			if tc.scenario != "fresh" && (!strings.Contains(got, "未确认") || strings.Contains(got, "已自动回落") || strings.Contains(got, "已回落")) {
				t.Errorf("unverified fallback: %q", got)
			}
		})
	}
}
