package bot

import (
	"context"
	"fmt"
	"github.com/Xiuyixx/5GPN-X/internal/updatectx"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUpdatePanelBannerNavigation(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	ctx := context.Background()
	h.RestoreUpdatePanel(ctx, 1, 0, "v0.0.0")
	if f.contains("已更新到") || !f.contains("未确认更新成功") {
		t.Fatal(f.bodies)
	}
	h.RestoreUpdatePanel(ctx, 1, 0, "v"+versionString())
	gen := h.generationOf(1)
	h.clearUpdateBanner(ctx, 1, 42, gen)
	if !strings.Contains(f.lastBody(), "选择一个操作") || strings.Contains(f.lastBody(), "已更新到") {
		t.Fatal(f.lastBody())
	}
	h.bumpGeneration(1)
	n := len(f.paths)
	h.clearUpdateBanner(ctx, 1, 42, gen)
	if len(f.paths) != n {
		t.Fatal("overwrote navigation")
	}
}
func TestUpdatePanelFallbackAndCleanup(t *testing.T) {
	var edits, deletes atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (strings.HasSuffix(r.URL.Path, "/editMessageText") && edits.Add(1) == 1) || (strings.HasSuffix(r.URL.Path, "/deleteMessage") && deletes.Add(1) == 1) {
			fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"failed"}`)
			return
		}
		fmt.Fprint(w, `{"ok":true,"result":{"message_id":81}}`)
	}))
	defer ts.Close()
	ops := stubOps()
	var applied bool
	ops.ApplyUpdate = func(ctx context.Context, tag string) (string, error) {
		chat, mid := updatectx.Panel(ctx)
		if chat != 10 || mid != 81 {
			t.Errorf("wrong panel %d %d", chat, mid)
		}
		applied = true
		updatectx.Report(ctx, "校验")
		return "ok", nil
	}
	h := testHandler(t, nil, ts, ops)
	h.State = NewStateStore(filepath.Join(t.TempDir(), "state"), "")
	ctx := context.Background()
	if err := h.Handle(ctx, cbUpdate(1, "act:apply_update:v1.3.1")); err != nil {
		t.Fatal(err)
	}
	if !applied || edits.Load() != 3 || len(h.State.PendingCleanup()[10]) != 1 {
		t.Fatalf("fallback not retained %v %d", applied, edits.Load())
	}
	h.ResumeCleanup(ctx)
	if deletes.Load() != 2 || len(h.State.PendingCleanup()) != 0 {
		t.Fatal("cleanup not resumed")
	}
}
