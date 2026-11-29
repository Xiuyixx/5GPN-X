package bot

// Regression tests for the internal/bot audit fixes (H5, H6, M13,
// M19, M21, L12–L17). Each test names the finding it pins.

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// H5: b64decodeText used to panic on almost every real vmess://
// link: (-len(s))%4 is negative whenever len%4 != 0, and
// strings.Repeat panics on a negative count.
func TestB64DecodeUnpaddedLengths(t *testing.T) {
	cases := []struct{ in, want string }{
		// len 6, %4==2: base64("abcd") without padding.
		{"YWJjZA", "abcd"},
		// len 7, %4==3: base64("hello") without padding.
		{"aGVsbG8", "hello"},
		// len 11, %4==3: base64("hello wor") without padding.
		{"aGVsbG8gd29y", "hello wor"},
		// len 8, %4==0: padded input still works.
		{"YWJjZA==", "abcd"},
		// len%4==1 is not valid base64: empty, not a panic.
		{"YWJjZ", ""},
	}
	for _, c := range cases {
		if got := b64decodeText(c.in); got != c.want {
			t.Fatalf("b64decodeText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// H5 end to end: an unpadded vmess:// payload yields the ps name
// instead of panicking inside ExitNameFromURI.
func TestExitNameFromUnpaddedVmess(t *testing.T) {
	seen := map[int]bool{}
	for _, ps := range []string{"ab", "hk-node-1", "node-01", "us-west-2", "abc"} {
		raw := base64.RawURLEncoding.EncodeToString([]byte(`{"ps":"` + ps + `","add":"1.2.3.4","port":"443"}`))
		seen[len(raw)%4] = true
		if got := ExitNameFromURI("vmess://"+raw, map[string]bool{}); got != ps {
			t.Fatalf("ExitNameFromURI(vmess %q) = %q, want %q (payload len %d, %%4=%d)", ps, got, ps, len(raw), len(raw)%4)
		}
	}
	if !seen[2] || !seen[3] {
		t.Fatalf("test did not cover both residues 2 and 3: %v", seen)
	}
}

// H5/M19: a panic in background work is logged AND reported to
// the chat console (opFailedText) instead of being swallowed
// while the console stays on "adding…" forever.
func TestBackgroundReportsPanicToConsole(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	ctx := withChatID(context.Background(), 10)
	h.background(ctx, func() { panic("boom") })
	if !f.contains("操作失败") {
		t.Fatalf("background panic was not reported to the console: %v", f.bodies)
	}
}

// M19: when the background pool is full, a cancelled context
// unblocks the semaphore acquire instead of queueing a goroutine
// forever.
func TestBackgroundSemaphoreRespectsCtxDone(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	h.Sync = false
	h.init()
	h.bgSem = make(chan struct{}, 1)
	h.bgSem <- struct{}{} // pool full
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ran := false
	h.background(ctx, func() { ran = true })
	time.Sleep(300 * time.Millisecond)
	if ran {
		t.Fatal("background work ran despite a cancelled context and a full pool")
	}
}

// M19: NewHandler initialises every map and the semaphore, so the
// first update never races a lazy init.
func TestNewHandlerInitializes(t *testing.T) {
	h := NewHandler(NewTelegramClient("test"), nil, map[int64]bool{1: true})
	if h.pending == nil || h.console == nil || h.generation == nil || h.iosPages == nil ||
		h.lastFailedDot == nil || h.busy == nil || h.bgSem == nil {
		t.Fatal("NewHandler left a map or the semaphore nil")
	}
	if cap(h.bgSem) != 6 {
		t.Fatalf("bgSem cap = %d, want 6", cap(h.bgSem))
	}
}

// L12: iOS page pruning evicts the OLDEST page in insertion
// order, not whichever entries a map range happens to visit.
func TestIOSPagesPruneOldestFirst(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	for i := 0; i < 17; i++ {
		cb := &CallbackQuery{ID: "cb", From: User{ID: 1}, Data: "act:ios",
			Message: &Message{MessageID: int64(100 + i), Chat: Chat{ID: 10}}}
		if res := h.iosSendInline(context.Background(), *cb, 0); res != "" {
			t.Fatalf("iosSendInline %d returned %q", i, res)
		}
	}
	if len(h.iosPages) != 16 {
		t.Fatalf("iosPages = %d entries, want 16", len(h.iosPages))
	}
	if _, ok := h.iosPages[iosKey{ChatID: 10, SourceMID: 100}]; ok {
		t.Fatal("oldest iOS page (source 100) was not evicted")
	}
	if _, ok := h.iosPages[iosKey{ChatID: 10, SourceMID: 116}]; !ok {
		t.Fatal("newest iOS page (source 116) is missing")
	}
}

// L13: Reason, TailOutput and truncate4096 truncate on runes, so
// multi-byte UTF-8 is never split mid-character.
func TestRuneSafeTruncation(t *testing.T) {
	if got := Reason(strings.Repeat("错", 700), 4); !utf8.ValidString(got) || len([]rune(got)) != 601 {
		t.Fatalf("Reason rune truncation wrong: valid=%v runes=%d", utf8.ValidString(got), len([]rune(got)))
	}
	if got := TailOutput(strings.Repeat("测", 100), 10, 50); !utf8.ValidString(got) || len([]rune(got)) != 51 {
		t.Fatalf("TailOutput rune truncation wrong: valid=%v runes=%d", utf8.ValidString(got), len([]rune(got)))
	}
	if got := truncate4096(strings.Repeat("测", 5000)); !utf8.ValidString(got) || len([]rune(got)) != 4096 {
		t.Fatalf("truncate4096 rune truncation wrong: valid=%v runes=%d", utf8.ValidString(got), len([]rune(got)))
	}
}

// L14: "exit_test:" with an empty name is refused instead of
// probing the default exit under an empty label.
func TestHandlerExitTestEmptyNameRefused(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "exit_test:")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("出口名无效") {
		t.Fatalf("empty exit_test was not refused: %v", f.bodies)
	}
}

// L15: act:apply_update only accepts a version tag
// (v?X.Y.Z); anything else is rejected before ApplyUpdate runs.
func TestHandlerApplyUpdateTagValidation(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	for _, tag := range []string{"", "latest", "v1.2", "1.2.3.4", "v1.2.3-beta", "main", "v1.2.3/../../etc"} {
		f.bodies = nil
		if err := h.Handle(context.Background(), cbUpdate(1, "act:apply_update:"+tag)); err != nil {
			t.Fatal(err)
		}
		if !f.contains("更新标签无效") {
			t.Fatalf("tag %q was not rejected: %v", tag, f.bodies)
		}
	}
	// A well-formed tag still applies.
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "act:apply_update:1.2.3")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("已更新到 1.2.3") {
		t.Fatalf("valid tag 1.2.3 did not apply: %v", f.bodies)
	}
}

// L16: the failed-domain retry entry is cleared after a
// successful force (structured result, not string matching) and
// when the user leaves the DNS menu for the main menu.
func TestHandlerForceDomainClearsAfterSuccessAndNavigation(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	ops := stubOps()
	ops.SetDotDomain = func(ctx context.Context, domain string) (string, string) {
		return "❌ <b>DoT 域名更新失败</b>", domain
	}
	h := testHandler(t, f, ts, ops)
	failDomain := func() {
		if err := h.Handle(context.Background(), cbUpdate(1, "dot:domain")); err != nil {
			t.Fatal(err)
		}
		if err := h.Handle(context.Background(), msgUpdate(1, "dns.example.com")); err != nil {
			t.Fatal(err)
		}
	}
	// Fail, force (success), force again: the entry is gone.
	failDomain()
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "dot:force_domain")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("已强制更换") {
		t.Fatalf("force-domain did not succeed: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "dot:force_domain")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("没有可强制更换的域名") {
		t.Fatalf("failed domain survived a successful force: %v", f.bodies)
	}
	// Fail again, leave for the main menu, force: the entry is gone.
	failDomain()
	if err := h.Handle(context.Background(), cbUpdate(1, "menu:main")); err != nil {
		t.Fatal(err)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "dot:force_domain")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("没有可强制更换的域名") {
		t.Fatalf("failed domain survived leaving the DNS menu: %v", f.bodies)
	}
}

// L17: Accept only advances the offset after a successful save;
// a save failure leaves last (and pending) untouched, so the
// update is re-fetched on the next poll instead of being lost.
func TestStateStoreAcceptSaveFailureKeepsOffset(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot-state.json")
	s := NewStateStore(path, "")
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if !s.Accept(5) {
		t.Fatal("Accept(5) failed on a healthy store")
	}
	// Point the store at a directory so the next save fails.
	s.Path = dir
	if s.Accept(6) {
		t.Fatal("Accept(6) succeeded despite the save failing")
	}
	if s.Last() != 5 {
		t.Fatalf("last=%d after failed save, want 5", s.Last())
	}
	if _, ok := s.Pending()[6]; ok {
		t.Fatal("pending contains update 6, which was never accepted")
	}
	// Restore the path: the update is still accepted afterwards.
	s.Path = path
	if !s.Accept(6) {
		t.Fatal("Accept(6) failed after the path was restored")
	}
	if s.Last() != 6 {
		t.Fatalf("last=%d, want 6", s.Last())
	}
}

// M21: RestartServices reports failure when the restart itself
// errors, even if Status() still reads "active".
func TestLiveOpsRestartReportsRestartError(t *testing.T) {
	ops, _, ctl, _ := testLiveOps(t)
	ctl.restartErr = errors.New("systemctl boom")
	got := ops.RestartServices(context.Background())
	if !strings.Contains(got, "部分服务重启异常") || !strings.Contains(got, "❌") || !strings.Contains(got, "重启失败") {
		t.Fatalf("RestartServices hid the restart error: %q", got)
	}
}

// M21: UpdateRules reports failure when the gateway restart
// errors, and when the gateway does not come back up.
func TestLiveOpsUpdateRulesVerifiesRestart(t *testing.T) {
	ctx := context.Background()
	setupCache := func(t *testing.T) (*Ops, *fakeCtl) {
		t.Helper()
		ops, dir, ctl, _ := testLiveOps(t)
		cacheDir := filepath.Join(dir, "rulesets")
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PGW_RULESET_CACHE", cacheDir)
		_ = os.WriteFile(filepath.Join(cacheDir, "cn-domain.list"), []byte("google.com\n"), 0o644)
		_ = os.WriteFile(filepath.Join(cacheDir, "geoip_cn.list"), []byte("1.0.1.0/24\n"), 0o644)
		return ops, ctl
	}
	ops, ctl := setupCache(t)
	ctl.restartErr = errors.New("systemctl boom")
	if got := ops.UpdateRules(ctx); !strings.Contains(got, "规则更新失败") || strings.Contains(got, "规则已更新") {
		t.Fatalf("UpdateRules hid the restart error: %q", got)
	}
	ops, ctl = setupCache(t)
	ctl.downAfterRestart = true
	if got := ops.UpdateRules(ctx); !strings.Contains(got, "规则更新失败") || strings.Contains(got, "规则已更新") {
		t.Fatalf("UpdateRules hid the gateway staying down: %q", got)
	}
}
