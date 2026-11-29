package bot

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

func TestStateStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot-state.json")
	s := NewStateStore(path, filepath.Join(dir, "missing.offset"))
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if s.NextOffset() != 1 {
		t.Fatalf("fresh NextOffset = %d want 1", s.NextOffset())
	}
	if !s.Accept(41) {
		t.Fatal("Accept(41) rejected a fresh update")
	}
	if s.Accept(41) {
		t.Fatal("Accept(41) accepted a replay")
	}
	if s.Accept(40) {
		t.Fatal("Accept(40) accepted an older update")
	}
	s.BeginBackground(41)
	s.Finish(41)
	if pending := s.Pending(); len(pending) != 1 {
		t.Fatalf("pending = %v, want one entry for the background work", pending)
	}
	s.Finish(41)
	if pending := s.Pending(); len(pending) != 0 {
		t.Fatalf("pending = %v, want empty", pending)
	}
	// Reload from disk: offset survives, pending is empty.
	s2 := NewStateStore(path, "")
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	if s2.Last() != 41 || s2.NextOffset() != 42 {
		t.Fatalf("reloaded last=%d next=%d", s2.Last(), s2.NextOffset())
	}
	if s2.Accept(41) {
		t.Fatal("reloaded store replayed update 41")
	}
}

func TestStateStoreWelcomeSent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot-state.json")
	s := NewStateStore(path, "")
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	// Fresh state: the welcome panel has not been sent.
	if s.WelcomeSent() {
		t.Fatal("fresh store reports WelcomeSent")
	}
	if err := s.MarkWelcomeSent(); err != nil {
		t.Fatal(err)
	}
	if !s.WelcomeSent() {
		t.Fatal("MarkWelcomeSent did not stick in memory")
	}
	// Reload from disk: the flag survives, so a restart does
	// not resend the panel.
	s2 := NewStateStore(path, "")
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	if !s2.WelcomeSent() {
		t.Fatal("reloaded store lost WelcomeSent")
	}
	// A state file from before the flag existed reads as
	// false (upgrade sends the panel once).
	legacy := filepath.Join(dir, "legacy-state.json")
	if err := os.WriteFile(legacy, []byte(`{"offset": 7, "pending": {}, "ts": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s3 := NewStateStore(legacy, "")
	if err := s3.Load(); err != nil {
		t.Fatal(err)
	}
	if s3.WelcomeSent() {
		t.Fatal("legacy state without the flag reports WelcomeSent")
	}
}

func TestStateStoreSeedsFromLegacyOffset(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "tgbot-go.offset")
	if err := os.WriteFile(legacy, []byte("100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStateStore(filepath.Join(dir, "tgbot-state.json"), legacy)
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	// Legacy file holds the *next* offset (100); last processed is 99.
	if s.Last() != 99 || s.NextOffset() != 100 {
		t.Fatalf("seeded last=%d next=%d, want 99/100", s.Last(), s.NextOffset())
	}
	if s.Accept(99) {
		t.Fatal("seeded store replayed update 99")
	}
	if !s.Accept(100) {
		t.Fatal("seeded store rejected update 100")
	}
}

// A corrupt state file must no longer keep the Bot down: the
// store backs it up and starts fresh (H6). A crash mid-write
// used to leave the Bot exiting on every systemd restart.
func TestStateStoreRecoversFromCorruptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot-state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStateStore(path, "")
	if err := s.Load(); err != nil {
		t.Fatalf("corrupt state file failed the load: %v", err)
	}
	if s.Last() != 0 || s.NextOffset() != 1 {
		t.Fatalf("recovered last=%d next=%d, want 0/1", s.Last(), s.NextOffset())
	}
	// The corrupt bytes were backed up, not deleted.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	backup := ""
	for _, e := range entries {
		if len(e.Name()) > len("tgbot-state.json.corrupt-") && e.Name()[:len("tgbot-state.json.corrupt-")] == "tgbot-state.json.corrupt-" {
			backup = filepath.Join(dir, e.Name())
		}
	}
	if backup == "" {
		t.Fatalf("no .corrupt-* backup in %v", entries)
	}
	if data, err := os.ReadFile(backup); err != nil || string(data) != "{not json" {
		t.Fatalf("backup = %q, err = %v", data, err)
	}
	// The store is usable again: accepting an update persists a
	// fresh, valid state file.
	if !s.Accept(7) {
		t.Fatal("recovered store rejected update 7")
	}
	s2 := NewStateStore(path, "")
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	if s2.Last() != 7 {
		t.Fatalf("reloaded last=%d, want 7", s2.Last())
	}
}

// A corrupt state file still seeds from the legacy offset when
// one exists, instead of replaying from zero.
func TestStateStoreCorruptFileSeedsFromLegacyOffset(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot-state.json")
	legacy := filepath.Join(dir, "tgbot-go.offset")
	if err := os.WriteFile(path, []byte("{truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStateStore(path, legacy)
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if s.Last() != 99 || s.NextOffset() != 100 {
		t.Fatalf("seeded last=%d next=%d, want 99/100", s.Last(), s.NextOffset())
	}
}

func TestResolveBotConfigPrecedence(t *testing.T) {
	cfg := config.BotConfig{Token: "cfg-token", Admins: []int64{111}}
	t.Setenv("TG_BOT_TOKEN", "env-token")
	t.Setenv("TG_ADMIN_IDS", "222, 333")
	token, admins := ResolveBotConfig(cfg)
	if token != "env-token" {
		t.Fatalf("token = %q", token)
	}
	if len(admins) != 2 || admins[0] != 222 || admins[1] != 333 {
		t.Fatalf("admins = %v", admins)
	}
}

func TestResolveBotConfigFallsBackToConfig(t *testing.T) {
	cfg := config.BotConfig{Token: "cfg-token", Admins: []int64{111}}
	t.Setenv("TG_BOT_TOKEN", "")
	t.Setenv("TG_ADMIN_IDS", "")
	token, admins := ResolveBotConfig(cfg)
	if token != "cfg-token" {
		t.Fatalf("token = %q", token)
	}
	if len(admins) != 1 || admins[0] != 111 {
		t.Fatalf("admins = %v", admins)
	}
}

func TestResolveBotConfigIgnoresInvalidAdminIDs(t *testing.T) {
	cfg := config.BotConfig{}
	t.Setenv("TG_ADMIN_IDS", "123 abc 456")
	_, admins := ResolveBotConfig(cfg)
	if len(admins) != 2 || admins[0] != 123 || admins[1] != 456 {
		t.Fatalf("admins = %v", admins)
	}
}

func TestStateAndOffsetPaths(t *testing.T) {
	if StateFilePath() != DefaultStatePath {
		t.Fatalf("default state path = %q", StateFilePath())
	}
	t.Setenv("TG_STATE_FILE", "/tmp/custom-state.json")
	if StateFilePath() != "/tmp/custom-state.json" {
		t.Fatal("TG_STATE_FILE did not win")
	}
	t.Setenv("PGW_GO_OFFSET", "/tmp/custom.offset")
	if OffsetFilePath() != "/tmp/custom.offset" {
		t.Fatal("PGW_GO_OFFSET did not win")
	}
}

// TestStateStoreConsolePersists is the 1.2.8 → 1.2.9 regression
// test: the live-panel (console) message id must survive a Bot
// restart, or the new process cannot replace the old panel and a
// self-update leaves the stale "updating…" text and the previous
// notification behind.
func TestStateStoreConsolePersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot-state.json")
	s := NewStateStore(path, "")
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetConsole(123, 100); err != nil {
		t.Fatal(err)
	}
	// Reload from disk: the console survives.
	s2 := NewStateStore(path, "")
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	if got := s2.Console(); got[123] != 100 {
		t.Fatalf("reloaded console = %v, want chat 123 -> 100", got)
	}
	// Pop removes it and persists the removal.
	if mid, ok := s2.PopConsole(123); !ok || mid != 100 {
		t.Fatalf("PopConsole = (%d, %v), want (100, true)", mid, ok)
	}
	s3 := NewStateStore(path, "")
	if err := s3.Load(); err != nil {
		t.Fatal(err)
	}
	if len(s3.Console()) != 0 {
		t.Fatalf("console after pop = %v, want empty", s3.Console())
	}
	// Popping an unknown chat is a no-op.
	if _, ok := s3.PopConsole(999); ok {
		t.Fatal("PopConsole reported a console for an unknown chat")
	}
}
