package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBotToken(t *testing.T) {
	if err := ValidateBotToken("123456:ABC-def_123"); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := ValidateBotToken(""); err != nil {
		t.Fatalf("empty token means skip, not an error: %v", err)
	}
	for _, bad := range []string{"not-a-token", "123456:", ":abc", "12a:abc", "123:ab c"} {
		if err := ValidateBotToken(bad); err == nil {
			t.Fatalf("token %q should be rejected", bad)
		}
	}
}

func TestNormalizeAdminIDs(t *testing.T) {
	got, err := NormalizeAdminIDs("123, 456 789")
	if err != nil || got != "123,456,789" {
		t.Fatalf("NormalizeAdminIDs = %q, %v, want 123,456,789", got, err)
	}
	got, err = NormalizeAdminIDs("")
	if err != nil || got != "" {
		t.Fatalf("empty ids = %q, %v", got, err)
	}
	if _, err := NormalizeAdminIDs("123,abc"); err == nil {
		t.Fatalf("non-numeric admin ID should be rejected")
	}
}

func TestReadEnvSetting(t *testing.T) {
	content := []byte("TG_BOT_TOKEN=\"123:abc\"\r\nTG_ADMIN_IDS=111\nTG_ADMIN_IDS=222\nOTHER=x\n")
	if got := ReadEnvSetting(content, "TG_BOT_TOKEN"); got != "123:abc" {
		t.Fatalf("token = %q, want 123:abc (quotes + CR stripped)", got)
	}
	if got := ReadEnvSetting(content, "TG_ADMIN_IDS"); got != "222" {
		t.Fatalf("last matching line should win, got %q", got)
	}
	if got := ReadEnvSetting(content, "MISSING"); got != "" {
		t.Fatalf("missing key = %q, want empty", got)
	}
}

func TestRenderTgBotEnvPreservesUnmanagedLines(t *testing.T) {
	existing := []byte("TG_STATE_FILE=/var/lib/5gpn/tgbot-state.json\nTG_BOT_TOKEN=old:token\nTG_ADMIN_IDS=111\n")
	got := RenderTgBotEnv(existing, "999:new-token", "222,333", "/opt/5gpn/bin/5gpn-ctl")
	if !strings.Contains(got, "TG_STATE_FILE=/var/lib/5gpn/tgbot-state.json") {
		t.Fatalf("unmanaged line lost:\n%s", got)
	}
	if strings.Contains(got, "old:token") || strings.Contains(got, "TG_ADMIN_IDS=111\n") {
		t.Fatalf("old managed values not replaced:\n%s", got)
	}
	if !strings.Contains(got, "TG_BOT_TOKEN=999:new-token\nTG_ADMIN_IDS=222,333\nMGMT=/opt/5gpn/bin/5gpn-ctl\n") {
		t.Fatalf("managed block wrong:\n%s", got)
	}
}

func TestWriteTgBotEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot.env")
	if err := WriteTgBotEnv(path, "123456:ABC-def", "111, 222", "/opt/5gpn/bin/5gpn-ctl"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("tgbot.env mode = %o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := ReadEnvSetting(data, "TG_BOT_TOKEN"); got != "123456:ABC-def" {
		t.Fatalf("token = %q", got)
	}
	if got := ReadEnvSetting(data, "TG_ADMIN_IDS"); got != "111,222" {
		t.Fatalf("admins = %q, want 111,222", got)
	}
	if got := ReadEnvSetting(data, "MGMT"); got != "/opt/5gpn/bin/5gpn-ctl" {
		t.Fatalf("MGMT = %q", got)
	}
}

func TestWriteTgBotEnvInvalidLeavesExistingUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tgbot.env")
	before := "TG_BOT_TOKEN=111:good\nTG_ADMIN_IDS=111\n"
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteTgBotEnv(path, "bad token", "111", "/opt/5gpn/bin/5gpn-ctl"); err == nil {
		t.Fatalf("invalid token should be rejected")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != before {
		t.Fatalf("invalid input changed existing settings:\n%s", after)
	}
}
