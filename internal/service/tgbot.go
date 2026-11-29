package service

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// BotTokenPattern is the token format check from collect_tgbot_settings in
// services.sh: digits, colon, then token characters.
var BotTokenPattern = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

// ValidateBotToken mirrors collect_tgbot_settings: an empty token means
// "skip the Bot" (not an error at collection time), but a non-empty token
// with the wrong shape is rejected and existing settings are not changed.
func ValidateBotToken(token string) error {
	if token == "" {
		return nil
	}
	if !BotTokenPattern.MatchString(token) {
		return fmt.Errorf("invalid Telegram token format")
	}
	return nil
}

// NormalizeAdminIDs mirrors collect_tgbot_settings: admin IDs may be
// comma- or space-separated; every non-empty entry must be numeric; the
// result is comma-joined with no spaces.
func NormalizeAdminIDs(ids string) (string, error) {
	fields := strings.FieldsFunc(ids, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	var out []string
	for _, f := range fields {
		if f == "" {
			continue
		}
		if _, err := strconv.ParseInt(f, 10, 64); err != nil {
			return "", fmt.Errorf("invalid Telegram admin ID %q", f)
		}
		out = append(out, f)
	}
	return strings.Join(out, ","), nil
}

// ReadEnvSetting parses one literal assignment from EnvironmentFile content,
// mirroring read_tgbot_setting in services.sh: it never sources the file,
// strips a trailing CR, strips one pair of surrounding quotes, and the last
// matching line wins. Empty string means the key is absent.
func ReadEnvSetting(content []byte, key string) string {
	value := ""
	for _, line := range strings.Split(string(content), "\n") {
		if !strings.HasPrefix(line, key+"=") {
			continue
		}
		value = strings.TrimSuffix(strings.TrimPrefix(line, key+"="), "\r")
		if len(value) >= 2 {
			if (value[0] == '"' && value[len(value)-1] == '"') ||
				(value[0] == '\'' && value[len(value)-1] == '\'') {
				value = value[1 : len(value)-1]
			}
		}
	}
	return value
}

// RenderTgBotEnv renders tgbot.env content for the given token, admin IDs
// and MGMT path, preserving any pre-existing lines that are not managed
// keys (e.g. TG_STATE_FILE). It mirrors setup_tgbot: managed keys are
// TG_BOT_TOKEN, TG_ADMIN_IDS and MGMT; the file is written atomically with
// mode 0600 by WriteTgBotEnv. Existing content is passed as raw bytes so
// callers that already read the file do not re-read it.
func RenderTgBotEnv(existing []byte, token, adminIDs, mgmtPath string) string {
	var kept []string
	for _, line := range strings.Split(string(existing), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "TG_BOT_TOKEN=") ||
			strings.HasPrefix(line, "TG_ADMIN_IDS=") ||
			strings.HasPrefix(line, "MGMT=") {
			continue
		}
		kept = append(kept, line)
	}
	var b strings.Builder
	for _, line := range kept {
		b.WriteString(line)
		b.WriteString("\n")
	}
	// setup_tgbot's printf starts the managed block with a blank line.
	b.WriteString("\n")
	fmt.Fprintf(&b, "TG_BOT_TOKEN=%s\nTG_ADMIN_IDS=%s\nMGMT=%s\n", token, adminIDs, mgmtPath)
	return b.String()
}

// WriteTgBotEnv validates the token and admin IDs first (so invalid input
// never changes existing settings, as in collect_tgbot_settings), then
// writes tgbot.env atomically with mode 0600, preserving unmanaged lines.
func WriteTgBotEnv(path, token, adminIDs, mgmtPath string) error {
	if err := ValidateBotToken(token); err != nil {
		return err
	}
	ids, err := NormalizeAdminIDs(adminIDs)
	if err != nil {
		return err
	}
	var existing []byte
	if data, err := os.ReadFile(path); err == nil {
		existing = data
	} else if !os.IsNotExist(err) {
		return err
	}
	content := RenderTgBotEnv(existing, token, ids, mgmtPath)
	return writeFileAtomic(path, []byte(content), 0o600)
}

// writeFileAtomic writes content to path via a temporary file in the same
// directory plus rename, so a reader never sees a half-written file and a
// failed write leaves the previous file intact. Mode is applied explicitly
// because WriteFile is umask-filtered.
func writeFileAtomic(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
