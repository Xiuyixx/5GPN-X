package bot

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// BotConfig holds the bot's own configuration. These fields live in
// internal/bot (not internal/config) by design: the token/admin
// resolution rules are the bot's, and internal/config/config.go must
// not change for this module.
type BotConfig struct {
	// Token is the Telegram bot token (env TG_BOT_TOKEN wins).
	Token string
	// Admins are the allowed chat ids (env TG_ADMIN_IDS wins).
	Admins []int64
	// StateFile is the JSON state path (env TG_STATE_FILE wins).
	StateFile string
	// OffsetFile is the legacy plain-offset path (env PGW_GO_OFFSET wins).
	OffsetFile string
	// WWWDir holds ios-profile-url.txt (default /opt/5gpn/www).
	WWWDir string
}

// DefaultStatePath is tgbot.py _STATE_PATH default.
const DefaultStatePath = "/var/lib/5gpn/tgbot-state.json"

// DefaultOffsetPath is the Go offset file (PGW_GO_OFFSET default).
const DefaultOffsetPath = "/var/lib/5gpn/tgbot-go.offset"

// DefaultWWWDir is tgbot.py WWW_DIR.
const DefaultWWWDir = "/opt/5gpn/www"

// StateFilePath resolves the state file path: TG_STATE_FILE, else default.
func StateFilePath() string {
	if v := strings.TrimSpace(os.Getenv("TG_STATE_FILE")); v != "" {
		return v
	}
	return DefaultStatePath
}

// OffsetFilePath resolves the legacy offset path: PGW_GO_OFFSET, else default.
func OffsetFilePath() string {
	if v := strings.TrimSpace(os.Getenv("PGW_GO_OFFSET")); v != "" {
		return v
	}
	return DefaultOffsetPath
}

// ResolveBotConfig applies the token/admin precedence fixed by the
// coordinator: env TG_BOT_TOKEN wins over config.Bot.Token;
// env TG_ADMIN_IDS wins over config.Bot.Admins. TG_ADMIN_IDS is a
// comma/space separated list; invalid entries are ignored (as in
// tgbot.py _parse_admin_ids).
//
// Authority note (M14 D14 — read path only, no behaviour change;
// N3 single poller): the token/admins are dual-written, but they are
// NOT peers, and there is only ONE poller. The two copies are:
//   - tgbot.env (TG_BOT_TOKEN/TG_ADMIN_IDS), written by
//     --setup-tgbot via service.WriteTgBotEnv and loaded as the
//     process environment by the 5gpn-tgbot.service unit
//     (EnvironmentFile=tgbot.env) — this is what run-bot sees;
//   - 5gpn-go.json (config.Bot), written by the same --setup-tgbot
//     via Manager.SetBot — this is only the run-bot fallback for
//     when no environment is set (e.g. a manual `5gpn-go run-bot`
//     without the unit). It is NOT consumed by `5gpn-go run`: the
//     gateway used to start an in-process Bot poll loop from this
//     copy, so two processes long-polled getUpdates with the same
//     token and Telegram answered both with 409 Conflict (N3).
//     The in-process poller is gone; run-bot under
//     5gpn-tgbot.service is the sole getUpdates poller, and the two
//     processes no longer share the offset state file as writers.
//
// At read time the environment wins over the JSON (this function):
// under the tgbot unit the tgbot.env values are authoritative and a
// 5gpn-go.json-only edit is shadowed until the unit is restarted
// with matching env. --setup-tgbot writes both copies in one
// step so they agree; never hand-edit only one of them — change the
// token/admins via --setup-tgbot so both copies move together.
// (One-time import only: migrate.loadBotEnv copies tgbot.env into
// config.Bot when no 5gpn-go.json exists yet.)
func ResolveBotConfig(cfg config.BotConfig) (token string, admins []int64) {
	token = strings.TrimSpace(os.Getenv("TG_BOT_TOKEN"))
	if token == "" {
		token = cfg.Token
	}
	if raw := strings.TrimSpace(os.Getenv("TG_ADMIN_IDS")); raw != "" {
		admins = ParseAdminIDsLenient(raw)
	} else {
		admins = append([]int64(nil), cfg.Admins...)
	}
	return token, admins
}

// ParseAdminIDsLenient parses a comma/space separated id list,
// silently skipping invalid entries (tgbot.py behaviour).
func ParseAdminIDsLenient(raw string) []int64 {
	var out []int64
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if item == "" {
			continue
		}
		if id, err := strconv.ParseInt(item, 10, 64); err == nil {
			out = append(out, id)
		}
	}
	return out
}

// stateFile is the JSON shape of /var/lib/5gpn/tgbot-state.json:
// the last processed update_id ("offset") plus the updates whose
// background work had not finished when the process stopped
// ("pending"). Only ids and counters are stored, never message bodies.
// WelcomeSent records whether the Bot already pushed the control
// panel to the admins on first run (fresh install); it stays false
// until the first successful send.
// Console records the per-chat console (live panel) message id, so
// the panel survives a Bot restart: without it the new process has
// no idea which message the old one was using, and a restart (e.g.
// a self-update) leaves the stale "updating…" text and the previous
// notification behind instead of replacing them.
type stateFile struct {
	Offset      int64             `json:"offset"`
	Pending     map[int64]int     `json:"pending"`
	TS          int64             `json:"ts"`
	WelcomeSent bool              `json:"welcome_sent,omitempty"`
	Console     map[int64]int64   `json:"console,omitempty"`
	Cleanup     map[int64][]int64 `json:"cleanup,omitempty"`
}

// StateStore persists the getUpdates offset and pending-update counts
// across restarts (tgbot.py _load_offset / _write_offset_state).
// It also reads the legacy plain-offset file
// (/var/lib/5gpn/tgbot-go.offset, PGW_GO_OFFSET) so a bot that ran the
// Go offset store can resume without replaying updates.
type StateStore struct {
	mu          sync.Mutex
	Path        string
	Offset      string // legacy plain-offset file, "" to disable
	last        int64
	pending     map[int64]int
	console     map[int64]int64
	cleanup     map[int64][]int64
	loaded      bool
	welcomeSent bool
}

// NewStateStore returns a store for the JSON state path, with the
// legacy offset file as fallback seed.
func NewStateStore(statePath, legacyOffsetPath string) *StateStore {
	return &StateStore{Path: statePath, Offset: legacyOffsetPath, pending: map[int64]int{}, console: map[int64]int64{}}
}

// Load reads the state file. A missing file seeds from the legacy
// offset file when present (its value is the *next* offset, so the
// last processed id is value-1). A corrupt file never fails the
// load: the state file is rewritten on every update, so a crash or
// power loss mid-write can leave it truncated, and failing here
// would keep the Bot down across systemd restarts. Instead the
// corrupt file is backed up to <path>.corrupt-<unix-ts> and the
// store starts fresh (seeded from the legacy offset when present).
// Replaying an update is guarded by Accept, so a fresh start is
// safe; the backup keeps the corrupt bytes for diagnosis.
func (s *StateStore) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *StateStore) loadLocked() error {
	data, err := os.ReadFile(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			s.last = 0
			s.pending = map[int64]int{}
			s.console = map[int64]int64{}
			s.cleanup = nil
			if s.Offset != "" {
				if n := LoadLegacyOffset(s.Offset); n > 0 {
					s.last = n - 1
				}
			}
			s.loaded = true
			return nil
		}
		return err
	}
	var st stateFile
	if err := json.Unmarshal(data, &st); err != nil {
		fmt.Fprintf(os.Stderr, "[warn] corrupt Telegram state in %s (%v); backing it up and starting fresh\n", s.Path, err)
		backup := fmt.Sprintf("%s.corrupt-%d", s.Path, time.Now().Unix())
		if rerr := os.Rename(s.Path, backup); rerr != nil {
			fmt.Fprintf(os.Stderr, "[warn] could not back up corrupt Telegram state %s: %v\n", s.Path, rerr)
		}
		s.last = 0
		s.pending = map[int64]int{}
		s.console = map[int64]int64{}
		s.cleanup = nil
		if s.Offset != "" {
			if n := LoadLegacyOffset(s.Offset); n > 0 {
				s.last = n - 1
			}
		}
		s.welcomeSent = false
		s.loaded = true
		return nil
	}
	s.last = st.Offset
	s.pending = st.Pending
	if s.pending == nil {
		s.pending = map[int64]int{}
	}
	s.console = st.Console
	if s.console == nil {
		s.console = map[int64]int64{}
	}
	s.cleanup = st.Cleanup
	for chatID, ids := range s.cleanup {
		if ids = recentCleanup(ids); chatID != 0 && len(ids) > 0 {
			s.cleanup[chatID] = ids
		} else {
			delete(s.cleanup, chatID)
		}
	}
	s.welcomeSent = st.WelcomeSent
	s.loaded = true
	return nil
}

// LoadLegacyOffset reads a plain-offset file (tgbot-go.offset):
// the next getUpdates offset, or 0 when absent/unparseable.
func LoadLegacyOffset(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	return n
}

// Last returns the last processed update_id (0 when nothing seen).
func (s *StateStore) Last() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// NextOffset returns the offset to pass to getUpdates (last+1, or 0
// to start from the beginning).
func (s *StateStore) NextOffset() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.loaded {
		return 0
	}
	return s.last + 1
}

// Pending returns a copy of the unfinished-update counts.
func (s *StateStore) Pending() map[int64]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[int64]int, len(s.pending))
	for k, v := range s.pending {
		out[k] = v
	}
	return out
}

// Accept records a new update before any side effect runs. It returns
// false when the update was already processed (replay guard) or when
// the state could not be persisted: last only advances after a
// successful save, so a failed save neither loses the update (the
// next poll re-fetches it, since the offset never moved) nor
// pretends it was processed. The save error is logged, not
// discarded.
func (s *StateStore) Accept(updateID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if updateID <= s.last {
		return false
	}
	prevLast := s.last
	s.last = updateID
	s.pending[updateID] = 1
	if err := s.saveLocked(); err != nil {
		fmt.Fprintf(os.Stderr, "[warn] could not save Telegram state after accepting update %d: %v\n", updateID, err)
		s.last = prevLast
		delete(s.pending, updateID)
		return false
	}
	return true
}

// BeginBackground records one more unit of background work for an
// update (tgbot.py background() increments _PENDING_UPDATES).
func (s *StateStore) BeginBackground(updateID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[updateID] = s.pending[updateID] + 1
	_ = s.saveLocked()
}

// Finish records one unit of work done; the update leaves the pending
// set when its counter reaches zero.
func (s *StateStore) Finish(updateID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.pending[updateID]; ok {
		if n <= 1 {
			delete(s.pending, updateID)
		} else {
			s.pending[updateID] = n - 1
		}
	}
	_ = s.saveLocked()
}

func (s *StateStore) saveLocked() error {
	st := stateFile{Offset: s.last, Pending: s.pending, TS: time.Now().Unix(), WelcomeSent: s.welcomeSent, Console: s.console, Cleanup: s.cleanup}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return osWriteFile(s.Path, data)
}

// Console returns a copy of the persisted per-chat console
// (live panel) message ids.
func (s *StateStore) Console() map[int64]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[int64]int64, len(s.console))
	for k, v := range s.console {
		out[k] = v
	}
	return out
}

// SetConsole records the console message id for a chat and
// persists it, so the panel survives a Bot restart. A no-op
// (same id already stored) does not touch the disk: setConsole
// runs on every console edit.
func (s *StateStore) SetConsole(chatID, mid int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.console == nil {
		s.console = map[int64]int64{}
	}
	prev, ok := s.console[chatID]
	if prev == mid {
		return nil
	}
	s.console[chatID] = mid
	if err := s.saveLocked(); err != nil {
		if ok {
			s.console[chatID] = prev
		} else {
			delete(s.console, chatID)
		}
		return err
	}
	return nil
}

// recentCleanup keeps the last occurrence of each valid message, oldest first.
func recentCleanup(ids []int64) []int64 {
	const limit = 20
	out := make([]int64, 0, min(len(ids), limit))
	for i := len(ids) - 1; i >= 0 && len(out) < limit; i-- {
		if ids[i] > 0 && !slices.Contains(out, ids[i]) {
			out = append(out, ids[i])
		}
	}
	slices.Reverse(out)
	return out
}

// QueueCleanup records a stale panel for deletion, retaining at most 20 per chat.
func (s *StateStore) QueueCleanup(chatID, mid int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.cleanup[chatID]
	if chatID == 0 || mid <= 0 || slices.Contains(ids, mid) {
		return nil
	}
	if s.cleanup == nil {
		s.cleanup = make(map[int64][]int64)
	}
	return s.setCleanupLocked(chatID, recentCleanup(append(ids, mid)))
}

// FinishCleanup removes a stale panel once deletion is confirmed.
func (s *StateStore) FinishCleanup(chatID, mid int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.cleanup[chatID]
	i := slices.Index(ids, mid)
	if i < 0 {
		return nil
	}
	return s.setCleanupLocked(chatID, slices.Delete(slices.Clone(ids), i, i+1))
}

func (s *StateStore) setCleanupLocked(chatID int64, ids []int64) error {
	prev := s.cleanup[chatID]
	if len(ids) == 0 {
		delete(s.cleanup, chatID)
	} else {
		s.cleanup[chatID] = ids
	}
	if err := s.saveLocked(); err != nil {
		if len(prev) == 0 {
			delete(s.cleanup, chatID)
		} else {
			s.cleanup[chatID] = prev
		}
		return err
	}
	return nil
}

// PendingCleanup returns a snapshot independent of subsequent changes.
func (s *StateStore) PendingCleanup() map[int64][]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[int64][]int64, len(s.cleanup))
	for chatID, ids := range s.cleanup {
		out[chatID] = slices.Clone(ids)
	}
	return out
}

// PopConsole removes and returns the console message id for a
// chat, persisting the removal. It reports false when the chat
// has no recorded console.
func (s *StateStore) PopConsole(chatID int64) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mid, ok := s.console[chatID]
	if !ok {
		return 0, false
	}
	delete(s.console, chatID)
	_ = s.saveLocked()
	return mid, true
}

// WelcomeSent reports whether the first-run control panel was
// already pushed to the admins. A state file from before this
// flag existed reads as false, so an upgrade sends the panel once.
func (s *StateStore) WelcomeSent() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.welcomeSent
}

// MarkWelcomeSent records that the first-run control panel was
// pushed, and persists the flag at once so a restart does not
// resend it.
func (s *StateStore) MarkWelcomeSent() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.welcomeSent = true
	return s.saveLocked()
}

// updateIDKey carries the current update id through context so
// background work can be attributed to it.
type updateIDKey struct{}

func withUpdateID(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, updateIDKey{}, id)
}

// UpdateIDFromContext returns the update id carried by ctx, or 0.
func UpdateIDFromContext(ctx context.Context) int64 {
	if id, ok := ctx.Value(updateIDKey{}).(int64); ok {
		return id
	}
	return 0
}

// PollState is the main loop with JSON state persistence: it resumes
// from the stored offset, records each update before dispatch, honours
// Telegram 429 retry_after, and backs off (capped at 60s) on other
// failures (tgbot.py main loop).
func PollState(ctx context.Context, client *TelegramClient, store *StateStore, handle func(context.Context, Update) error) error {
	if err := store.Load(); err != nil {
		return err
	}
	if pending := store.Pending(); len(pending) > 0 {
		ids := make([]string, 0, len(pending))
		for id := range pending {
			ids = append(ids, strconv.FormatInt(id, 10))
		}
		fmt.Fprintf(os.Stderr, "[warn] %d Telegram update(s) had unfinished background work before restart; not replaying potentially destructive operations. Update IDs: %s\n", len(pending), strings.Join(ids, ","))
	}
	offset := store.NextOffset()
	failDelay := 3 * time.Second
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		updates, apiErr, err := client.GetUpdatesRaw(ctx, offset, 25)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(failDelay):
				failDelay = minDuration(failDelay*2, 60*time.Second)
				continue
			}
		}
		if apiErr != nil {
			delay := failDelay
			if apiErr.ErrorCode == 429 && apiErr.RetryAfter > 0 {
				delay = time.Duration(apiErr.RetryAfter) * time.Second
			} else {
				failDelay = minDuration(failDelay*2, 60*time.Second)
			}
			fmt.Fprintf(os.Stderr, "[warn] getUpdates failed (%s); retrying in %s\n", apiErr.Description, delay)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
				continue
			}
		}
		failDelay = 3 * time.Second
		for _, upd := range updates {
			if !store.Accept(upd.UpdateID) {
				continue
			}
			uctx := withUpdateID(ctx, upd.UpdateID)
			_ = handle(uctx, upd)
			store.Finish(upd.UpdateID)
			offset = upd.UpdateID + 1
		}
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// Run registers the command menu and starts the stateful poll loop.
func Run(ctx context.Context, client *TelegramClient, store *StateStore, handle func(context.Context, Update) error) error {
	client.SetCommands(ctx)
	return PollState(ctx, client, store, handle)
}
