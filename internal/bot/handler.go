package bot

import (
	"context"
	"fmt"
	"html"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

// Handler drives the Telegram control surface (tgbot.py handle_message
// / handle_callback). All menu texts, button labels and callback_data
// values are verbatim ports of tgbot.py; operations go through Ops
// (live Go API calls) and never through a shell.
type Handler struct {
	Client  *TelegramClient
	Manager *manage.Manager
	Admins  map[int64]bool
	// Ops overrides the live operations (tests inject stubs). Nil means
	// NewLiveOps over Manager.
	Ops *Ops
	// State tracks getUpdates pending work for PollState; nil disables it.
	State *StateStore
	// Sync runs background tasks inline instead of in goroutines.
	// Tests set this for deterministic assertions; production leaves it false.
	Sync bool

	panelMu       sync.Mutex // serialize navigation with delayed panel edits
	mu            sync.Mutex
	initOnce      sync.Once
	pending       map[int64]pendingFlow
	console       map[int64]int64
	generation    map[int64]int
	iosPages      map[iosKey]any // int64 photo message id, or closedMarker
	iosOrder      []iosKey       // iosPages insertion order, oldest first
	lastFailedDot map[int64]string
	busy          map[[2]int64]int
	bgSem         chan struct{}
	liveOps       *Ops
	updating      bool
}

type iosKey struct {
	ChatID    int64
	SourceMID int64
}

type closedMarker struct{}

type pendingFlow struct {
	Action     string
	RuleType   string
	RuleValue  string
	RuleSetURL string
	Old        string
	PromptMID  int64
}

const (
	pendingAddExit       = "add_exit_link"
	pendingRenameExit    = "rename_exit"
	pendingRulesSet      = "rules_set"
	pendingRulesAddValue = "rules_add_value"
	pendingRulesAddTgt   = "rules_add_target"
	pendingRulesAdd      = "rules_add"
	pendingRulesAddSet   = "rules_addset"
	pendingRulesAddSetTg = "rules_addset_target"
	pendingDotDomain     = "dot_domain"
	pendingDotDNSRemote  = "dot_dns_remote"
	pendingDotDNSLocal   = "dot_dns_local"
	pendingProbe         = "probe_target"
)

const opFailedText = "❌ 操作失败，请稍后重试；如持续异常，请查看 Bot 日志。"

// updateTagRe is the release-tag shape ApplyUpdate accepts:
// "1.2.3" or "v1.2.3". Anything else (empty, "latest", a branch
// name, a path) is rejected in the handler before ApplyUpdate
// ever runs, so a forged callback cannot drive an update from an
// arbitrary ref.
var updateTagRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

func (h *Handler) Authorized(id int64) bool { return h.Admins[id] }

// NewHandler returns a Handler with every map and the background
// semaphore initialised, so background work can start without a
// lazy init racing the first update.
func NewHandler(client *TelegramClient, manager *manage.Manager, admins map[int64]bool) *Handler {
	h := &Handler{Client: client, Manager: manager, Admins: admins}
	h.init()
	return h
}

// chatIDKey carries the current chat id through context so
// background work can report a failure to the right console.
type chatIDKey struct{}

func withChatID(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, chatIDKey{}, id)
}

// ChatIDFromContext returns the chat id carried by ctx, or 0.
func ChatIDFromContext(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(chatIDKey{}).(int64)
	return id, ok
}

func (h *Handler) init() {
	// sync.Once, not a nil check under h.mu: init() is called
	// from paths that already hold h.mu (ops(), the console
	// helpers) and from paths that do not (background(),
	// Handle()), so locking here would deadlock the former
	// and a bare nil check would race the latter.
	h.initOnce.Do(func() {
		h.pending = map[int64]pendingFlow{}
		h.console = map[int64]int64{}
		// Restore the console across restarts: the state file
		// remembers which message is the live panel for each
		// chat, so a new process can replace (and delete) the
		// old one instead of leaving it behind. A Handler
		// without a store (tests, or a caller that never wired
		// one) simply starts with no console.
		if h.State != nil {
			for chatID, mid := range h.State.Console() {
				h.console[chatID] = mid
			}
		}
		h.generation = map[int64]int{}
		h.iosPages = map[iosKey]any{}
		h.iosOrder = nil
		h.lastFailedDot = map[int64]string{}
		h.busy = map[[2]int64]int{}
		h.bgSem = make(chan struct{}, 6)
	})
}

// ops returns the effective operations, filling any nil field with a
// safe fallback so a partially-wired Ops can never panic the handler.
func (h *Handler) ops() *Ops {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	if h.liveOps != nil {
		return h.liveOps
	}
	base := h.Ops
	if base == nil {
		base = NewLiveOps(LiveOpsOptions{Manager: h.Manager})
	}
	out := *base
	fail := func(context.Context) string { return opFailedText }
	if out.Status == nil {
		out.Status = fail
	}
	if out.ExitsOverview == nil {
		out.ExitsOverview = fail
	}
	if out.ExitDetail == nil {
		out.ExitDetail = func(ctx context.Context, name string) string { return opFailedText }
	}
	if out.SetExit == nil {
		out.SetExit = func(ctx context.Context, name string) string { return opFailedText }
	}
	if out.AddExits == nil {
		out.AddExits = func(ctx context.Context, items []AddExitItem) string { return opFailedText }
	}
	if out.DeleteExit == nil {
		out.DeleteExit = func(ctx context.Context, name string) string { return opFailedText }
	}
	if out.RenameExit == nil {
		out.RenameExit = func(ctx context.Context, oldName, newName string) string { return opFailedText }
	}
	if out.CheckExits == nil {
		out.CheckExits = fail
	}
	if out.TestExit == nil {
		out.TestExit = func(ctx context.Context, name string) string { return opFailedText }
	}
	if out.ReloadGateway == nil {
		out.ReloadGateway = func(context.Context) error { return nil }
	}
	if out.ShowRules == nil {
		out.ShowRules = fail
	}
	if out.ShowRuleSets == nil {
		out.ShowRuleSets = fail
	}
	if out.RuleEntries == nil {
		out.RuleEntries = func(context.Context) []DelEntry { return nil }
	}
	if out.RuleSetEntries == nil {
		out.RuleSetEntries = func(context.Context) []DelEntry { return nil }
	}
	if out.SetRules == nil {
		out.SetRules = func(ctx context.Context, text string) string { return opFailedText }
	}
	if out.AddRule == nil {
		out.AddRule = func(ctx context.Context, line string) string { return opFailedText }
	}
	if out.AddRuleSet == nil {
		out.AddRuleSet = func(ctx context.Context, source, target string) string { return opFailedText }
	}
	if out.DeleteRule == nil {
		out.DeleteRule = func(ctx context.Context, index int, token string) string { return opFailedText }
	}
	if out.DeleteRuleSet == nil {
		out.DeleteRuleSet = func(ctx context.Context, index int, token string) string { return opFailedText }
	}
	// Split/routing ops (fix13): fall back to the Manager when
	// one is wired, else to the config snapshot (list-domain
	// counts need a live engine, so they stay 0 there).
	if out.Apps == nil {
		out.Apps = func(ctx context.Context) []manage.AppStatus {
			if h.Manager != nil {
				return h.Manager.Apps()
			}
			return AppStatuses(h.snapshot())
		}
	}
	if out.App == nil {
		out.App = func(ctx context.Context, key string) (manage.AppStatus, bool) {
			for _, st := range out.Apps(ctx) {
				if st.Key == key {
					return st, true
				}
			}
			return manage.AppStatus{}, false
		}
	}
	if out.AppEgressChoices == nil {
		out.AppEgressChoices = func(ctx context.Context) [][2]string {
			if h.Manager != nil {
				return h.Manager.AppEgressChoices()
			}
			return AppEgressChoicesFromConfig(h.snapshot())
		}
	}
	if out.CheckApp == nil {
		out.CheckApp = func(ctx context.Context, key string) (manage.AppCheck, error) {
			if h.Manager != nil {
				return h.Manager.CheckApp(key)
			}
			return manage.AppCheck{}, fmt.Errorf("应用核对未配置")
		}
	}
	if out.RuleProblems == nil {
		out.RuleProblems = func(ctx context.Context) (map[int]string, error) {
			if h.Manager != nil {
				return h.Manager.RuleProblems()
			}
			return map[int]string{}, nil
		}
	}
	if out.LegacyRuleLines == nil {
		out.LegacyRuleLines = func(context.Context) []string { return nil }
	}
	if out.ExplainRule == nil {
		out.ExplainRule = func(ctx context.Context, sample string) (string, string, error) {
			if h.Manager != nil {
				return h.Manager.ExplainRule(sample)
			}
			return "", "", fmt.Errorf("规则解释未配置")
		}
	}
	if out.DotStatus == nil {
		out.DotStatus = fail
	}
	if out.SetDotDomain == nil {
		out.SetDotDomain = func(ctx context.Context, domain string) (string, string) { return opFailedText, "" }
	}
	if out.ForceSetDotDomain == nil {
		out.ForceSetDotDomain = func(ctx context.Context, domain string) (string, bool) { return opFailedText, false }
	}
	if out.SetDNS == nil {
		out.SetDNS = func(ctx context.Context, kind, text string) string { return opFailedText }
	}
	if out.RenewCert == nil {
		out.RenewCert = fail
	}
	if out.RestartServices == nil {
		out.RestartServices = fail
	}
	if out.CheckUpdate == nil {
		out.CheckUpdate = func(ctx context.Context) (bool, string, string, error) {
			return false, "", "", fmt.Errorf("更新未启用")
		}
	}
	if out.ApplyUpdate == nil {
		out.ApplyUpdate = func(ctx context.Context, tag string) (string, error) {
			return "", fmt.Errorf("更新未启用")
		}
	}
	if out.UpgradeMihomo == nil {
		out.UpgradeMihomo = func(ctx context.Context) (string, error) {
			return "", fmt.Errorf("更新未启用")
		}
	}
	if out.UpdateRules == nil {
		out.UpdateRules = fail
	}
	if out.Probe == nil {
		out.Probe = func(ctx context.Context, target string) string { return opFailedText }
	}
	if out.IOSURL == nil {
		out.IOSURL = func(context.Context) (string, bool) { return "", false }
	}
	if out.ExitNames == nil {
		out.ExitNames = func(context.Context) []string { return []string{"local"} }
	}
	if out.Targets == nil {
		out.Targets = func(context.Context) []string { return nil }
	}
	if out.CurrentExit == nil {
		out.CurrentExit = func(context.Context) string { return "local" }
	}
	if out.ExitType == nil {
		out.ExitType = func(ctx context.Context, name string) string { return "" }
	}
	if out.ExitIP == nil {
		out.ExitIP = func(context.Context) string { return "" }
	}
	h.liveOps = &out
	return h.liveOps
}

func (h *Handler) generationOf(chatID int64) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	return h.generation[chatID]
}

func (h *Handler) bumpGeneration(chatID int64) int {
	h.panelMu.Lock()
	defer h.panelMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	h.generation[chatID]++
	return h.generation[chatID]
}

func (h *Handler) setPending(chatID int64, flow pendingFlow) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	h.pending[chatID] = flow
}

func (h *Handler) getPending(chatID int64) (pendingFlow, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	f, ok := h.pending[chatID]
	return f, ok
}

func (h *Handler) popPending(chatID int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	delete(h.pending, chatID)
}

// clearFailedDot drops the remembered failed DoT domain for a chat.
// The entry is a one-shot retry aid, not durable state: it expires
// when the user navigates away from the DNS menu (menu:main /
// cancel:dot) or starts a fresh domain change, so a stale domain
// can never be force-applied long after the failure.
func (h *Handler) clearFailedDot(chatID int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	delete(h.lastFailedDot, chatID)
}

// background runs fn on the background pool (tgbot.py background(),
// max 6 workers), attributing the work to the current update so the
// state store keeps it pending across a restart. The semaphore
// acquire honours ctx cancellation instead of blocking forever
// when the pool is full, and a panic in fn is logged AND reported
// to the chat console — the old bare recover() swallowed it, so
// the console stayed on "adding…" forever with no feedback.
func (h *Handler) background(ctx context.Context, fn func()) {
	updateID := UpdateIDFromContext(ctx)
	if h.Sync {
		h.runBackground(ctx, fn)
		return
	}
	if h.State != nil && updateID != 0 {
		h.State.BeginBackground(updateID)
	}
	h.init()
	sem := h.bgSem
	go func() {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			if h.State != nil && updateID != 0 {
				h.State.Finish(updateID)
			}
			return
		}
		defer func() { <-sem }()
		defer func() {
			if h.State != nil && updateID != 0 {
				h.State.Finish(updateID)
			}
		}()
		h.runBackground(ctx, fn)
	}()
}

// runBackground runs fn, recovering a panic, logging it, and
// telling the user the operation failed instead of leaving the
// console on its "working…" text forever.
func (h *Handler) runBackground(ctx context.Context, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "[error] bot background panic: %v\n", r)
			if chatID, ok := ChatIDFromContext(ctx); ok && chatID != 0 && h.Client != nil {
				_ = h.Client.SendMessage(ctx, chatID, opFailedText, Screen{})
			}
		}
	}()
	fn()
}

// snapshot returns the manager config, or the default config when
// no manager is wired (tests that stub Ops only).
func (h *Handler) snapshot() config.Config {
	if h.Manager == nil {
		return config.Default()
	}
	return h.Manager.Snapshot()
}

// appScreen renders one app's detail from the live split state
// (fix13, 5gpn-next showApp), with an optional notice line (the
// result of a set or a check). The second return is false when the
// app key is unknown.
func (h *Handler) appScreen(ctx context.Context, key, notice string) (Screen, bool) {
	ops := h.ops()
	st, ok := ops.App(ctx, key)
	if !ok {
		return Screen{}, false
	}
	return AppDetailScreen(st, ops.AppEgressChoices(ctx), notice), true
}

// appCheckText renders a CheckApp result (fix13, 5gpn-next
// showAppCheck "Current" half): whether the app's Core domains
// currently route to its target, naming the rule that stole each
// mismatch. The trace-log "Domains" half is not portable (5GPN-X
// keeps no per-connection trace log) and is not shown.
func (h *Handler) appCheckText(ctx context.Context, key string) (string, Screen) {
	ops := h.ops()
	st, ok := ops.App(ctx, key)
	if !ok {
		return "应用已变化，请重新打开。", AppsScreenFromStatuses(ops.Apps(ctx))
	}
	res, err := ops.CheckApp(ctx, key)
	if err != nil {
		screen, _ := h.appScreen(ctx, key, "❌ <b>核对失败</b>\n"+html.EscapeString(Reason(err.Error(), 4)))
		return screen.Text, screen
	}
	choices := map[string]string{}
	for _, c := range ops.AppEgressChoices(ctx) {
		choices[c[0]] = c[1]
	}
	var b strings.Builder
	b.WriteString("<b>" + html.EscapeString(st.Name) + " · 分流核对</b>　<i>选定 " + html.EscapeString(res.EgressDisplay) + "</i>\n")
	if len(res.Mismatches) > 0 {
		fmt.Fprintf(&b, "\n⚠️ <b>按当前规则</b>　%d 个核心域名不走 %s\n", len(res.Mismatches), html.EscapeString(res.EgressDisplay))
		for _, mm := range res.Mismatches {
			actual := mm.Egress
			if actual == "" {
				actual = mm.Action
			}
			// The engine's resolved actions are DIRECT / REJECT
			// / an exit name; render them the way the user
			// reads them instead of leaking the raw tokens.
			switch actual {
			case "REJECT", "block":
				actual = "拦截"
			case "DIRECT", "direct":
				actual = "手机直连"
			case "proxy":
				actual = "默认出口"
			default:
				if display, ok := choices[actual]; ok {
					actual = display
				}
			}
			fmt.Fprintf(&b, "✗ <code>%s</code>　→ %s\n", html.EscapeString(mm.Domain), html.EscapeString(actual))
			if mm.Rule != "" {
				fmt.Fprintf(&b, "　<i>%s</i>\n", html.EscapeString(mm.Rule))
			}
		}
		b.WriteString("\n<i>被截走的域名通常是被一条自定义规则抢先匹配了；调整规则顺序或删掉那条规则即可。</i>")
	} else {
		core := st.Core
		if app, ok := apps.Get(key); ok {
			core = len(app.Core)
		}
		fmt.Fprintf(&b, "\n✅ <b>按当前规则</b>　%d 个核心域名全部走 %s", core, html.EscapeString(res.EgressDisplay))
	}
	screen := Screen{
		Text: b.String(),
		Rows: [][]Button{
			{{Text: "🔄 重新核对", Data: "appcheck:" + key}},
			{{Text: "« 返回应用", Data: "app:" + key}},
		},
	}
	return b.String(), screen
}

func (h *Handler) Handle(ctx context.Context, update Update) error {
	h.init()
	// Carry the chat id so background work (and its panic
	// reporter) knows which console to answer on.
	switch {
	case update.Message != nil:
		ctx = withChatID(ctx, update.Message.Chat.ID)
	case update.Callback != nil && update.Callback.Message != nil:
		ctx = withChatID(ctx, update.Callback.Message.Chat.ID)
	}
	if update.Message != nil {
		return h.handleMessage(ctx, *update.Message)
	}
	if update.Callback != nil {
		return h.handleCallback(ctx, *update.Callback)
	}
	return nil
}

// --- console helpers (tgbot.py upsert_console / reanchor_console / edit) ---

func (h *Handler) consoleMID(chatID int64) (int64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	mid, ok := h.console[chatID]
	return mid, ok
}

func (h *Handler) setConsole(chatID, mid int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	h.console[chatID] = mid
	// Persist the panel so it survives a restart (the state
	// store is the durable record; a Handler without one keeps
	// the console in memory only). Best-effort: a failed write
	// only loses the cross-restart cleanup, never the panel.
	if h.State != nil {
		if err := h.State.SetConsole(chatID, mid); err != nil {
			fmt.Fprintf(os.Stderr, "bot: cannot save console: %v\n", err)
		}
	}
}

func (h *Handler) popConsole(chatID int64) (int64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	mid, ok := h.console[chatID]
	delete(h.console, chatID)
	if h.State != nil {
		_, _ = h.State.PopConsole(chatID)
	}
	return mid, ok
}

// upsertConsole edits the per-chat console message in place, falling
// back to a new message. generation, when non-nil, must still be
// current or the update is dropped (stale navigation).
func (h *Handler) upsertConsole(ctx context.Context, chatID int64, text string, screen Screen, generation *int, messageID int64) int64 {
	if generation != nil && *generation != h.generationOf(chatID) {
		return 0
	}
	mid := messageID
	if mid == 0 {
		if m, ok := h.consoleMID(chatID); ok {
			mid = m
		}
	}
	if mid != 0 {
		if err := h.Client.EditMessage(ctx, chatID, mid, text, screen); err == nil {
			if generation == nil || *generation == h.generationOf(chatID) {
				h.setConsole(chatID, mid)
			}
			return mid
		}
	}
	newMID, err := h.Client.SendMessageID(ctx, chatID, text, screen)
	if err != nil || newMID == 0 {
		return 0
	}
	if generation == nil || *generation == h.generationOf(chatID) {
		h.setConsole(chatID, newMID)
		if mid != 0 && mid != newMID {
			h.retireMessage(ctx, chatID, mid)
		}
	} else {
		h.retireMessage(ctx, chatID, newMID)
	}
	return newMID
}

// reanchorConsole sends a fresh console message at the bottom of the
// chat and drops the old one (slash commands must always be visible).
func (h *Handler) reanchorConsole(ctx context.Context, chatID int64, text string, screen Screen) int64 {
	old, _ := h.consoleMID(chatID)
	newMID, err := h.Client.SendMessageID(ctx, chatID, text, screen)
	if err != nil || newMID == 0 {
		return 0
	}
	h.setConsole(chatID, newMID)
	if old != 0 && old != newMID {
		h.retireMessage(ctx, chatID, old)
	}
	// Schedule network operations only after releasing the state lock.
	var photos []int64
	h.mu.Lock()
	for key, v := range h.iosPages {
		if key.ChatID == chatID {
			if id, ok := v.(int64); ok {
				photos = append(photos, id)
				h.iosPages[key] = closedMarker{}
			}
		}
	}
	h.mu.Unlock()
	for _, id := range photos {
		h.retireMessage(ctx, chatID, id)
	}
	return newMID
}

// NotifyUpdateComplete sends the self-update completion notice to
// every admin, replacing the stale console message (the old Bot
// died mid-update and left its "updating…" text behind) so the
// chat keeps a single live panel. The notice carries the main
// menu keyboard, so the panel is open again as soon as the update
// lands. Best-effort per admin; a send failure is logged, not
// fatal — the panel stays available via /menu.
func (h *Handler) NotifyUpdateComplete(ctx context.Context, version string) {
	for id := range h.Admins {
		h.RestoreUpdatePanel(ctx, id, 0, version)
	}
}

// editCallback edits the message a button belongs to, falling back to
// a fresh message when the edit cannot be applied.
func (h *Handler) editCallback(ctx context.Context, cb CallbackQuery, text string, screen Screen, mono bool) int64 {
	msg := cb.Message
	if msg == nil {
		return 0
	}
	chatID, mid := msg.Chat.ID, msg.MessageID
	if mono {
		inner := strings.TrimSpace(text)
		if inner == "" {
			inner = "(no output)"
		}
		text = "<pre>" + html.EscapeString(truncateRunes(inner, 3800)) + "</pre>"
	}
	if err := h.Client.EditMessage(ctx, chatID, mid, text, screen); err == nil {
		h.setConsole(chatID, mid)
		return mid
	}
	if newMID, err := h.Client.SendMessageID(ctx, chatID, text, screen); err == nil && newMID != 0 {
		h.setConsole(chatID, newMID)
		if newMID != mid {
			h.retireMessage(ctx, chatID, mid)
		}
		return newMID
	}
	return mid
}

// editAsync runs textFn in the background, then edits the result into
// the callback message (tgbot.py edit_async).
func (h *Handler) editAsync(ctx context.Context, cb CallbackQuery, textFn func() string, kbFn func() Screen, mono bool) {
	key := [2]int64{cb.Message.Chat.ID, cb.Message.MessageID}
	gen := h.generationOf(key[0])
	h.mu.Lock()
	h.init()
	h.busy[key]++
	h.mu.Unlock()
	release := func() {
		h.mu.Lock()
		if n := h.busy[key] - 1; n > 0 {
			h.busy[key] = n
		} else {
			delete(h.busy, key)
		}
		h.mu.Unlock()
	}
	run := func() {
		defer release()
		text := ""
		func() {
			defer func() {
				if recover() != nil {
					text = opFailedText
				}
			}()
			text = textFn()
		}()
		if gen != h.generationOf(key[0]) {
			return
		}
		var kb Screen
		if kbFn != nil {
			kb = kbFn()
		}
		h.panelMu.Lock()
		defer h.panelMu.Unlock()
		if gen == h.generationOf(key[0]) {
			h.editCallback(ctx, cb, text, kb, mono)
		}
	}
	if h.Sync {
		run()
		return
	}
	h.background(ctx, run)
}

// consoleAsync runs textFn in the background, then edits the result
// into the console message (tgbot.py console_async).
func (h *Handler) consoleAsync(ctx context.Context, chatID int64, textFn func() string, kbFn func() Screen, messageID int64) {
	gen := h.generationOf(chatID)
	run := func() {
		text := ""
		func() {
			defer func() {
				if recover() != nil {
					text = opFailedText
				}
			}()
			text = textFn()
		}()
		var kb Screen
		if kbFn != nil {
			kb = kbFn()
		}
		h.panelMu.Lock()
		defer h.panelMu.Unlock()
		h.upsertConsole(ctx, chatID, text, kb, &gen, messageID)
	}
	if h.Sync {
		run()
		return
	}
	h.background(ctx, run)
}

func (h *Handler) isBusy(chatID, mid int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	return h.busy[[2]int64{chatID, mid}] > 0
}

// --- messages ---

func (h *Handler) handleMessage(ctx context.Context, msg Message) error {
	chatID := msg.Chat.ID
	uid := msg.From.ID
	text := strings.TrimSpace(msg.Text)

	// /id is always allowed: it only reveals the caller's own id.
	if strings.HasPrefix(text, "/id") {
		return h.Client.SendMessage(ctx, chatID, fmt.Sprintf("你的 Telegram 数字 ID: <code>%d</code>", uid), Screen{})
	}
	if !h.Authorized(uid) {
		return h.Client.SendMessage(ctx, chatID, "⛔ 未授权。把你的 ID 加入 TG_ADMIN_IDS 后重试。", Screen{})
	}
	if strings.HasPrefix(text, "/") || func() bool { _, ok := h.getPending(chatID); return ok }() {
		h.bumpGeneration(chatID)
	}
	if text == "/cancel" {
		h.popPending(chatID)
		h.reanchorConsole(ctx, chatID, "已取消。选择一个操作：", MainMenu())
		return nil
	}
	if strings.HasPrefix(text, "/") {
		h.popPending(chatID)
		switch {
		case strings.HasPrefix(text, "/start") || strings.HasPrefix(text, "/menu"):
			h.reanchorConsole(ctx, chatID, MainMenuText(), MainMenu())
		case strings.HasPrefix(text, "/status"):
			mid := h.reanchorConsole(ctx, chatID, "⏳ 正在获取运行状态…", Screen{})
			h.consoleAsync(ctx, chatID, func() string { return h.ops().Status(ctx) },
				func() Screen { return StatusKB() }, mid)
		case strings.HasPrefix(text, "/exits"):
			mid := h.reanchorConsole(ctx, chatID, "⏳ 正在获取当前出口信息…", Screen{})
			h.consoleAsync(ctx, chatID, func() string { return h.ops().ExitsOverview(ctx) },
				func() Screen { return ExitsMenu(h.ops().ExitNames(ctx), h.ops().CurrentExit(ctx)) }, mid)
		case strings.HasPrefix(text, "/rules"):
			h.reanchorConsole(ctx, chatID, "📑 <b>分流管理</b>：按域名分流到不同出口 / 直连 / 拒绝。", RulesMenu())
		case strings.HasPrefix(text, "/probe"):
			// /probe <target> runs at once; bare /probe asks
			// for the target first.
			if target := strings.TrimSpace(strings.TrimPrefix(text, "/probe")); target != "" {
				mid := h.reanchorConsole(ctx, chatID, "🩺 正在诊断 <code>"+html.EscapeString(target)+"</code>…", Screen{})
				h.consoleAsync(ctx, chatID, func() string { return h.ops().Probe(ctx, target) },
					func() Screen { return BackKB("menu:main") }, mid)
			} else {
				h.setPending(chatID, pendingFlow{Action: pendingProbe, PromptMID: 0})
				h.reanchorConsole(ctx, chatID, "🩺 <b>诊断</b>\n\n发送要诊断的目标域名或 IP，可带端口（默认 443）。\n示例：<code>example.com</code> 或 <code>example.com:443</code>\n\n逐层检查：入口 → 策略 → 出口 → 连接 → 应用层。", CancelKB("probe"))
			}
		default:
			_ = h.Client.SendMessage(ctx, chatID, "未知命令。发送 /menu 打开操作面板。", Screen{})
		}
		return nil
	}

	state, ok := h.getPending(chatID)
	if !ok {
		_ = h.Client.SendMessage(ctx, chatID, "未知命令。发送 /menu 打开操作面板。", Screen{})
		return nil
	}
	ops := h.ops()
	switch state.Action {
	case pendingAddExit:
		h.popPending(chatID)
		payload := msg.Text
		promptMID := state.PromptMID
		gen := h.generationOf(chatID)
		h.background(ctx, func() { h.processAddExit(ctx, chatID, msg.MessageID, payload, promptMID, gen) })
	case pendingRenameExit:
		oldName := state.Old
		newName := text
		promptMID := state.PromptMID
		h.popPending(chatID)
		h.retireMessage(ctx, chatID, msg.MessageID)
		mid := h.upsertConsole(ctx, chatID, "⏳ 正在重命名出口 <b>"+html.EscapeString(oldName)+"</b>…", Screen{}, nil, promptMID)
		h.consoleAsync(ctx, chatID, func() string { return ops.RenameExit(ctx, oldName, newName) },
			func() Screen { return ExitsMenu(ops.ExitNames(ctx), ops.CurrentExit(ctx)) }, mid)
	case pendingRulesSet:
		promptMID := state.PromptMID
		h.popPending(chatID)
		rulesText := msg.Text
		h.retireMessage(ctx, chatID, msg.MessageID)
		mid := h.upsertConsole(ctx, chatID, "⏳ 正在校验并应用规则…", Screen{}, nil, promptMID)
		h.consoleAsync(ctx, chatID, func() string { return ops.SetRules(ctx, rulesText) },
			func() Screen { return RulesMenu() }, mid)
	case pendingRulesAddValue:
		ruleType := state.RuleType
		promptMID := state.PromptMID
		h.retireMessage(ctx, chatID, msg.MessageID)
		if errText := ValidateRuleValue(ruleType, text); errText != "" {
			mid := h.upsertConsole(ctx, chatID, errText, CancelKB("rules"), nil, promptMID)
			h.setPending(chatID, pendingFlow{Action: pendingRulesAddValue, RuleType: ruleType, PromptMID: mid})
			return nil
		}
		mid := h.upsertConsole(ctx, chatID,
			"请选择目标：<code>"+html.EscapeString(ruleType)+","+html.EscapeString(strings.TrimSpace(text))+",?</code>",
			RuleTargetButtons("raddo", ops.Targets(ctx)), nil, promptMID)
		h.setPending(chatID, pendingFlow{Action: pendingRulesAddTgt, RuleType: ruleType, RuleValue: strings.TrimSpace(text), PromptMID: mid})
	case pendingRulesAdd:
		promptMID := state.PromptMID
		h.popPending(chatID)
		ruleLine := text
		h.retireMessage(ctx, chatID, msg.MessageID)
		mid := h.upsertConsole(ctx, chatID, "⏳ 正在添加规则…", Screen{}, nil, promptMID)
		h.consoleAsync(ctx, chatID, func() string { return ops.AddRule(ctx, ruleLine) },
			func() Screen { return RulesMenu() }, mid)
	case pendingRulesAddSet:
		promptMID := state.PromptMID
		rulesetURL := strings.TrimSpace(text)
		h.retireMessage(ctx, chatID, msg.MessageID)
		if errText := ValidateRuleSetURL(rulesetURL); errText != "" {
			mid := h.upsertConsole(ctx, chatID, errText, CancelKB("rules"), nil, promptMID)
			h.setPending(chatID, pendingFlow{Action: pendingRulesAddSet, PromptMID: mid})
			return nil
		}
		mid := h.upsertConsole(ctx, chatID,
			"请选择目标：<code>"+html.EscapeString(rulesetURL)+"</code>",
			RuleTargetButtons("rsadd", ops.Targets(ctx)), nil, promptMID)
		h.setPending(chatID, pendingFlow{Action: pendingRulesAddSetTg, RuleSetURL: rulesetURL, PromptMID: mid})
	case pendingDotDomain:
		promptMID := state.PromptMID
		h.popPending(chatID)
		domainText := text
		h.retireMessage(ctx, chatID, msg.MessageID)
		mid := h.upsertConsole(ctx, chatID, "⏳ 正在校验域名 A 记录并签发证书，可能需要 1-2 分钟…", Screen{}, nil, promptMID)
		h.background(ctx, func() {
			result, failedDomain := ops.SetDotDomain(ctx, domainText)
			if failedDomain != "" {
				h.mu.Lock()
				h.init()
				h.lastFailedDot[chatID] = failedDomain
				h.mu.Unlock()
				h.upsertConsole(ctx, chatID, result, ForceDotDomainKB(), nil, mid)
			} else {
				h.mu.Lock()
				h.init()
				delete(h.lastFailedDot, chatID)
				h.mu.Unlock()
				h.upsertConsole(ctx, chatID, result, DotMenu(), nil, mid)
			}
		})
	case pendingProbe:
		promptMID := state.PromptMID
		h.popPending(chatID)
		target := text
		h.retireMessage(ctx, chatID, msg.MessageID)
		if errText := ValidateProbeTarget(target); errText != "" {
			mid := h.upsertConsole(ctx, chatID, errText, CancelKB("probe"), nil, promptMID)
			h.setPending(chatID, pendingFlow{Action: pendingProbe, PromptMID: mid})
			return nil
		}
		mid := h.upsertConsole(ctx, chatID, "🩺 正在诊断 <code>"+html.EscapeString(target)+"</code>…", Screen{}, nil, promptMID)
		h.consoleAsync(ctx, chatID, func() string { return ops.Probe(ctx, target) },
			func() Screen { return BackKB("menu:main") }, mid)
	case pendingDotDNSRemote, pendingDotDNSLocal:
		promptMID := state.PromptMID
		h.popPending(chatID)
		dnsText := text
		kind := "remote"
		if state.Action == pendingDotDNSLocal {
			kind = "local"
		}
		h.retireMessage(ctx, chatID, msg.MessageID)
		mid := h.upsertConsole(ctx, chatID, "⏳ 正在更新 DNS 上游并重载网关…", Screen{}, nil, promptMID)
		h.consoleAsync(ctx, chatID, func() string { return ops.SetDNS(ctx, kind, dnsText) },
			func() Screen { return DotMenu() }, mid)
	default:
		h.popPending(chatID)
		_ = h.Client.SendMessage(ctx, chatID, "未知命令。发送 /menu 打开操作面板。", Screen{})
	}
	return nil
}

func (h *Handler) processAddExit(ctx context.Context, chatID, messageID int64, payload string, promptMID int64, gen int) {
	ops := h.ops()
	deleted := h.Client.DeleteMessage(ctx, chatID, messageID) == nil
	deleteWarning := ""
	if !deleted {
		h.retireMessage(ctx, chatID, messageID)
		deleteWarning = "\n\n⚠️ 未能自动删除含凭据的消息，请手动删除上一条节点消息。"
	}
	existing := map[string]bool{}
	for _, n := range ops.ExitNames(ctx) {
		existing[n] = true
	}
	items, errText := ParseAddExitInputs(payload, existing)
	if errText != "" {
		h.upsertConsole(ctx, chatID, errText+deleteWarning, AddExitRetryKB(), &gen, promptMID)
		return
	}
	promptMID = h.upsertConsole(ctx, chatID, fmt.Sprintf("⏳ 正在后台添加 %d 个出口…%s", len(items), deleteWarning), Screen{}, &gen, promptMID)
	result := ops.AddExits(ctx, items)
	h.upsertConsole(ctx, chatID, result, ExitsMenu(ops.ExitNames(ctx), ops.CurrentExit(ctx)), &gen, promptMID)
}

// --- callbacks ---

func (h *Handler) handleCallback(ctx context.Context, cb CallbackQuery) error {
	if cb.Message == nil {
		// No message to edit: stay silent, as tgbot.py did — its
		// handle_callback only ever answered expired/duplicate
		// callbacks with an empty answer_callback_async (D25).
		// There is no user-visible text for this case.
		return h.Client.AnswerCallback(ctx, cb.ID, "")
	}
	chatID := cb.Message.Chat.ID
	cbMID := cb.Message.MessageID
	uid := cb.From.ID
	data := cb.Data
	cbID := cb.ID
	ops := h.ops()

	if !h.Authorized(uid) {
		return h.Client.AnswerCallbackAlert(ctx, cbID, "⛔ 未授权")
	}
	if data == "act:check_update" || strings.HasPrefix(data, "act:apply_update:") {
		h.mu.Lock()
		running := h.updating
		h.mu.Unlock()
		if running {
			return h.Client.AnswerCallback(ctx, cbID, "更新正在进行，请稍候…")
		}
	}
	if h.isBusy(chatID, cbMID) && !strings.HasPrefix(data, "menu:") {
		return h.Client.AnswerCallback(ctx, cbID, "正在处理上一项操作，请稍候…")
	}
	if data == "act:ios" {
		h.mu.Lock()
		active := false
		for key, v := range h.iosPages {
			if key.ChatID == chatID {
				if _, ok := v.(int64); ok {
					active = true
				}
			}
		}
		h.mu.Unlock()
		if active {
			return h.Client.AnswerCallback(ctx, cbID, "")
		}
	}
	if strings.HasPrefix(data, "ios_back:") {
		sourceMID := parseIOSBack(data)
		h.mu.Lock()
		page, hasPage := h.iosPages[iosKey{ChatID: chatID, SourceMID: sourceMID}]
		active := false
		otherActive := false
		for key, v := range h.iosPages {
			if key.ChatID != chatID {
				continue
			}
			if _, ok := v.(int64); ok {
				active = true
				if v != cbMID {
					otherActive = true
				}
			}
		}
		h.mu.Unlock()
		if _, closed := page.(closedMarker); (hasPage && closed) || (!hasPage && active) || otherActive ||
			(hasPage && func() bool { m, ok := page.(int64); return ok && m != cbMID }()) {
			return h.Client.AnswerCallback(ctx, cbID, "")
		}
		h.bumpGeneration(chatID)
		h.iosBack(ctx, cb)
		return nil
	}

	h.bumpGeneration(chatID)
	_ = h.Client.AnswerCallback(ctx, cbID, "")

	edit := func(text string, screen Screen) {
		mid := h.editCallback(ctx, cb, text, screen, false)
		if mid != 0 && mid != cb.Message.MessageID {
			msg := *cb.Message
			msg.MessageID = mid
			cb.Message = &msg
		}
	}

	switch {
	// ---- cancel ----
	case data == "cancel:rules":
		h.popPending(chatID)
		edit("📑 <b>分流管理</b>\n选择一个操作：", RulesMenu())
	case data == "cancel:exits":
		h.popPending(chatID)
		edit("🌐 <b>出口管理</b>\n选择一个操作：", ExitsMenu(ops.ExitNames(ctx), ops.CurrentExit(ctx)))
	case data == "cancel:dot":
		h.popPending(chatID)
		h.clearFailedDot(chatID)
		edit(ops.DotStatus(ctx), DotMenu())
	case data == "cancel:probe":
		h.popPending(chatID)
		edit(MainMenuText(), MainMenu())

	// ---- navigation ----
	case data == "menu:main":
		h.popPending(chatID)
		h.clearFailedDot(chatID)
		edit(MainMenuText(), MainMenu())
	case data == "menu:rules":
		edit("📑 <b>分流管理</b>：按域名把代理流量分到不同出口 / 直连 / 拒绝。", RulesMenu())
	case data == "apps":
		edit(AppMenuTextFromStatuses(ops.Apps(ctx)), AppsScreenFromStatuses(ops.Apps(ctx)))
	case strings.HasPrefix(data, "app:"):
		key := strings.TrimPrefix(data, "app:")
		if screen, ok := h.appScreen(ctx, key, ""); ok {
			edit(screen.Text, screen)
		} else {
			edit("应用已变化，请重新打开。", AppsScreenFromStatuses(ops.Apps(ctx)))
		}
	case strings.HasPrefix(data, "appcheck:"):
		key := strings.TrimPrefix(data, "appcheck:")
		text, screen := h.appCheckText(ctx, key)
		edit(text, screen)
	case strings.HasPrefix(data, "appset:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "appset:"), ":", 2)
		key, action := "", ""
		if len(parts) == 2 {
			key, action = parts[0], parts[1]
		}
		if action == "-" {
			action = ""
		} else if action == "local" {
			action = "direct"
		}
		result := ""
		if h.Manager == nil {
			result = opFailedText
		} else if err := h.Manager.SetApp(ctx, key, action); err != nil {
			result = "❌ <b>设置失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
		} else {
			// Mirror tgbot.py op_set_app's success wording.
			// App→DIRECT is proxy:DIRECT (fix13): the phone
			// goes through the gateway and the gateway dials
			// direct, so the site sees the server IP — say so
			// explicitly instead of the old "本机直出" alone.
			app, _ := apps.Get(key)
			target := "跟随默认出口"
			switch {
			case action == "":
				target = "跟随默认出口"
			case action == "direct" || action == "DIRECT":
				target = "本机直出（经网关、由网关本机直出，网站看到服务器 IP）"
			case action == "block":
				target = "拦截"
			default:
				target = "出口 " + action
			}
			result = "✅ <b>" + html.EscapeString(app.Name) + "</b> 已设置为 " + html.EscapeString(target)
			// fix12: the gateway is a separate process sharing only
			// the config file; without a reload the new app target
			// stays in the file and the live engine keeps routing
			// the app to the old target (the 02:29 AI-apps bug).
			// Same discipline as fix11's exit switch.
			if err := ops.ReloadGateway(ctx); err != nil {
				result += "\n\n⚠️ 设置已保存，但网关重载失败（" + html.EscapeString(Reason(err.Error(), 4)) + "），分流尚未生效，请稍后重试。"
			}
		}
		if screen, ok := h.appScreen(ctx, key, result); ok {
			edit(screen.Text, screen)
		} else {
			edit(result, BackKB("apps"))
		}
	case data == "menu:rules_del":
		edit("选择要删除的规则：", RulesDelMenu(ops.RuleEntries(ctx)))
	case data == "menu:rulesets_del":
		edit("选择要删除的规则集：", RuleSetsDelMenu(ops.RuleSetEntries(ctx)))
	case data == "menu:exits":
		edit("⏳ 正在获取当前出口信息…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.ExitsOverview(ctx) },
			func() Screen { return ExitsMenu(ops.ExitNames(ctx), ops.CurrentExit(ctx)) }, false)
	case data == "menu:exits_rename":
		edit("选择要重命名的出口：", ExitsRenameMenu(ops.ExitNames(ctx)))
	case data == "menu:exits_del":
		edit("选择要删除的出口：", ExitsDelMenu(ops.ExitNames(ctx)))
	case data == "menu:dot":
		edit(ops.DotStatus(ctx), DotMenu())
	case data == "menu:probe":
		h.setPending(chatID, pendingFlow{Action: pendingProbe, PromptMID: cbMID})
		edit("🩺 <b>诊断</b>\n\n发送要诊断的目标域名或 IP，可带端口（默认 443）。\n示例：<code>example.com</code> 或 <code>example.com:443</code>\n\n逐层检查：入口 → 策略 → 出口 → 连接 → 应用层。", CancelKB("probe"))

	// ---- conversational starts ----
	case data == "rules:set":
		h.setPending(chatID, pendingFlow{Action: pendingRulesSet, PromptMID: cbMID})
		edit("✏️ <b>规则设置</b>\n\n粘贴完整的分流规则（将替换当前所有规则，首行优先匹配）。\n\n格式：<code>类型,匹配值,出口</code>\n出口：出口名 / <code>direct</code>（直连）/ <code>block</code>（拦截）\n\n示例：\n<pre>DOMAIN-SUFFIX,google.com,us\nGEOSITE,netflix,us\nGEOIP,cn,direct\nFINAL,us</pre>", CancelKB("rules"))
	case data == "rules:add":
		edit("➕ <b>添加规则</b>\n\n选择一种快捷类型，或继续使用手工完整规则入口。", RuleTypeMenu())
	case data == "rules:add_manual":
		h.setPending(chatID, pendingFlow{Action: pendingRulesAdd, PromptMID: cbMID})
		edit("➕ <b>添加规则</b>\n\n发送一条规则，将追加到现有规则末尾。\n\n格式：<code>类型,匹配值,出口</code>\n示例：<code>DOMAIN-SUFFIX,youtube.com,us</code>\n\n常用类型：DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / GEOSITE / GEOIP / IP-CIDR", CancelKB("rules"))
	case strings.HasPrefix(data, "raddt:"):
		ruleType := strings.TrimPrefix(data, "raddt:")
		valid := false
		for _, t := range RuleTypes {
			if t == ruleType {
				valid = true
			}
		}
		if !valid {
			edit("规则类型无效，请重新选择。", RuleTypeMenu())
		} else {
			h.setPending(chatID, pendingFlow{Action: pendingRulesAddValue, RuleType: ruleType, PromptMID: cbMID})
			edit(RuleValuePrompt(ruleType), CancelKB("rules"))
		}
	case strings.HasPrefix(data, "raddo:"):
		state, _ := h.getPending(chatID)
		target := strings.TrimPrefix(data, "raddo:")
		validTargets := map[string]bool{"direct": true, "block": true}
		for _, t := range ops.Targets(ctx) {
			validTargets[t] = true
		}
		switch {
		case state.Action != pendingRulesAddTgt || state.RuleType == "" || state.RuleValue == "":
			edit("规则输入已过期，请重新开始。", RuleTypeMenu())
		case !validTargets[target]:
			edit("目标已变化，请重新选择。", RuleTargetButtons("raddo", ops.Targets(ctx)))
		default:
			h.popPending(chatID)
			line := state.RuleType + "," + state.RuleValue + "," + target
			edit("⏳ 正在添加规则 <code>"+html.EscapeString(line)+"</code>…", Screen{})
			h.editAsync(ctx, cb, func() string { return ops.AddRule(ctx, line) },
				func() Screen { return BackKB("menu:rules") }, false)
		}
	case data == "rules:addset":
		h.setPending(chatID, pendingFlow{Action: pendingRulesAddSet, PromptMID: cbMID})
		edit("➕ <b>添加规则集</b>\n\n发送规则集 URL。\n\n示例：<code>https://example.com/openai.mrs</code>\n\n支持格式：mihomo <code>.mrs</code>、Clash YAML、纯文本规则集\n下一步选择目标出口。添加后点「🔄 更新规则」可立即拉取生效。", CancelKB("rules"))
	case strings.HasPrefix(data, "rsadd:"):
		state, _ := h.getPending(chatID)
		target := strings.TrimPrefix(data, "rsadd:")
		validTargets := map[string]bool{"direct": true, "block": true}
		for _, t := range ops.Targets(ctx) {
			validTargets[t] = true
		}
		switch {
		case state.Action != pendingRulesAddSetTg || state.RuleSetURL == "":
			edit("规则集输入已过期，请重新开始。", BackKB("menu:rules"))
		case !validTargets[target]:
			edit("目标已变化，请重新选择。", RuleTargetButtons("rsadd", ops.Targets(ctx)))
		default:
			h.popPending(chatID)
			rulesetURL := state.RuleSetURL
			edit("⏳ 正在添加规则集 <code>"+html.EscapeString(rulesetURL)+"</code> → <b>"+html.EscapeString(target)+"</b>…", Screen{})
			h.editAsync(ctx, cb, func() string { return ops.AddRuleSet(ctx, rulesetURL, target) },
				func() Screen { return BackKB("menu:rules") }, false)
		}
	case data == "exit_add":
		h.setPending(chatID, pendingFlow{Action: pendingAddExit, PromptMID: cbMID})
		edit("➕ <b>添加出口</b>\n\n直接发送一条或多条节点链接，每行一条；我会优先使用链接里的节点名称作为出口名。\n\n支持：<code>"+SupportedExitLinks+"</code>\n\n链接没有名称时，也可以发 <code>出口名 链接</code> 指定名称；同名会自动去重。\n\n🔐 为避免凭据留在聊天记录中，进入此步骤后，你发送的下一条消息会在读取后尝试自动删除；即使解析失败也会删除。删除失败时会提醒你手动处理。", CancelKB("exits"))
	case strings.HasPrefix(data, "exitren:"):
		name := strings.TrimPrefix(data, "exitren:")
		if name == "local" || name == "smart" || !ValidExitAddName(name) {
			edit("出口已变化，请重新打开。", ExitsRenameMenu(ops.ExitNames(ctx)))
		} else {
			h.setPending(chatID, pendingFlow{Action: pendingRenameExit, Old: name, PromptMID: cbMID})
			edit("✏️ <b>重命名出口</b>\n\n当前出口：<b>"+html.EscapeString(name)+"</b>\n请发送新的名称。", CancelKB("exits"))
		}
	case data == "dot:domain":
		h.clearFailedDot(chatID)
		h.setPending(chatID, pendingFlow{Action: pendingDotDomain, PromptMID: cbMID})
		edit("🌐 <b>更改 DoT 域名</b>\n\n发送新的完整域名。\n示例：<code>dns.example.com</code>\n\n域名 A 记录必须已经指向本机公网 IP，否则不会修改当前配置。", CancelKB("dot"))
	case data == "dot:dns":
		edit(ops.DotDNSStatus(ctx), DotDNSMenu())
	case data == "dot:dns_remote":
		h.setPending(chatID, pendingFlow{Action: pendingDotDNSRemote, PromptMID: cbMID})
		edit("🌍 <b>更改国际 DNS</b>\n\n发送新的 DNS 地址，多个地址用空格或逗号分隔。\n\n示例：<pre>1.1.1.1 8.8.8.8</pre>", CancelKB("dot"))
	case data == "dot:dns_local":
		h.setPending(chatID, pendingFlow{Action: pendingDotDNSLocal, PromptMID: cbMID})
		edit("🇨🇳 <b>更改国内 DNS</b>\n\n发送新的 DNS 地址，多个地址用空格或逗号分隔。\n\n示例：<pre>223.5.5.5 119.29.29.29</pre>", CancelKB("dot"))
	case data == "dot:force_domain":
		h.mu.Lock()
		h.init()
		domain, ok := h.lastFailedDot[chatID]
		h.mu.Unlock()
		if !ok || domain == "" {
			edit("没有可强制更换的域名，请重新点更改域名。", DotMenu())
		} else {
			edit("⏳ 正在强制更换 DoT 域名为 <code>"+html.EscapeString(domain)+"</code>…", Screen{})
			h.editAsync(ctx, cb, func() string {
				result, changed := ops.ForceSetDotDomain(ctx, domain)
				if changed {
					h.clearFailedDot(chatID)
				}
				return result
			}, func() Screen { return DotMenu() }, false)
		}

	// ---- views ----
	case data == "rules:show":
		edit(ops.ShowRules(ctx), BackKB("menu:rules"))
	case data == "rules:showrs":
		edit(ops.ShowRuleSets(ctx), BackKB("menu:rules"))
	case data == "rules:builtin":
		edit("🧱 <b>内置规则</b>\n\n系统保护、国内直连和协议兼容规则由网关自动维护，不需要手动启用。", BackKB("menu:rules"))
	case data == "act:quality":
		edit(h.networkQuality(), Screen{Rows: [][]Button{{{Text: "🔄 刷新", Data: "act:quality"}, {Text: "🩺 诊断", Data: "menu:probe"}}, {{Text: "« 返回状态", Data: "act:status"}}}})
	case data == "act:status":
		edit("⏳ 正在获取运行状态…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.Status(ctx) },
			func() Screen { return StatusKB() }, false)
	case data == "act:status_refresh":
		edit("⏳ 正在刷新状态…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.Status(ctx) },
			func() Screen { return StatusKB() }, false)
	case data == "act:check_update":
		edit("🔄 正在检查更新…\n5GPN-X 已是最新时，也会检查并更新 Mihomo。", Screen{Rows: [][]Button{}})
		var foundTag string
		h.editAsync(ctx, cb, func() string {
			has, tag, notes, err := ops.CheckUpdate(ctx)
			if err != nil {
				return "❌ <b>检查更新失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
			}
			if !has {
				// 5GPN-X is current, but mihomo ships on its
				// own cadence: upgrade it here too, so a
				// mihomo-only release is installable from
				// the Bot instead of waiting for the next
				// 5GPN-X version.
				note, err := ops.UpgradeMihomo(ctx)
				if err != nil {
					if note == "" {
						note = Reason(err.Error(), 4)
					}
					return "✅ <b>已是最新版本</b>\n当前版本：" + html.EscapeString(versionString()) + "\n❌ " + html.EscapeString(note)
				}
				return "✅ <b>已是最新版本</b>\n当前版本：" + html.EscapeString(versionString()) + "\n" + html.EscapeString(note) + "。"
			}
			foundTag = tag
			text := "🆕 <b>发现新版本 " + html.EscapeString(tag) + "</b>\n当前版本：" + html.EscapeString(versionString())
			if strings.TrimSpace(notes) != "" {
				// The release body is GitHub Markdown; render it
				// as Telegram HTML (headings, bullets, code,
				// bold) instead of pasting it as escaped plain
				// text, which showed "##", backticks and "- "
				// literally (1.2.12 notice).
				text += "\n\n" + RenderReleaseNotes(notes)
			}
			return text
		}, func() Screen {
			if foundTag != "" {
				return UpdateMenu(foundTag)
			}
			return BackKB("menu:dot")
		}, false)
	case strings.HasPrefix(data, "act:apply_update:"):
		tag := strings.TrimPrefix(data, "act:apply_update:")
		if !updateTagRe.MatchString(tag) {
			edit("更新标签无效，请重新点「🔄 检查更新」。", BackKB("menu:dot"))
			break
		}
		edit("⏳ 正在更新到 <code>"+html.EscapeString(tag)+"</code>…", Screen{Rows: [][]Button{}})
		h.applyWithProgress(ctx, cb, ops, tag)
	case data == "exits:check":
		edit("⏳ 正在检查出口连通性…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.CheckExits(ctx) },
			func() Screen { return BackKB("menu:exits") }, false)
	case strings.HasPrefix(data, "ruledel:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "ruledel:"), ":", 2)
		index, err := strconv.Atoi(parts[0])
		if err != nil || len(parts) != 2 {
			edit("删除按钮无效，请重新打开规则列表。", BackKB("menu:rules_del"))
		} else {
			token := parts[1]
			edit("⏳ 正在删除规则并校验配置…", Screen{})
			h.editAsync(ctx, cb, func() string { return ops.DeleteRule(ctx, index, token) },
				func() Screen { return BackKB("menu:rules_del") }, false)
		}
	case strings.HasPrefix(data, "rulesetdel:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "rulesetdel:"), ":", 2)
		index, err := strconv.Atoi(parts[0])
		if err != nil || len(parts) != 2 {
			edit("删除按钮无效，请重新打开规则集列表。", BackKB("menu:rulesets_del"))
		} else {
			token := parts[1]
			edit("⏳ 正在删除规则集并校验配置…", Screen{})
			h.editAsync(ctx, cb, func() string { return ops.DeleteRuleSet(ctx, index, token) },
				func() Screen { return BackKB("menu:rulesets_del") }, false)
		}

	// ---- actions ----
	case data == "act:update_rules":
		edit("⏳ 正在更新规则，请稍候…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.UpdateRules(ctx) },
			func() Screen { return BackKB("menu:rules") }, false)
	case data == "act:renew":
		edit("⏳ 正在续期证书，请稍候…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.RenewCert(ctx) },
			func() Screen { return BackKB("menu:dot") }, false)
	case data == "act:restart":
		edit("⏳ 正在重启服务…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.RestartServices(ctx) },
			func() Screen { return BackKB("menu:dot") }, false)
	case strings.HasPrefix(data, "exit:"):
		name := strings.TrimPrefix(data, "exit:")
		if name == "smart" {
			edit("出口已变化，请重新打开。", ExitsMenu(ops.ExitNames(ctx), ops.CurrentExit(ctx)))
		} else {
			edit("⏳ 正在获取出口详情…", Screen{})
			h.editAsync(ctx, cb, func() string { return ops.ExitDetail(ctx, name) },
				func() Screen { return ExitDetailMenu(name, ops.CurrentExit(ctx)) }, false)
		}
	case strings.HasPrefix(data, "exit_set:"):
		name := strings.TrimPrefix(data, "exit_set:")
		edit("⏳ 正在切换默认出口…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.SetExit(ctx, name) },
			func() Screen { return ExitDetailMenu(name, ops.CurrentExit(ctx)) }, false)
	case strings.HasPrefix(data, "exit_test:"):
		name := strings.TrimPrefix(data, "exit_test:")
		if name == "" {
			// "exit_test:" with no name would probe the
			// default exit ("local" in TestExit terms) under
			// an empty label; refuse it instead.
			edit("出口名无效，请重新打开出口列表。", ExitsMenu(ops.ExitNames(ctx), ops.CurrentExit(ctx)))
		} else {
			edit("⏳ 正在测试出口…", Screen{})
			h.editAsync(ctx, cb, func() string { return ops.TestExit(ctx, name) },
				func() Screen { return ExitDetailMenu(name, ops.CurrentExit(ctx)) }, false)
		}
	case strings.HasPrefix(data, "exit_rename:"):
		name := strings.TrimPrefix(data, "exit_rename:")
		h.setPending(chatID, pendingFlow{Action: pendingRenameExit, Old: name, PromptMID: cbMID})
		edit("✏️ <b>重命名出口</b>\n\n请发送新的出口名称。", CancelKB("exits"))
	case strings.HasPrefix(data, "exit_delete:"):
		name := strings.TrimPrefix(data, "exit_delete:")
		edit("🗑 <b>确认删除出口 "+html.EscapeString(name)+"？</b>\n\n若它是默认出口，自动回落本机直出。", ExitDeleteConfirmMenu(name))
	case strings.HasPrefix(data, "exit_delete_yes:"):
		name := strings.TrimPrefix(data, "exit_delete_yes:")
		edit("⏳ 正在删除出口…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.DeleteExit(ctx, name) },
			func() Screen { return BackKB("menu:exits") }, false)
	case strings.HasPrefix(data, "exitdel:"):
		name := strings.TrimPrefix(data, "exitdel:")
		edit("⏳ 正在删除出口 <b>"+html.EscapeString(name)+"</b>…", Screen{})
		h.editAsync(ctx, cb, func() string { return ops.DeleteExit(ctx, name) },
			func() Screen { return BackKB("menu:exits") }, false)
	case data == "act:ios":
		h.editIOSAsync(ctx, cb)
	default:
		edit("未知操作。", BackKB("menu:main"))
	}
	return nil
}

func parseIOSBack(data string) int64 {
	parts := strings.SplitN(data, ":", 2)
	if len(parts) != 2 {
		return 0
	}
	n, _ := strconv.ParseInt(parts[1], 10, 64)
	return n
}

// editIOSAsync delivers a fresh QR photo and retires the source menu
// (tgbot.py edit_ios_async / op_ios_send_inline).
func (h *Handler) editIOSAsync(ctx context.Context, cb CallbackQuery) {
	chatID := cb.Message.Chat.ID
	sourceMID := cb.Message.MessageID
	gen := h.generationOf(chatID)
	run := func() {
		res := h.iosSendInline(ctx, cb, gen)
		if res == "" {
			return
		}
		if gen != h.generationOf(chatID) {
			return
		}
		h.editCallback(ctx, cb, res, MainMenu(), false)
	}
	if h.Sync {
		run()
		return
	}
	key := [2]int64{chatID, sourceMID}
	h.mu.Lock()
	h.init()
	h.busy[key]++
	h.mu.Unlock()
	h.background(ctx, func() {
		defer func() {
			h.mu.Lock()
			if n := h.busy[key] - 1; n > 0 {
				h.busy[key] = n
			} else {
				delete(h.busy, key)
			}
			h.mu.Unlock()
		}()
		run()
	})
}

func (h *Handler) iosSendInline(ctx context.Context, cb CallbackQuery, generation int) string {
	chatID := cb.Message.Chat.ID
	sourceMID := cb.Message.MessageID
	ops := h.ops()
	url, ok := ops.IOSURL(ctx)
	if !ok || url == "" {
		return "未找到 iOS 描述文件地址，先在服务器上用 -ios 生成。"
	}
	cap := IOSCaption(url)
	png, err := QRCodePNG(url)
	if err != nil {
		return "二维码生成或发送失败，请重试。\n" + cap
	}
	h.mu.Lock()
	if generation != h.generation[chatID] {
		h.mu.Unlock()
		return ""
	}
	h.mu.Unlock()
	photoMID, err := h.Client.SendPhoto(ctx, chatID, png, cap, BackKB(fmt.Sprintf("ios_back:%d", sourceMID)))
	if err != nil || photoMID == 0 {
		return "二维码生成或发送失败，请重试。\n" + cap
	}
	h.panelMu.Lock()
	defer h.panelMu.Unlock()
	if generation != h.generationOf(chatID) {
		h.retireMessage(ctx, chatID, photoMID)
		return ""
	}
	h.mu.Lock()
	h.init()
	key := iosKey{ChatID: chatID, SourceMID: sourceMID}
	if _, exists := h.iosPages[key]; !exists {
		h.iosOrder = append(h.iosOrder, key)
	}
	h.iosPages[key] = photoMID
	// Keep the map bounded (tgbot.py keeps the latest 16 per
	// chat), evicting the OLDEST page in insertion order — the
	// old code ranged the map and deleted whichever entries
	// the runtime happened to visit first.
	for {
		count := 0
		for k := range h.iosPages {
			if k.ChatID == chatID {
				count++
			}
		}
		if count <= 16 {
			break
		}
		oldest := -1
		for i, k := range h.iosOrder {
			if k.ChatID == chatID {
				oldest = i
				break
			}
		}
		if oldest < 0 {
			break
		}
		delete(h.iosPages, h.iosOrder[oldest])
		h.iosOrder = append(h.iosOrder[:oldest], h.iosOrder[oldest+1:]...)
	}
	h.mu.Unlock()
	h.popConsole(chatID)
	// A QR is a temporary page, not a live console after a restart.
	if h.State != nil {
		if err := h.State.QueueCleanup(chatID, photoMID); err != nil {
			fmt.Fprintf(os.Stderr, "bot: save QR cleanup: %v\n", err)
		}
	}
	if err := h.Client.DeleteMessage(ctx, chatID, sourceMID); err != nil {
		h.retireMessage(ctx, chatID, sourceMID)
		if err := h.Client.EditMessage(ctx, chatID, sourceMID, "📱 iOS 二维码已打开，请在二维码下方点击返回。", Screen{Rows: [][]Button{}}); err != nil {
			_ = h.Client.ClearMessageKeyboard(ctx, chatID, sourceMID)
		}
	}
	return ""
}

// iosBack handles ios_back:<source_mid> (tgbot.py ios_back).
func (h *Handler) iosBack(ctx context.Context, cb CallbackQuery) {
	chatID := cb.Message.Chat.ID
	photoMID := cb.Message.MessageID
	sourceMID := parseIOSBack(cb.Data)
	key := iosKey{ChatID: chatID, SourceMID: sourceMID}
	h.mu.Lock()
	h.init()
	if _, closed := h.iosPages[key].(closedMarker); closed {
		h.mu.Unlock()
		_ = h.Client.AnswerCallback(ctx, cb.ID, "")
		return
	}
	target, hasTarget := h.console[chatID]
	if !hasTarget {
		target = sourceMID
	}
	h.mu.Unlock()

	deleted := h.Client.DeleteMessage(ctx, chatID, photoMID) == nil
	if deleted && h.State != nil {
		_ = h.State.FinishCleanup(chatID, photoMID)
	}
	cleared := deleted
	if !deleted {
		cleared = h.Client.ClearMessageKeyboard(ctx, chatID, photoMID) == nil
	}
	restored := h.upsertConsole(ctx, chatID, MainMenuText(), MainMenu(), nil, target)
	if restored != 0 {
		h.mu.Lock()
		h.init()
		h.iosPages[key] = closedMarker{}
		h.mu.Unlock()
	}
	if !deleted || restored == 0 {
		text := ""
		if !deleted {
			text += "二维码未能删除，请手动删除。"
		}
		if !cleared {
			text += "二维码按钮也未能清除。"
		}
		if restored != 0 {
			text += "主菜单已恢复。"
		} else {
			text += "主菜单恢复失败，请发送 /menu 重试。"
		}
		_ = h.Client.AnswerCallbackAlert(ctx, cb.ID, text)
		return
	}
	_ = h.Client.AnswerCallback(ctx, cb.ID, "")
}

func AdminMap(ids []int64) map[int64]bool {
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

func ParseAdminIDs(values []string) ([]int64, error) {
	out := make([]int64, 0, len(values))
	for _, value := range values {
		id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid admin id %q", value)
		}
		out = append(out, id)
	}
	return out, nil
}
