package bot

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/updatectx"
)

// Only retry transient failures. Never shorten Telegram's retry_after.
func retryPanel(ctx context.Context, op func() error) error {
	var err error
	for i := 0; i < 3; i++ {
		if i > 0 {
			delay := time.Duration(i) * time.Second
			var api *APIError
			if errors.As(err, &api) {
				if api.ErrorCode >= 400 && api.ErrorCode < 500 && api.ErrorCode != 429 {
					return err
				}
				if d := time.Duration(api.RetryAfter) * time.Second; d > delay {
					delay = d
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		if err = op(); err == nil {
			break
		}
	}
	return err
}

func (h *Handler) retireMessage(ctx context.Context, chat, mid int64) {
	if mid == 0 {
		return
	}
	if h.State != nil {
		if err := h.State.QueueCleanup(chat, mid); err != nil {
			log.Printf("bot: cannot persist pending cleanup: %v", err)
		}
	}
	h.background(ctx, func() { h.cleanMessage(ctx, chat, mid) })
}
func (h *Handler) cleanMessage(ctx context.Context, chat, mid int64) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	err := retryPanel(ctx, func() error {
		if current, _ := h.consoleMID(chat); current == mid {
			return nil
		}
		return h.Client.DeleteMessage(ctx, chat, mid)
	})
	if err != nil && !strings.Contains(err.Error(), "message to delete not found") {
		log.Printf("bot: cleanup pending for message %d", mid)
		return
	}
	if h.State != nil {
		if err := h.State.FinishCleanup(chat, mid); err != nil {
			log.Printf("bot: cannot save cleanup result: %v", err)
		}
	}
}

func (h *Handler) ResumeCleanup(ctx context.Context) {
	if h.State == nil {
		return
	}
	pending := h.State.PendingCleanup()
	if len(pending) == 0 {
		return
	}
	h.background(ctx, func() {
		for chat, ids := range pending {
			for _, id := range ids {
				if ctx.Err() != nil {
					return
				}
				h.cleanMessage(ctx, chat, id)
			}
		}
	})
}

// The live panel is committed before the old message is retired. A version-only
// marker from older releases uses the persisted console as the cleanup target.
func (h *Handler) RestoreUpdatePanel(ctx context.Context, chat, source int64, tag string) bool {
	old, _ := h.consoleMID(chat)
	text := "✅ <b>5GPN-X 已更新到 " + html.EscapeString(tag) + "</b>\n\n" + MainMenuText()
	match := strings.TrimPrefix(tag, "v") == versionString()
	if !match {
		text = fmt.Sprintf("⚠️ 更新目标 %s，当前 Bot 版本 %s，未确认更新成功。\n\n%s", html.EscapeString(tag), versionString(), MainMenuText())
	}
	var mid int64
	attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err := retryPanel(attempt, func() error {
		var err error
		mid, err = h.Client.SendMessageID(attempt, chat, text, MainMenu())
		if err == nil && mid == 0 {
			return errors.New("missing message ID")
		}
		return err
	})
	if err != nil {
		log.Printf("bot: update panel delivery failed for %d", chat)
		return false
	}
	h.setConsole(chat, mid)
	if old != mid {
		h.retireMessage(ctx, chat, old)
	}
	if source != old && source != mid {
		h.retireMessage(ctx, chat, source)
	}
	if match && !h.Sync {
		gen := h.generationOf(chat)
		go func() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				h.clearUpdateBanner(ctx, chat, mid, gen)
			}
		}()
	}
	return true
}

func (h *Handler) clearUpdateBanner(ctx context.Context, chat, mid int64, gen int) {
	h.panelMu.Lock()
	defer h.panelMu.Unlock()
	if current, _ := h.consoleMID(chat); current != mid || gen != h.generationOf(chat) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = h.Client.EditMessage(ctx, chat, mid, MainMenuText(), MainMenu())
}

func (h *Handler) applyWithProgress(ctx context.Context, cb CallbackQuery, ops *Ops, tag string) {
	chat, mid := cb.Message.Chat.ID, cb.Message.MessageID
	gen := h.generationOf(chat)
	progress := func(stage string) {
		h.panelMu.Lock()
		defer h.panelMu.Unlock()
		if gen != h.generationOf(chat) {
			return
		}
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_ = h.Client.EditMessage(pctx, chat, mid, "⏳ 正在更新到 <code>"+html.EscapeString(tag)+"</code>\n"+html.EscapeString(stage), Screen{Rows: [][]Button{}})
	}
	h.mu.Lock()
	if h.updating {
		h.mu.Unlock()
		return
	}
	h.updating = true
	h.mu.Unlock()
	h.editAsync(ctx, cb, func() string {
		defer func() { h.mu.Lock(); h.updating = false; h.mu.Unlock() }()
		result, err := ops.ApplyUpdate(updatectx.With(ctx, chat, mid, progress), tag)
		if err != nil {
			if result != "" && strings.Contains(err.Error(), result) {
				result = ""
			}
			return "⚠️ <b>更新未正常完成</b>\n" + html.EscapeString(Reason(err.Error(), 4)) + "\n" + html.EscapeString(result) + "\n\n" + MainMenuText()
		}
		return "网关" + html.EscapeString(result) + "\n正在等待新版 Bot 确认…"
	}, MainMenu, false)
}
