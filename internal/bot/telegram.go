package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TelegramClient struct {
	Token   string
	BaseURL string
	HTTP    *http.Client
}

func NewTelegramClient(token string) *TelegramClient {
	return &TelegramClient{Token: token, BaseURL: "https://api.telegram.org", HTTP: &http.Client{Timeout: 40 * time.Second}}
}

type Update struct {
	UpdateID int64          `json:"update_id"`
	Message  *Message       `json:"message,omitempty"`
	Callback *CallbackQuery `json:"callback_query,omitempty"`
}

type Message struct {
	MessageID int64  `json:"message_id"`
	Chat      Chat   `json:"chat"`
	From      User   `json:"from"`
	Text      string `json:"text,omitempty"`
}
type Chat struct {
	ID int64 `json:"id"`
}
type User struct {
	ID int64 `json:"id"`
}
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data,omitempty"`
}

type inlineButton struct {
	Text   string `json:"text"`
	Data   string `json:"callback_data,omitempty"`
	IconID string `json:"icon_custom_emoji_id,omitempty"`
}
type inlineMarkup struct {
	Rows [][]inlineButton `json:"inline_keyboard"`
}

type apiResponse[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	Description string `json:"description,omitempty"`
	ErrorCode   int    `json:"error_code,omitempty"`
	Parameters  struct {
		RetryAfter int `json:"retry_after,omitempty"`
	} `json:"parameters,omitempty"`
}

// APIError is a Telegram API failure (ok=false), with the error code so
// callers can honour 429 retry_after.
type APIError struct {
	Method      string
	Description string
	ErrorCode   int
	RetryAfter  int
}

func (e *APIError) Error() string {
	return fmt.Sprintf("telegram %s: %s", e.Method, e.Description)
}

func (c *TelegramClient) call(ctx context.Context, method string, params map[string]any, out any) error {
	data, err := json.Marshal(params)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/bot"+c.Token+"/"+method, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var result apiResponse[json.RawMessage]
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return err
	}
	if !result.OK {
		return &APIError{Method: method, Description: result.Description, ErrorCode: result.ErrorCode, RetryAfter: result.Parameters.RetryAfter}
	}
	if out != nil {
		return json.Unmarshal(result.Result, out)
	}
	return nil
}

func (c *TelegramClient) GetUpdates(ctx context.Context, offset int64, timeout int) ([]Update, error) {
	var updates []Update
	err := c.call(ctx, "getUpdates", map[string]any{"offset": offset, "timeout": timeout, "allowed_updates": []string{"message", "callback_query"}}, &updates)
	return updates, err
}

// GetUpdatesRaw returns the updates plus the raw API error (if any) so
// the poll loop can honour Telegram 429 retry_after.
func (c *TelegramClient) GetUpdatesRaw(ctx context.Context, offset int64, timeout int) ([]Update, *APIError, error) {
	var updates []Update
	err := c.call(ctx, "getUpdates", map[string]any{"offset": offset, "timeout": timeout, "allowed_updates": []string{"message", "callback_query"}}, &updates)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			return nil, apiErr, nil
		}
		return nil, nil, err
	}
	return updates, nil, nil
}

func truncate4096(text string) string {
	if len(text) > 4096 {
		return text[:4096]
	}
	return text
}

func (c *TelegramClient) SendMessage(ctx context.Context, chatID int64, text string, screen Screen) error {
	params := map[string]any{"chat_id": chatID, "text": truncate4096(text), "parse_mode": "HTML", "disable_web_page_preview": true}
	if len(screen.Rows) > 0 {
		params["reply_markup"] = markup(screen.Rows)
	}
	var msg Message
	if err := c.call(ctx, "sendMessage", params, &msg); err != nil {
		return err
	}
	return nil
}

// SendMessageID is SendMessage but returns the new message_id.
func (c *TelegramClient) SendMessageID(ctx context.Context, chatID int64, text string, screen Screen) (int64, error) {
	params := map[string]any{"chat_id": chatID, "text": truncate4096(text), "parse_mode": "HTML", "disable_web_page_preview": true}
	if len(screen.Rows) > 0 {
		params["reply_markup"] = markup(screen.Rows)
	}
	var msg Message
	if err := c.call(ctx, "sendMessage", params, &msg); err != nil {
		return 0, err
	}
	return msg.MessageID, nil
}

func (c *TelegramClient) EditMessage(ctx context.Context, chatID, messageID int64, text string, screen Screen) error {
	params := map[string]any{"chat_id": chatID, "message_id": messageID, "text": truncate4096(text), "parse_mode": "HTML", "disable_web_page_preview": true}
	if screen.Rows != nil {
		params["reply_markup"] = markup(screen.Rows)
	}
	err := c.call(ctx, "editMessageText", params, nil)
	if err != nil {
		// "message is not modified" counts as success (tgbot.py edit_message).
		if strings.Contains(err.Error(), "not modified") {
			return nil
		}
	}
	return err
}

func (c *TelegramClient) AnswerCallback(ctx context.Context, id, text string) error {
	return c.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": id, "text": text}, nil)
}

func (c *TelegramClient) AnswerCallbackAlert(ctx context.Context, id, text string) error {
	return c.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": id, "text": text, "show_alert": true}, nil)
}

func (c *TelegramClient) DeleteMessage(ctx context.Context, chatID, messageID int64) error {
	return c.call(ctx, "deleteMessage", map[string]any{"chat_id": chatID, "message_id": messageID}, nil)
}

// ClearMessageKeyboard removes the inline keyboard of a message
// (tgbot.py clear_message_keyboard).
func (c *TelegramClient) ClearMessageKeyboard(ctx context.Context, chatID, messageID int64) error {
	err := c.call(ctx, "editMessageReplyMarkup", map[string]any{"chat_id": chatID, "message_id": messageID, "reply_markup": inlineMarkup{Rows: [][]inlineButton{}}}, nil)
	if err != nil && strings.Contains(err.Error(), "not modified") {
		return nil
	}
	return err
}

// SendPhoto uploads a PNG via multipart/form-data (tgbot.py send_photo)
// and returns the new message_id.
func (c *TelegramClient) SendPhoto(ctx context.Context, chatID int64, png []byte, caption string, screen Screen) (int64, error) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	_ = w.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	if caption != "" {
		_ = w.WriteField("caption", caption)
		_ = w.WriteField("parse_mode", "HTML")
	}
	if len(screen.Rows) > 0 {
		data, _ := json.Marshal(markup(screen.Rows))
		_ = w.WriteField("reply_markup", string(data))
	}
	part, err := w.CreateFormFile("photo", "qr.png")
	if err != nil {
		return 0, err
	}
	if _, err := part.Write(png); err != nil {
		return 0, err
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/bot"+c.Token+"/sendPhoto", &body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	var result apiResponse[Message]
	if err := json.Unmarshal(raw, &result); err != nil {
		return 0, err
	}
	if !result.OK {
		return 0, &APIError{Method: "sendPhoto", Description: result.Description, ErrorCode: result.ErrorCode}
	}
	return result.Result.MessageID, nil
}

// SetCommands registers the Chinese quick-command menu (tgbot.py
// set_commands): clears the stale scopes first, then registers for the
// default scope and all_private_chats, and shows the command menu button.
func (c *TelegramClient) SetCommands(ctx context.Context) {
	commands := make([]map[string]string, 0, len(BotCommands))
	for _, cmd := range BotCommands {
		commands = append(commands, map[string]string{"command": cmd[0], "description": cmd[1]})
	}
	for _, scope := range []any{nil, map[string]string{"type": "all_private_chats"}, map[string]string{"type": "all_group_chats"}, map[string]string{"type": "all_chat_administrators"}} {
		params := map[string]any{}
		if scope != nil {
			params["scope"] = scope
		}
		_ = c.call(ctx, "deleteMyCommands", params, nil)
	}
	for _, scope := range []any{nil, map[string]string{"type": "all_private_chats"}} {
		params := map[string]any{"commands": commands}
		if scope != nil {
			params["scope"] = scope
		}
		_ = c.call(ctx, "setMyCommands", params, nil)
	}
	_ = c.call(ctx, "setChatMenuButton", map[string]any{"menu_button": map[string]string{"type": "commands"}}, nil)
}

func markup(rows [][]Button) inlineMarkup {
	out := inlineMarkup{Rows: make([][]inlineButton, len(rows))}
	for i, row := range rows {
		for _, b := range row {
			out.Rows[i] = append(out.Rows[i], inlineButton{Text: b.Text, Data: b.Data, IconID: b.IconID})
		}
	}
	return out
}

type OffsetStore struct {
	mu   sync.Mutex
	Path string
}

func (s *OffsetStore) Load() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := osReadFile(s.Path)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(string(data), 10, 64)
	return n
}
func (s *OffsetStore) Save(offset int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return osWriteFile(s.Path, []byte(strconv.FormatInt(offset, 10)))
}

var osReadFile = os.ReadFile
var osWriteFile = func(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".offset-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	return os.Rename(name, path)
}

func Poll(ctx context.Context, client *TelegramClient, store *OffsetStore, handle func(context.Context, Update) error) error {
	offset := store.Load()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		updates, err := client.GetUpdates(ctx, offset, 30)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
				continue
			}
		}
		for _, update := range updates {
			if err := handle(ctx, update); err != nil {
				return err
			}
			if update.UpdateID >= offset {
				offset = update.UpdateID + 1
				if err := store.Save(offset); err != nil {
					return err
				}
			}
		}
	}
}
