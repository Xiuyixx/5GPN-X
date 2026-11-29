package bot

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

var errTestReload = errors.New("reload failed (test)")

// fakeRulesetRoundTripper serves a minimal valid rule list for the
// one remote rule set the built-in defaults merge (the Speedtest
// list), and 404s every other URL, so rule compilation never
// touches the network. No bot test depends on the fetched content,
// so one canned domain suffices — and an arbitrary remote URL must
// still fail, the way it does with no network.
type fakeRulesetRoundTripper struct{}

func (fakeRulesetRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() == "https://clashios.app/static/rules/speedtest-domain-set.yaml" {
		return &http.Response{
			Status:     "200 OK",
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("DOMAIN-SUFFIX,speedtest.net\n")),
			Request:    req,
		}, nil
	}
	return &http.Response{
		Status:     "404 Not Found",
		StatusCode: http.StatusNotFound,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("not found")),
		Request:    req,
	}, nil
}

func fakeRulesetClient() *http.Client {
	return &http.Client{Transport: fakeRulesetRoundTripper{}}
}

// fix12: the 02:29 AI-app split bug. The Bot wrote app targets and
// rules into the shared files but never signalled the gateway, so
// the gateway kept its stale engine until a manual restart. These
// tests prove every Bot write path now triggers a gateway reload.

// newFix12LiveOps builds a LiveOps over an in-memory Manager with
// a recording ReloadGateway; it returns the Ops, the store, and a
// reload counter.
func newFix12LiveOps(t *testing.T, dir string) (*Ops, *rules.Store, *int) {
	t.Helper()
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	m := manage.New(cfg, "")
	store := rules.NewStore()
	store.RulesPath = filepath.Join(dir, "rules.conf")
	store.DefaultPath = ""
	store.LockFile = filepath.Join(dir, "routing.lock")
	// The RULE-SET fetch caches to disk; point it at the temp dir or
	// AddRuleSet tries to mkdir /etc/5gpn/rulesets and fails on a
	// non-root CI runner. (RulesetCache is resolved from the env at
	// NewStore time, so set the field directly like testLiveOps.)
	store.RulesetCache = filepath.Join(dir, "rulesets")
	// The builtin remote RULE-SET in DefaultRulesText must resolve
	// offline, or every SetRules/AddRuleSet fails on the fetch.
	store.Client = fakeRulesetClient()
	var reloads int
	ops := NewLiveOps(LiveOpsOptions{
		Manager:       m,
		Rules:         store,
		ReloadGateway: func(ctx context.Context) error { reloads++; return nil },
	})
	return ops, store, &reloads
}

func TestFix12AppSetReloadsGateway(t *testing.T) {
	var bodies []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(b)
		bodies = append(bodies, string(b))
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	defer ts.Close()
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	m := manage.New(cfg, "")
	var reloads int
	h := &Handler{Client: NewTelegramClient("test"), Manager: m, Admins: map[int64]bool{1: true}}
	h.Client.BaseURL = ts.URL
	h.Ops = NewLiveOps(LiveOpsOptions{
		Manager:       m,
		ReloadGateway: func(ctx context.Context) error { reloads++; return nil },
	})
	if err := h.Handle(context.Background(), Update{Callback: &CallbackQuery{ID: "1", From: User{ID: 1}, Data: "appset:claude:DIRECT", Message: &Message{MessageID: 9, Chat: Chat{ID: 10}}}}); err != nil {
		t.Fatal(err)
	}
	if reloads != 1 {
		t.Fatalf("ReloadGateway called %d times, want 1 (app split must reach the gateway)", reloads)
	}
	if m.Snapshot().Apps["claude"] != "DIRECT" {
		t.Fatal("app target not persisted")
	}
	if len(bodies) == 0 || !strings.Contains(bodies[len(bodies)-1], "Claude") {
		t.Fatalf("did not render app detail: %v", bodies)
	}
}

func TestFix12SetRulesReloadsGateway(t *testing.T) {
	ops, store, reloads := newFix12LiveOps(t, t.TempDir())
	msg := ops.SetRules(context.Background(), "DOMAIN-SUFFIX,example.org,direct")
	if strings.Contains(msg, "失败") {
		t.Fatalf("SetRules failed: %s", msg)
	}
	if *reloads != 1 {
		t.Fatalf("ReloadGateway called %d times, want 1", *reloads)
	}
	lines, err := store.RuleLines()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "example.org") {
		t.Fatalf("rule lines %q do not contain the new rule", joined)
	}
}

func TestFix12AddRuleSetReloadsGateway(t *testing.T) {
	dir := t.TempDir()
	ops, store, reloads := newFix12LiveOps(t, dir)
	src := filepath.Join(dir, "ai.txt")
	if err := os.WriteFile(src, []byte("DOMAIN-SUFFIX,example.org,direct\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	msg := ops.AddRuleSet(context.Background(), src, "direct")
	if strings.Contains(msg, "失败") {
		t.Fatalf("AddRuleSet failed: %s", msg)
	}
	if *reloads != 1 {
		t.Fatalf("ReloadGateway called %d times, want 1", *reloads)
	}
	lines, err := store.RuleLines()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "RULE-SET") {
		t.Fatalf("rule lines %q do not contain the rule-set", joined)
	}
}

func TestFix12AppSetReloadFailureWarns(t *testing.T) {
	var bodies []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(b)
		bodies = append(bodies, string(b))
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	defer ts.Close()
	cfg := config.Default()
	m := manage.New(cfg, "")
	h := &Handler{Client: NewTelegramClient("test"), Manager: m, Admins: map[int64]bool{1: true}}
	h.Client.BaseURL = ts.URL
	h.Ops = NewLiveOps(LiveOpsOptions{
		Manager:       m,
		ReloadGateway: func(ctx context.Context) error { return errTestReload },
	})
	if err := h.Handle(context.Background(), Update{Callback: &CallbackQuery{ID: "1", From: User{ID: 1}, Data: "appset:claude:DIRECT", Message: &Message{MessageID: 9, Chat: Chat{ID: 10}}}}); err != nil {
		t.Fatal(err)
	}
	// The setting is saved; the user must be told it is not live yet.
	if len(bodies) == 0 || !strings.Contains(bodies[len(bodies)-1], "未生效") {
		t.Fatalf("last render %q does not warn the reload failed", bodies)
	}
}
