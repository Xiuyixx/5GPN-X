package apps

import "testing"

func TestCatalogContainsCoreAppsAndIcons(t *testing.T) {
	for _, key := range []string{"chatgpt", "claude", "gemini", "meta"} {
		a, ok := Get(key)
		if !ok || a.IconID == "" || len(a.Core) == 0 {
			t.Fatalf("catalog entry %q is incomplete: %#v", key, a)
		}
	}
}

func TestNormalizeTarget(t *testing.T) {
	if got := NormalizeTarget("local"); got != "DIRECT" {
		t.Fatalf("local => %q", got)
	}
	if got := NormalizeTarget("DIRECT"); got != "DIRECT" {
		t.Fatalf("DIRECT => %q", got)
	}
}

// Rules emits proxy:<egress> (5gpn-next): an app set to a named
// exit becomes proxy:<exit>, and an app set to local/DIRECT becomes
// proxy:DIRECT — a proxy decision via the direct egress, never a
// bare DIRECT rule (P1: a bare DIRECT rule would hand the phone
// the real IP and let it direct-connect, bypassing the gateway).
func TestRulesEmitProxyEgress(t *testing.T) {
	a, _ := Get("chatgpt")
	for _, rule := range a.Rules("local") {
		if got := rule[len(rule)-len("proxy:DIRECT"):]; got != "proxy:DIRECT" {
			t.Fatalf("rule is not proxy:DIRECT: %s", rule)
		}
	}
	for _, rule := range a.Rules("HKBN-WTT") {
		if got := rule[len(rule)-len("proxy:HKBN-WTT"):]; got != "proxy:HKBN-WTT" {
			t.Fatalf("rule is not proxy:HKBN-WTT: %s", rule)
		}
	}
}

// TestCatalogMatchesNext is the golden test against 5gpn-next
// internal/apps: the same 14 keys in the same order, same Telegram
// custom-emoji icon ids, same emoji labels, same Core domains.
func TestCatalogMatchesNext(t *testing.T) {
	want := []App{
		{Key: "google", Name: "Google", Emoji: "🔍", IconID: "5855241013836127351", Core: []string{"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com"}},
		{Key: "youtube", Name: "YouTube", Emoji: "▶️", IconID: "5818947960364342679", Core: []string{"youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtu.be", "youtube-nocookie.com", "youtubei.googleapis.com", "youtube.googleapis.com", "youtubeembeddedplayer.googleapis.com", "yt3.googleusercontent.com"}},
		{Key: "chatgpt", Name: "ChatGPT", Emoji: "🤖", IconID: "5861557411784957025", Core: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "chat.com", "sora.com"}},
		{Key: "claude", Name: "Claude", Emoji: "✳️", IconID: "5872779796257184592", Core: []string{"claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"}},
		{Key: "gemini", Name: "Gemini", Emoji: "✨", IconID: "5866057150236727962", Core: []string{"gemini.google.com", "gemini.google", "generativelanguage.googleapis.com", "aistudio.google.com", "bard.google.com", "geminiweb-pa.clients6.google.com", "proactivebackend-pa.googleapis.com", "notebooklm.google.com"}},
		{Key: "grok", Name: "Grok", Emoji: "⚫", IconID: "5855218413718215319", Core: []string{"x.ai", "grok.com"}},
		{Key: "netflix", Name: "Netflix", Emoji: "🎬", IconID: "5818843480989899185", Core: []string{"netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "nflxso.net"}},
		{Key: "disney", Name: "Disney+", Emoji: "🏰", IconID: "5818882157170401237", Core: []string{"disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com", "disneystreaming.com"}},
		{Key: "spotify", Name: "Spotify", Emoji: "🎧", IconID: "5818858298627071637", Core: []string{"spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi"}},
		{Key: "tiktok", Name: "TikTok", Emoji: "🎵", IconID: "5909018290759408000", Core: []string{"tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com"}},
		{Key: "x", Name: "X", Emoji: "🐦", IconID: "5819115571463068721", Core: []string{"x.com", "twitter.com", "twimg.com", "t.co"}},
		{Key: "meta", Name: "Meta", Emoji: "♾️", IconID: "6046128455894965411", Core: []string{"facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "messenger.com", "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net"}},
		{Key: "github", Name: "GitHub", Emoji: "🐙", IconID: "5870608651634349775", Core: []string{"github.com", "githubusercontent.com", "githubassets.com", "github.io"}},
		{Key: "steam", Name: "Steam", Emoji: "🎮", IconID: "5818678889253183626", Core: []string{"steampowered.com", "steamcommunity.com", "steamstatic.com"}},
	}
	got := All()
	if len(got) != len(want) {
		t.Fatalf("catalog has %d apps, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Key != w.Key || g.Name != w.Name || g.Emoji != w.Emoji || g.IconID != w.IconID {
			t.Fatalf("app %d: got %+v, want key/name/emoji/icon %+v", i, g, w)
		}
		if len(g.Core) != len(w.Core) {
			t.Fatalf("app %s: %d core domains, want %d (%v)", w.Key, len(g.Core), len(w.Core), w.Core)
		}
		for j := range w.Core {
			if g.Core[j] != w.Core[j] {
				t.Fatalf("app %s core %d: got %q want %q", w.Key, j, g.Core[j], w.Core[j])
			}
		}
		if len(g.Lists) == 0 || len(g.Keywords) == 0 {
			t.Fatalf("app %s: empty Lists/Keywords", w.Key)
		}
	}
}

// TestGrokAndDisneyPresent pins the 1.3.0 additions: both apps exist
// with Core + Lists + Keywords, and render the same rule shapes as
// the other apps (DOMAIN-SUFFIX from Core, RULE-SET,app-<list>).
func TestGrokAndDisneyPresent(t *testing.T) {
	grok, ok := Get("grok")
	if !ok || grok.Name != "Grok" || grok.IconID == "" {
		t.Fatalf("grok entry incomplete: %#v", grok)
	}
	if len(grok.Core) == 0 || len(grok.Lists) == 0 || len(grok.Keywords) == 0 {
		t.Fatalf("grok must have Core/Lists/Keywords: %#v", grok)
	}
	// P2: Core suffix rules first, then the RULE-SET,app-<list> rule.
	if got := grok.Rules("us"); len(got) != 3 || got[0] != "DOMAIN-SUFFIX,x.ai,proxy:us" || got[1] != "DOMAIN-SUFFIX,grok.com,proxy:us" || got[2] != "RULE-SET,app-xai,proxy:us" {
		t.Fatalf("grok Rules = %v", got)
	}
	if !grok.MatchCore("api.x.ai") || !grok.MatchCore("grok.com") || grok.MatchCore("x.com") {
		t.Fatal("grok MatchCore mismatch")
	}
	if !grok.HasKeyword("grok.com") || grok.HasKeyword("x.com") {
		t.Fatal("grok HasKeyword mismatch")
	}

	disney, ok := Get("disney")
	if !ok || disney.Name != "Disney+" || disney.IconID == "" {
		t.Fatalf("disney entry incomplete: %#v", disney)
	}
	if len(disney.Core) == 0 || len(disney.Lists) == 0 || len(disney.Keywords) == 0 {
		t.Fatalf("disney must have Core/Lists/Keywords: %#v", disney)
	}
	if got := disney.Rules("us"); len(got) != 6 || got[0] != "DOMAIN-SUFFIX,disneyplus.com,proxy:us" || got[5] != "RULE-SET,app-disney,proxy:us" {
		t.Fatalf("disney Rules = %v", got)
	}
	if !disney.MatchCore("www.disneyplus.com") || !disney.MatchCore("bamgrid.com") || disney.MatchCore("disney.com") {
		t.Fatal("disney MatchCore mismatch")
	}
}

// TestMatchOrder puts specific apps first and the Broad Google list
// (which also covers YouTube/Gemini domains) last.
func TestMatchOrder(t *testing.T) {
	ordered := MatchOrder()
	if len(ordered) != 14 {
		t.Fatalf("MatchOrder has %d apps, want 14", len(ordered))
	}
	if last := ordered[len(ordered)-1]; last.Key != "google" {
		t.Fatalf("last MatchOrder app = %q, want google (Broad)", last.Key)
	}
	seen := map[string]bool{}
	for _, a := range ordered {
		if seen[a.Key] {
			t.Fatalf("duplicate app %q in MatchOrder", a.Key)
		}
		seen[a.Key] = true
	}
	if !seen["grok"] || !seen["disney"] {
		t.Fatal("MatchOrder is missing grok/disney")
	}
	// Relative order of the specific apps follows the catalog.
	wantSpecific := []string{"youtube", "chatgpt", "claude", "gemini", "grok", "netflix", "disney", "spotify", "tiktok", "x", "meta", "github", "steam"}
	for i, key := range wantSpecific {
		if ordered[i].Key != key {
			t.Fatalf("MatchOrder[%d] = %q, want %q", i, ordered[i].Key, key)
		}
	}
}

// TestExistingAppsRules pins the live decision inputs for a sample
// of the apps: Core suffix rules plus the RULE-SET,app-<list> rule,
// all with proxy:<egress> actions.
func TestExistingAppsRules(t *testing.T) {
	netflix, _ := Get("netflix")
	if got := netflix.Rules("us"); len(got) != 8 || got[0] != "DOMAIN-SUFFIX,netflix.com,proxy:us" || got[7] != "RULE-SET,app-netflix,proxy:us" {
		t.Fatalf("netflix Rules = %v", got)
	}
	x, _ := Get("x")
	if got := x.Rules("local"); len(got) != 5 || got[0] != "DOMAIN-SUFFIX,x.com,proxy:DIRECT" || got[4] != "RULE-SET,app-twitter,proxy:DIRECT" {
		t.Fatalf("x Rules = %v", got)
	}
	// grok must not steal x.com: the X entry still owns it.
	if a, _ := Get("x"); !a.MatchCore("x.com") {
		t.Fatal("x.com must still match the X app")
	}
	if g, _ := Get("grok"); g.MatchCore("x.com") {
		t.Fatal("x.com must not match the grok app")
	}
	// The expanded Core lists route the domains the old subset missed.
	claude, _ := Get("claude")
	if !claude.MatchCore("claudeusercontent.com") {
		t.Fatal("claudeusercontent.com must match the claude app")
	}
	chatgpt, _ := Get("chatgpt")
	if !chatgpt.MatchCore("chat.com") || !chatgpt.MatchCore("sora.com") {
		t.Fatal("chat.com/sora.com must match the chatgpt app")
	}
}

// P2: app list rule-set names and download URLs (5gpn-next model).
func TestAppRuleSetNameAndURL(t *testing.T) {
	if got := RuleSetName("youtube"); got != "app-youtube" {
		t.Fatalf("RuleSetName = %q, want app-youtube", got)
	}
	if !IsListRuleSet("app-youtube") || IsListRuleSet("cn-domain") {
		t.Fatal("IsListRuleSet mismatch")
	}
}
