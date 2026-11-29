// Package apps contains the stable application catalog used by routing and Bot UI.
//
// The catalog mirrors 5gpn-next internal/apps: the same 14 apps, the
// same Core domains (the built-in domains that apply when a
// community list has not downloaded yet), the same community lists
// (MetaCubeX meta-rules-dat geosite names) and the same MatchOrder
// (specific apps first, Broad apps last).
//
// App.Rules emits proxy:<egress> lines (5gpn-next): an app set to
// DIRECT becomes DOMAIN-SUFFIX,<domain>,proxy:DIRECT — DoT
// synthesises the gateway IP, the phone connects through the
// gateway, and the gateway dials direct, so the site sees the
// server IP. A bare DIRECT rule would instead hand the phone the
// real IP and let it direct-connect from the cellular network,
// bypassing the gateway entirely (P1). The same applies to the
// RULE-SET,app-<list> community-list lines.
package apps

import "strings"

// listBase is the MetaCubeX meta-rules-dat geosite list base URL
// (5gpn-next): one "<list>.list" per community list.
const listBase = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/"

// ruleSetPrefix is the engine name prefix for app community lists.
const ruleSetPrefix = "app-"

// RuleSetName is the rule-set name a list is registered under in
// the policy engine.
func RuleSetName(list string) string { return ruleSetPrefix + list }

// IsListRuleSet reports whether a rule-set name is an app list.
func IsListRuleSet(name string) bool { return strings.HasPrefix(name, ruleSetPrefix) }

// ListURL is a list's download address.
func ListURL(list string) string { return listBase + list + ".list" }

type App struct {
	Key    string
	Name   string
	Emoji  string
	IconID string
	Core   []string
	// Lists are the community-maintained domain lists (MetaCubeX
	// meta-rules-dat geosite names, e.g. "google") backing this app.
	// They are only used to render RULE-SET,app-<list> rules; the
	// live app override matches on Core first (see Rules).
	Lists []string
	// Keywords are characteristic substrings used to audit coverage:
	// a host containing one that does not match the app's lists may
	// be a list omission.
	Keywords []string
	// Broad marks an app whose lists also cover other apps' domains
	// (the Google list contains YouTube/Gemini); MatchOrder puts
	// Broad apps last so specific apps win.
	Broad bool
}

var catalog = []App{
	{Key: "google", Name: "Google", Emoji: "🔍", IconID: "5855241013836127351", Core: []string{"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com"}, Lists: []string{"google"}, Keywords: []string{"google"}, Broad: true},
	{Key: "youtube", Name: "YouTube", Emoji: "▶️", IconID: "5818947960364342679", Core: []string{"youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtu.be", "youtube-nocookie.com", "youtubei.googleapis.com", "youtube.googleapis.com", "youtubeembeddedplayer.googleapis.com", "yt3.googleusercontent.com"}, Lists: []string{"youtube"}, Keywords: []string{"youtube", "googlevideo", "ytimg"}},
	{Key: "chatgpt", Name: "ChatGPT", Emoji: "🤖", IconID: "5861557411784957025", Core: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "chat.com", "sora.com"}, Lists: []string{"openai"}, Keywords: []string{"openai", "chatgpt", "oaistatic", "oaiusercontent"}},
	{Key: "claude", Name: "Claude", Emoji: "✳️", IconID: "5872779796257184592", Core: []string{"claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"}, Lists: []string{"anthropic"}, Keywords: []string{"claude", "anthropic"}},
	{Key: "gemini", Name: "Gemini", Emoji: "✨", IconID: "5866057150236727962", Core: []string{"gemini.google.com", "gemini.google", "generativelanguage.googleapis.com", "aistudio.google.com", "bard.google.com", "geminiweb-pa.clients6.google.com", "proactivebackend-pa.googleapis.com", "notebooklm.google.com"}, Lists: []string{"google-gemini"}, Keywords: []string{"gemini", "bard", "notebooklm"}},
	{Key: "grok", Name: "Grok", Emoji: "⚫", IconID: "5855218413718215319", Core: []string{"x.ai", "grok.com"}, Lists: []string{"xai"}, Keywords: []string{"grok"}},
	{Key: "netflix", Name: "Netflix", Emoji: "🎬", IconID: "5818843480989899185", Core: []string{"netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "nflxso.net"}, Lists: []string{"netflix"}, Keywords: []string{"netflix", "nflx"}},
	{Key: "disney", Name: "Disney+", Emoji: "🏰", IconID: "5818882157170401237", Core: []string{"disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com", "disneystreaming.com"}, Lists: []string{"disney"}, Keywords: []string{"disney", "bamgrid", "dssott"}},
	{Key: "spotify", Name: "Spotify", Emoji: "🎧", IconID: "5818858298627071637", Core: []string{"spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi"}, Lists: []string{"spotify"}, Keywords: []string{"spotify"}},
	{Key: "tiktok", Name: "TikTok", Emoji: "🎵", IconID: "5909018290759408000", Core: []string{"tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com"}, Lists: []string{"tiktok"}, Keywords: []string{"tiktok"}},
	{Key: "x", Name: "X", Emoji: "🐦", IconID: "5819115571463068721", Core: []string{"x.com", "twitter.com", "twimg.com", "t.co"}, Lists: []string{"twitter"}, Keywords: []string{"twitter", "twimg"}},
	{Key: "meta", Name: "Meta", Emoji: "♾️", IconID: "6046128455894965411", Core: []string{"facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "messenger.com", "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net"}, Lists: []string{"facebook", "instagram", "whatsapp"}, Keywords: []string{"facebook", "fbcdn", "instagram", "whatsapp"}},
	{Key: "github", Name: "GitHub", Emoji: "🐙", IconID: "5870608651634349775", Core: []string{"github.com", "githubusercontent.com", "githubassets.com", "github.io"}, Lists: []string{"github"}, Keywords: []string{"github"}},
	{Key: "steam", Name: "Steam", Emoji: "🎮", IconID: "5818678889253183626", Core: []string{"steampowered.com", "steamcommunity.com", "steamstatic.com"}, Lists: []string{"steam"}, Keywords: []string{"steampowered", "steamcommunity", "steamstatic"}},
}

func All() []App { return append([]App(nil), catalog...) }

// MatchOrder returns the matching order: specific apps first, Broad
// apps (whose lists also cover other apps' domains) last; otherwise
// catalog order is kept.
func MatchOrder() []App {
	out := make([]App, 0, len(catalog))
	for _, a := range catalog {
		if !a.Broad {
			out = append(out, a)
		}
	}
	for _, a := range catalog {
		if a.Broad {
			out = append(out, a)
		}
	}
	return out
}

func Get(key string) (App, bool) {
	for _, a := range catalog {
		if a.Key == key {
			return a, true
		}
	}
	return App{}, false
}

func NormalizeTarget(target string) string {
	if strings.EqualFold(target, "local") || strings.EqualFold(target, "direct") {
		return "DIRECT"
	}
	return target
}

// Rules generates the app's split rules: Core domains first, then
// the community lists as RULE-SET,app-<list> rules — all with the
// action proxy:<egress> (5gpn-next). An app set to DIRECT becomes
// proxy:DIRECT: a proxy decision via the direct egress, so DoT
// synthesises the gateway IP and the gateway dials direct. A bare
// DIRECT action would hand the phone the real IP instead. An app
// set to a named exit becomes proxy:<exit>.
func (a App) Rules(target string) []string {
	act := "proxy:" + NormalizeTarget(target)
	out := make([]string, 0, len(a.Core)+len(a.Lists))
	for _, domain := range a.Core {
		out = append(out, "DOMAIN-SUFFIX,"+domain+","+act)
	}
	// P2 (5gpn-next): the community lists follow the Core
	// domains as RULE-SET,app-<list> rules. When a list set is
	// not loaded (no cache yet), the engine skips that rule and
	// the Core rules above still apply — the app falls back to
	// its built-in domains instead of silently landing on FINAL.
	for _, list := range a.Lists {
		out = append(out, "RULE-SET,"+RuleSetName(list)+","+act)
	}
	return out
}

// MatchCore reports whether host falls under the built-in core
// domains (including subdomains).
func (a App) MatchCore(host string) bool {
	for _, d := range a.Core {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// HasKeyword reports whether host contains one of the app's
// characteristic substrings.
func (a App) HasKeyword(host string) bool {
	for _, k := range a.Keywords {
		if strings.Contains(host, k) {
			return true
		}
	}
	return false
}
