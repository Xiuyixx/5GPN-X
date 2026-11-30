package bot

import (
	"html"
	"regexp"
	"strconv"
	"strings"
)

// RenderReleaseNotes converts a GitHub Release body (Markdown) to
// Telegram HTML. The Bot sends with parse_mode=HTML, so the old
// code's html.EscapeString(notes) showed the Markdown literally —
// the 1.2.12 notice was a wall of plain text with "## 1.2.12",
// backticks and "- " bullets visible. This renders the subset the
// CHANGELOG actually uses:
//
//	## Heading  -> <b>Heading</b>
//	- item      -> • item
//	`code`      -> <code>code</code>
//	**bold**    -> <b>bold</b>
//	[text](url) -> <a href="url">text</a>
//
// Everything else is HTML-escaped plain text. Long notes are cut
// at a line boundary (maxNotesRunes) so the header the caller
// prepends still fits Telegram's 4096-character message limit;
// the cut is marked so the reader knows there is more on GitHub.

const maxNotesRunes = 2800

var (
	releaseCodeSpan = regexp.MustCompile("`[^`\\n]+`")
	releaseBold     = regexp.MustCompile(`\*\*([^\*\n]+)\*\*`)
	releaseLink     = regexp.MustCompile(`\[([^\]\n]+)\]\(([^)\s]+)\)`)
)

func RenderReleaseNotes(md string) string {
	md = strings.TrimSpace(md)
	if md == "" {
		return ""
	}
	lines := strings.Split(md, "\n")
	var out []string
	used := 0
	cut := false
	for _, line := range lines {
		rendered := renderReleaseNoteLine(line)
		if used > 0 && used+len([]rune(rendered))+1 > maxNotesRunes {
			cut = true
			break
		}
		out = append(out, rendered)
		used += len([]rune(rendered)) + 1
	}
	// Drop trailing blank lines left by the cut.
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	s := strings.Join(out, "\n")
	if cut {
		s += "\n\n…（完整内容见 GitHub Release）"
	}
	return s
}

func renderReleaseNoteLine(line string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "## ") {
		return "<b>" + renderReleaseInline(strings.TrimSpace(trimmed[3:])) + "</b>"
	}
	if strings.HasPrefix(trimmed, "# ") {
		return "<b>" + renderReleaseInline(strings.TrimSpace(trimmed[2:])) + "</b>"
	}
	if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
		return "• " + renderReleaseInline(strings.TrimSpace(trimmed[2:]))
	}
	// Numbered items keep their number.
	if i := strings.Index(trimmed, ". "); i > 0 && i <= 2 {
		if _, err := strconv.Atoi(trimmed[:i]); err == nil {
			return renderReleaseInline(trimmed)
		}
	}
	return renderReleaseInline(trimmed)
}

// renderReleaseInline escapes a line for Telegram HTML, then
// restores the inline Markdown constructs. Code spans are pulled
// out first so ** and links inside backticks are not re-interpreted.
func renderReleaseInline(s string) string {
	var codes []string
	s = releaseCodeSpan.ReplaceAllStringFunc(s, func(m string) string {
		codes = append(codes, html.EscapeString(m[1:len(m)-1]))
		return "\x00" + strconv.Itoa(len(codes)-1) + "\x00"
	})
	s = html.EscapeString(s)
	s = releaseBold.ReplaceAllString(s, "<b>$1</b>")
	s = releaseLink.ReplaceAllString(s, `<a href="$2">$1</a>`)
	for i, c := range codes {
		s = strings.ReplaceAll(s, "\x00"+strconv.Itoa(i)+"\x00", "<code>"+c+"</code>")
	}
	return s
}
