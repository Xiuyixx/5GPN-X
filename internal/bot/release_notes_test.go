package bot

import (
	"strings"
	"testing"
)

// RenderReleaseNotes: the 1.2.12 notice pasted the GitHub Markdown
// body as escaped plain text, so "## 1.2.12", backticks and "- "
// showed literally. These pin the rendered form.
func TestRenderReleaseNotes(t *testing.T) {
	md := "## 1.2.12\n\n- CLI 核对：`5gpn-ctl --set-exit` 也接上 live-exit 核对（与 Bot 同款）。\n- 另：`5gpn-go set-exit` 只写配置，**不通知**运行中的网关。\n\n详见 [Release](https://github.com/Xiuyixx/5GPN-X/releases/tag/v1.2.12)。"
	got := RenderReleaseNotes(md)
	want := "<b>1.2.12</b>\n\n• CLI 核对：<code>5gpn-ctl --set-exit</code> 也接上 live-exit 核对（与 Bot 同款）。\n• 另：<code>5gpn-go set-exit</code> 只写配置，<b>不通知</b>运行中的网关。\n\n详见 <a href=\"https://github.com/Xiuyixx/5GPN-X/releases/tag/v1.2.12\">Release</a>。"
	if got != want {
		t.Fatalf("RenderReleaseNotes =\n%s\nwant\n%s", got, want)
	}
}

func TestRenderReleaseNotesEscapesHTML(t *testing.T) {
	got := RenderReleaseNotes("- a <b>not bold</b> & \"quoted\" `x<y`")
	if strings.Contains(got, "<b>not bold</b>") || strings.Contains(got, "x<y") {
		t.Fatalf("RenderReleaseNotes did not escape HTML: %q", got)
	}
	if !strings.Contains(got, "&lt;b&gt;not bold&lt;/b&gt;") || !strings.Contains(got, "<code>x&lt;y</code>") {
		t.Fatalf("RenderReleaseNotes escaping wrong: %q", got)
	}
}

func TestRenderReleaseNotesEmpty(t *testing.T) {
	if got := RenderReleaseNotes("  \n\n "); got != "" {
		t.Fatalf("RenderReleaseNotes(blank) = %q, want empty", got)
	}
}

func TestRenderReleaseNotesTruncatesLongNotes(t *testing.T) {
	var b strings.Builder
	b.WriteString("## 1.2.99\n\n")
	for i := 0; i < 200; i++ {
		b.WriteString("- 这是一条很长的更新说明，用来把总长度推过上限。\n")
	}
	got := RenderReleaseNotes(b.String())
	if !strings.HasPrefix(got, "<b>1.2.99</b>") {
		t.Fatalf("truncated notes lost the heading: %.80q", got)
	}
	if !strings.Contains(got, "完整内容见 GitHub Release") {
		t.Fatalf("truncated notes lack the cut marker: %.120q", got)
	}
	if len([]rune(got)) > maxNotesRunes+200 {
		t.Fatalf("truncated notes too long: %d runes", len([]rune(got)))
	}
	// The cut must not leave a dangling <code> or <b> open.
	if strings.Count(got, "<code>") != strings.Count(got, "</code>") ||
		strings.Count(got, "<b>") != strings.Count(got, "</b>") {
		t.Fatalf("truncated notes have unbalanced tags: %q", got)
	}
}
