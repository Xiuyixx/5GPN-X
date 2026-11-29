package rules

import (
	"os"
	"strings"
	"testing"
)

// fix12: `5gpn-go status` counted rules: 0 by reading len(cfg.Rules),
// a field custom rules never live in — custom rules live in the
// store (rules.conf), so the counter was always 0 in production.
// RuleLines() is the store's effective rule count; status and
// show-rules now use it.
func TestFix12RuleLines(t *testing.T) {
	s, _ := testStore(t)
	// Empty rules file: only the built-in defaults.
	lines, err := s.RuleLines()
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "speedtest") {
		t.Fatalf("RuleLines() = %q, want only the built-in speedtest default", lines)
	}
	// File lines with blanks and comments: only real rules count.
	if err := os.WriteFile(s.RulesPath, []byte("\n# a comment\nDOMAIN-SUFFIX,example.org,direct\n\n; another comment\nDOMAIN,example.net,proxy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err = s.RuleLines()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	if len(lines) != 3 || !strings.Contains(joined, "example.org") || !strings.Contains(joined, "example.net") {
		t.Fatalf("RuleLines() = %q, want defaults + 2 real rules", lines)
	}
	// Missing rules file: defaults only, no error.
	if err := os.Remove(s.RulesPath); err != nil {
		t.Fatal(err)
	}
	if lines, err := s.RuleLines(); err != nil || len(lines) != 1 {
		t.Fatalf("RuleLines() after remove = %q err=%v, want 1 default line", lines, err)
	}
	// Missing defaults file too: empty, no error (the store is
	// still readable; the count is just 0).
	if err := os.Remove(s.DefaultPath); err != nil {
		t.Fatal(err)
	}
	if lines, err := s.RuleLines(); err != nil || len(lines) != 0 {
		t.Fatalf("RuleLines() with no files = %q err=%v, want empty", lines, err)
	}
}
