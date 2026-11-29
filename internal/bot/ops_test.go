package bot

import (
	"strings"
	"testing"
)

func TestMaskURISecret(t *testing.T) {
	cases := []struct{ in, want string }{
		{"vmess://eyJhZGQiOiIxLjIuMy40In0=", "vmess://***"},
		{"ss://abc@1.2.3.4:8388#my-node", "ss://1.2.3.4:8388#my-node"},
		{"trojan://pass@example.com:443#verylongfragmentname", "trojan://example.com:443#verylongfrag"},
		{"", ""},
	}
	for _, c := range cases {
		if got := MaskURISecret(c.in); got != c.want {
			t.Fatalf("MaskURISecret(%q) = %q want %q", c.in, got, c.want)
		}
	}
}

func TestParseAddExitInputs(t *testing.T) {
	existing := map[string]bool{"local": true}
	items, errText := ParseAddExitInputs("ss://abc@1.2.3.4:8388#node1\nus ss://def@5.6.7.8:9000#x", existing)
	if errText != "" {
		t.Fatalf("unexpected error: %s", errText)
	}
	if len(items) != 2 {
		t.Fatalf("got %d items", len(items))
	}
	if items[0].Name != "node1" || items[0].Masked != "ss://1.2.3.4:8388#node1" {
		t.Fatalf("item 0 = %+v", items[0])
	}
	if items[1].Name != "us" {
		t.Fatalf("item 1 name = %q", items[1].Name)
	}
	// Unnamed link without a fragment is accepted with an empty
	// name now (fix10, 5gpn-next): the batch namer auto-generates
	// a node<N> name for it instead of failing the add.
	items, errText = ParseAddExitInputs("ss://abc@1.2.3.4:8388", existing)
	if errText != "" {
		t.Fatalf("unnamed link must not error, got %q", errText)
	}
	if len(items) != 1 || items[0].Name != "" {
		t.Fatalf("unnamed link item = %+v, want one item with empty name", items)
	}
	assigned := AssignBatchNames(items, existing)
	if assigned[0].FinalName == "" || !strings.HasPrefix(assigned[0].FinalName, "node") {
		t.Fatalf("unnamed link must auto-generate a node name, got %q", assigned[0].FinalName)
	}
	// WireGuard in batch is rejected.
	if _, errText := ParseAddExitInputs("[Interface]\nPrivateKey=x\n[Peer]\nPublicKey=y", existing); !strings.Contains(errText, "WireGuard") {
		t.Fatalf("expected WireGuard error, got %q", errText)
	}
	// Garbage is rejected.
	if _, errText := ParseAddExitInputs("hello world", existing); errText == "" {
		t.Fatal("expected error for garbage input")
	}
}

func TestAssignBatchNamesDedupes(t *testing.T) {
	reserved := map[string]bool{"node1": true}
	items := []AddExitItem{
		{Index: 1, Name: "node1"},
		{Index: 2, Name: "node1"},
		{Index: 3, Name: "fresh"},
	}
	out := AssignBatchNames(items, reserved)
	if out[0].FinalName != "node1-2" {
		t.Fatalf("item 0 final = %q want node1-2", out[0].FinalName)
	}
	if out[1].FinalName != "node1-3" {
		t.Fatalf("item 1 final = %q want node1-3", out[1].FinalName)
	}
	if out[2].FinalName != "fresh" {
		t.Fatalf("item 2 final = %q", out[2].FinalName)
	}
}

// fix10 (5gpn-next): the batch namer sanitizes free-form
// remarks (spaces become dashes) and auto-generates a node name
// for an empty/sanitized-to-empty name instead of failing.
func TestAssignBatchNamesSanitizesAndGenerates(t *testing.T) {
	reserved := map[string]bool{}
	items := []AddExitItem{
		{Index: 1, Name: "HKBN WTT"},
		{Index: 2, Name: ""},
		{Index: 3, Name: "   "},
		{Index: 4, Name: "local"},
	}
	out := AssignBatchNames(items, reserved)
	if out[0].FinalName != "HKBN-WTT" {
		t.Fatalf("item 0 final = %q want HKBN-WTT", out[0].FinalName)
	}
	for i := 1; i < len(out); i++ {
		if !strings.HasPrefix(out[i].FinalName, "node") {
			t.Fatalf("item %d final = %q want auto-generated node name", i, out[i].FinalName)
		}
	}
	// Generated names must be distinct within the batch.
	seen := map[string]bool{}
	for _, it := range out {
		if seen[it.FinalName] {
			t.Fatalf("duplicate generated name %q", it.FinalName)
		}
		seen[it.FinalName] = true
	}
}

func TestValidateRuleValue(t *testing.T) {
	cases := []struct {
		typ, val, want string
	}{
		{"DOMAIN", "openai.com", ""},
		{"DOMAIN", "not a domain", "域名格式无效。"},
		{"DOMAIN-SUFFIX", "google.com", ""},
		{"DOMAIN-KEYWORD", "net,flix", "DOMAIN-KEYWORD 不能包含逗号或换行。"},
		{"GEOSITE", "netflix", ""},
		{"GEOSITE", "bad name!", "GEOSITE 名称无效。"},
		{"GEOIP", "cn", ""},
		{"IP-CIDR", "1.2.3.0/24", ""},
		{"IP-CIDR", "999.1.1.0/24", "IP-CIDR 格式无效。"},
		{"DOMAIN", "", "匹配值不能为空。"},
	}
	for _, c := range cases {
		if got := ValidateRuleValue(c.typ, c.val); got != c.want {
			t.Fatalf("ValidateRuleValue(%q,%q) = %q want %q", c.typ, c.val, got, c.want)
		}
	}
}

func TestDNSArg(t *testing.T) {
	cases := []struct{ in, want string }{
		{"1.1.1.1 8.8.8.8", "1.1.1.1 8.8.8.8"},
		{"1.1.1.1,8.8.8.8", "1.1.1.1 8.8.8.8"},
		{"1.1.1.1:53", "1.1.1.1:53"},
		{"[::1]", "::1"},
		{"[1.1.1.1]", "1.1.1.1"},
		{"[::1]:53", "::1"},
		{"[::1]:5353", ""},
		{"https://1.1.1.1", ""},
		{"1.1.1.1:5353", ""},
		{"not-an-ip", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := DNSArg(c.in); got != c.want {
			t.Fatalf("DNSArg(%q) = %q want %q", c.in, got, c.want)
		}
	}
}

func TestFormatCheckResults(t *testing.T) {
	rows := [][3]string{{"us", "1.2.3.4:443", "UP"}, {"jp", "5.6.7.8:443", "DOWN"}}
	got := FormatCheckResults(rows)
	if !strings.Contains(got, "🩺 <b>出口节点连通性</b>（端到端：经出口实测数据流）　⚠️ 有出口未通过端到端探测") {
		t.Fatalf("header wrong: %q", got)
	}
	if !strings.Contains(got, "✅ <b>us</b>  <code>1.2.3.4:443</code> — 端到端连通（已验证代理）") {
		t.Fatalf("UP row wrong: %q", got)
	}
	if !strings.Contains(got, "❌ <b>jp</b>") {
		t.Fatalf("DOWN row wrong: %q", got)
	}
	// fix11: the end-to-end check reports latency as "UP 12ms".
	rows = [][3]string{{"us", "1.2.3.4:443", "UP 12ms"}}
	got = FormatCheckResults(rows)
	if !strings.Contains(got, "✅ <b>us</b>  <code>1.2.3.4:443</code> — 端到端连通（12ms）") {
		t.Fatalf("UP latency row wrong: %q", got)
	}
	if got := FormatCheckResults(nil); got != "（没有可检查的出口）" {
		t.Fatalf("empty = %q", got)
	}
}

func TestReasonPicksErrorLines(t *testing.T) {
	out := "doing stuff\n[ERR] connection refused\nmore noise\n"
	if got := Reason(out, 4); !strings.Contains(got, "connection refused") {
		t.Fatalf("reason = %q", got)
	}
	if got := Reason("plain output only", 4); got != "plain output only" {
		t.Fatalf("reason = %q", got)
	}
}

func TestValidNamesAndDomains(t *testing.T) {
	if !ValidExitName("local") || !ValidExitName("us-1") || !ValidExitName("节点一") {
		t.Fatal("valid exit names rejected")
	}
	if ValidExitName("toolongexitname123") || ValidExitName("bad name") {
		t.Fatal("invalid exit names accepted")
	}
	if ValidExitAddName("local") == false {
		// 'local' matches the add regex; the reservation is checked by callers.
		t.Fatal("local should match the add-name pattern (reservation is separate)")
	}
	if !ValidDomain("dns.example.com") || ValidDomain("not a domain") || ValidDomain("example") {
		t.Fatal("domain validation wrong")
	}
}

func TestCleanAndUniqueExitName(t *testing.T) {
	if got := CleanExitName("My Node!"); got != "My-Node" {
		t.Fatalf("CleanExitName = %q", got)
	}
	if got := CleanExitName("local"); got != "" {
		t.Fatalf("CleanExitName(local) = %q", got)
	}
	existing := map[string]bool{"node": true}
	if got := UniqueExitName("node", existing); got != "node-2" {
		t.Fatalf("UniqueExitName = %q", got)
	}
}
