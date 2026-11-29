package ruleset

import (
	"bytes"
	"strings"
	"testing"
)

func TestConvertBasic(t *testing.T) {
	input := `# comment
DOMAIN-SUFFIX,example.com,AI
DOMAIN,exact.example,Netflix
IP-CIDR,10.0.0.0/8,dir
IP-CIDR6,2001:db8::/32,China
RULE-SET,https://example.com/list.yaml,Advert
GEOIP,private,LAN
GEOSITE,cn,Domestic
FINAL,Proxy
`
	// Keep AI/Netflix/Speedtest; the rest fold.
	res, err := Convert(strings.NewReader(input), ConvertOptions{KeepCategories: []string{"AI", "Netflix", "Speedtest"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DOMAIN-SUFFIX,example.com,AI",
		"DOMAIN,exact.example,Netflix",
		"IP-CIDR,10.0.0.0/8,direct",
		"IP-CIDR,2001:db8::/32,direct",
		"RULE-SET,https://example.com/list.yaml,block",
		"GEOIP,private,direct",
		"GEOSITE,cn,direct",
		"FINAL,Proxy",
	}
	if len(res.Rules) != len(want) {
		t.Fatalf("rules = %v, want %v", res.Rules, want)
	}
	for i := range want {
		if res.Rules[i] != want[i] {
			t.Fatalf("rules[%d] = %q, want %q", i, res.Rules[i], want[i])
		}
	}
	if res.Converted != 8 || res.Dropped != 0 || res.Flattened != 0 {
		t.Fatalf("stats = converted=%d dropped=%d flattened=%d", res.Converted, res.Dropped, res.Flattened)
	}
	var buf bytes.Buffer
	res.WriteReport(&buf)
	if !strings.Contains(buf.String(), "converted=8 dropped=0 or_flattened=0 categories=") {
		t.Fatalf("report = %q", buf.String())
	}
	if !strings.Contains(buf.String(), "CATEGORIES=") {
		t.Fatalf("report missing CATEGORIES: %q", buf.String())
	}
}

// TestConvertCategoryFolding has one case per folding rule.
func TestConvertCategoryFolding(t *testing.T) {
	cases := []struct {
		name    string
		policy  string
		opts    ConvertOptions
		wantCat string
	}{
		// Default fold: dir/direct/china/lan/domestic -> direct.
		{"dir", "dir", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "direct"},
		{"direct", "direct", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "direct"},
		{"china", "china", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "direct"},
		{"lan", "lan", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "direct"},
		{"domestic", "domestic", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "direct"},
		{"DIR uppercase", "DIR", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "direct"},
		{"China mixed case", "China", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "direct"},
		// Default fold: containing advert/hijack/privacy/reject/广告/malware -> block.
		{"advert", "advert", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "block"},
		{"AdBlock", "AdBlock", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "Proxy"},
		{"hijack", "hijack", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "block"},
		{"privacy", "privacy", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "block"},
		{"reject", "reject", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "block"},
		{"广告", "广告", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "block"},
		{"去广告", "去广告", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "block"},
		{"malware", "malware", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "block"},
		// Default fold: anything else -> Proxy.
		{"AI", "AI", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "Proxy"},
		{"Netflix", "Netflix", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "Proxy"},
		{"Speedtest", "Speedtest", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "Proxy"},
		// PGW_KEEP_CATEGORIES keeps only those categories.
		{"keep AI", "AI", ConvertOptions{KeepCategories: []string{"AI"}}, "AI"},
		{"keep folds Netflix", "Netflix", ConvertOptions{KeepCategories: []string{"AI"}}, "Proxy"},
		{"keep folds dir to direct", "dir", ConvertOptions{KeepCategories: []string{"AI"}}, "direct"},
		{"keep folds advert to block", "advert", ConvertOptions{KeepCategories: []string{"AI"}}, "block"},
		// PGW_DIRECT_CATEGORIES forces DIRECT, case-insensitive,
		// priority over keep.
		{"direct forces", "bilibili", ConvertOptions{DirectCategories: []string{"bilibili"}}, "direct"},
		{"direct case-insensitive", "BiliBili", ConvertOptions{DirectCategories: []string{"bilibili"}}, "direct"},
		{"direct beats keep", "AI", ConvertOptions{KeepCategories: []string{"AI"}, DirectCategories: []string{"ai"}}, "direct"},
		{"direct beats fold-block", "advert", ConvertOptions{DirectCategories: []string{"advert"}}, "direct"},
		// Leading emoji/symbols are stripped from the category name.
		{"leading emoji", "🔥AI", ConvertOptions{}, "AI"},
		{"leading symbols", "!!Netflix", ConvertOptions{}, "Netflix"},
		{"leading emoji kept name", "🎬Movie", ConvertOptions{KeepCategories: []string{"Movie"}}, "Movie"},
		// Without PGW_KEEP_CATEGORIES there is no folding at all.
		{"no keep keeps dir", "dir", ConvertOptions{}, "dir"},
		{"no keep keeps advert", "advert", ConvertOptions{}, "advert"},
		// Empty category becomes Proxy.
		{"empty", "", ConvertOptions{KeepCategories: []string{"KEEPME"}}, "Proxy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := "DOMAIN-SUFFIX,example.com," + tc.policy + "\n"
			res, err := Convert(strings.NewReader(input), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Rules) != 1 {
				t.Fatalf("rules = %v", res.Rules)
			}
			want := "DOMAIN-SUFFIX,example.com," + tc.wantCat
			if res.Rules[0] != want {
				t.Fatalf("got %q, want %q", res.Rules[0], want)
			}
		})
	}
}

func TestConvertDropsAndModifiers(t *testing.T) {
	input := `PROCESS-NAME,chrome,AI
SRC-IP,1.2.3.4,AI
SRC-PORT,443,AI
DEST-PORT,443,AI
IN-PORT,8080,AI
MAC-ADDRESS,aa:bb,AI
DEVICE-NAME,phone,AI
IP-ASN,1234,AI
USER-AGENT,Chrome,AI
SUBNET,10.0.0.0/8,AI
PROTOCOL,quic,AI
CELLULAR-RADIO,5g,AI
SSID,home,AI
DOMAIN-SUFFIX,example.com,no-resolve,AI
DOMAIN-SUFFIX,example.org,AI,extended-matching
DOMAIN-SUFFIX,example.net,AI,update-interval=3600
DOMAIN-SUFFIX,example.io,AI,interval=60
DOMAIN-SUFFIX,example.co,AI,dns-failed,pre-matching
UNKNOWN-TYPE,example.com,AI
DOMAIN-SUFFIX,example.com
`
	res, err := Convert(strings.NewReader(input), ConvertOptions{KeepCategories: []string{"KEEPME"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DOMAIN-SUFFIX,example.com,Proxy",
		"DOMAIN-SUFFIX,example.org,Proxy",
		"DOMAIN-SUFFIX,example.net,Proxy",
		"DOMAIN-SUFFIX,example.io,Proxy",
		"DOMAIN-SUFFIX,example.co,Proxy",
	}
	if len(res.Rules) != len(want) {
		t.Fatalf("rules = %v, want %v", res.Rules, want)
	}
	for i := range want {
		if res.Rules[i] != want[i] {
			t.Fatalf("rules[%d] = %q, want %q", i, res.Rules[i], want[i])
		}
	}
	// 13 dropped matchers + 1 unknown type + 1 short line = 15.
	if res.Dropped != 15 {
		t.Fatalf("dropped = %d, want 15", res.Dropped)
	}
}

func TestConvertLogicalGroups(t *testing.T) {
	input := `OR,((DOMAIN-SUFFIX,example.com),(DOMAIN,exact.example),(PROCESS-NAME,chrome)),AI
AND,((IP-CIDR,10.0.0.0/8),(DOMAIN-SUFFIX,internal.example)),dir
OR,((PROCESS-NAME,chrome)),AI
`
	res, err := Convert(strings.NewReader(input), ConvertOptions{KeepCategories: []string{"KEEPME"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DOMAIN-SUFFIX,example.com,Proxy",
		"DOMAIN,exact.example,Proxy",
		"IP-CIDR,10.0.0.0/8,direct",
		"DOMAIN-SUFFIX,internal.example,direct",
	}
	if len(res.Rules) != len(want) {
		t.Fatalf("rules = %v, want %v", res.Rules, want)
	}
	for i := range want {
		if res.Rules[i] != want[i] {
			t.Fatalf("rules[%d] = %q, want %q", i, res.Rules[i], want[i])
		}
	}
	if res.Flattened != 2 {
		t.Fatalf("flattened = %d, want 2", res.Flattened)
	}
	if res.Dropped != 1 {
		t.Fatalf("dropped = %d, want 1", res.Dropped)
	}
}

func TestConvertFinalLast(t *testing.T) {
	input := "DOMAIN-SUFFIX,a.com,AI\nFINAL,Proxy\nDOMAIN-SUFFIX,b.com,AI\n"
	res, err := Convert(strings.NewReader(input), ConvertOptions{KeepCategories: []string{"KEEPME"}})
	if err != nil {
		t.Fatal(err)
	}
	// FINAL is emitted at the end regardless of input position.
	want := []string{
		"DOMAIN-SUFFIX,a.com,Proxy",
		"DOMAIN-SUFFIX,b.com,Proxy",
		"FINAL,Proxy",
	}
	if len(res.Rules) != len(want) {
		t.Fatalf("rules = %v, want %v", res.Rules, want)
	}
	for i := range want {
		if res.Rules[i] != want[i] {
			t.Fatalf("rules[%d] = %q, want %q", i, res.Rules[i], want[i])
		}
	}
}

func TestConvertCategoriesSorted(t *testing.T) {
	input := "DOMAIN-SUFFIX,a.com,Zebra\nDOMAIN-SUFFIX,b.com,Apple\nDOMAIN-SUFFIX,c.com,Apple\n"
	res, err := Convert(strings.NewReader(input), ConvertOptions{KeepCategories: []string{"KEEPME"}})
	if err != nil {
		t.Fatal(err)
	}
	// Both fold to Proxy, so only one unique category.
	if len(res.Categories) != 1 || res.Categories[0] != "Proxy" {
		t.Fatalf("categories = %v, want [Proxy]", res.Categories)
	}
	var buf bytes.Buffer
	res.WriteReport(&buf)
	if !strings.Contains(buf.String(), "CATEGORIES=Proxy\n") {
		t.Fatalf("report = %q", buf.String())
	}
}
