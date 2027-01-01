package adblock

import (
	"slices"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestEffectiveLayersApplyExceptionsAndHigherPriorityRules(t *testing.T) {
	parsed, err := parseFixtures([]fixture{{Name: "dns", Data: []byte(strings.Join([]string{
		"||example.org^",
		"||ads.safe.example.org^$important",
		"@@||allowed.ads.safe.example.org^$important",
		"@@||safe.example.org^",
		"||important.example.org^$important",
		"@@||important.example.org^",
		"||important-exception.example.org^$important",
		"@@||important-exception.example.org^$important",
	}, "\n"))}})
	if err != nil {
		t.Fatal(err)
	}
	higher := ruleset.NewSets()
	higher.Add("domain_suffix", "local.example.org")
	layers, _ := Batches{parsed["dns"].Records}.Resolve(higher)
	if len(layers) != 4 {
		t.Fatalf("got %d layers, want 4", len(layers))
	}
	cases := []struct {
		domain string
		want   bool
	}{
		{"example.org", true},
		{"ads.safe.example.org", true},
		{"allowed.ads.safe.example.org", false},
		{"other.example.org", true},
		{"safe.example.org", false},
		{"child.safe.example.org", false},
		{"local.example.org", false},
		{"important.example.org", true},
		{"important-exception.example.org", false},
		{"notexample.org", false},
	}
	for _, tc := range cases {
		if got := layers.Matches(tc.domain); got != tc.want {
			t.Errorf("%s matched = %t, want %t", tc.domain, got, tc.want)
		}
	}
}

func TestDirectIntersectionAndRegexDisjointness(t *testing.T) {
	l0 := ruleset.NewSets()
	l0.Add("domain_suffix", "mmstat.com")
	l0.Add("domain_suffix", "ads.example.net")
	l0.Add("domain_suffix", "awsdns-cn-01.com")
	l1 := ruleset.NewSets()
	l1.Add("domain_suffix", "log.mmstat.com")
	l1.Add("domain_suffix", "ok.ads.example.net")
	l1.Add("domain_suffix", "sub.awsdns-cn-01.com")
	layers := Layers{l0, l1}

	direct := ruleset.NewSets()
	direct.Add("domain_suffix", "mmstat.com")
	direct.Add("domain", "exact.ok.ads.example.net")
	direct.Add("domain_regex", `.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$`)
	direct.Add("domain_regex", `^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

	dom, cls, err := layers.DirectIntersection(1, direct)
	if err != nil {
		t.Fatal(err)
	}
	if !dom.Covers("domain_suffix", "log.mmstat.com") || !dom.Covers("domain", "exact.ok.ads.example.net") || dom.Count() != 2 {
		t.Fatalf("unexpected domain intersection: %v", dom)
	}
	wantCls := []string{
		`AND,((DOMAIN-SUFFIX,sub.awsdns-cn-01.com),(DOMAIN-REGEX,.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$))`,
	}
	if !slices.Equal(cls, wantCls) {
		t.Fatalf("classical intersection = %v, want %v", cls, wantCls)
	}
	if RegexMayMatchSuffix(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`, "ok.ads.example.net") {
		t.Error("single-label regex must be disjoint from multi-label suffix")
	}
	if RegexMayMatchSuffix(`.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$`, "ok.ads.example.net") {
		t.Error("awsdns-cn regex must be disjoint from example.net")
	}
	if !RegexMayMatchSuffix(`.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$`, "sub.awsdns-cn-42.net") {
		t.Error("awsdns-cn regex must match sub.awsdns-cn-42.net")
	}
}

func TestEffectiveIPv4Hosts(t *testing.T) {
	records := []Record{
		{"ip_cidr", "192.0.2.1/32", Block, false},
		{"ip_cidr", "192.0.2.1/32", Exception, false},
		{"ip_cidr", "192.0.2.2/32", Exception, false},
		{"ip_cidr", "192.0.2.2/32", Block, true},
		{"ip_cidr", "192.0.2.3/32", Exception, true},
		{"ip_cidr", "192.0.2.3/32", Block, true},
	}
	for _, batches := range []Batches{
		{records},
		{records[:3], records[3:]},
		{records[3:], records[:3]},
	} {
		_, ips := batches.Resolve(nil)
		if ips.Count() != 1 || !ips.Covers("ip_cidr", "192.0.2.2/32") {
			t.Fatal(ips)
		}
	}
}

func TestPartialRegexExceptionIntersection(t *testing.T) {
	exceptions, direct := ruleset.NewSets(), ruleset.NewSets()
	exceptions.Add("domain_suffix", "allowed.example")
	for _, pattern := range []string{"cdn", "^cdn", "example$"} {
		direct.Add("domain_regex", pattern)
	}
	// All three match cdn.allowed.example without consuming a single dot.
	_, lines, err := (Layers{ruleset.NewSets(), exceptions}).DirectIntersection(1, direct)
	if err != nil || len(lines) != 3 {
		t.Fatalf("lost matching regexes: %v, %v", lines, err)
	}
}
