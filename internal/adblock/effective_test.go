package adblock

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
	ruleset "github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestEffectiveDomainDocumentAppliesExceptionsAndHigherPriorityRules(t *testing.T) {
	parsed, err := ParseSnapshots([]Snapshot{{Name: "dns", Data: []byte(strings.Join([]string{
		"||example.org^",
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
	doc, err := EffectiveDocument(parsed["dns"].Records, policy.Families()[0], higher)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		domain string
		want   bool
	}{
		{"example.org", true},
		{"other.example.org", true},
		{"safe.example.org", false},
		{"child.safe.example.org", false},
		{"local.example.org", false},
		{"important.example.org", true},
		{"important-exception.example.org", false},
		{"notexample.org", false},
	}
	for _, tc := range cases {
		if got := documentMatches(doc, tc.domain, ""); got != tc.want {
			t.Errorf("%s matched = %t, want %t", tc.domain, got, tc.want)
		}
	}
}

func TestEffectiveIPDocumentSubtractsIPExceptions(t *testing.T) {
	records := []Record{
		{Kind: "ip_cidr", Value: "192.0.2.0/24", Action: Block},
		{Kind: "ip_cidr", Value: "192.0.2.5/32", Action: Exception},
	}
	doc, err := EffectiveDocument(records, policy.Families()[1], ruleset.NewSets())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip   string
		want bool
	}{
		{"192.0.2.1", true},
		{"192.0.2.5", false},
		{"192.0.3.1", false},
	}
	for _, tc := range cases {
		if got := documentMatches(doc, "", tc.ip); got != tc.want {
			t.Errorf("%s matched = %t, want %t", tc.ip, got, tc.want)
		}
	}
}

func documentMatches(doc ruleset.Document, domain, ip string) bool {
	for _, rule := range doc.Rules {
		if ruleMatches(rule, domain, ip) {
			return true
		}
	}
	return false
}

func ruleMatches(rule ruleset.Rule, domain, ip string) bool {
	if rule.Type == "logical" {
		matched := rule.Mode == "and"
		for _, child := range rule.Rules {
			value := ruleMatches(child, domain, ip)
			if rule.Mode == "and" {
				matched = matched && value
			} else {
				matched = matched || value
			}
		}
		if rule.Invert {
			return !matched
		}
		return matched
	}
	if domain != "" {
		for _, value := range rule.Domain {
			if domain == value {
				return true
			}
		}
		for _, value := range rule.DomainSuffix {
			if domain == value || strings.HasSuffix(domain, "."+value) {
				return true
			}
		}
	}
	if ip != "" {
		address := netip.MustParseAddr(ip)
		for _, value := range rule.IPCIDR {
			if netip.MustParsePrefix(value).Contains(address) {
				return true
			}
		}
	}
	return false
}
