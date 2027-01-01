package adblock

import (
	"strings"
	"testing"

	ruleset "github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestEffectiveDomainDocumentAppliesExceptionsAndHigherPriorityRules(t *testing.T) {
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
	doc := layers.Document(5)
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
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
		if got := documentMatches(doc, tc.domain); got != tc.want {
			t.Errorf("%s matched = %t, want %t", tc.domain, got, tc.want)
		}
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

func documentMatches(doc ruleset.Document, domain string) bool {
	for _, rule := range doc.Rules {
		if ruleMatches(rule, domain) {
			return true
		}
	}
	return false
}

func ruleMatches(rule ruleset.Rule, domain string) bool {
	if rule.Type == "logical" {
		matched := rule.Mode == "and"
		for _, child := range rule.Rules {
			value := ruleMatches(child, domain)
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
	return false
}
