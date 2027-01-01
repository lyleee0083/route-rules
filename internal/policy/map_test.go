package policy

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDirectPortExclusions(t *testing.T) {
	for _, tc := range []struct{ allowed, want []string }{
		{[]string{"1-65535"}, nil},
		{[]string{"1-52", "54-65535"}, []string{"53:53"}},
		{[]string{"22-22", "23-24", "443-443"}, []string{"1:21", "25:442", "444:65535"}},
	} {
		got, err := DirectPortExclusions(tc.allowed)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("exclusions for %v = %v, %v, want %v", tc.allowed, got, err, tc.want)
		}
	}
	for _, ranges := range [][]string{nil, {}, {"0-1"}, {"2-1"}, {"1-65536"}, {"1-9", "9-12"}, {"12-20", "1-2"}, {"bad"}} {
		if _, err := DirectPortExclusions(ranges); err == nil {
			t.Fatalf("accepted invalid ranges %v", ranges)
		}
	}
}

func TestFileStemSeparatesTagsFromPaths(t *testing.T) {
	if got := FileStem("upstream-direct-domain"); got != "upstream_direct_domain" {
		t.Fatalf("FileStem() = %q", got)
	}
}

func TestRuleSetsCoverRoutesOnce(t *testing.T) {
	remaining := make(map[string]bool)
	for _, route := range Routes() {
		for _, tag := range route.Tags {
			if remaining[tag] {
				t.Fatalf("route tag %q appears more than once", tag)
			}
			remaining[tag] = true
		}
	}
	seen := make(map[string]bool)
	for _, set := range RuleSets() {
		if !remaining[set.Tag] || seen[set.Stem] || set.Stem != FileStem(set.Tag) {
			t.Fatalf("unexpected or repeated compiler input %q for %q", set.Stem, set.Tag)
		}
		delete(remaining, set.Tag)
		seen[set.Stem] = true
	}
	if len(remaining) != 0 {
		t.Fatalf("missing compiler inputs for %v", remaining)
	}
}

func TestProvidersAndRulesConsistency(t *testing.T) {
	seen := make(map[string]bool)
	stems := make(map[string]bool)
	for _, spec := range Providers() {
		if seen[spec.Name] || stems[spec.Stem] || spec.Stem != FileStem(spec.Name) {
			t.Fatalf("duplicate or non-canonical provider %+v", spec)
		}
		seen[spec.Name] = true
		stems[spec.Stem] = true
	}
	for _, entry := range DNSPolicyOrder() {
		if !seen[entry.Provider] {
			t.Fatalf("DNS policy references unknown provider %q", entry.Provider)
		}
	}
	if got := RejectDomainRule(nil); got != "" {
		t.Fatalf("RejectDomainRule(nil) = %q", got)
	}
	layers := RejectLayerNames()
	wantRules := []string{
		"RULE-SET,upstream-reject-domain,REJECT",
		"AND,((RULE-SET,upstream-reject-domain),(NOT,((RULE-SET,upstream-reject-domain-exception)))),REJECT",
		"AND,((RULE-SET,upstream-reject-domain),(NOT,((AND,((RULE-SET,upstream-reject-domain-exception),(NOT,((RULE-SET,upstream-reject-domain-important)))))))),REJECT",
		"AND,((RULE-SET,upstream-reject-domain),(NOT,((AND,((RULE-SET,upstream-reject-domain-exception),(NOT,((AND,((RULE-SET,upstream-reject-domain-important),(NOT,((RULE-SET,upstream-reject-domain-important-exception)))))))))))),REJECT",
	}
	for i, want := range wantRules {
		if got := RejectDomainRule(layers[:i+1]); got != want {
			t.Errorf("RejectDomainRule(%d layers):\n got %s\nwant %s", i+1, got, want)
		}
	}
	rules := ConnectionRules(AllPresent())
	if rules[0] != "IP-CIDR6,::/0,REJECT,no-resolve" || rules[len(rules)-1] != "MATCH,PROXY" {
		t.Fatalf("unexpected bookend rules: %v", rules)
	}
}

func TestDownloadMappings(t *testing.T) {
	const src = "URL:https://cdn.jsdelivr.net/gh/Aethersailor/Custom_OpenClash_Rules@main/rule/Custom_Direct_Domain.mrs"
	for _, tc := range []struct {
		name   string
		change func(*Map)
	}{
		{"conflict", func(p *Map) { p.Proxy = append(p.Proxy, src) }},
		{"duplicate", func(p *Map) { p.Direct = append(p.Direct, src) }},
		{"missing", func(p *Map) {
			delete(p.Downloads, src)
			p.Direct = slices.DeleteFunc(p.Direct, func(s string) bool { return s == src })
		}},
		{"other repository", func(p *Map) {
			other := strings.Replace(src, "Aethersailor", "other", 1)
			p.Direct[slices.Index(p.Direct, src)] = other
			p.Downloads[other] = strings.Replace(p.Downloads[src], "Aethersailor", "other", 1)
			delete(p.Downloads, src)
		}},
		{"unsupported", func(p *Map) { p.Direct = append(p.Direct, "RAW:FINAL") }},
		{"wrong file", func(p *Map) { p.Downloads[src] += ".old" }},
		{"unused", func(p *Map) { p.Downloads["URL:unused"] = "unused" }},
		{"wrong fallback", func(p *Map) { p.Fallback = []string{src} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Read(filepath.Join("..", "..", "upstream", "aether_sailor_policy_map.json"))
			if err != nil {
				t.Fatal(err)
			}
			tc.change(&p)
			if validateDownloadOrigins(p) == nil {
				t.Fatal("accepted invalid mapping")
			}
		})
	}
}

func TestReadStrictPolicy(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "upstream", "aether_sailor_policy_map.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for key, raw := range fields {
		delete(fields, key)
		incomplete, err := json.Marshal(fields, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, incomplete, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(path); err == nil {
			t.Errorf("accepted policy without %s", key)
		}
		fields[key] = raw
	}
	for _, tc := range []struct{ name, from, to string }{
		{"unknown", "{", `{"stale":true,`},
		{"duplicate", "{", `{"schema_version":2,`},
		{"obsolete schema", `"schema_version": 2`, `"schema_version": 1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(string(data), tc.from, tc.to, 1)
			if input == string(data) {
				t.Fatal("unchanged fixture")
			}
			if err := os.WriteFile(path, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Read(path); err == nil {
				t.Fatal("accepted invalid policy")
			}
		})
	}
}
