package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestEveryEarlierGroupWins(t *testing.T) {
	order := []string{"custom-reject", "custom-direct", "custom-proxy", "upstream-reject", "upstream-direct", "upstream-proxy"}
	for i, first := range order {
		for j := i + 1; j < len(order); j++ {
			t.Run(first+"-over-"+order[j], func(t *testing.T) {
				const domain = "overlap.example"
				var custom []inputRule
				var rejects []ruleset.Rule
				direct, proxy := newMatcherSets(), newMatcherSets()
				for _, index := range []int{j, i} {
					switch index {
					case 0, 1, 2:
						custom = append(custom, inputRule{Type: "domain", Values: []string{domain}, Action: []string{"reject", "direct", "proxy"}[index]})
					case 3:
						rejects = append(rejects, ruleset.Rule{Domain: []string{domain}})
					case 4:
						direct.add("domain", domain)
					case 5:
						proxy.add("domain", domain)
					}
				}
				groups, _, err := mergeRules(custom, rejects, direct, proxy)
				if err != nil {
					t.Fatal(err)
				}
				for _, name := range order {
					if _, ok := groups[name]["domain"][domain]; ok != (name == first) {
						t.Fatalf("unexpected presence in %s: %v", name, ok)
					}
				}
			})
		}
	}
}

func TestCustomPortAndAddressOverrides(t *testing.T) {
	custom := []inputRule{
		{Type: "port", Values: []string{"123"}, Action: "direct"},
		{Type: "ip_cidr", Values: []string{"192.0.2.0/25"}, Action: "proxy"},
	}
	rejects := []ruleset.Rule{
		{Port: []uint16{123}}, {PortRange: []string{"121:125"}},
		{SourcePort: []uint16{123}}, {IPCIDR: []string{"192.0.2.0/24"}},
		{Domain: []string{"blocked.example"}},
	}
	groups, _, err := mergeRules(custom, rejects, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := groups["upstream-reject"]
	if r.count() != 5 || groups["custom-direct"].count() != 1 || groups["custom-proxy"].count() != 1 {
		t.Fatalf("unexpected matcher counts: %v", groups)
	}
	for kind, values := range map[string][]string{"port_range": {"121:122", "124:125"}, "source_port": {"123"}, "ip_cidr": {"192.0.2.128/25"}, "domain": {"blocked.example"}} {
		for _, value := range values {
			if _, ok := r[kind][value]; !ok {
				t.Errorf("missing %s %s", kind, value)
			}
		}
	}
}

func TestGenerateKeepsSourcePriorityAndPort123(t *testing.T) {
	root := t.TempDir()
	writeJSON := func(name string, value any) string {
		t.Helper()
		path := filepath.Join(root, name)
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeSource := func(name string, set matcherSets) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := writeSourceRuleSet(path, set); err != nil {
			t.Fatal(err)
		}
		return path
	}

	customPath := writeJSON("custom.json", inputFile{Rules: []inputRule{
		{Type: "port", Values: []string{"123"}, Action: "direct"},
		{Type: "domain", Values: []string{"direct-over-proxy.example"}, Action: "direct"},
		{Type: "ip_cidr", Values: []string{"192.0.2.0/24"}, Action: "direct"},
		{Type: "domain_suffix", Values: []string{"suffix.example"}, Action: "direct"},
		{Type: "domain_keyword", Values: []string{"keyword"}, Action: "direct"},
		{Type: "domain_regex", Values: []string{"^regex"}, Action: "direct"},
		{Type: "domain", Values: []string{"proxy-over-direct.example"}, Action: "proxy"},
	}})
	upstreamRejectPath := writeJSON("upstream_reject.json", ruleset.Document{Version: ruleset.AdblockVersion, Rules: []ruleset.Rule{}})
	newSet := func(entries ...struct{ kind, value string }) matcherSets {
		set := newMatcherSets()
		for _, entry := range entries {
			set.add(entry.kind, entry.value)
		}
		return set
	}
	directPath := writeSource("direct.json", newSet(
		struct{ kind, value string }{"domain", "proxy-over-direct.example"},
		struct{ kind, value string }{"port", "7844"},
		struct{ kind, value string }{"port_range", "81:442"},
		struct{ kind, value string }{"source_port_range", "81:442"},
		struct{ kind, value string }{"port_range", "3479:19301"},
		struct{ kind, value string }{"source_port", "7844"},
	))
	proxyPath := writeSource("proxy.json", newSet(struct{ kind, value string }{"domain", "direct-over-proxy.example"}))
	cnPath := filepath.Join(root, "cn.txt")
	if err := os.WriteFile(cnPath, []byte("192.0.2.1/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(root, "rules")

	_, err := generate(customPath, upstreamRejectPath, rulesDir,
		cnPath, cnPath, directPath, proxyPath)
	if err != nil {
		t.Fatal(err)
	}

	files, err := os.ReadDir(rulesDir)
	if err != nil || len(files) != 18 {
		t.Fatalf("expected 18 compiler inputs, got %d, err=%v", len(files), err)
	}
	// A single domain file serves both DNS and route. Directional port
	// ranges only lose port 123 on the destination side.
	want := map[string]map[string][]string{
		"custom-direct-domain": {
			"domain": {"direct-over-proxy.example"}, "domain_suffix": {"suffix.example"},
			"domain_keyword": {"keyword"}, "domain_regex": {"^regex"},
		},
		"custom-direct-ip":    {"ip_cidr": {"192.0.2.0/24"}},
		"custom-direct-port":  {"port": {"123"}},
		"custom-proxy-domain": {"domain": {"proxy-over-direct.example"}},
		"upstream-direct-port": {
			"port_range":  {"81:122", "124:442", "3479:19301"},
			"source_port": {"7844"}, "source_port_range": {"81:442"},
		},
	}
	for _, group := range []string{"custom-reject", "custom-direct", "custom-proxy", "upstream-reject", "upstream-direct", "upstream-proxy"} {
		for _, family := range []string{"domain", "ip", "port"} {
			tag := group + "-" + family
			got, err := readMatcherRuleSet(filepath.Join(rulesDir, policy.FileStem(tag)+".json"))
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for kind, values := range want[tag] {
				for _, value := range values {
					count++
					if _, ok := got[kind][value]; !ok {
						t.Errorf("%s missing %s=%s", tag, kind, value)
					}
				}
			}
			if got.count() != count {
				t.Errorf("%s got %v, want %v", tag, got, want[tag])
			}
		}
	}
}

func TestRejectCompoundUpstreamMatchers(t *testing.T) {
	_, _, err := mergeRules(nil, []ruleset.Rule{{Domain: []string{"blocked.example"}, Port: []uint16{123}}}, nil, nil)
	if err == nil {
		t.Fatal("compound reject would block every connection on the port")
	}
}

func TestPartialDomainLabelMustSurviveClipping(t *testing.T) {
	higher := newMatcherSets()
	higher.add("domain_suffix", "example.org")
	if coveredByHigher("domain_regex", `example\.org$`, higher) {
		t.Fatal("suffix does not cover notexample.org")
	}
	if !coveredByHigher("domain_regex", `^example\.org$`, higher) {
		t.Fatal("exact domain should be covered")
	}
}

func TestRejectAmbiguousInputs(t *testing.T) {
	for _, raw := range []string{
		`{"rules":[{"action":"reject","action":"direct"}]}`,
		`{"rules":[{"action":"reject","Action":"direct"}]}`,
		`{"rules":[], "rules":[]}`,
		`{"rules":[]} {}`,
	} {
		if err := decodeStrict([]byte(raw), &inputFile{}); err == nil {
			t.Errorf("accepted ambiguous input %s", raw)
		}
	}
}

func TestDecompiledMatchers(t *testing.T) {
	d, err := ruleset.Decode([]byte(`{"version":2,"rules":[{"domain_keyword":"Track."},{"domain_keyword":".ad."},{"domain":"Example.Org."},{"ip_cidr":"192.0.2.1"},{"ip_cidr":"2001:db8::1"},{"source_port":995},{"port":123}]}`), ruleset.GeneratedVersion)
	if err != nil {
		t.Fatal(err)
	}
	set, err := upstreamMatchers(d.Rules)
	if err != nil {
		t.Fatal(err)
	}
	if set.count() != 6 {
		t.Fatalf("unexpected matchers: %v", set)
	}
	for _, m := range [][2]string{{"domain_keyword", "track."}, {"domain_keyword", ".ad."}, {"domain", "example.org"}, {"ip_cidr", "192.0.2.1/32"}, {"source_port", "995"}, {"port", "123"}} {
		if _, ok := set[m[0]][m[1]]; !ok {
			t.Errorf("missing matcher %v", m)
		}
	}
}

func TestReadMatcherRuleSetRequiresVersion2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.json")
	for _, raw := range []string{
		`{"version":1,"rules":[{"domain":["example.org"]}]}`,
		`{"version":3,"rules":[{"domain":["example.org"]}]}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readMatcherRuleSet(path); err == nil {
			t.Fatalf("accepted non-v2 build record %s", raw)
		}
	}
}

func TestCommittedCustomRules(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "custom", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var input inputFile
	if err := decodeStrict(data, &input); err != nil {
		t.Fatal(err)
	}
	if input.Rules == nil {
		t.Fatal("missing custom rules array")
	}
	if _, _, err := mergeRules(input.Rules, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDirectCNRequiresIPv4Prefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "all_cn.txt")
	for _, body := range []string{"", "# comment\n192.0.2.0/24\n", "2001:db8::/32\n"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readDirectCN([]string{path}); err == nil {
			t.Errorf("accepted invalid Clang input %q", body)
		}
	}
}
