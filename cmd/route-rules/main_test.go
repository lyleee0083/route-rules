package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestEveryEarlierGroupWins(t *testing.T) {
	order := []string{"custom-reject", "custom-direct", "custom-proxy", "upstream-reject", "upstream-direct", "upstream-proxy"}
	for i, first := range order {
		for j := i + 1; j < len(order); j++ {
			t.Run(first+"-over-"+order[j], func(t *testing.T) {
				const domain = "overlap.example"
				var custom []inputRule
				var rejects []headlessRule
				direct, proxy := newMatcherSets(), newMatcherSets()
				for _, index := range []int{j, i} {
					switch index {
					case 0, 1, 2:
						custom = append(custom, inputRule{Type: "domain", Values: []string{domain}, Action: []string{"reject", "direct", "proxy"}[index]})
					case 3:
						rejects = append(rejects, headlessRule{Domain: []string{domain}})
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
	rejects := []headlessRule{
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
		{Type: "domain", Values: []string{"proxy-over-direct.example"}, Action: "proxy"},
	}})
	upstreamRejectPath := writeJSON("upstream-reject.json", sourceFile{Version: 2})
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
		struct{ kind, value string }{"port_range", "3479:19301"},
		struct{ kind, value string }{"source_port", "7844"},
	))
	proxyPath := writeSource("proxy.json", newSet(struct{ kind, value string }{"domain", "direct-over-proxy.example"}))
	cnPath := filepath.Join(root, "cn.txt")
	if err := os.WriteFile(cnPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(root, "rules")

	_, err := generate(customPath, upstreamRejectPath, "", rulesDir,
		cnPath, cnPath, directPath, proxyPath)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := readMatcherRuleSet(filepath.Join(rulesDir, "route-upstream-reject.json")); err != nil {
		t.Fatal(err)
	}
	customDirect, err := readMatcherRuleSet(filepath.Join(rulesDir, "route-custom-direct.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := customDirect["port"]["123"]; !ok {
		t.Fatal("destination port 123 was not emitted in the direct policy set")
	}
	upstreamDirect, err := readMatcherRuleSet(filepath.Join(rulesDir, "route-upstream-direct.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(upstreamDirect["port"]) != 0 || len(upstreamDirect["port_range"]) != 1 || len(upstreamDirect["source_port"]) != 1 {
		t.Fatal("drop only single ports covered by a range in the same direction")
	}
	if _, ok := upstreamDirect["domain"]["proxy-over-direct.example"]; ok {
		t.Fatal("upstream direct matcher remained covered by custom proxy")
	}
	upstreamProxy, err := readMatcherRuleSet(filepath.Join(rulesDir, "route-upstream-proxy.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := upstreamProxy["domain"]["direct-over-proxy.example"]; ok {
		t.Fatal("upstream proxy matcher remained covered by a higher-priority custom direct matcher")
	}
}

func TestRejectCompoundUpstreamMatchers(t *testing.T) {
	_, _, err := mergeRules(nil, []headlessRule{{Domain: []string{"blocked.example"}, Port: []uint16{123}}}, nil, nil)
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
