package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMergeRulesKeepsUpstreamRejectAboveCustomActions(t *testing.T) {
	custom := []inputRule{
		{Type: "domain", Values: []string{"direct-blocked.example"}, Action: "direct"},
		{Type: "port", Values: []string{"123"}, Action: "direct"},
		{Type: "domain", Values: []string{"proxy-blocked.example"}, Action: "proxy"},
	}
	upstream := []headlessRule{{Domain: []string{"direct-blocked.example", "proxy-blocked.example"}}, {Port: []uint16{123}}}

	upstreamRejects, policies, _, err := mergeRules(custom, upstream)
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"direct-blocked.example", "proxy-blocked.example"} {
		if _, ok := upstreamRejects["domain"][domain]; !ok {
			t.Errorf("upstream reject for %q was removed by a lower-priority custom action", domain)
		}
	}
	if _, ok := upstreamRejects["port"]["123"]; !ok {
		t.Error("upstream reject for destination port 123 was removed by the custom direct matcher")
	}
	if _, ok := policies["direct"]["domain"]["direct-blocked.example"]; !ok {
		t.Fatal("custom direct matcher was not preserved for runtime priority evaluation")
	}
	if _, ok := policies["direct"]["port"]["123"]; !ok {
		t.Fatal("destination port 123 direct matcher was not preserved for runtime priority evaluation")
	}
	if _, ok := policies["proxy"]["domain"]["proxy-blocked.example"]; !ok {
		t.Fatal("custom proxy matcher was not preserved for runtime priority evaluation")
	}
}

func TestGenerateKeepsGlobalActionPriorityAndPort123(t *testing.T) {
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
		{Type: "domain", Values: []string{"proxy-under-direct.example"}, Action: "proxy"},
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
		struct{ kind, value string }{"domain", "proxy-under-direct.example"},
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
	if _, ok := upstreamDirect["domain"]["proxy-under-direct.example"]; !ok {
		t.Fatal("upstream direct matcher was suppressed by a lower-priority custom proxy matcher")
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
	_, _, _, err := mergeRules(nil, []headlessRule{{Domain: []string{"blocked.example"}, Port: []uint16{123}}})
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
