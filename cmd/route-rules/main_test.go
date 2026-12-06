package main

import "testing"

func TestMergeRulesPreservesCustomPriorityAndDeduplicates(t *testing.T) {
	custom := []inputRule{
		{Type: "domain", Values: []string{"same.example"}, Action: "reject"},
		{Type: "domain", Values: []string{"same.example", "direct.example"}, Action: "direct"},
		{Type: "domain", Values: []string{"same.example", "direct.example", "proxy.example"}, Action: "proxy"},
		{Type: "ip_cidr", Values: []string{"223.5.5.5/32", "223.5.5.5/32"}, Action: "direct"},
	}
	upstream := []headlessRule{{Domain: []string{"same.example", "upstream.example"}}}

	remaining, policies, stats, err := mergeRules(custom, upstream)
	if err != nil {
		t.Fatalf("mergeRules returned error: %v", err)
	}
	assertHas(t, policies["reject"]["domain"], "same.example", true)
	assertHas(t, policies["direct"]["domain"], "same.example", false)
	assertHas(t, policies["direct"]["domain"], "direct.example", true)
	assertHas(t, policies["proxy"]["domain"], "same.example", false)
	assertHas(t, policies["proxy"]["domain"], "direct.example", false)
	assertHas(t, policies["proxy"]["domain"], "proxy.example", true)
	if got := len(policies["direct"]["ip_cidr"]); got != 1 {
		t.Fatalf("direct CIDR count = %d, want duplicate collapsed to 1", got)
	}
	assertHas(t, remaining["domain"], "same.example", false)
	assertHas(t, remaining["domain"], "upstream.example", true)
	if stats.upstreamRemaining != 1 {
		t.Fatalf("upstreamRemaining = %d, want 1", stats.upstreamRemaining)
	}
}

func TestMergeRulesRemovesCoveredUpstreamCIDR(t *testing.T) {
	custom := []inputRule{{Type: "ip_cidr", Values: []string{"10.0.0.0/8"}, Action: "direct"}}
	upstream := []headlessRule{{IPCIDR: []string{"10.1.0.0/16", "192.0.2.5/24"}}}

	remaining, policies, _, err := mergeRules(custom, upstream)
	if err != nil {
		t.Fatalf("mergeRules returned error: %v", err)
	}
	assertHas(t, remaining["ip_cidr"], "10.1.0.0/16", false)
	assertHas(t, remaining["ip_cidr"], "192.0.2.0/24", true)
	if got := len(policies["direct"]["ip_cidr"]); got != 1 {
		t.Fatalf("direct CIDR count = %d, want 1", got)
	}
}

func TestMergeRulesRejectsAdditionalIPv6CIDR(t *testing.T) {
	custom := []inputRule{{Type: "ip_cidr", Values: []string{"2001:db8::/32"}, Action: "reject"}}
	_, _, _, err := mergeRules(custom, nil)
	if err == nil {
		t.Fatal("mergeRules accepted an IPv6 CIDR")
	}
}

func assertHas(t *testing.T, values map[string]struct{}, value string, want bool) {
	t.Helper()
	_, got := values[value]
	if got != want {
		t.Fatalf("set contains %q = %t, want %t", value, got, want)
	}
}
