package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidatePolicyPriorityRequiresGlobalActionOrderAndPort123(t *testing.T) {
	policy := policyMap{
		Precedence:            []string{"global-ipv6-reject", "all-source-reject", "all-source-direct", "all-source-proxy", "default-proxy"},
		ActionPriority:        []string{"reject", "direct", "proxy"},
		DestinationPortDirect: []uint16{123},
	}
	if err := validatePolicyPriority(policy); err != nil {
		t.Fatalf("validatePolicyPriority() rejected the required policy: %v", err)
	}

	policy.ActionPriority = []string{"reject,direct,proxy"}
	if validatePolicyPriority(policy) == nil {
		t.Fatal("accepted a single joined priority string")
	}
	policy.ActionPriority = []string{"reject", "direct", "proxy"}
	policy.DestinationPortDirect = []uint16{53}
	if validatePolicyPriority(policy) == nil {
		t.Fatal("accepted wrong destination port")
	}
	policy.DestinationPortDirect = []uint16{123}
	policy.Precedence = []string{"global-ipv6-reject", "custom-direct", "upstream-reject", "default-proxy"}
	if err := validatePolicyPriority(policy); err == nil {
		t.Fatal("validatePolicyPriority() accepted source precedence that puts direct before all rejects")
	}
}

func TestDownloadMappings(t *testing.T) {
	const src = "URL:https://cdn.jsdelivr.net/gh/org/project@main/rule/file.mrs"
	for _, tc := range []struct {
		name   string
		change func(*policyMap)
	}{
		{"conflict", func(p *policyMap) { p.Proxy = []string{src} }},
		{"duplicate", func(p *policyMap) { p.Direct = append(p.Direct, src) }},
		{"wrong file", func(p *policyMap) { p.Downloads[src] += ".old" }},
		{"unused", func(p *policyMap) { p.Downloads["URL:unused"] = "unused" }},
		{"wrong fallback", func(p *policyMap) { p.Fallback = []string{src} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := policyMap{Direct: []string{src}, Fallback: []string{"FINAL"}, Downloads: map[string]string{src: "https://raw.githubusercontent.com/org/project/main/rule/file.mrs"}}
			if err := validateDownloadOrigins(p); err != nil {
				t.Fatal(err)
			}
			tc.change(&p)
			if validateDownloadOrigins(p) == nil {
				t.Fatal("accepted invalid mapping")
			}
		})
	}
}

func TestIndexWhitespace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current.ini")
	if err := os.WriteFile(path, []byte("[custom]\n RULESET = test,[]GEOSITE,cn\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parseIndex(path)
	if err != nil || len(got) != 1 || got[0] != (entry{Target: "test", Source: "GEOSITE:cn"}) {
		t.Fatalf("%+v: %v", got, err)
	}
}
