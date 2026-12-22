package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatePolicyPriorityRequiresSourceOrderAndPort123(t *testing.T) {
	policy := Map{
		Precedence: []string{
			"global-ipv6-reject", "custom-reject", "custom-direct", "custom-proxy",
			"upstream-reject-domain", "upstream-direct-domain", "upstream-proxy-domain",
			"upstream-reject-ip", "upstream-direct-ip", "upstream-proxy-ip",
			"upstream-reject-port", "upstream-direct-port", "upstream-proxy-port", "default-proxy",
		},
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
	policy.Precedence[3], policy.Precedence[4] = policy.Precedence[4], policy.Precedence[3]
	if err := validatePolicyPriority(policy); err == nil {
		t.Fatal("validatePolicyPriority() accepted upstream reject ahead of custom proxy")
	}
}

func TestDownloadMappings(t *testing.T) {
	const src = "URL:https://cdn.jsdelivr.net/gh/org/project@main/rule/file.mrs"
	for _, tc := range []struct {
		name   string
		change func(*Map)
	}{
		{"conflict", func(p *Map) { p.Proxy = []string{src} }},
		{"duplicate", func(p *Map) { p.Direct = append(p.Direct, src) }},
		{"wrong file", func(p *Map) { p.Downloads[src] += ".old" }},
		{"unused", func(p *Map) { p.Downloads["URL:unused"] = "unused" }},
		{"wrong fallback", func(p *Map) { p.Fallback = []string{src} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Map{Direct: []string{src}, Fallback: []string{"FINAL"}, Downloads: map[string]string{src: "https://raw.githubusercontent.com/org/project/main/rule/file.mrs"}}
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

func TestReadStrictPolicy(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "upstream", "aethersailor-policy-map.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for key, raw := range fields {
		delete(fields, key)
		incomplete, err := json.Marshal(fields)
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
		{"duplicate", "{", `{"schema_version":1,`},
		{"invalid precedence", "custom-direct", "upstream-direct"},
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
