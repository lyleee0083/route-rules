package policy

import (
	"fmt"
	"strings"
)

// ProviderSpec defines one Mihomo rule-provider input and packaged file.
type ProviderSpec struct {
	Name     string
	Stem     string
	Behavior string // "domain", "ipcidr", "classical"
	Format   string // "mrs", "yaml"
	Group    string // action group (e.g. "custom-direct", "upstream-reject")
	Family   string // "domain", "ip", "port"
	Role     string // "primary", "classical", "reject-layer", "dns-exception-direct", "dns-exception-direct-classical"
	Layer    int    // 0..3 for reject layers and DNS exception-direct helpers
}

// FileName returns the packaged filename under config/.
func (p ProviderSpec) FileName() string {
	if p.Format == "mrs" {
		return p.Stem + ".mrs"
	}
	return p.Stem + ".yaml"
}

// InputFileName returns the intermediate file name under work/rule_sets/.
// MRS providers compile from plain text inputs; classical providers write
// packaged YAML directly.
func (p ProviderSpec) InputFileName() string {
	if p.Format == "yaml" {
		return p.Stem + ".yaml"
	}
	return p.Stem + ".txt"
}

// RejectLayerNames lists the up to 4 alternating AdGuard domain layers:
// L0 block, L1 exception, L2 important block, L3 important exception.
func RejectLayerNames() []string {
	return []string{
		"upstream-reject-domain",
		"upstream-reject-domain-exception",
		"upstream-reject-domain-important",
		"upstream-reject-domain-important-exception",
	}
}

// Providers lists every Mihomo rule-provider specification in canonical order.
func Providers() []ProviderSpec {
	var specs []ProviderSpec
	add := func(name, behavior, format, group, family, role string, layer int) {
		specs = append(specs, ProviderSpec{
			Name:     name,
			Stem:     FileStem(name),
			Behavior: behavior,
			Format:   format,
			Group:    group,
			Family:   family,
			Role:     role,
			Layer:    layer,
		})
	}
	sets := make(map[string]RuleSet)
	for _, set := range RuleSets() {
		sets[set.Tag] = set
	}
	for _, route := range Routes() {
		for _, tag := range route.Tags {
			set := sets[tag]
			group, family := set.Group, set.Family.Name
			switch family {
			case "domain":
				if group == "upstream-reject" {
					for i, name := range RejectLayerNames() {
						add(name, "domain", "mrs", group, family, "reject-layer", i)
						if i%2 == 1 {
							add(name+"-direct", "domain", "mrs", group, family, "dns-exception-direct", i)
							add(name+"-direct-classical", "classical", "yaml", group, family, "dns-exception-direct-classical", i)
						}
					}
					continue
				}
				add(tag, "domain", "mrs", group, family, "primary", 0)
				add(tag+"-classical", "classical", "yaml", group, family, "classical", 0)
			case "ip":
				add(tag, "ipcidr", "mrs", group, family, "primary", 0)
			case "port":
				add(tag, "classical", "yaml", group, family, "primary", 0)
			}
		}
	}
	return specs
}

// DNSPolicyEntry identifies one ordered entry in Mihomo dns.nameserver-policy.
type DNSPolicyEntry struct {
	Provider string
	Action   string // "reject", "direct", "proxy"
}

// DNSPolicyOrder lists dns.nameserver-policy keys in strict evaluation order.
// Upstream proxy domains and unmatched domains share the default nameserver
// (Cloudflare via PROXY), so upstream-proxy-domain is omitted from DNS policy.
func DNSPolicyOrder() []DNSPolicyEntry {
	layers := RejectLayerNames()
	return []DNSPolicyEntry{
		{"custom-reject-domain", "reject"},
		{"custom-reject-domain-classical", "reject"},
		{"custom-direct-domain", "direct"},
		{"custom-direct-domain-classical", "direct"},
		{"custom-proxy-domain", "proxy"},
		{"custom-proxy-domain-classical", "proxy"},
		{layers[3] + "-direct", "direct"},
		{layers[3] + "-direct-classical", "direct"},
		{layers[3], "proxy"},
		{layers[2], "reject"},
		{layers[1] + "-direct", "direct"},
		{layers[1] + "-direct-classical", "direct"},
		{layers[1], "proxy"},
		{layers[0], "reject"},
		{"upstream-direct-domain", "direct"},
		{"upstream-direct-domain-classical", "direct"},
	}
}

// RejectDomainRule builds the Mihomo rules entry for active AdGuard layers
// L0 AND NOT (L1 AND NOT (L2 AND NOT L3)).
func RejectDomainRule(activeLayers []string) string {
	if len(activeLayers) == 0 {
		return ""
	}
	if len(activeLayers) == 1 {
		return fmt.Sprintf("RULE-SET,%s,REJECT", activeLayers[0])
	}
	expr := fmt.Sprintf("(RULE-SET,%s)", activeLayers[len(activeLayers)-1])
	for i := len(activeLayers) - 2; i >= 0; i-- {
		expr = fmt.Sprintf("AND,((RULE-SET,%s),(NOT,(%s)))", activeLayers[i], expr)
		if i > 0 {
			expr = "(" + expr + ")"
		}
	}
	return expr + ",REJECT"
}

// ConnectionRules builds the exact Mihomo rules list for the present providers.
func ConnectionRules(present map[string]bool) []string {
	rules := []string{"IP-CIDR6,::/0,REJECT,no-resolve"}
	addRuleSet := func(name, target string, noResolve bool) {
		if !present[name] {
			return
		}
		if noResolve {
			rules = append(rules, fmt.Sprintf("RULE-SET,%s,%s,no-resolve", name, target))
		} else {
			rules = append(rules, fmt.Sprintf("RULE-SET,%s,%s", name, target))
		}
	}
	for _, route := range Routes() {
		target := strings.ToUpper(route.Action)
		for _, tag := range route.Tags {
			if tag == "upstream-reject-domain" {
				var active []string
				for _, layer := range RejectLayerNames() {
					if present[layer] {
						active = append(active, layer)
					}
				}
				if rule := RejectDomainRule(active); rule != "" {
					rules = append(rules, rule)
				}
				continue
			}
			addRuleSet(tag, target, strings.HasSuffix(tag, "-ip"))
			if strings.HasSuffix(tag, "-domain") {
				addRuleSet(tag+"-classical", target, false)
			}
		}
	}
	rules = append(rules, "MATCH,PROXY")
	return rules
}

// AllPresent returns a map marking every template provider as present.
func AllPresent() map[string]bool {
	present := make(map[string]bool)
	for _, spec := range Providers() {
		present[spec.Name] = true
	}
	return present
}
