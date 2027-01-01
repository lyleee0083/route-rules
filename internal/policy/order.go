// Package policy defines the first-match order and Mihomo provider topology
// shared by DNS and connection routing.
package policy

import (
	"fmt"
	"slices"
	"strings"
)

var actions = []string{"reject", "direct", "proxy"}

// ActionGroups is the clipping order within any one matcher family.
// Intersections across families are resolved at runtime.
func ActionGroups() []string {
	var groups []string
	for _, source := range []string{"custom", "upstream"} {
		for _, action := range actions {
			groups = append(groups, source+"-"+action)
		}
	}
	return groups
}

type Family struct {
	Name     string
	Matchers []string
}

func Families() []Family {
	return []Family{
		{"domain", []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"}},
		{"ip", []string{"ip_cidr"}},
		{"port", []string{"source_port", "source_port_range", "port", "port_range"}},
	}
}

// MatcherTypes lists all supported matchers in canonical output order.
func MatcherTypes() []string {
	var kinds []string
	for _, family := range Families() {
		kinds = append(kinds, family.Matchers...)
	}
	return kinds
}

// Upstream filters reject domains and IPs only. After upstream direct
// ports the final proxy already covers every remaining connection.
func hasRuleSet(group, family string) bool {
	return family != "port" || group != "upstream-reject" && group != "upstream-proxy"
}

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
	for _, action := range actions {
		group := "custom-" + action
		add(group+"-domain", "domain", "mrs", group, "domain", "primary", 0)
		add(group+"-domain-classical", "classical", "yaml", group, "domain", "classical", 0)
		add(group+"-ip", "ipcidr", "mrs", group, "ip", "primary", 0)
		add(group+"-port", "classical", "yaml", group, "port", "primary", 0)
	}
	layers := RejectLayerNames()
	add(layers[0], "domain", "mrs", "upstream-reject", "domain", "reject-layer", 0)
	add(layers[1], "domain", "mrs", "upstream-reject", "domain", "reject-layer", 1)
	add(layers[1]+"-direct", "domain", "mrs", "upstream-reject", "domain", "dns-exception-direct", 1)
	add(layers[1]+"-direct-classical", "classical", "yaml", "upstream-reject", "domain", "dns-exception-direct-classical", 1)
	add(layers[2], "domain", "mrs", "upstream-reject", "domain", "reject-layer", 2)
	add(layers[3], "domain", "mrs", "upstream-reject", "domain", "reject-layer", 3)
	add(layers[3]+"-direct", "domain", "mrs", "upstream-reject", "domain", "dns-exception-direct", 3)
	add(layers[3]+"-direct-classical", "classical", "yaml", "upstream-reject", "domain", "dns-exception-direct-classical", 3)

	add("upstream-direct-domain", "domain", "mrs", "upstream-direct", "domain", "primary", 0)
	add("upstream-direct-domain-classical", "classical", "yaml", "upstream-direct", "domain", "classical", 0)
	add("upstream-proxy-domain", "domain", "mrs", "upstream-proxy", "domain", "primary", 0)
	add("upstream-proxy-domain-classical", "classical", "yaml", "upstream-proxy", "domain", "classical", 0)

	add("upstream-reject-ip", "ipcidr", "mrs", "upstream-reject", "ip", "primary", 0)
	add("upstream-direct-ip", "ipcidr", "mrs", "upstream-direct", "ip", "primary", 0)
	add("upstream-proxy-ip", "ipcidr", "mrs", "upstream-proxy", "ip", "primary", 0)

	add("upstream-direct-port", "classical", "yaml", "upstream-direct", "port", "primary", 0)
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
	for _, action := range actions {
		group := "custom-" + action
		target := strings.ToUpper(action)
		addRuleSet(group+"-domain", target, false)
		addRuleSet(group+"-domain-classical", target, false)
		addRuleSet(group+"-ip", target, true)
		addRuleSet(group+"-port", target, false)
	}
	var activeLayers []string
	for _, name := range RejectLayerNames() {
		if present[name] {
			activeLayers = append(activeLayers, name)
		}
	}
	if rule := RejectDomainRule(activeLayers); rule != "" {
		rules = append(rules, rule)
	}
	addRuleSet("upstream-direct-domain", "DIRECT", false)
	addRuleSet("upstream-direct-domain-classical", "DIRECT", false)
	addRuleSet("upstream-proxy-domain", "PROXY", false)
	addRuleSet("upstream-proxy-domain-classical", "PROXY", false)
	addRuleSet("upstream-reject-ip", "REJECT", true)
	addRuleSet("upstream-direct-ip", "DIRECT", true)
	addRuleSet("upstream-proxy-ip", "PROXY", true)
	addRuleSet("upstream-direct-port", "DIRECT", false)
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

// Groups lists the logical route stages used in the index review report.
func Groups() []string {
	groups := []string{"custom-reject", "custom-direct", "custom-proxy"}
	for _, family := range Families() {
		for _, action := range actions {
			group := "upstream-" + action
			if hasRuleSet(group, family.Name) {
				groups = append(groups, group+"-"+family.Name)
			}
		}
	}
	return groups
}

// IsRejectLayer reports whether name is one of the AdGuard reject layer providers.
func IsRejectLayer(name string) bool {
	return slices.Contains(RejectLayerNames(), name)
}

// FileStem keeps public rule-provider names separate from portable file names.
func FileStem(name string) string {
	return strings.ReplaceAll(name, "-", "_")
}
