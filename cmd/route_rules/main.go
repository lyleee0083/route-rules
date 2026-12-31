package main

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lyleee0083/route-rules/internal/adblock"
	"github.com/lyleee0083/route-rules/internal/clang_cidr"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

type inputFile struct {
	Rules []inputRule `json:"rules"`
}

type inputRule struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
	Action string   `json:"action"`
}

func main() {
	inputPath := flag.String("input", "custom/rules.json", "Path to custom rules JSON")
	dnsRulesPath := flag.String("adblock-dns", "upstream/records/217_heidai/ad_block_dns_rules.jsonl", "Normalized AdGuard DNS source records")
	filterRulesPath := flag.String("adblock-filters", "upstream/records/217_heidai/ad_block_filter_rules.jsonl", "Normalized AdGuard filter source records")
	rulesOutputDir := flag.String("rules-output-dir", "work/rule_sets", "Directory for temporary rule-set source JSON files")
	clangPrimaryPath := flag.String("clang-primary", "upstream/records/clang/all_cn.txt", "Clang primary China IPv4 CIDR source")
	clangSecondaryPath := flag.String("clang-secondary", "upstream/records/clang/all_cn_apnic.txt", "Clang secondary China IPv4 CIDR source")
	directUpstreamPath := flag.String("direct-upstream", "upstream/records/build/route_upstream_direct_source.json", "Merged upstream direct matcher JSON")
	proxyUpstreamPath := flag.String("proxy-upstream", "upstream/records/build/route_upstream_proxy_source.json", "Merged upstream proxy matcher JSON")
	flag.Parse()

	stats, err := generate(*inputPath, *dnsRulesPath, *filterRulesPath, *rulesOutputDir, *clangPrimaryPath, *clangSecondaryPath, *directUpstreamPath, *proxyUpstreamPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "route-rules:", err)
		os.Exit(1)
	}
	for _, set := range policy.RuleSets() {
		fmt.Printf("%s\t%s\n", set.Tag, set.Stem)
	}
	fmt.Fprintf(os.Stderr, "Generated SRS source data; upstream reject values %d -> %d; custom values %d; upstream direct values %d; upstream proxy values %d.\n",
		stats.upstreamInputValues, stats.upstreamRemaining, stats.customValues, stats.directValues, stats.proxyValues)
}

type generationStats struct {
	upstreamInputValues int
	upstreamRemaining   int
	customValues        int
	directValues        int
	proxyValues         int
}

func generate(inputPath, dnsRulesPath, filterRulesPath, rulesOutputDir, clangPrimaryPath, clangSecondaryPath, directUpstreamPath, proxyUpstreamPath string) (generationStats, error) {
	var stats generationStats
	inputData, err := os.ReadFile(inputPath)
	if err != nil {
		return stats, fmt.Errorf("read custom input: %w", err)
	}
	var input inputFile
	if err := decodeStrict(inputData, &input); err != nil {
		return stats, fmt.Errorf("parse custom input: %w", err)
	}

	if input.Rules == nil {
		return stats, errors.New("missing or null custom rules array")
	}
	upstreamRecords, err := readAdblockRecords(dnsRulesPath, filterRulesPath)
	if err != nil {
		return stats, err
	}
	upstream, err := blockRules(upstreamRecords)
	if err != nil {
		return stats, err
	}

	directUpstream, err := readMatcherRuleSet(directUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream direct rules: %w", err)
	}
	proxyUpstream, err := readMatcherRuleSet(proxyUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream proxy rules: %w", err)
	}
	directCN, err := readDirectCN([]string{clangPrimaryPath, clangSecondaryPath})
	if err != nil {
		return stats, err
	}
	directUpstream.Merge(directCN)
	groups, stats, err := mergeRules(input.Rules, upstream, directUpstream, proxyUpstream)
	if err != nil {
		return stats, err
	}
	stats.directValues = groups["upstream-direct"].Count()
	stats.proxyValues = groups["upstream-proxy"].Count()

	// DNS and routing share the same domain file for each action.
	for _, spec := range policy.RuleSets() {
		set := make(ruleset.Sets)
		for _, kind := range spec.Family.Matchers {
			set[kind] = groups[spec.Group][kind]
		}
		path := filepath.Join(rulesOutputDir, spec.Stem+".json")
		if strings.HasPrefix(spec.Tag, "upstream-reject-") {
			higher := ruleset.NewSets()
			for _, tag := range []string{"custom-reject-" + spec.Family.Name, "custom-direct-" + spec.Family.Name, "custom-proxy-" + spec.Family.Name, "upstream-direct-" + spec.Family.Name, "upstream-proxy-" + spec.Family.Name} {
				higher.Merge(groups[tag])
			}
			document, err := adblock.EffectiveDocument(upstreamRecords, spec.Family, higher)
			if err != nil {
				return stats, fmt.Errorf("build %s exceptions: %w", spec.Tag, err)
			}
			if err := ruleset.WriteDocument(path, document); err != nil {
				return stats, fmt.Errorf("write %s: %w", spec.Tag, err)
			}
		} else {
			if err := set.Write(path); err != nil {
				return stats, fmt.Errorf("write %s: %w", spec.Tag, err)
			}
		}
	}
	return stats, nil
}

func readAdblockRecords(paths ...string) ([]adblock.Record, error) {
	var records []adblock.Record
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read upstream source %s: %w", path, err)
		}
		parsed, err := adblock.DecodeJSONL(data)
		if err != nil {
			return nil, fmt.Errorf("parse upstream source %s: %w", path, err)
		}
		records = append(records, parsed...)
	}
	return records, nil
}

func blockRules(records []adblock.Record) ([]ruleset.Rule, error) {
	sets := ruleset.NewSets()
	for _, record := range records {
		if record.Action == adblock.Block {
			sets.Add(record.Kind, record.Value)
		}
	}
	var rules []ruleset.Rule
	for _, family := range policy.Families() {
		for _, kind := range family.Matchers {
			if len(sets[kind]) == 0 {
				continue
			}
			values := make([]string, 0, len(sets[kind]))
			for value := range sets[kind] {
				values = append(values, value)
			}
			rule, err := ruleset.RuleForMatcher(kind, values)
			if err != nil {
				return nil, fmt.Errorf("convert adblock matcher %s: %w", kind, err)
			}
			rules = append(rules, rule)
		}
	}
	return rules, nil
}

func readDirectCN(paths []string) (ruleset.Sets, error) {
	sets := ruleset.NewSets()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read direct IP upstream %s: %w", path, err)
		}
		canonical, err := clangcidr.Normalize(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("validate %s: %w", path, err)
		}
		for line := range strings.Lines(string(canonical)) {
			sets.Add("ip_cidr", strings.TrimSuffix(line, "\n"))
		}
	}
	return sets, nil
}

func readMatcherRuleSet(path string) (ruleset.Sets, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	source, err := ruleset.Decode(data, ruleset.GeneratedVersion)
	if err != nil {
		return nil, err
	}
	return upstreamMatchers(source.Rules)
}

func upstreamMatchers(rules []ruleset.Rule) (ruleset.Sets, error) {
	sets := ruleset.NewSets()
	for i, rule := range rules {
		kind, values, err := rule.Matcher()
		if err != nil {
			return nil, fmt.Errorf("upstream rule %d: %w", i+1, err)
		}
		for _, raw := range values {
			if kind == "ip_cidr" {
				raw = strings.TrimSpace(raw)
				// The decompiler writes single hosts without the prefix length.
				if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
					raw = netip.PrefixFrom(addr, addr.BitLen()).String()
				}
				if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() {
					continue
				}
			}
			value, err := ruleset.Normalize(kind, raw)
			if err != nil {
				return nil, fmt.Errorf("upstream rule %d: %w", i+1, err)
			}
			sets.Add(kind, value)
		}
	}
	return sets, nil
}

func decodeStrict(data []byte, destination any) error {
	return jsonv2.Unmarshal(data, destination, jsonv2.RejectUnknownMembers(true))
}

func mergeRules(custom []inputRule, upstream []ruleset.Rule, direct, proxy ruleset.Sets) (map[string]ruleset.Sets, generationStats, error) {
	stats := generationStats{}
	upstreamRejects, err := upstreamMatchers(upstream)
	if err != nil {
		return nil, stats, err
	}
	policies := map[string]ruleset.Sets{
		"reject": ruleset.NewSets(),
		"direct": ruleset.NewSets(),
		"proxy":  ruleset.NewSets(),
	}

	for ruleIndex, rule := range custom {
		typeName := strings.ToLower(strings.TrimSpace(rule.Type))
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if _, ok := upstreamRejects[typeName]; !ok {
			return nil, stats, fmt.Errorf("custom rule %d: unsupported type %q", ruleIndex+1, rule.Type)
		}
		if _, ok := policies[action]; !ok {
			return nil, stats, fmt.Errorf("custom rule %d: unsupported action %q", ruleIndex+1, rule.Action)
		}
		if len(rule.Values) == 0 {
			return nil, stats, fmt.Errorf("custom rule %d: values must not be empty", ruleIndex+1)
		}
		for _, raw := range rule.Values {
			value, err := ruleset.Normalize(typeName, raw)
			if err != nil {
				return nil, stats, fmt.Errorf("custom rule %d: %w", ruleIndex+1, err)
			}
			policies[action].Add(typeName, value)
		}
	}
	stats.upstreamInputValues = upstreamRejects.Count()

	groups := map[string]ruleset.Sets{
		"custom-reject":   policies["reject"],
		"custom-direct":   policies["direct"],
		"custom-proxy":    policies["proxy"],
		"upstream-reject": upstreamRejects,
		"upstream-direct": direct,
		"upstream-proxy":  proxy,
	}
	// Clip only when coverage can be established. Cross-kind intersections
	// (such as a custom port and an upstream domain) use runtime order.
	higher := ruleset.NewSets()
	order := policy.ActionGroups()
	for i, name := range order {
		if i > 0 {
			groups[name] = withoutCovered(groups[name], higher)
		}
		groups[name].Compact()
		if strings.HasPrefix(name, "custom-") {
			stats.customValues += groups[name].Count()
		}
		if i+1 < len(order) {
			higher.Merge(groups[name])
		}
	}
	stats.upstreamRemaining = groups["upstream-reject"].Count()
	return groups, stats, nil
}

func withoutCovered(candidate, higher ruleset.Sets) ruleset.Sets {
	result := ruleset.NewSets()
	var blockers []netip.Prefix
	if len(candidate["ip_cidr"]) > 0 {
		for raw := range higher["ip_cidr"] {
			if prefix, err := netip.ParsePrefix(raw); err == nil {
				blockers = append(blockers, prefix.Masked())
			}
		}
	}
	for typeName, values := range candidate {
		switch typeName {
		case "port", "source_port", "port_range", "source_port_range":
			maps.Copy(result[typeName], values)
		case "ip_cidr":
			for value := range values {
				for _, remainder := range subtractCoveredIPCIDR(value, blockers) {
					result.Add(typeName, remainder)
				}
			}
		default:
			for value := range values {
				if !higher.Covers(typeName, value) {
					result.Add(typeName, value)
				}
			}
		}
	}
	result.ExcludePorts("port", higher)
	result.ExcludePorts("source_port", higher)
	return result
}

func subtractCoveredIPCIDR(value string, blockers []netip.Prefix) []string {
	base, err := netip.ParsePrefix(value)
	if err != nil {
		return nil
	}
	remaining := []netip.Prefix{base.Masked()}
	for _, blocked := range blockers {
		if !base.Overlaps(blocked) {
			continue
		}
		var next []netip.Prefix
		for _, current := range remaining {
			next = append(next, subtractPrefix(current, blocked)...)
		}
		remaining = next
		if len(remaining) == 0 {
			return nil
		}
	}
	result := make([]string, 0, len(remaining))
	for _, prefix := range remaining {
		result = append(result, prefix.String())
	}
	sort.Strings(result)
	return result
}

func subtractPrefix(candidate, blocked netip.Prefix) []netip.Prefix {
	candidate = candidate.Masked()
	blocked = blocked.Masked()
	if !candidate.Overlaps(blocked) {
		return []netip.Prefix{candidate}
	}
	if blocked.Bits() <= candidate.Bits() && blocked.Contains(candidate.Addr()) {
		return nil
	}
	if candidate.Bits() >= candidate.Addr().BitLen() {
		return nil
	}

	left, right := splitPrefix(candidate)
	return append(subtractPrefix(left, blocked), subtractPrefix(right, blocked)...)
}

func splitPrefix(prefix netip.Prefix) (netip.Prefix, netip.Prefix) {
	childBits := prefix.Bits() + 1
	leftAddress := prefix.Masked().Addr()
	var rightAddress netip.Addr
	if leftAddress.Is4() {
		raw := leftAddress.As4()
		raw[prefix.Bits()/8] |= byte(1 << (7 - prefix.Bits()%8))
		rightAddress = netip.AddrFrom4(raw)
	} else {
		raw := leftAddress.As16()
		raw[prefix.Bits()/8] |= byte(1 << (7 - prefix.Bits()%8))
		rightAddress = netip.AddrFrom16(raw)
	}
	return netip.PrefixFrom(leftAddress, childBits).Masked(), netip.PrefixFrom(rightAddress, childBits).Masked()
}
