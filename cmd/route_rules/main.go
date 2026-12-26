package main

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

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
	upstreamPath := flag.String("upstream", "upstream/records/217_heidai/ad_block_sing_box.json", "Path to upstream sing-box source rules JSON")
	rulesOutputDir := flag.String("rules-output-dir", "work/rule_sets", "Directory for temporary rule-set source JSON files")
	clangPrimaryPath := flag.String("clang-primary", "upstream/records/clang/all_cn.txt", "Clang primary China IPv4 CIDR source")
	clangSecondaryPath := flag.String("clang-secondary", "upstream/records/clang/all_cn_apnic.txt", "Clang secondary China IPv4 CIDR source")
	directUpstreamPath := flag.String("direct-upstream", "upstream/records/build/route_upstream_direct_source.json", "Merged upstream direct matcher JSON")
	proxyUpstreamPath := flag.String("proxy-upstream", "upstream/records/build/route_upstream_proxy_source.json", "Merged upstream proxy matcher JSON")
	flag.Parse()

	stats, err := generate(*inputPath, *upstreamPath, *rulesOutputDir, *clangPrimaryPath, *clangSecondaryPath, *directUpstreamPath, *proxyUpstreamPath)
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

func generate(inputPath, upstreamPath, rulesOutputDir, clangPrimaryPath, clangSecondaryPath, directUpstreamPath, proxyUpstreamPath string) (generationStats, error) {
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
	upstreamData, err := os.ReadFile(upstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream source: %w", err)
	}
	upstream, err := ruleset.Decode(upstreamData, ruleset.AdblockVersion)
	if err != nil {
		return stats, fmt.Errorf("parse upstream source: %w", err)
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
	groups, stats, err := mergeRules(input.Rules, upstream.Rules, directUpstream, proxyUpstream)
	if err != nil {
		return stats, err
	}
	directUpstream, proxyUpstream = groups["upstream-direct"], groups["upstream-proxy"]
	// Deduplicate only within the same upstream action and direction.
	// The explicit custom destination-port 123 rule stays independent.
	for _, set := range []ruleset.Sets{directUpstream, proxyUpstream} {
		for _, kind := range []string{"port", "source_port"} {
			for value := range set[kind] {
				if set.PortInRange(kind, value) {
					delete(set[kind], value)
				}
			}
		}
	}
	stats.directValues = directUpstream.Count()
	stats.proxyValues = proxyUpstream.Count()

	// DNS and routing share the same domain file for each action.
	for _, spec := range policy.RuleSets() {
		set := make(ruleset.Sets)
		for _, kind := range spec.Family.Matchers {
			set[kind] = groups[spec.Group][kind]
		}
		if err := set.Write(filepath.Join(rulesOutputDir, spec.Stem+".json")); err != nil {
			return stats, fmt.Errorf("write %s: %w", spec.Tag, err)
		}
	}
	return stats, nil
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
	stats.customValues = policies["reject"].Count() + policies["direct"].Count() + policies["proxy"].Count()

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
		for value := range values {
			if typeName == "ip_cidr" {
				for _, remainder := range subtractCoveredIPCIDR(value, blockers) {
					result.Add(typeName, remainder)
				}
				continue
			}
			if typeName == "port_range" || typeName == "source_port_range" {
				for _, remainder := range subtractCoveredPortRange(typeName, value, higher) {
					result.Add(typeName, remainder)
				}
				continue
			}
			if !higher.Covers(typeName, value) {
				result.Add(typeName, value)
			}
		}
	}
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

func subtractCoveredPortRange(typeName, value string, higher ruleset.Sets) []string {
	start, end, ok := ruleset.ParsePortRange(value)
	if !ok {
		return nil
	}
	baseType := strings.TrimSuffix(typeName, "_range")
	blocked := make([][2]int, 0, len(higher[baseType])+len(higher[typeName]))
	for raw := range higher[baseType] {
		port, err := strconv.Atoi(raw)
		if err == nil {
			blocked = append(blocked, [2]int{port, port})
		}
	}
	for raw := range higher[typeName] {
		low, high, valid := ruleset.ParsePortRange(raw)
		if valid {
			blocked = append(blocked, [2]int{low, high})
		}
	}
	sort.Slice(blocked, func(i, j int) bool {
		if blocked[i][0] == blocked[j][0] {
			return blocked[i][1] < blocked[j][1]
		}
		return blocked[i][0] < blocked[j][0]
	})
	segments := [][2]int{{start, end}}
	for _, exclusion := range blocked {
		next := make([][2]int, 0, len(segments)+1)
		for _, segment := range segments {
			if exclusion[1] < segment[0] || exclusion[0] > segment[1] {
				next = append(next, segment)
				continue
			}
			if exclusion[0] > segment[0] {
				next = append(next, [2]int{segment[0], exclusion[0] - 1})
			}
			if exclusion[1] < segment[1] {
				next = append(next, [2]int{exclusion[1] + 1, segment[1]})
			}
		}
		segments = next
		if len(segments) == 0 {
			break
		}
	}
	result := make([]string, 0, len(segments))
	for _, segment := range segments {
		result = append(result, fmt.Sprintf("%d:%d", segment[0], segment[1]))
	}
	return result
}
