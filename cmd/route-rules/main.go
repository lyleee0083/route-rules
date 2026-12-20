package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/domainmatch"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/ruleset"
)

type inputFile struct {
	Rules []inputRule `json:"rules"`
}

type inputRule struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
	Action string   `json:"action"`
}

type matcherSets map[string]map[string]struct{}

func main() {
	inputPath := flag.String("input", "custom/rules.json", "Path to custom rules JSON")
	upstreamPath := flag.String("upstream", "upstream/records/217heidai/adblocksingbox.json", "Path to upstream sing-box source rules JSON")
	rejectOutputPath := flag.String("reject-output", "", "Optional extra copy of the upstream reject JSON")
	rulesOutputDir := flag.String("rules-output-dir", "work/rulesets", "Directory for temporary rule-set source JSON files")
	cnIPNetDBPath := flag.String("cn-ipnetdb", "upstream/records/clang/all_cn.txt", "IPNetDB China IPv4 CIDR source")
	cnAPNICPath := flag.String("cn-apnic", "upstream/records/clang/all_cn_apnic.txt", "APNIC China IPv4 CIDR source")
	directUpstreamPath := flag.String("direct-upstream", "upstream/records/build/route-upstream-direct-source.json", "Merged upstream direct matcher JSON")
	proxyUpstreamPath := flag.String("proxy-upstream", "upstream/records/build/route-upstream-proxy-source.json", "Merged upstream proxy matcher JSON")
	flag.Parse()

	stats, err := generate(*inputPath, *upstreamPath, *rejectOutputPath, *rulesOutputDir, *cnIPNetDBPath, *cnAPNICPath, *directUpstreamPath, *proxyUpstreamPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "route-rules:", err)
		os.Exit(1)
	}
	fmt.Printf("Generated SRS source data; upstream reject values %d -> %d; custom values %d; upstream direct values %d; upstream proxy values %d.\n",
		stats.upstreamInputValues, stats.upstreamRemaining, stats.customValues, stats.directValues, stats.proxyValues)
}

type generationStats struct {
	upstreamInputValues int
	upstreamRemaining   int
	customValues        int
	directValues        int
	proxyValues         int
}

func generate(inputPath, upstreamPath, rejectOutputPath, rulesOutputDir, cnIPNetDBPath, cnAPNICPath, directUpstreamPath, proxyUpstreamPath string) (generationStats, error) {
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
	upstream, err := ruleset.Decode(upstreamData)
	if err != nil {
		return stats, fmt.Errorf("parse upstream source: %w", err)
	}
	if upstream.Version < 1 || upstream.Version > 3 {
		return stats, fmt.Errorf("unsupported upstream source version %d", upstream.Version)
	}

	directUpstream, err := readMatcherRuleSet(directUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream direct rules: %w", err)
	}
	proxyUpstream, err := readMatcherRuleSet(proxyUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream proxy rules: %w", err)
	}
	directCN, err := readDirectCN([]string{cnIPNetDBPath, cnAPNICPath})
	if err != nil {
		return stats, err
	}
	mergeMatcherSets(directUpstream, directCN)
	groups, stats, err := mergeRules(input.Rules, upstream.Rules, directUpstream, proxyUpstream)
	if err != nil {
		return stats, err
	}
	if rejectOutputPath != "" && filepath.Clean(rejectOutputPath) != filepath.Join(rulesOutputDir, "route-upstream-reject.json") {
		if err := writeSourceRuleSet(rejectOutputPath, groups["upstream-reject"]); err != nil {
			return stats, fmt.Errorf("write merged reject source: %w", err)
		}
	}
	directUpstream, proxyUpstream = groups["upstream-direct"], groups["upstream-proxy"]
	// Deduplicate only within the same upstream action and direction.
	// The explicit custom destination-port 123 rule stays independent.
	for _, set := range []matcherSets{directUpstream, proxyUpstream} {
		for _, kind := range []string{"port", "source_port"} {
			for value := range set[kind] {
				if portCovered(kind, value, set) {
					delete(set[kind], value)
				}
			}
		}
	}
	stats.directValues = directUpstream.count()
	stats.proxyValues = proxyUpstream.count()

	// Keep the imported records intact. Each DNS source is the domain
	// projection of the corresponding connection source.
	for _, name := range policy.Groups() {
		set := groups[name]
		if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "route-"+name+".json"), set); err != nil {
			return stats, fmt.Errorf("write route-%s: %w", name, err)
		}
		if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-"+name+".json"), selectDomainMatchers(set)); err != nil {
			return stats, fmt.Errorf("write dns-%s: %w", name, err)
		}
	}
	return stats, nil
}

func selectDomainMatchers(source matcherSets) matcherSets {
	result := newMatcherSets()
	for _, kind := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"} {
		result[kind] = source[kind]
	}
	return result
}

func writeSourceRuleSet(path string, sets matcherSets) error {
	source := ruleset.Document{Version: 2, Rules: toHeadlessRules(sets)}
	encoded, err := json.MarshalIndent(source, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(encoded, '\n'))
}

func readDirectCN(paths []string) (matcherSets, error) {
	sets := newMatcherSets()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read direct IP upstream %s: %w", path, err)
		}
		for lineNumber, raw := range strings.Split(string(data), "\n") {
			value := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
			if value == "" || strings.HasPrefix(value, "#") {
				continue
			}
			normalized, err := normalize("ip_cidr", value)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, lineNumber+1, err)
			}
			sets.add("ip_cidr", normalized)
		}
	}
	return sets, nil
}

func readMatcherRuleSet(path string) (matcherSets, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	source, err := ruleset.Decode(data)
	if err != nil {
		return nil, err
	}
	if source.Version < 1 || source.Version > 5 {
		return nil, fmt.Errorf("unsupported rule-set source version %d", source.Version)
	}
	return upstreamMatchers(source.Rules)
}

func upstreamMatchers(rules []ruleset.Rule) (matcherSets, error) {
	sets := newMatcherSets()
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
			value, err := normalize(kind, raw)
			if err != nil {
				return nil, fmt.Errorf("upstream rule %d: %w", i+1, err)
			}
			sets.add(kind, value)
		}
	}
	return sets, nil
}

func decodeStrict(data []byte, destination any) error {
	return jsonv2.Unmarshal(data, destination, jsonv2.RejectUnknownMembers(true))
}

func mergeRules(custom []inputRule, upstream []ruleset.Rule, direct, proxy matcherSets) (map[string]matcherSets, generationStats, error) {
	stats := generationStats{}
	upstreamRejects, err := upstreamMatchers(upstream)
	if err != nil {
		return nil, stats, err
	}
	policies := map[string]matcherSets{
		"reject": newMatcherSets(),
		"direct": newMatcherSets(),
		"proxy":  newMatcherSets(),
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
			value, err := normalize(typeName, raw)
			if err != nil {
				return nil, stats, fmt.Errorf("custom rule %d: %w", ruleIndex+1, err)
			}
			policies[action].add(typeName, value)
		}
	}
	stats.upstreamInputValues = upstreamRejects.count()
	stats.customValues = policies["reject"].count() + policies["direct"].count() + policies["proxy"].count()

	groups := map[string]matcherSets{
		"custom-reject":   policies["reject"],
		"custom-direct":   policies["direct"],
		"custom-proxy":    policies["proxy"],
		"upstream-reject": upstreamRejects,
		"upstream-direct": direct,
		"upstream-proxy":  proxy,
	}
	// Clip only when coverage can be established. Cross-kind intersections
	// (such as a custom port and an upstream domain) use runtime order.
	higher := newMatcherSets()
	order := policy.Groups()
	for i, name := range order {
		if i > 0 {
			groups[name] = withoutCovered(groups[name], higher)
		}
		if i+1 < len(order) {
			mergeMatcherSets(higher, groups[name])
		}
	}
	stats.upstreamRemaining = groups["upstream-reject"].count()
	return groups, stats, nil
}

func mergeMatcherSets(destination, source matcherSets) {
	for typeName, values := range source {
		for value := range values {
			destination.add(typeName, value)
		}
	}
}

func newMatcherSets() matcherSets {
	return matcherSets{
		"domain":            {},
		"domain_suffix":     {},
		"domain_keyword":    {},
		"domain_regex":      {},
		"ip_cidr":           {},
		"source_port":       {},
		"source_port_range": {},
		"port":              {},
		"port_range":        {},
	}
}

func (sets matcherSets) add(typeName, value string) {
	sets[typeName][value] = struct{}{}
}

func (sets matcherSets) count() int {
	total := 0
	for _, values := range sets {
		total += len(values)
	}
	return total
}

func withoutCovered(candidate, higher matcherSets) matcherSets {
	result := newMatcherSets()
	for typeName, values := range candidate {
		for value := range values {
			if typeName == "ip_cidr" {
				for _, remainder := range subtractCoveredIPCIDR(value, higher[typeName]) {
					result.add(typeName, remainder)
				}
				continue
			}
			if typeName == "port" || typeName == "source_port" {
				if portCovered(typeName, value, higher) {
					continue
				}
			}
			if typeName == "port_range" || typeName == "source_port_range" {
				for _, remainder := range subtractCoveredPortRange(typeName, value, higher) {
					result.add(typeName, remainder)
				}
				continue
			}
			if !coveredByHigher(typeName, value, higher) {
				result.add(typeName, value)
			}
		}
	}
	return result
}

func subtractCoveredIPCIDR(value string, blockers map[string]struct{}) []string {
	base, err := netip.ParsePrefix(value)
	if err != nil {
		return nil
	}
	remaining := []netip.Prefix{base.Masked()}
	for raw := range blockers {
		blocked, err := netip.ParsePrefix(raw)
		if err != nil || blocked.Addr().Is4() != base.Addr().Is4() {
			continue
		}
		blocked = blocked.Masked()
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
	if candidate.Addr().Is4() != blocked.Addr().Is4() || !candidate.Contains(blocked.Addr()) && !blocked.Contains(candidate.Addr()) {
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

func portCovered(typeName, value string, higher matcherSets) bool {
	port, err := strconv.Atoi(value)
	if err != nil {
		return false
	}
	for rangeValue := range higher[typeName+"_range"] {
		start, end, ok := parsePortRange(rangeValue)
		if ok && start <= port && port <= end {
			return true
		}
	}
	return false
}

func subtractCoveredPortRange(typeName, value string, higher matcherSets) []string {
	start, end, ok := parsePortRange(value)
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
		low, high, valid := parsePortRange(raw)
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

func parsePortRange(value string) (int, int, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	start, startErr := strconv.Atoi(parts[0])
	end, endErr := strconv.Atoi(parts[1])
	return start, end, startErr == nil && endErr == nil && start >= 1 && end <= 65535 && end >= start
}

func coveredByHigher(typeName, value string, higher matcherSets) bool {
	if _, ok := higher[typeName][value]; ok {
		return true
	}
	switch typeName {
	case "domain":
		if hasCoveringDomainSuffix(value, higher["domain_suffix"]) {
			return true
		}
		for keyword := range higher["domain_keyword"] {
			if strings.Contains(value, keyword) {
				return true
			}
		}
		for pattern := range higher["domain_regex"] {
			if compiled, err := regexp.Compile(pattern); err == nil && compiled.MatchString(value) {
				return true
			}
		}
		return false
	case "domain_suffix":
		if hasCoveringDomainSuffix(value, higher["domain_suffix"]) {
			return true
		}
		for keyword := range higher["domain_keyword"] {
			if strings.Contains(value, keyword) {
				return true
			}
		}
		return false
	case "domain_keyword":
		for keyword := range higher["domain_keyword"] {
			if strings.Contains(value, keyword) {
				return true
			}
		}
	case "domain_regex":
		return hasCoveringDomainSuffix(domainmatch.RegexSuffix(value), higher["domain_suffix"])
	}
	return false
}

func hasCoveringDomainSuffix(domain string, suffixes map[string]struct{}) bool {
	for candidate := domain; candidate != ""; {
		if _, ok := suffixes[candidate]; ok {
			return true
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}
	return false
}

func toHeadlessRules(sets matcherSets) []ruleset.Rule {
	rules := make([]ruleset.Rule, 0, len(sets))
	for _, typeName := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "source_port", "source_port_range", "port", "port_range"} {
		values := sortedValues(sets[typeName], typeName == "port" || typeName == "source_port")
		if len(values) == 0 {
			continue
		}
		rule := ruleset.Rule{}
		switch typeName {
		case "domain":
			rule.Domain = values
		case "domain_suffix":
			rule.DomainSuffix = values
		case "domain_keyword":
			rule.DomainKeyword = values
		case "domain_regex":
			rule.DomainRegex = values
		case "ip_cidr":
			rule.IPCIDR = values
		case "source_port":
			rule.SourcePort = parsePorts(values)
		case "source_port_range":
			rule.SourcePortRange = values
		case "port":
			rule.Port = parsePorts(values)
		case "port_range":
			rule.PortRange = values
		}
		rules = append(rules, rule)
	}
	return rules
}

func sortedValues(values map[string]struct{}, numeric bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	if numeric {
		sort.Slice(out, func(i, j int) bool {
			left, _ := strconv.ParseUint(out[i], 10, 16)
			right, _ := strconv.ParseUint(out[j], 10, 16)
			return left < right
		})
	} else {
		sort.Strings(out)
	}
	return out
}

func parsePorts(values []string) []uint16 {
	ports := make([]uint16, 0, len(values))
	for _, value := range values {
		port, _ := strconv.ParseUint(value, 10, 16)
		ports = append(ports, uint16(port))
	}
	return ports
}

func normalize(typeName, raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("rule value must not be empty")
	}
	switch typeName {
	case "domain", "domain_suffix", "domain_keyword":
		value = strings.ToLower(value)
		if typeName != "domain_keyword" {
			value = strings.TrimSuffix(value, ".")
			if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
				return "", fmt.Errorf("invalid %s value %q", typeName, raw)
			}
		}
		if value == "" || strings.ContainsAny(value, "/:* @\t\r\n") {
			return "", fmt.Errorf("invalid %s value %q", typeName, raw)
		}
		return value, nil
	case "domain_regex":
		if _, err := regexp.Compile(value); err != nil {
			return "", fmt.Errorf("invalid domain_regex value %q: %w", raw, err)
		}
		return value, nil
	case "ip_cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("invalid ip_cidr value %q", raw)
		}
		if prefix.Addr().Is6() {
			return "", errors.New("IPv6 CIDR rule is disallowed; only the global ::/0 reject rule is generated")
		}
		return prefix.Masked().String(), nil
	case "port", "source_port":
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return "", fmt.Errorf("invalid port value %q (expected 1-65535)", raw)
		}
		return strconv.FormatUint(port, 10), nil
	case "port_range", "source_port_range":
		separator := ":"
		if strings.Contains(value, "-") {
			separator = "-"
		}
		parts := strings.Split(value, separator)
		if len(parts) != 2 {
			return "", fmt.Errorf("invalid %s value %q (expected start-end)", typeName, raw)
		}
		start, startErr := strconv.ParseUint(parts[0], 10, 16)
		end, endErr := strconv.ParseUint(parts[1], 10, 16)
		if startErr != nil || endErr != nil || start == 0 || end < start {
			return "", fmt.Errorf("invalid %s value %q (expected ports 1-65535 with start <= end)", typeName, raw)
		}
		return fmt.Sprintf("%d:%d", start, end), nil
	default:
		return "", fmt.Errorf("unsupported matcher type %q", typeName)
	}
}

func writeFile(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, content, 0o644)
}
