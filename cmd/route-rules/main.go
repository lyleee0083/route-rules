package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
)

type inputFile struct {
	Rules []inputRule `json:"rules"`
}

type inputRule struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
	Action string   `json:"action"`
}

type sourceFile struct {
	Version int            `json:"version"`
	Rules   []headlessRule `json:"rules"`
}

type headlessRule struct {
	Domain          []string `json:"domain,omitempty"`
	DomainSuffix    []string `json:"domain_suffix,omitempty"`
	DomainKeyword   []string `json:"domain_keyword,omitempty"`
	DomainRegex     []string `json:"domain_regex,omitempty"`
	IPCIDR          []string `json:"ip_cidr,omitempty"`
	SourcePort      []uint16 `json:"source_port,omitempty"`
	SourcePortRange []string `json:"source_port_range,omitempty"`
	Port            []uint16 `json:"port,omitempty"`
	PortRange       []string `json:"port_range,omitempty"`
}

type groupKey struct {
	typeName string
	action   string
}

type matcherSets map[string]map[string]struct{}

var actionOrder = map[string]int{"reject": 0, "direct": 1, "proxy": 2}
var typeOrder = map[string]int{
	"ip_cidr": 0, "domain": 1, "domain_suffix": 2, "domain_keyword": 3, "domain_regex": 4,
	"source_port": 5, "source_port_range": 6, "port": 7, "port_range": 8,
}

func main() {
	inputPath := flag.String("input", "custom/rules.json", "Path to custom rules JSON")
	upstreamPath := flag.String("upstream", "work/adblocksingbox.json", "Path to upstream sing-box source rules JSON")
	rejectOutputPath := flag.String("reject-output", "work/rulesets/route-upstream-reject.json", "Path for upstream reject source JSON")
	rulesOutputDir := flag.String("rules-output-dir", "work/rulesets", "Directory for temporary rule-set source JSON files")
	cnIPNetDBPath := flag.String("cn-ipnetdb", "work/all_cn.txt", "IPNetDB China IPv4 CIDR source")
	cnAPNICPath := flag.String("cn-apnic", "work/all_cn_apnic.txt", "APNIC China IPv4 CIDR source")
	directUpstreamPath := flag.String("direct-upstream", "work/rulesets/route-upstream-direct-source.json", "Merged upstream direct matcher JSON")
	proxyUpstreamPath := flag.String("proxy-upstream", "work/rulesets/route-upstream-proxy-source.json", "Merged upstream proxy matcher JSON")
	deferredDirectPath := flag.String("geosite-direct-deferred", "work/rulesets/route-geosite-direct-deferred.json", "Direct GeoSite parents deferred behind explicit proxy child exceptions")
	proxyExceptionsPath := flag.String("geosite-proxy-exceptions", "work/rulesets/route-geosite-proxy-exceptions.json", "Proxy child matchers that override explicitly including direct parents")
	flag.Parse()

	stats, err := generate(*inputPath, *upstreamPath, *rejectOutputPath, *rulesOutputDir, *cnIPNetDBPath, *cnAPNICPath, *directUpstreamPath, *proxyUpstreamPath, *deferredDirectPath, *proxyExceptionsPath)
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

func generate(inputPath, upstreamPath, rejectOutputPath, rulesOutputDir, cnIPNetDBPath, cnAPNICPath, directUpstreamPath, proxyUpstreamPath, deferredDirectPath, proxyExceptionsPath string) (generationStats, error) {
	var stats generationStats
	inputData, err := os.ReadFile(inputPath)
	if err != nil {
		return stats, fmt.Errorf("read custom input: %w", err)
	}
	var input inputFile
	if err := decodeStrict(inputData, &input); err != nil {
		return stats, fmt.Errorf("parse custom input: %w", err)
	}

	upstreamData, err := os.ReadFile(upstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream source: %w", err)
	}
	var upstream sourceFile
	if err := decodeStrict(upstreamData, &upstream); err != nil {
		return stats, fmt.Errorf("parse upstream source: %w", err)
	}
	if upstream.Version < 1 || upstream.Version > 3 {
		return stats, fmt.Errorf("unsupported upstream source version %d", upstream.Version)
	}

	upstreamRemaining, policies, stats, err := mergeRules(input.Rules, upstream.Rules)
	if err != nil {
		return stats, err
	}
	if err := writeSourceRuleSet(rejectOutputPath, upstreamRemaining); err != nil {
		return stats, fmt.Errorf("write merged reject source: %w", err)
	}
	for _, action := range []string{"reject", "direct", "proxy"} {
		if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "route-custom-"+action+".json"), policies[action]); err != nil {
			return stats, fmt.Errorf("write custom %s source: %w", action, err)
		}
	}

	directUpstream, err := readMatcherRuleSet(directUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream direct rules: %w", err)
	}
	proxyUpstream, err := readMatcherRuleSet(proxyUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream proxy rules: %w", err)
	}
	deferredDirect, err := readMatcherRuleSet(deferredDirectPath)
	if err != nil {
		return stats, fmt.Errorf("read deferred GeoSite direct rules: %w", err)
	}
	proxyExceptions, err := readMatcherRuleSet(proxyExceptionsPath)
	if err != nil {
		return stats, fmt.Errorf("read GeoSite proxy exceptions: %w", err)
	}

	directCN, err := readDirectCN([]string{cnIPNetDBPath, cnAPNICPath})
	if err != nil {
		return stats, err
	}
	customCoverage := newMatcherSets()
	for _, action := range []string{"reject", "direct", "proxy"} {
		mergeMatcherSets(customCoverage, policies[action])
	}
	higherThanDirect := newMatcherSets()
	mergeMatcherSets(higherThanDirect, customCoverage)
	mergeMatcherSets(higherThanDirect, upstreamRemaining)
	mergeMatcherSets(directUpstream, directCN)
	directUpstream = withoutCovered(directUpstream, higherThanDirect)
	higherThanDirectAll := newMatcherSets()
	mergeMatcherSets(higherThanDirectAll, higherThanDirect)
	mergeMatcherSets(higherThanDirectAll, directUpstream)
	proxyExceptions = withoutCovered(proxyExceptions, higherThanDirectAll)
	deferredDirect = withoutCovered(deferredDirect, higherThanDirectAll)
	higherThanProxy := newMatcherSets()
	mergeMatcherSets(higherThanProxy, higherThanDirectAll)
	mergeMatcherSets(higherThanProxy, proxyExceptions)
	mergeMatcherSets(higherThanProxy, deferredDirect)
	proxyUpstream = withoutCovered(proxyUpstream, higherThanProxy)
	stats.directValues = directUpstream.count() + deferredDirect.count()
	stats.proxyValues = proxyUpstream.count()
	directDomains := selectDomainMatchers(policies["direct"], directUpstream, deferredDirect)
	// Direct wins action priority over proxy. GeoSite child exceptions remain
	// available as intermediate audit JSON, but are not duplicated into the
	// final proxy groups when a deferred direct parent already covers them.
	proxyDomains := selectDomainMatchers(policies["proxy"], proxyUpstream)
	dnsProxyExceptions := selectDomainMatchers(proxyExceptions)
	rejectDomains := selectDomainMatchers(policies["reject"], upstreamRemaining)

	routeReject := newMatcherSets()
	mergeMatcherSets(routeReject, policies["reject"])
	mergeMatcherSets(routeReject, upstreamRemaining)
	routeDirect := newMatcherSets()
	mergeMatcherSets(routeDirect, policies["direct"])
	mergeMatcherSets(routeDirect, directUpstream)
	mergeMatcherSets(routeDirect, deferredDirect)
	routeDirect = withoutCovered(routeDirect, routeReject)
	routeProxy := newMatcherSets()
	mergeMatcherSets(routeProxy, policies["proxy"])
	mergeMatcherSets(routeProxy, proxyUpstream)
	higherThanRouteProxy := newMatcherSets()
	mergeMatcherSets(higherThanRouteProxy, routeReject)
	mergeMatcherSets(higherThanRouteProxy, routeDirect)
	routeProxy = withoutCovered(routeProxy, higherThanRouteProxy)

	// Rebuild DNS domain groups from the finalized route groups so both
	// purposes obey the same reject > direct > proxy matcher uniqueness.
	rejectDomains = selectDomainMatchers(routeReject)
	directDomains = selectDomainMatchers(routeDirect)
	proxyDomains = selectDomainMatchers(routeProxy)

	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "route-upstream-direct-source.json"), directUpstream); err != nil {
		return stats, fmt.Errorf("write upstream direct source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "route-upstream-proxy-source.json"), proxyUpstream); err != nil {
		return stats, fmt.Errorf("write upstream proxy source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "route-geosite-direct-deferred.json"), deferredDirect); err != nil {
		return stats, fmt.Errorf("write deferred GeoSite direct source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "route-geosite-proxy-exceptions.json"), proxyExceptions); err != nil {
		return stats, fmt.Errorf("write GeoSite proxy exception source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-upstream-proxy-geosite-exceptions.json"), dnsProxyExceptions); err != nil {
		return stats, fmt.Errorf("write GeoSite proxy DNS exceptions: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-final-direct-domains.json"), directDomains); err != nil {
		return stats, fmt.Errorf("write direct DNS domain source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-final-proxy-domains.json"), proxyDomains); err != nil {
		return stats, fmt.Errorf("write proxy DNS domain source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-custom-reject.json"), selectDomainMatchers(policies["reject"])); err != nil {
		return stats, fmt.Errorf("write custom reject DNS source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-custom-direct.json"), selectDomainMatchers(policies["direct"])); err != nil {
		return stats, fmt.Errorf("write custom direct DNS source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-custom-proxy.json"), selectDomainMatchers(policies["proxy"])); err != nil {
		return stats, fmt.Errorf("write custom proxy DNS source: %w", err)
	}
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "dns-final-reject-domains.json"), rejectDomains); err != nil {
		return stats, fmt.Errorf("write reject DNS domain source: %w", err)
	}

	upstreamRouteDirect := newMatcherSets()
	mergeMatcherSets(upstreamRouteDirect, directUpstream)
	mergeMatcherSets(upstreamRouteDirect, deferredDirect)
	for _, output := range []struct {
		name string
		sets matcherSets
	}{
		{"route-upstream-reject", upstreamRemaining},
		{"route-upstream-direct", upstreamRouteDirect},
		{"route-upstream-proxy", proxyUpstream},
		{"dns-upstream-reject", selectDomainMatchers(upstreamRemaining)},
		{"dns-upstream-direct", selectDomainMatchers(directUpstream, deferredDirect)},
		{"dns-upstream-proxy", selectDomainMatchers(proxyUpstream)},
	} {
		if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, output.name+".json"), output.sets); err != nil {
			return stats, fmt.Errorf("write %s source: %w", output.name, err)
		}
	}

	return stats, nil
}

func selectDomainMatchers(sets ...matcherSets) matcherSets {
	result := newMatcherSets()
	for _, source := range sets {
		for _, typeName := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"} {
			for value := range source[typeName] {
				result.add(typeName, value)
			}
		}
	}
	return result
}

func writeSourceRuleSet(path string, sets matcherSets) error {
	source := sourceFile{Version: 2, Rules: toHeadlessRules(sets)}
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
	var source sourceFile
	if err := decodeStrict(data, &source); err != nil {
		return nil, err
	}
	if source.Version < 1 || source.Version > 5 {
		return nil, fmt.Errorf("unsupported rule-set source version %d", source.Version)
	}
	sets := newMatcherSets()
	for index, rule := range source.Rules {
		fields := []struct {
			name   string
			values []string
		}{
			{"domain", rule.Domain}, {"domain_suffix", rule.DomainSuffix}, {"domain_keyword", rule.DomainKeyword}, {"domain_regex", rule.DomainRegex},
			{"ip_cidr", rule.IPCIDR}, {"source_port_range", rule.SourcePortRange}, {"port_range", rule.PortRange},
		}
		for _, field := range fields {
			for _, raw := range field.values {
				if field.name == "ip_cidr" {
					if prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(raw)); parseErr == nil && prefix.Addr().Is6() {
						continue
					}
				}
				value, err := normalize(field.name, raw)
				if err != nil {
					return nil, fmt.Errorf("%s rule %d: %w", path, index+1, err)
				}
				sets.add(field.name, value)
			}
		}
		for _, field := range []struct {
			name   string
			values []uint16
		}{{"source_port", rule.SourcePort}, {"port", rule.Port}} {
			for _, number := range field.values {
				value, err := normalize(field.name, strconv.Itoa(int(number)))
				if err != nil {
					return nil, fmt.Errorf("%s rule %d: %w", path, index+1, err)
				}
				sets.add(field.name, value)
			}
		}
	}
	return sets, nil
}

func decodeStrict(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func mergeRules(custom []inputRule, upstream []headlessRule) (matcherSets, map[string]matcherSets, generationStats, error) {
	stats := generationStats{}
	upstreamRejects := newMatcherSets()
	policies := map[string]matcherSets{
		"reject": newMatcherSets(),
		"direct": newMatcherSets(),
		"proxy":  newMatcherSets(),
	}

	for ruleIndex, rule := range upstream {
		for _, field := range []struct {
			name   string
			values []string
		}{{"domain", rule.Domain}, {"domain_suffix", rule.DomainSuffix}, {"domain_keyword", rule.DomainKeyword}, {"domain_regex", rule.DomainRegex}, {"ip_cidr", rule.IPCIDR}, {"source_port_range", rule.SourcePortRange}, {"port_range", rule.PortRange}} {
			for _, raw := range field.values {
				if field.name == "ip_cidr" {
					if prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(raw)); parseErr == nil && prefix.Addr().Is6() {
						continue
					}
				}
				value, err := normalize(field.name, raw)
				if err != nil {
					return nil, nil, stats, fmt.Errorf("upstream rule %d: %w", ruleIndex+1, err)
				}
				upstreamRejects.add(field.name, value)
			}
		}
		for _, field := range []struct {
			name   string
			values []uint16
		}{{"source_port", rule.SourcePort}, {"port", rule.Port}} {
			for _, port := range field.values {
				if port == 0 {
					return nil, nil, stats, fmt.Errorf("upstream rule %d: invalid port 0", ruleIndex+1)
				}
				upstreamRejects.add(field.name, strconv.Itoa(int(port)))
			}
		}
	}

	for ruleIndex, rule := range custom {
		typeName := strings.ToLower(strings.TrimSpace(rule.Type))
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if _, ok := typeOrder[typeName]; !ok {
			return nil, nil, stats, fmt.Errorf("custom rule %d: unsupported type %q", ruleIndex+1, rule.Type)
		}
		if _, ok := actionOrder[action]; !ok {
			return nil, nil, stats, fmt.Errorf("custom rule %d: unsupported action %q", ruleIndex+1, rule.Action)
		}
		if len(rule.Values) == 0 {
			return nil, nil, stats, fmt.Errorf("custom rule %d: values must not be empty", ruleIndex+1)
		}
		for _, raw := range rule.Values {
			value, err := normalize(typeName, raw)
			if err != nil {
				return nil, nil, stats, fmt.Errorf("custom rule %d: %w", ruleIndex+1, err)
			}
			policies[action].add(typeName, value)
		}
	}
	stats.upstreamInputValues = upstreamRejects.count()
	stats.customValues = policies["reject"].count() + policies["direct"].count() + policies["proxy"].count()

	// User custom policy outranks the upstream reject list. Within custom policy,
	// resolve conflicts as reject > direct > proxy.
	if err := checkUnresolvedDomainIntersections(policies["direct"], policies["reject"]); err != nil {
		return nil, nil, stats, fmt.Errorf("custom direct precedence: %w", err)
	}
	policies["direct"] = withoutCovered(policies["direct"], policies["reject"])
	if err := checkUnresolvedDomainIntersections(policies["proxy"], policies["reject"]); err != nil {
		return nil, nil, stats, fmt.Errorf("custom proxy precedence: %w", err)
	}
	policies["proxy"] = withoutCovered(policies["proxy"], policies["reject"])
	if err := checkUnresolvedDomainIntersections(policies["proxy"], policies["direct"]); err != nil {
		return nil, nil, stats, fmt.Errorf("custom proxy precedence: %w", err)
	}
	policies["proxy"] = withoutCovered(policies["proxy"], policies["direct"])

	customCoverage := newMatcherSets()
	for _, action := range []string{"reject", "direct", "proxy"} {
		mergeMatcherSets(customCoverage, policies[action])
	}
	upstreamRemaining := withoutCovered(upstreamRejects, customCoverage)
	stats.upstreamRemaining = upstreamRemaining.count()
	return upstreamRemaining, policies, stats, nil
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
		tail := regexTailLiteral(value)
		for candidate := tail; candidate != ""; {
			if _, ok := higher["domain_suffix"][candidate]; ok {
				return true
			}
			dot := strings.IndexByte(candidate, '.')
			if dot < 0 {
				break
			}
			candidate = candidate[dot+1:]
		}
	case "ip_cidr":
		valuePrefix, err := netip.ParsePrefix(value)
		if err != nil {
			return false
		}
		for bits := 0; bits <= valuePrefix.Bits(); bits++ {
			ancestor := netip.PrefixFrom(valuePrefix.Addr(), bits).Masked().String()
			if _, ok := higher["ip_cidr"][ancestor]; ok {
				return true
			}
		}
	}
	return false
}

// Keyword matchers can overlap with exact domains, suffixes, and regexes in
// ways that cannot generally be subtracted from matcher-only rule sets. Reject
// ambiguous cross-action overlaps instead of silently letting action-group
// order override source priority.
func checkUnresolvedDomainIntersections(candidate, higher matcherSets) error {
	var unresolved []string
	for keyword := range candidate["domain_keyword"] {
		if coveredByHigher("domain_keyword", keyword, higher) {
			continue
		}
		for domain := range higher["domain"] {
			if strings.Contains(domain, keyword) {
				unresolved = append(unresolved, fmt.Sprintf("domain_keyword %q vs domain %q", keyword, domain))
			}
		}
		for suffix := range higher["domain_suffix"] {
			unresolved = append(unresolved, fmt.Sprintf("domain_keyword %q vs domain_suffix %q", keyword, suffix))
		}
		for pattern := range higher["domain_regex"] {
			unresolved = append(unresolved, fmt.Sprintf("domain_keyword %q vs domain_regex %q", keyword, pattern))
		}
	}
	for suffix := range candidate["domain_suffix"] {
		if coveredByHigher("domain_suffix", suffix, higher) {
			continue
		}
		suffixSet := map[string]struct{}{suffix: struct{}{}}
		for domain := range higher["domain"] {
			if hasCoveringDomainSuffix(domain, suffixSet) {
				unresolved = append(unresolved, fmt.Sprintf("domain_suffix %q vs domain %q", suffix, domain))
			}
		}
		for keyword := range higher["domain_keyword"] {
			if !strings.Contains(suffix, keyword) {
				unresolved = append(unresolved, fmt.Sprintf("domain_suffix %q vs domain_keyword %q", suffix, keyword))
			}
		}
		for pattern := range higher["domain_regex"] {
			if regexMayOverlapSuffix(pattern, suffix) {
				unresolved = append(unresolved, fmt.Sprintf("domain_suffix %q vs domain_regex %q", suffix, pattern))
			}
		}
	}
	for pattern := range candidate["domain_regex"] {
		if coveredByHigher("domain_regex", pattern, higher) {
			continue
		}
		for domain := range higher["domain"] {
			if compiled, err := regexp.Compile(pattern); err == nil && compiled.MatchString(domain) {
				unresolved = append(unresolved, fmt.Sprintf("domain_regex %q vs domain %q", pattern, domain))
			}
		}
		for suffix := range higher["domain_suffix"] {
			if regexMayOverlapSuffix(pattern, suffix) {
				unresolved = append(unresolved, fmt.Sprintf("domain_regex %q vs domain_suffix %q", pattern, suffix))
			}
		}
		for keyword := range higher["domain_keyword"] {
			unresolved = append(unresolved, fmt.Sprintf("domain_regex %q vs domain_keyword %q", pattern, keyword))
		}
		for higherPattern := range higher["domain_regex"] {
			if pattern != higherPattern {
				unresolved = append(unresolved, fmt.Sprintf("domain_regex %q vs domain_regex %q", pattern, higherPattern))
			}
		}
	}
	if len(unresolved) == 0 {
		return nil
	}
	sort.Strings(unresolved)
	if len(unresolved) > 5 {
		unresolved = unresolved[:5]
	}
	return fmt.Errorf("domain matcher intersections cannot be represented safely: %s", strings.Join(unresolved, "; "))
}

func regexMayOverlapSuffix(pattern, suffix string) bool {
	tail := regexTailLiteral(pattern)
	if tail == "" {
		return true
	}
	tailSet := map[string]struct{}{tail: struct{}{}}
	suffixSet := map[string]struct{}{suffix: struct{}{}}
	return hasCoveringDomainSuffix(tail, suffixSet) || hasCoveringDomainSuffix(suffix, tailSet)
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

func regexCoveredBySuffix(pattern, suffix string) bool {
	value := regexTailLiteral(pattern)
	return value != "" && (value == suffix || strings.HasSuffix(value, "."+suffix))
}

func regexTailLiteral(pattern string) string {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || parsed.Op != syntax.OpConcat || len(parsed.Sub) == 0 || parsed.Sub[len(parsed.Sub)-1].Op != syntax.OpEndText {
		return ""
	}
	var literals []string
	for index := len(parsed.Sub) - 2; index >= 0; index-- {
		literal, ok := fixedRegexLiteral(parsed.Sub[index])
		if !ok {
			break
		}
		literals = append(literals, literal)
	}
	var tail strings.Builder
	for index := len(literals) - 1; index >= 0; index-- {
		tail.WriteString(literals[index])
	}
	value := strings.TrimPrefix(strings.ToLower(tail.String()), ".")
	return value
}

func fixedRegexLiteral(parsed *syntax.Regexp) (string, bool) {
	switch parsed.Op {
	case syntax.OpLiteral:
		return string(parsed.Rune), true
	case syntax.OpCapture:
		if len(parsed.Sub) == 1 {
			return fixedRegexLiteral(parsed.Sub[0])
		}
	case syntax.OpRepeat:
		if parsed.Min == parsed.Max && len(parsed.Sub) == 1 {
			literal, ok := fixedRegexLiteral(parsed.Sub[0])
			if ok {
				return strings.Repeat(literal, parsed.Min), true
			}
		}
	}
	return "", false
}

func toHeadlessRules(sets matcherSets) []headlessRule {
	rules := make([]headlessRule, 0, len(sets))
	for _, typeName := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "source_port", "source_port_range", "port", "port_range"} {
		values := sortedValues(sets[typeName], typeName == "port" || typeName == "source_port")
		if len(values) == 0 {
			continue
		}
		rule := headlessRule{}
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
		value = strings.TrimSuffix(strings.ToLower(value), ".")
		if value == "" || strings.ContainsAny(value, "/:* @") || strings.HasPrefix(value, ".") || strings.Contains(value, "..") {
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
