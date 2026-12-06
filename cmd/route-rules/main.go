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
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	IPCIDR       []string `json:"ip_cidr,omitempty"`
	Port         []uint16 `json:"port,omitempty"`
}

type outputFile struct {
	Route route `json:"route"`
	DNS   dns   `json:"dns"`
}

type route struct {
	RuleSet               []routeSet  `json:"rule_set"`
	Rules                 []routeRule `json:"rules"`
	DefaultDomainResolver string      `json:"default_domain_resolver"`
}

type routeSet struct {
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Format string `json:"format"`
	Path   string `json:"path"`
}

type routeRule struct {
	IPCIDR       []string `json:"ip_cidr,omitempty"`
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	Port         []uint16 `json:"port,omitempty"`
	RuleSet      []string `json:"rule_set,omitempty"`
	Action       string   `json:"action"`
	Outbound     string   `json:"outbound,omitempty"`
}

type dns struct {
	Servers []dnsServer `json:"servers"`
	Rules   []dnsRule   `json:"rules,omitempty"`
	Final   string      `json:"final"`
}

type dnsServer struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port"`
	Path       string `json:"path"`
	TLS        dnsTLS `json:"tls"`
	Detour     string `json:"detour"`
}

type dnsTLS struct {
	Enabled    bool   `json:"enabled"`
	ServerName string `json:"server_name"`
}

type dnsRule struct {
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	Action       string   `json:"action"`
	Server       string   `json:"server,omitempty"`
}

type groupKey struct {
	typeName string
	action   string
}

type matcherSets map[string]map[string]struct{}

var actionOrder = map[string]int{"reject": 0, "direct": 1, "proxy": 2}
var typeOrder = map[string]int{"ip_cidr": 0, "domain": 1, "domain_suffix": 2, "port": 3}

func main() {
	inputPath := flag.String("input", "rules/custom-rules.json", "Path to custom rules JSON")
	upstreamPath := flag.String("upstream", "work/adblocksingbox.json", "Path to upstream sing-box source rules JSON")
	outputPath := flag.String("output", "dist/runtime-rules.json", "Path for generated sing-box runtime rules JSON")
	rejectOutputPath := flag.String("reject-output", "work/rulesets/reject-upstream-residual.json", "Path for merged reject source JSON")
	rulesOutputDir := flag.String("rules-output-dir", "work/rulesets", "Directory for temporary rule-set source JSON files")
	cnIPNetDBPath := flag.String("cn-ipnetdb", "work/all_cn.txt", "IPNetDB China IPv4 CIDR source")
	cnAPNICPath := flag.String("cn-apnic", "work/all_cn_apnic.txt", "APNIC China IPv4 CIDR source")
	flag.Parse()

	stats, err := generate(*inputPath, *upstreamPath, *outputPath, *rejectOutputPath, *rulesOutputDir, *cnIPNetDBPath, *cnAPNICPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "route-rules:", err)
		os.Exit(1)
	}
	fmt.Printf("Generated runtime rules %s; upstream reject values %d -> %d; custom values %d; direct CN CIDRs %d.\n",
		*outputPath, stats.upstreamInputValues, stats.upstreamRemaining, stats.customValues, stats.directCNValues)
}

type generationStats struct {
	upstreamInputValues int
	upstreamRemaining   int
	customValues        int
	directCNValues      int
}

func generate(inputPath, upstreamPath, outputPath, rejectOutputPath, rulesOutputDir, cnIPNetDBPath, cnAPNICPath string) (generationStats, error) {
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
		if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "custom-"+action+".json"), policies[action]); err != nil {
			return stats, fmt.Errorf("write custom %s source: %w", action, err)
		}
	}

	directCN, err := readDirectCN(cidrsFromFiles(cnIPNetDBPath, cnAPNICPath))
	if err != nil {
		return stats, err
	}
	directCN = withoutCovered(directCN, upstreamRemaining)
	customCoverage := newMatcherSets()
	for _, action := range []string{"reject", "direct", "proxy"} {
		mergeMatcherSets(customCoverage, policies[action])
	}
	directCN = withoutCovered(directCN, customCoverage)
	stats.directCNValues = directCN.count()
	if err := writeSourceRuleSet(filepath.Join(rulesOutputDir, "direct-cn.json"), directCN); err != nil {
		return stats, fmt.Errorf("write direct CN source: %w", err)
	}

	routeRules := []routeRule{
		{IPCIDR: []string{"::/0"}, Action: "reject"},
	}
	routeRules = append(routeRules, policyRouteRuleSet("custom-reject", "reject")...)
	routeRules = append(routeRules, policyRouteRuleSet("custom-direct", "direct")...)
	routeRules = append(routeRules, policyRouteRuleSet("custom-proxy", "proxy")...)
	routeRules = append(routeRules, routeRule{RuleSet: []string{"reject-upstream-residual"}, Action: "reject"})
	routeRules = append(routeRules, routeRule{RuleSet: []string{"direct-cn"}, Action: "route", Outbound: "DIRECT"})
	output := outputFile{
		Route: route{
			RuleSet: []routeSet{
				{Type: "local", Tag: "custom-reject", Format: "binary", Path: "custom-reject.srs"},
				{Type: "local", Tag: "custom-direct", Format: "binary", Path: "custom-direct.srs"},
				{Type: "local", Tag: "custom-proxy", Format: "binary", Path: "custom-proxy.srs"},
				{Type: "local", Tag: "reject-upstream-residual", Format: "binary", Path: "reject-rules.srs"},
				{Type: "local", Tag: "direct-cn", Format: "binary", Path: "direct-cn.srs"},
			},
			Rules: routeRules, DefaultDomainResolver: "dns-alidns",
		},
		DNS: compileDNS(policies["direct"]),
	}
	encodedOutput, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return stats, fmt.Errorf("encode sing-box config: %w", err)
	}
	encodedOutput = append(encodedOutput, '\n')
	if err := writeFile(outputPath, encodedOutput); err != nil {
		return stats, fmt.Errorf("write sing-box config: %w", err)
	}
	return stats, nil
}

func writeSourceRuleSet(path string, sets matcherSets) error {
	source := sourceFile{Version: 2, Rules: toHeadlessRules(sets)}
	encoded, err := json.MarshalIndent(source, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(encoded, '\n'))
}

func cidrsFromFiles(paths ...string) []string {
	return paths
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
		}{{"domain", rule.Domain}, {"domain_suffix", rule.DomainSuffix}, {"ip_cidr", rule.IPCIDR}} {
			for _, raw := range field.values {
				value, err := normalize(field.name, raw)
				if err != nil {
					return nil, nil, stats, fmt.Errorf("upstream rule %d: %w", ruleIndex+1, err)
				}
				upstreamRejects.add(field.name, value)
			}
		}
		for _, port := range rule.Port {
			if port == 0 {
				return nil, nil, stats, fmt.Errorf("upstream rule %d: invalid port 0", ruleIndex+1)
			}
			upstreamRejects.add("port", strconv.Itoa(int(port)))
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
	policies["direct"] = withoutCovered(policies["direct"], policies["reject"])
	policies["proxy"] = withoutCovered(policies["proxy"], policies["reject"])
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
		"domain":        {},
		"domain_suffix": {},
		"ip_cidr":       {},
		"port":          {},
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
			if !coveredByHigher(typeName, value, higher) {
				result.add(typeName, value)
			}
		}
	}
	return result
}

func coveredByHigher(typeName, value string, higher matcherSets) bool {
	if _, ok := higher[typeName][value]; ok {
		return true
	}
	switch typeName {
	case "domain":
		for suffix := range higher["domain_suffix"] {
			if domainWithin(value, suffix) {
				return true
			}
		}
	case "domain_suffix":
		for suffix := range higher["domain_suffix"] {
			if domainWithin(value, suffix) {
				return true
			}
		}
	case "ip_cidr":
		valuePrefix, err := netip.ParsePrefix(value)
		if err != nil {
			return false
		}
		for higherCIDR := range higher["ip_cidr"] {
			higherPrefix, err := netip.ParsePrefix(higherCIDR)
			if err == nil && higherPrefix.Bits() <= valuePrefix.Bits() && higherPrefix.Contains(valuePrefix.Addr()) {
				return true
			}
		}
	}
	return false
}

func domainWithin(domain, suffix string) bool {
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func toHeadlessRules(sets matcherSets) []headlessRule {
	rules := make([]headlessRule, 0, len(sets))
	for _, typeName := range []string{"domain", "domain_suffix", "ip_cidr", "port"} {
		values := sortedValues(sets[typeName], typeName == "port")
		if len(values) == 0 {
			continue
		}
		rule := headlessRule{}
		switch typeName {
		case "domain":
			rule.Domain = values
		case "domain_suffix":
			rule.DomainSuffix = values
		case "ip_cidr":
			rule.IPCIDR = values
		case "port":
			rule.Port = parsePorts(values)
		}
		rules = append(rules, rule)
	}
	return rules
}

func policyRouteRuleSet(tag, policy string) []routeRule {
	rule := routeRule{RuleSet: []string{tag}}
	switch policy {
	case "reject":
		rule.Action = "reject"
	case "direct":
		rule.Action, rule.Outbound = "route", "DIRECT"
	default:
		rule.Action, rule.Outbound = "route", "PROXY"
	}
	return []routeRule{rule}
}

func compileDNS(direct matcherSets) dns {
	rules := make([]dnsRule, 0, 2)
	for _, typeName := range []string{"domain", "domain_suffix"} {
		values := sortedValues(direct[typeName], false)
		if len(values) == 0 {
			continue
		}
		rule := dnsRule{Action: "route", Server: "dns-alidns"}
		if typeName == "domain" {
			rule.Domain = values
		} else {
			rule.DomainSuffix = values
		}
		rules = append(rules, rule)
	}
	return dns{
		Servers: []dnsServer{
			{
				Type: "https", Tag: "dns-alidns", Server: "223.5.5.5", ServerPort: 443,
				Path: "/dns-query", TLS: dnsTLS{Enabled: true, ServerName: "dns.alidns.com"}, Detour: "DIRECT",
			},
			{
				Type: "https", Tag: "dns-cloudflare", Server: "1.1.1.1", ServerPort: 443,
				Path: "/dns-query", TLS: dnsTLS{Enabled: true, ServerName: "cloudflare-dns.com"}, Detour: "PROXY",
			},
		},
		Rules: rules,
		Final: "dns-cloudflare",
	}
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
	case "domain", "domain_suffix":
		value = strings.TrimSuffix(strings.ToLower(value), ".")
		if value == "" || strings.ContainsAny(value, "/:* @") || strings.HasPrefix(value, ".") || strings.Contains(value, "..") {
			return "", fmt.Errorf("invalid %s value %q", typeName, raw)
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
	case "port":
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return "", fmt.Errorf("invalid port value %q (expected 1-65535)", raw)
		}
		return strconv.FormatUint(port, 10), nil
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
