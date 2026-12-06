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

const mergedRuleSetURL = "https://raw.githubusercontent.com/lyleee0083/route-rules/dist/reject-rules.srs"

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
	Type           string `json:"type"`
	Tag            string `json:"tag"`
	Format         string `json:"format"`
	URL            string `json:"url"`
	UpdateInterval string `json:"update_interval"`
}

type routeRule struct {
	IPCIDR       []string    `json:"ip_cidr,omitempty"`
	Domain       []string    `json:"domain,omitempty"`
	DomainSuffix []string    `json:"domain_suffix,omitempty"`
	Network      []string    `json:"network,omitempty"`
	Port         []uint16    `json:"port,omitempty"`
	RuleSet      []string    `json:"rule_set,omitempty"`
	Action       routeAction `json:"action"`
}

type routeAction struct {
	Action   string `json:"action"`
	Outbound string `json:"outbound,omitempty"`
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
	Domain       []string  `json:"domain,omitempty"`
	DomainSuffix []string  `json:"domain_suffix,omitempty"`
	Action       dnsAction `json:"action"`
}

type dnsAction struct {
	Action string `json:"action"`
	Server string `json:"server"`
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
	outputPath := flag.String("output", "config/custom-rules.json", "Path for generated sing-box route and DNS JSON")
	rejectOutputPath := flag.String("reject-output", "dist/reject-rules.json", "Path for merged reject source JSON")
	flag.Parse()

	stats, err := generate(*inputPath, *upstreamPath, *outputPath, *rejectOutputPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "route-rules:", err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s and %s; upstream reject values %d -> %d after custom precedence/dedup; custom values %d.\n",
		*outputPath, *rejectOutputPath, stats.upstreamInputValues, stats.upstreamRemaining, stats.customValues)
}

type generationStats struct {
	upstreamInputValues int
	upstreamRemaining  int
	customValues       int
}

func generate(inputPath, upstreamPath, outputPath, rejectOutputPath string) (generationStats, error) {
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
	rejectSource := sourceFile{Version: 2, Rules: toHeadlessRules(upstreamRemaining)}
	encodedReject, err := json.MarshalIndent(rejectSource, "", "  ")
	if err != nil {
		return stats, fmt.Errorf("encode merged reject source: %w", err)
	}
	encodedReject = append(encodedReject, '\n')
	if err := writeFile(rejectOutputPath, encodedReject); err != nil {
		return stats, fmt.Errorf("write merged reject source: %w", err)
	}

	routeRules := []routeRule{
		{IPCIDR: []string{"::/0"}, Action: routeAction{Action: "reject"}},
		{Network: []string{"tcp", "udp"}, Port: []uint16{53}, Action: routeAction{Action: "hijack-dns"}},
	}
	routeRules = append(routeRules, policyRouteRules(policies, "reject")...)
	routeRules = append(routeRules, policyRouteRules(policies, "direct")...)
	routeRules = append(routeRules, policyRouteRules(policies, "proxy")...)
	routeRules = append(routeRules, routeRule{RuleSet: []string{"reject-upstream-residual"}, Action: routeAction{Action: "reject"}})
	output := outputFile{
		Route: route{
			RuleSet: []routeSet{{
				Type: "remote", Tag: "reject-upstream-residual", Format: "binary",
				URL: mergedRuleSetURL, UpdateInterval: "8h",
			}},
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

func policyRouteRules(policies map[string]matcherSets, policy string) []routeRule {
	sets := policies[policy]
	out := make([]routeRule, 0, sets.count())
	for _, typeName := range []string{"ip_cidr", "domain", "domain_suffix", "port"} {
		values := sortedValues(sets[typeName], typeName == "port")
		if len(values) == 0 {
			continue
		}
		rule := routeRule{Action: routeAction{Action: "route"}}
		switch policy {
		case "reject":
			rule.Action.Action = "reject"
		case "direct":
			rule.Action.Outbound = "DIRECT"
		case "proxy":
			rule.Action.Outbound = "PROXY"
		}
		if policy != "reject" {
			rule.Action.Action = "route"
		}
		switch typeName {
		case "ip_cidr":
			rule.IPCIDR = values
		case "domain":
			rule.Domain = values
		case "domain_suffix":
			rule.DomainSuffix = values
		case "port":
			rule.Port = parsePorts(values)
		}
		out = append(out, rule)
	}
	return out
}

func compileDNS(direct matcherSets) dns {
	rules := make([]dnsRule, 0, 2)
	for _, typeName := range []string{"domain", "domain_suffix"} {
		values := sortedValues(direct[typeName], false)
		if len(values) == 0 {
			continue
		}
		rule := dnsRule{Action: dnsAction{Action: "route", Server: "dns-alidns"}}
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
