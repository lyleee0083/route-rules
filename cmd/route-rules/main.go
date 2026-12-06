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

type outputFile struct {
	Route route `json:"route"`
	DNS   dns    `json:"dns"`
}

type route struct {
	Rules                 []routeRule `json:"rules"`
	DefaultDomainResolver string      `json:"default_domain_resolver,omitempty"`
}

type routeRule struct {
	IPCIDR       []string    `json:"ip_cidr,omitempty"`
	Domain       []string    `json:"domain,omitempty"`
	DomainSuffix []string    `json:"domain_suffix,omitempty"`
	Network      []string    `json:"network,omitempty"`
	Port         []uint16    `json:"port,omitempty"`
	Action       action      `json:"action"`
}

type action struct {
	Action   string `json:"action"`
	Outbound string `json:"outbound,omitempty"`
}

type dns struct {
	Servers []dnsServer `json:"servers"`
	Rules   []dnsRule   `json:"rules,omitempty"`
	Final   string      `json:"final"`
}

type dnsServer struct {
	Type       string   `json:"type"`
	Tag        string   `json:"tag"`
	Server     string   `json:"server"`
	ServerPort uint16   `json:"server_port"`
	Path       string   `json:"path"`
	TLS        dnsTLS   `json:"tls"`
	Detour     string   `json:"detour"`
}

type dnsTLS struct {
	Enabled    bool   `json:"enabled"`
	ServerName string `json:"server_name"`
}

type dnsRule struct {
	Domain       []string   `json:"domain,omitempty"`
	DomainSuffix []string   `json:"domain_suffix,omitempty"`
	Action       dnsAction  `json:"action"`
}

type dnsAction struct {
	Action string `json:"action"`
	Server string `json:"server"`
}

type groupKey struct {
	typeName string
	action   string
}

var actionOrder = map[string]int{"reject": 0, "direct": 1, "proxy": 2}
var typeOrder = map[string]int{"ip_cidr": 0, "domain": 1, "domain_suffix": 2, "port": 3}

func main() {
	inputPath := flag.String("input", "rules/custom-rules.json", "Path to the source rules JSON")
	outputPath := flag.String("output", "config/custom-rules.json", "Path for generated sing-box route and DNS JSON")
	flag.Parse()

	if err := generate(*inputPath, *outputPath); err != nil {
		fmt.Fprintln(os.Stderr, "route-rules:", err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s\n", *outputPath)
}

func generate(inputPath, outputPath string) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	var input inputFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return fmt.Errorf("parse input JSON: %w", err)
	}
	if err := ensureEOF(decoder); err != nil {
		return err
	}

	rules, err := compileRules(input.Rules)
	if err != nil {
		return err
	}
	output := outputFile{
		Route: route{Rules: rules, DefaultDomainResolver: "dns-alidns"},
		DNS:   compileDNS(input.Rules),
	}
	encoded, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("encode output JSON: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := os.MkdirAll(parentDir(outputPath), 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	if err := os.WriteFile(outputPath, encoded, 0o644); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return errors.New("parse input JSON: multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("parse input JSON: %w", err)
	}
	return nil
}

func compileRules(input []inputRule) ([]routeRule, error) {
	groups := make(map[groupKey]map[string]struct{})
	for i, rule := range input {
		typeName := strings.ToLower(strings.TrimSpace(rule.Type))
		actionName := strings.ToLower(strings.TrimSpace(rule.Action))
		if _, ok := typeOrder[typeName]; !ok {
			return nil, fmt.Errorf("rule %d: unsupported type %q", i+1, rule.Type)
		}
		if _, ok := actionOrder[actionName]; !ok {
			return nil, fmt.Errorf("rule %d: unsupported action %q", i+1, rule.Action)
		}
		if len(rule.Values) == 0 {
			return nil, fmt.Errorf("rule %d: values must not be empty", i+1)
		}
		key := groupKey{typeName: typeName, action: actionName}
		if groups[key] == nil {
			groups[key] = make(map[string]struct{})
		}
		for _, raw := range rule.Values {
			value, err := normalize(typeName, raw)
			if err != nil {
				return nil, fmt.Errorf("rule %d: %w", i+1, err)
			}
			groups[key][value] = struct{}{}
		}
	}

	keys := make([]groupKey, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if actionOrder[keys[i].action] != actionOrder[keys[j].action] {
			return actionOrder[keys[i].action] < actionOrder[keys[j].action]
		}
		return typeOrder[keys[i].typeName] < typeOrder[keys[j].typeName]
	})

	// This is the single global IPv6 rule and always remains first.
	out := []routeRule{
		{IPCIDR: []string{"::/0"}, Action: action{Action: "reject"}},
		{Network: []string{"tcp", "udp"}, Port: []uint16{53}, Action: action{Action: "hijack-dns"}},
	}
	for _, key := range keys {
		values := make([]string, 0, len(groups[key]))
		for value := range groups[key] {
			values = append(values, value)
		}
		if key.typeName == "port" {
			sort.Slice(values, func(i, j int) bool {
				left, _ := strconv.ParseUint(values[i], 10, 16)
				right, _ := strconv.ParseUint(values[j], 10, 16)
				return left < right
			})
		} else {
			sort.Strings(values)
		}
		compiled, err := makeRouteRule(key, values)
		if err != nil {
			return nil, err
		}
		out = append(out, compiled)
	}
	return out, nil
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
			return "", errors.New("custom IPv6 CIDR rules are disallowed; only the global ::/0 reject rule is generated")
		}
		return prefix.Masked().String(), nil
	case "port":
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return "", fmt.Errorf("invalid port value %q (expected 1-65535)", raw)
		}
		return strconv.FormatUint(port, 10), nil
	default:
		return "", fmt.Errorf("unsupported type %q", typeName)
	}
}

func makeRouteRule(key groupKey, values []string) (routeRule, error) {
	result := routeRule{Action: action{}}
	switch key.action {
	case "reject":
		result.Action.Action = "reject"
	case "direct":
		result.Action = action{Action: "route", Outbound: "DIRECT"}
	case "proxy":
		result.Action = action{Action: "route", Outbound: "PROXY"}
	}
	switch key.typeName {
	case "domain":
		result.Domain = values
	case "domain_suffix":
		result.DomainSuffix = values
	case "ip_cidr":
		result.IPCIDR = values
	case "port":
		for _, value := range values {
			parsed, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return routeRule{}, fmt.Errorf("invalid normalized port %q", value)
			}
			result.Port = append(result.Port, uint16(parsed))
		}
	}
	return result, nil
}

func compileDNS(input []inputRule) dns {
	directDomains := map[string]map[string]struct{}{
		"domain":        {},
		"domain_suffix": {},
	}
	for _, rule := range input {
		if strings.EqualFold(strings.TrimSpace(rule.Action), "direct") {
			typeName := strings.ToLower(strings.TrimSpace(rule.Type))
			if _, ok := directDomains[typeName]; !ok {
				continue
			}
			for _, raw := range rule.Values {
				value, _ := normalize(typeName, raw)
				directDomains[typeName][value] = struct{}{}
			}
		}
	}

	servers := []dnsServer{
		{
			Type: "https", Tag: "dns-alidns", Server: "223.5.5.5", ServerPort: 443,
			Path: "/dns-query", TLS: dnsTLS{Enabled: true, ServerName: "dns.alidns.com"}, Detour: "DIRECT",
		},
		{
			Type: "https", Tag: "dns-cloudflare", Server: "1.1.1.1", ServerPort: 443,
			Path: "/dns-query", TLS: dnsTLS{Enabled: true, ServerName: "cloudflare-dns.com"}, Detour: "PROXY",
		},
	}
	rules := make([]dnsRule, 0, 2)
	for _, typeName := range []string{"domain", "domain_suffix"} {
		values := make([]string, 0, len(directDomains[typeName]))
		for value := range directDomains[typeName] {
			values = append(values, value)
		}
		sort.Strings(values)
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
	return dns{Servers: servers, Rules: rules, Final: "dns-cloudflare"}
}

func parentDir(path string) string {
	return filepath.Dir(path)
}
