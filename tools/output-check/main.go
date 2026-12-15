package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/pathcheck"
)

type matcherRule struct {
	Domain          stringList `json:"domain"`
	DomainSuffix    stringList `json:"domain_suffix"`
	DomainKeyword   stringList `json:"domain_keyword"`
	DomainRegex     stringList `json:"domain_regex"`
	IPCIDR          stringList `json:"ip_cidr"`
	Port            uint16List `json:"port"`
	PortRange       stringList `json:"port_range"`
	SourcePort      uint16List `json:"source_port"`
	SourcePortRange stringList `json:"source_port_range"`
}

type stringList []string

func (values *stringList) UnmarshalJSON(data []byte) error {
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*values = list
		return nil
	}
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*values = []string{value}
	return nil
}

type uint16List []uint16

func (values *uint16List) UnmarshalJSON(data []byte) error {
	var list []uint16
	if err := json.Unmarshal(data, &list); err == nil {
		*values = list
		return nil
	}
	var value uint16
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*values = []uint16{value}
	return nil
}

type ruleSetDocument struct {
	Version int           `json:"version"`
	Rules   []matcherRule `json:"rules"`
}

type setReference struct {
	Tag    string `json:"tag"`
	Path   string `json:"path"`
	Format string `json:"format"`
	Type   string `json:"type"`
}

type routeRule struct {
	IPCIDR      []string   `json:"ip_cidr"`
	DomainRegex stringList `json:"domain_regex"`
	Port        []uint16   `json:"port"`
	RuleSet     []string   `json:"rule_set"`
	Action      string     `json:"action"`
	Outbound    string     `json:"outbound"`
}

type dnsServer struct {
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Server string `json:"server"`
	Detour string `json:"detour"`
	TLS    struct {
		ServerName string `json:"server_name"`
	} `json:"tls"`
}

type dnsRule struct {
	RuleSet []string `json:"rule_set"`
	Action  string   `json:"action"`
	Server  string   `json:"server"`
	Method  string   `json:"method"`
	NoDrop  bool     `json:"no_drop"`
}

type outboundSecurity struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
	TLS  struct {
		Insecure bool `json:"insecure"`
	} `json:"tls"`
}

type runtimeConfig struct {
	Outbounds []outboundSecurity `json:"outbounds"`
	Inbounds  []struct {
		Type        string   `json:"type"`
		AutoRoute   bool     `json:"auto_route"`
		StrictRoute bool     `json:"strict_route"`
		DNSMode     string   `json:"dns_mode"`
		DNSAddress  []string `json:"dns_address"`
	} `json:"inbounds"`
	DNS struct {
		DisableCache   bool   `json:"disable_cache"`
		DisableExpire  bool   `json:"disable_expire"`
		ReverseMapping bool   `json:"reverse_mapping"`
		CacheCapacity  uint32 `json:"cache_capacity"`
		Optimistic     struct {
			Enabled bool   `json:"enabled"`
			Timeout string `json:"timeout"`
		} `json:"optimistic"`
		Servers []dnsServer `json:"servers"`
		Rules   []dnsRule   `json:"rules"`
		Final   string      `json:"final"`
	} `json:"dns"`
	Route struct {
		RuleSet []setReference `json:"rule_set"`
		Rules   []routeRule    `json:"rules"`
		Final   string         `json:"final"`
	} `json:"route"`
}

type matcherSets map[string]map[string]struct{}

var matcherTypes = []string{
	"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr",
	"port", "port_range", "source_port", "source_port_range",
}

func main() {
	configPath := flag.String("config", "dist/config/sing-box.runtime.template.json", "Rendered runtime JSON")
	rulesDir := flag.String("rules-dir", "dist/config", "Directory containing final JSON and SRS files")
	decompiledDir := flag.String("decompiled-dir", "work/decompiled", "Directory containing decompiled final SRS JSON files")
	sourceDir := flag.String("source-dir", "work/rulesets", "Directory containing merged intermediate rule sources")
	examplesPath := flag.String("examples", "", "Optional outbound example JSON to check for disabled TLS verification")
	flag.Parse()

	if err := check(*configPath, *rulesDir, *decompiledDir, *sourceDir, *examplesPath); err != nil {
		fmt.Fprintln(os.Stderr, "output-check:", err)
		os.Exit(1)
	}
}

func check(configPath, rulesDir, decompiledDir, sourceDir, examplesPath string) error {
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read runtime JSON: %w", err)
	}
	var config runtimeConfig
	if err := json.Unmarshal(configData, &config); err != nil {
		return fmt.Errorf("parse runtime JSON: %w", err)
	}
	if err := checkRuntime(config); err != nil {
		return err
	}
	if examplesPath != "" {
		if err := checkOutboundExamples(examplesPath); err != nil {
			return err
		}
	}

	sets, err := loadFinalSets(decompiledDir)
	if err != nil {
		return err
	}
	sources, err := loadSourceSets(sourceDir)
	if err != nil {
		return err
	}
	if err := checkReferences(config, rulesDir, sets); err != nil {
		return err
	}
	if err := checkPriority(sources); err != nil {
		return err
	}
	if err := checkAggregateSets(sources, sets); err != nil {
		return err
	}
	if err := checkCustomPrioritySets(sources, sets); err != nil {
		return err
	}
	if err := checkFinalActionUniqueness(sources); err != nil {
		return err
	}
	if err := checkDNSDomainSets(config, sources, sets); err != nil {
		return err
	}
	if err := checkDNSDomainRouting(config, sets); err != nil {
		return err
	}
	if err := checkArtifactFiles(rulesDir, config); err != nil {
		return err
	}

	for name, set := range sets {
		fmt.Printf("Validated %s: %d unique matchers\n", name, set.count())
	}
	fmt.Println("Final runtime JSON and SRS outputs satisfy route, IPv6, DNS, priority, reference, and uniqueness checks.")
	return nil
}

func checkRuntime(config runtimeConfig) error {
	if err := checkOutboundTLS(config.Outbounds); err != nil {
		return err
	}
	if !config.DNS.ReverseMapping {
		return errors.New("DNS reverse_mapping must be enabled so resolved IP connections can use domain route policy")
	}
	if config.Route.Final != "PROXY" {
		return fmt.Errorf("route.final = %q, want PROXY", config.Route.Final)
	}
	if len(config.Route.Rules) == 0 {
		return errors.New("route.rules is empty")
	}
	first := config.Route.Rules[0]
	if first.Action != "reject" || len(first.IPCIDR) != 1 || first.IPCIDR[0] != "::/0" {
		return errors.New("the first route rule must reject exactly ::/0")
	}
	ipv6Rules := 0
	for ruleIndex, rule := range config.Route.Rules {
		for _, raw := range rule.IPCIDR {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return fmt.Errorf("invalid runtime ip_cidr %q: %w", raw, err)
			}
			if prefix.Addr().Is6() {
				ipv6Rules++
				if raw != "::/0" || ruleIndex != 0 {
					return fmt.Errorf("unexpected runtime IPv6 CIDR rule %q", raw)
				}
			}
		}
	}
	if ipv6Rules != 1 {
		return fmt.Errorf("runtime has %d IPv6 route matchers, want exactly one", ipv6Rules)
	}
	tunFound := false
	for _, inbound := range config.Inbounds {
		if inbound.Type == "dns" {
			return errors.New("runtime config must not add a standalone DNS inbound")
		}
		if inbound.Type == "tun" {
			tunFound = true
			if !inbound.AutoRoute || !inbound.StrictRoute || inbound.DNSMode != "native" || len(inbound.DNSAddress) != 1 || inbound.DNSAddress[0] != "172.19.0.2" {
				return errors.New("TUN must enable auto_route/strict_route and native DNS at 172.19.0.2")
			}
		}
	}
	if !tunFound {
		return errors.New("runtime config has no TUN inbound")
	}
	if len(config.Route.Rules) < 3 {
		return errors.New("runtime route must include IPv6 reject, scoped DNS handling, and sniff")
	}
	dnsRule := config.Route.Rules[1]
	if dnsRule.Action != "hijack-dns" || len(dnsRule.IPCIDR) != 1 || dnsRule.IPCIDR[0] != "172.19.0.2/32" || len(dnsRule.Port) != 1 || dnsRule.Port[0] != 53 {
		return errors.New("the second route rule must handle only port 53 sent to the TUN DNS address")
	}
	if config.Route.Rules[2].Action != "sniff" {
		return errors.New("the third route rule must enable protocol sniffing")
	}
	for ruleIndex, rule := range config.Route.Rules {
		if rule.Action == "hijack-dns" && ruleIndex != 1 {
			return errors.New("DNS handling must only match the configured TUN DNS address")
		}
	}
	if config.DNS.Final != "dns-cloudflare" {
		return fmt.Errorf("dns.final = %q, want dns-cloudflare", config.DNS.Final)
	}
	if config.DNS.DisableCache || config.DNS.DisableExpire || config.DNS.CacheCapacity != 65535 {
		return errors.New("DNS cache must be enabled, expire by upstream TTL, and use a shared capacity of 65535")
	}
	if !config.DNS.Optimistic.Enabled || config.DNS.Optimistic.Timeout != "1d" {
		return errors.New("optimistic DNS cache must be enabled with a 1d stale-response window")
	}
	servers := make(map[string]dnsServer)
	for _, server := range config.DNS.Servers {
		servers[server.Tag] = server
	}
	if err := requireDNSServer(servers, "dns-alidns", "223.5.5.5", "", "dns.alidns.com"); err != nil {
		return err
	}
	if err := requireDNSServer(servers, "dns-cloudflare", "1.1.1.1", "PROXY", "cloudflare-dns.com"); err != nil {
		return err
	}
	return nil
}

func checkOutboundExamples(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read outbound examples: %w", err)
	}
	var config struct {
		Outbounds []outboundSecurity `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("parse outbound examples: %w", err)
	}
	if len(config.Outbounds) == 0 {
		return errors.New("outbound examples contain no outbounds")
	}
	return checkOutboundTLS(config.Outbounds)
}

func checkOutboundTLS(outbounds []outboundSecurity) error {
	for _, outbound := range outbounds {
		if outbound.TLS.Insecure {
			name := outbound.Tag
			if name == "" {
				name = outbound.Type
			}
			return fmt.Errorf("outbound %q disables TLS certificate verification", name)
		}
	}
	return nil
}

func requireDNSServer(servers map[string]dnsServer, tag, address, detour, serverName string) error {
	server, ok := servers[tag]
	if !ok {
		return fmt.Errorf("missing DNS server %q", tag)
	}
	if server.Type != "https" || server.Server != address || server.Detour != detour || server.TLS.ServerName != serverName {
		return fmt.Errorf("DNS server %q does not match required address, DoH transport, TLS name, and detour", tag)
	}
	return nil
}

func loadFinalSets(dir string) (map[string]matcherSets, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sets := make(map[string]matcherSets)
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read decompiled %s: %w", name, err)
		}
		var source ruleSetDocument
		if err := json.Unmarshal(data, &source); err != nil {
			return nil, fmt.Errorf("parse decompiled %s: %w", name, err)
		}
		set := newMatcherSets()
		for _, rule := range source.Rules {
			fields := map[string]stringList{
				"domain": rule.Domain, "domain_suffix": rule.DomainSuffix,
				"domain_keyword": rule.DomainKeyword, "domain_regex": rule.DomainRegex,
				"ip_cidr": rule.IPCIDR, "port_range": rule.PortRange,
				"source_port_range": rule.SourcePortRange,
			}
			for kind, values := range fields {
				for _, value := range []string(values) {
					if kind == "ip_cidr" {
						prefix, err := netip.ParsePrefix(value)
						if err != nil {
							return nil, fmt.Errorf("%s contains invalid CIDR %q: %w", name, value, err)
						}
						if prefix.Addr().Is6() {
							return nil, fmt.Errorf("%s contains IPv6 CIDR %q", name, value)
						}
					}
					if err := addUnique(set, kind, value, name); err != nil {
						return nil, err
					}
				}
			}
			for _, port := range []uint16(rule.Port) {
				if err := addUnique(set, "port", strconv.Itoa(int(port)), name); err != nil {
					return nil, err
				}
			}
			for _, port := range []uint16(rule.SourcePort) {
				if err := addUnique(set, "source_port", strconv.Itoa(int(port)), name); err != nil {
					return nil, err
				}
			}
		}
		if set.count() == 0 {
			return nil, fmt.Errorf("empty SRS output %q must not be published", name)
		}
		sets[name] = set
	}
	return sets, nil
}

func loadSourceSets(dir string) (map[string]matcherSets, error) {
	names := []struct {
		name string
		file string
	}{
		{"custom-reject", "route-custom-reject"},
		{"custom-direct", "route-custom-direct"},
		{"custom-proxy", "route-custom-proxy"},
		{"reject-rules", "route-upstream-reject"},
		{"direct-upstream", "route-upstream-direct-source"},
		{"proxy-upstream", "route-upstream-proxy-source"},
		{"direct-geosite-deferred", "route-geosite-direct-deferred"},
		{"proxy-geosite-exceptions", "route-geosite-proxy-exceptions"},
		{"dns-final-reject-domains", "dns-final-reject-domains"},
		{"dns-final-direct-domains", "dns-final-direct-domains"},
		{"dns-final-proxy-domains", "dns-final-proxy-domains"},
		{"dns-upstream-proxy-geosite-exceptions", "dns-upstream-proxy-geosite-exceptions"},
		{"route-upstream-reject-source", "route-upstream-reject"},
		{"route-upstream-direct-source", "route-upstream-direct"},
		{"route-upstream-proxy-source", "route-upstream-proxy"},
		{"dns-upstream-reject-source", "dns-upstream-reject"},
		{"dns-upstream-direct-source", "dns-upstream-direct"},
		{"dns-upstream-proxy-source", "dns-upstream-proxy"},
	}
	sets := make(map[string]matcherSets, len(names))
	for _, sourceFile := range names {
		name := sourceFile.name
		file := filepath.Join(dir, sourceFile.file+".json")
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read intermediate %s: %w", name, err)
		}
		var source ruleSetDocument
		if err := json.Unmarshal(data, &source); err != nil {
			return nil, fmt.Errorf("parse intermediate %s: %w", name, err)
		}
		set := newMatcherSets()
		for _, rule := range source.Rules {
			fields := map[string]stringList{
				"domain": rule.Domain, "domain_suffix": rule.DomainSuffix,
				"domain_keyword": rule.DomainKeyword, "domain_regex": rule.DomainRegex,
				"ip_cidr": rule.IPCIDR, "port_range": rule.PortRange,
				"source_port_range": rule.SourcePortRange,
			}
			for kind, values := range fields {
				for _, value := range []string(values) {
					if kind == "ip_cidr" {
						prefix, err := netip.ParsePrefix(value)
						if err != nil {
							return nil, fmt.Errorf("%s contains invalid CIDR %q: %w", name, value, err)
						}
						if prefix.Addr().Is6() {
							return nil, fmt.Errorf("%s contains IPv6 CIDR %q", name, value)
						}
					}
					if err := addUnique(set, kind, value, name); err != nil {
						return nil, err
					}
				}
			}
			for _, port := range []uint16(rule.Port) {
				if err := addUnique(set, "port", strconv.Itoa(int(port)), name); err != nil {
					return nil, err
				}
			}
			for _, port := range []uint16(rule.SourcePort) {
				if err := addUnique(set, "source_port", strconv.Itoa(int(port)), name); err != nil {
					return nil, err
				}
			}
		}
		sets[name] = set
	}
	return sets, nil
}

func checkReferences(config runtimeConfig, rulesDir string, sets map[string]matcherSets) error {
	if err := pathcheck.CheckDirectory(rulesDir); err != nil {
		return fmt.Errorf("inspect rule-set output directory %q: %w", rulesDir, err)
	}

	refs := make(map[string]setReference)
	referencedFiles := make(map[string]struct{})
	for _, ref := range config.Route.RuleSet {
		if _, err := validateRuleSetReference(ref); err != nil {
			return err
		}
		if _, duplicate := refs[ref.Tag]; duplicate {
			return fmt.Errorf("duplicate rule-set tag %q", ref.Tag)
		}
		refs[ref.Tag] = ref
		artifactPath := filepath.Join(filepath.Dir(filepath.Clean(rulesDir)), filepath.FromSlash(ref.Path))
		fileInfo, err := os.Lstat(artifactPath)
		if err != nil {
			return fmt.Errorf("inspect rule-set %q output %s: %w", ref.Tag, artifactPath, err)
		}
		if !fileInfo.Mode().IsRegular() {
			return fmt.Errorf("rule-set %q output %s is not a regular file", ref.Tag, artifactPath)
		}
		if _, ok := sets[ref.Tag]; !ok {
			return fmt.Errorf("rule-set %q has no decompiled final SRS", ref.Tag)
		}
		referencedFiles[ref.Tag] = struct{}{}
	}
	for name := range sets {
		if _, ok := referencedFiles[name]; !ok {
			return fmt.Errorf("SRS output %q is not referenced by the runtime config", name)
		}
	}
	expectedActions := map[string]struct{ action, outbound string }{
		"route-custom-reject":   {"reject", ""},
		"route-custom-direct":   {"route", "DIRECT"},
		"route-custom-proxy":    {"route", "PROXY"},
		"route-upstream-reject": {"reject", ""},
		"route-upstream-direct": {"route", "DIRECT"},
		"route-upstream-proxy":  {"route", "PROXY"},
		"dns-custom-reject":     {"reject", ""},
		"dns-custom-direct":     {"route", "DIRECT"},
		"dns-custom-proxy":      {"route", "PROXY"},
		"dns-upstream-reject":   {"reject", ""},
		"dns-upstream-direct":   {"route", "DIRECT"},
		"dns-upstream-proxy":    {"route", "PROXY"},
	}
	for _, rule := range config.Route.Rules {
		for _, tag := range rule.RuleSet {
			if _, ok := refs[tag]; !ok {
				return fmt.Errorf("route rule references missing set %q", tag)
			}
			want, ok := expectedActions[tag]
			if !ok || rule.Action != want.action || rule.Outbound != want.outbound {
				return fmt.Errorf("route rule for %q has unexpected action/outbound %q/%q", tag, rule.Action, rule.Outbound)
			}
		}
	}
	for _, rule := range config.DNS.Rules {
		for _, tag := range rule.RuleSet {
			if _, ok := refs[tag]; !ok {
				return fmt.Errorf("DNS rule references missing set %q", tag)
			}
		}
	}
	dnsPriority := []string{"dns-upstream-reject", "dns-upstream-direct", "dns-upstream-proxy"}
	dnsDeclarationOrder := []string{"dns-upstream-reject", "dns-upstream-direct", "dns-upstream-proxy"}
	var declaredDNSOrder, actionDNSOrder []string
	for _, ref := range config.Route.RuleSet {
		declaredDNSOrder = append(declaredDNSOrder, ref.Tag)
	}
	for _, rule := range config.DNS.Rules {
		actionDNSOrder = append(actionDNSOrder, rule.RuleSet...)
	}
	if err := checkPriorityOrder("DNS rule-set declarations", declaredDNSOrder, dnsDeclarationOrder); err != nil {
		return err
	}
	if err := checkPriorityOrder("DNS rules", actionDNSOrder, dnsPriority); err != nil {
		return err
	}

	var routeTags []string
	for _, rule := range config.Route.Rules {
		routeTags = append(routeTags, rule.RuleSet...)
	}
	order := []string{"route-upstream-reject", "route-upstream-direct", "route-upstream-proxy"}
	filtered := filterExpectedRouteTags(routeTags, order)
	wantOrder := filterExpectedRouteTags(order, routeTags)
	if strings.Join(wantOrder, ",") != strings.Join(filtered, ",") {
		return fmt.Errorf("route action groups are out of priority order: %v", routeTags)
	}
	if err := checkCustomOverridesBeforeUpstream("route", routeTags, []string{"route-custom-reject", "route-custom-direct", "route-custom-proxy"}, order); err != nil {
		return err
	}
	if err := checkCustomOverridesBeforeUpstream("DNS", actionDNSOrder, []string{"dns-custom-reject", "dns-custom-direct", "dns-custom-proxy"}, dnsPriority); err != nil {
		return err
	}
	for _, name := range []string{"dns-upstream-reject", "dns-upstream-direct", "dns-upstream-proxy"} {
		set, ok := sets[name]
		if ok && set.count() > 0 && !containsDNSRule(config.DNS.Rules, name) {
			return fmt.Errorf("non-empty DNS rule set %q is not routed", name)
		}
	}
	return nil
}

func checkCustomOverridesBeforeUpstream(name string, got, custom, upstream []string) error {
	positions := make(map[string]int, len(got))
	for index, tag := range got {
		if _, exists := positions[tag]; !exists {
			positions[tag] = index
		}
	}
	firstUpstream := len(got)
	for _, tag := range upstream {
		if position, ok := positions[tag]; ok && position < firstUpstream {
			firstUpstream = position
		}
	}
	previousCustom := -1
	for _, tag := range custom {
		position, ok := positions[tag]
		if !ok {
			continue
		}
		if position >= firstUpstream {
			return fmt.Errorf("%s custom priority rule %q must precede upstream action groups", name, tag)
		}
		if position <= previousCustom {
			return fmt.Errorf("%s custom priority rules are out of order", name)
		}
		previousCustom = position
	}
	return nil
}

func checkPriorityOrder(name string, got, priority []string) error {
	actual := filterExpectedRouteTags(got, priority)
	want := filterExpectedRouteTags(priority, got)
	if strings.Join(want, ",") != strings.Join(actual, ",") {
		return fmt.Errorf("%s are out of priority order: %v", name, actual)
	}
	return nil
}

func filterExpectedRouteTags(got, order []string) []string {
	var actual []string
	for _, tag := range got {
		if contains(order, tag) {
			actual = append(actual, tag)
		}
	}
	return actual
}

func checkPriority(sets map[string]matcherSets) error {
	customReject := sets["custom-reject"]
	customDirect := sets["custom-direct"]
	customProxy := sets["custom-proxy"]
	rejectUpstream := sets["reject-rules"]
	directUpstream := sets["direct-upstream"]
	proxyExceptions := sets["proxy-geosite-exceptions"]
	deferredDirect := sets["direct-geosite-deferred"]
	proxyUpstream := sets["proxy-upstream"]
	checks := []struct {
		name   string
		lower  matcherSets
		higher []matcherSets
	}{
		{"custom direct", customDirect, []matcherSets{customReject}},
		{"custom proxy", customProxy, []matcherSets{customReject, customDirect}},
		{"upstream reject", rejectUpstream, []matcherSets{customReject, customDirect, customProxy}},
		{"upstream direct", directUpstream, []matcherSets{customReject, customDirect, customProxy, rejectUpstream}},
		{"deferred GeoSite direct", deferredDirect, []matcherSets{customReject, customDirect, customProxy, rejectUpstream, directUpstream}},
		{"GeoSite proxy exception", proxyExceptions, []matcherSets{customReject, customDirect, customProxy, rejectUpstream, directUpstream}},
		{"upstream proxy", proxyUpstream, []matcherSets{customReject, customDirect, customProxy, rejectUpstream, directUpstream, proxyExceptions, deferredDirect}},
	}
	for _, check := range checks {
		for _, higher := range check.higher {
			if check.name == "custom direct" || check.name == "custom proxy" {
				if err := checkUnresolvedDomainIntersections(check.lower, higher); err != nil {
					return fmt.Errorf("%s: %w", check.name, err)
				}
			}
			if countCovered(check.lower, higher) > 0 {
				return fmt.Errorf("%s output still contains matchers covered by a higher-priority action", check.name)
			}
		}
	}
	if proxyExceptions.count() > 0 && countCovered(proxyExceptions, deferredDirect) != proxyExceptions.count() {
		return errors.New("GeoSite proxy exceptions must each be covered by an explicitly deferred direct parent")
	}
	return nil
}

func checkAggregateSets(sources, outputs map[string]matcherSets) error {
	wantRouteReject := sources["reject-rules"]
	wantRouteDirect := mergeMatcherSets(sources["direct-upstream"], sources["direct-geosite-deferred"])
	wantRouteProxy := sources["proxy-upstream"]
	wantDNSReject := selectDomainMatchers(wantRouteReject)
	wantDNSDirect := selectDomainMatchers(wantRouteDirect)
	wantDNSProxy := selectDomainMatchers(wantRouteProxy)
	for _, expected := range []struct {
		name       string
		sourceName string
		set        matcherSets
	}{
		{"route-upstream-reject", "route-upstream-reject-source", wantRouteReject},
		{"route-upstream-direct", "route-upstream-direct-source", wantRouteDirect},
		{"route-upstream-proxy", "route-upstream-proxy-source", wantRouteProxy},
		{"dns-upstream-reject", "dns-upstream-reject-source", wantDNSReject},
		{"dns-upstream-direct", "dns-upstream-direct-source", wantDNSDirect},
		{"dns-upstream-proxy", "dns-upstream-proxy-source", wantDNSProxy},
	} {
		grouped := sources[expected.sourceName]
		if !sameMatchers(expected.set, grouped) {
			return fmt.Errorf("%s.json does not match its upstream-only matcher source: %s", expected.name, matcherDifferenceSummary(expected.set, grouped))
		}
		if !sameMatchersExceptCIDR(grouped, outputs[expected.name]) || !sameCIDRUnion(grouped["ip_cidr"], outputs[expected.name]["ip_cidr"]) {
			return fmt.Errorf("%s.srs does not match %s.json after CIDR normalization: %s", expected.name, expected.name, matcherDifferenceSummary(grouped, outputs[expected.name]))
		}
	}
	return nil
}

func checkCustomPrioritySets(sources, outputs map[string]matcherSets) error {
	expected := []struct {
		output string
		set    matcherSets
	}{
		{"route-custom-reject", sources["custom-reject"]},
		{"route-custom-direct", sources["custom-direct"]},
		{"route-custom-proxy", sources["custom-proxy"]},
		{"dns-custom-reject", selectDomainMatchers(sources["custom-reject"])},
		{"dns-custom-direct", selectDomainMatchers(sources["custom-direct"])},
		{"dns-custom-proxy", selectDomainMatchers(sources["custom-proxy"])},
	}
	for _, item := range expected {
		got, exists := outputs[item.output]
		if item.set.count() == 0 {
			if exists {
				return fmt.Errorf("%s.srs must not be published for an empty custom set", item.output)
			}
			continue
		}
		if !exists {
			return fmt.Errorf("missing %s.srs custom priority set", item.output)
		}
		if !sameMatchersExceptCIDR(item.set, got) || !sameCIDRUnion(item.set["ip_cidr"], got["ip_cidr"]) {
			return fmt.Errorf("%s.srs does not match its custom priority source: %s", item.output, matcherDifferenceSummary(item.set, got))
		}
	}
	return nil
}

func checkFinalActionUniqueness(sources map[string]matcherSets) error {
	for _, groups := range []struct {
		name   string
		reject matcherSets
		direct matcherSets
		proxy  matcherSets
	}{
		{"custom", sources["custom-reject"], sources["custom-direct"], sources["custom-proxy"]},
		{"upstream", sources["route-upstream-reject-source"], sources["route-upstream-direct-source"], sources["route-upstream-proxy-source"]},
	} {
		if kind, value, ok := firstCovered(groups.direct, groups.reject); ok {
			return fmt.Errorf("%s direct matcher %s=%q is covered by reject", groups.name, kind, value)
		}
		if kind, value, ok := firstCovered(groups.proxy, mergeMatcherSets(groups.reject, groups.direct)); ok {
			return fmt.Errorf("%s proxy matcher %s=%q is covered by a higher-priority reject or direct matcher", groups.name, kind, value)
		}
	}
	return nil
}

func firstCovered(lower, higher matcherSets) (string, string, bool) {
	for kind, values := range lower {
		for value := range values {
			if matcherCovered(kind, value, higher) {
				return kind, value, true
			}
		}
	}
	return "", "", false
}

func sameMatchersExceptCIDR(left, right matcherSets) bool {
	for _, kind := range matcherTypes {
		if kind == "ip_cidr" {
			continue
		}
		if len(left[kind]) != len(right[kind]) {
			return false
		}
		for value := range left[kind] {
			if _, ok := right[kind][value]; !ok {
				return false
			}
		}
	}
	return true
}

type ipRange struct{ start, end uint64 }

func sameCIDRUnion(left, right map[string]struct{}) bool {
	return strings.Join(cidrRanges(left), ",") == strings.Join(cidrRanges(right), ",")
}

func cidrRanges(values map[string]struct{}) []string {
	ranges := make([]ipRange, 0, len(values))
	for raw := range values {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() {
			return nil
		}
		prefix = prefix.Masked()
		bytes := prefix.Addr().As4()
		var start uint64
		for _, b := range bytes {
			start = start<<8 | uint64(b)
		}
		size := uint64(1) << uint(32-prefix.Bits())
		ranges = append(ranges, ipRange{start: start, end: start + size - 1})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	merged := make([]ipRange, 0, len(ranges))
	for _, current := range ranges {
		if len(merged) == 0 || current.start > merged[len(merged)-1].end+1 {
			merged = append(merged, current)
			continue
		}
		if current.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = current.end
		}
	}
	result := make([]string, len(merged))
	for i, item := range merged {
		result[i] = fmt.Sprintf("%d-%d", item.start, item.end)
	}
	return result
}

func checkDNSDomainRouting(config runtimeConfig, outputs map[string]matcherSets) error {
	wantAction := map[string]struct{ action, outbound string }{
		"dns-custom-reject":   {"reject", ""},
		"dns-custom-direct":   {"route", "DIRECT"},
		"dns-custom-proxy":    {"route", "PROXY"},
		"dns-upstream-reject": {"reject", ""},
		"dns-upstream-direct": {"route", "DIRECT"},
		"dns-upstream-proxy":  {"route", "PROXY"},
	}
	var dnsOrder, routeDNSOrder []string
	for _, rule := range config.DNS.Rules {
		for _, tag := range rule.RuleSet {
			if _, ok := wantAction[tag]; !ok {
				return fmt.Errorf("unexpected DNS policy rule-set %q", tag)
			}
			dnsOrder = append(dnsOrder, tag)
		}
	}
	fallbackIndex, firstIPPolicyIndex := -1, -1
	lastDNSRouteIndex := -1
	for index, rule := range config.Route.Rules {
		if len(rule.DomainRegex) > 0 {
			if len(rule.DomainRegex) != 1 || rule.DomainRegex[0] != ".+" || rule.Action != "route" || rule.Outbound != "PROXY" {
				return errors.New("domain fallback must route all remaining domains to PROXY using domain_regex .+")
			}
			if fallbackIndex >= 0 {
				return errors.New("runtime must contain only one domain fallback rule")
			}
			fallbackIndex = index
		}
		for _, tag := range rule.RuleSet {
			if _, isDNSPolicy := wantAction[tag]; isDNSPolicy {
				want := wantAction[tag]
				if outputs[tag].count() == 0 {
					return fmt.Errorf("empty DNS policy set %q is referenced by route rules", tag)
				}
				if rule.Action != want.action || rule.Outbound != want.outbound {
					return fmt.Errorf("route policy for %q has unexpected action/outbound %q/%q", tag, rule.Action, rule.Outbound)
				}
				routeDNSOrder = append(routeDNSOrder, tag)
				lastDNSRouteIndex = index
			} else if strings.HasPrefix(tag, "route-") && firstIPPolicyIndex < 0 {
				firstIPPolicyIndex = index
			}
		}
	}
	var expectedOrder []string
	for _, tag := range dnsOrder {
		if outputs[tag].count() > 0 {
			expectedOrder = append(expectedOrder, tag)
		}
	}
	if strings.Join(routeDNSOrder, ",") != strings.Join(expectedOrder, ",") {
		return fmt.Errorf("DNS-derived route rules must match DNS policy order: got %v, want %v", routeDNSOrder, expectedOrder)
	}
	if fallbackIndex < 0 {
		return errors.New("runtime is missing the domain fallback route to PROXY")
	}
	if fallbackIndex <= lastDNSRouteIndex {
		return errors.New("domain fallback must follow all DNS-derived route rules")
	}
	if firstIPPolicyIndex < 0 || fallbackIndex >= firstIPPolicyIndex {
		return errors.New("domain policy and proxy fallback must precede IP rule-set routing")
	}
	return nil
}

func checkDNSDomainSets(config runtimeConfig, sources, outputs map[string]matcherSets) error {
	wantReject := mergeMatcherSets(sources["custom-reject"], sources["reject-rules"])
	wantDirect := mergeMatcherSets(sources["custom-direct"], sources["direct-upstream"], sources["direct-geosite-deferred"])
	wantProxy := mergeMatcherSets(sources["custom-proxy"], sources["proxy-upstream"])
	wantDirect = withoutCovered(wantDirect, wantReject)
	wantProxy = withoutCovered(wantProxy, mergeMatcherSets(wantReject, wantDirect))
	wantReject = selectDomainMatchers(wantReject)
	wantDirect = selectDomainMatchers(wantDirect)
	wantProxy = selectDomainMatchers(wantProxy)
	wantProxyExceptions := selectDomainMatchers(sources["proxy-geosite-exceptions"])
	if !sameMatchers(wantReject, sources["dns-final-reject-domains"]) {
		return errors.New("dns-final-reject-domains does not match the final reject domain rules")
	}
	if !sameMatchers(wantDirect, sources["dns-final-direct-domains"]) {
		return errors.New("dns-final-direct-domains does not match the final DIRECT domain rules")
	}
	if !sameMatchers(wantProxy, sources["dns-final-proxy-domains"]) {
		return errors.New("dns-final-proxy-domains does not match the final PROXY domain rules")
	}
	if !sameMatchers(wantProxyExceptions, sources["dns-upstream-proxy-geosite-exceptions"]) {
		return errors.New("dns-upstream-proxy-geosite-exceptions does not match the GeoSite proxy exception domains")
	}
	if direct := sources["direct-upstream"]; direct != nil {
		excludedPorts := []int{53, 80, 443, 3478, 19302}
		for raw := range direct["port"] {
			port, err := strconv.Atoi(raw)
			if err == nil {
				for _, excludedPort := range excludedPorts {
					if port == excludedPort {
						return fmt.Errorf("direct-upstream contains forbidden destination port %d", port)
					}
				}
			}
		}
		for raw := range direct["port_range"] {
			start, end, valid := parsePortRange(raw)
			if valid {
				for _, port := range excludedPorts {
					if start <= port && port <= end {
						return fmt.Errorf("direct-upstream range %q includes excluded destination port %d", raw, port)
					}
				}
			}
		}
	}
	for _, expected := range []struct {
		tag    string
		action string
		server string
		method string
	}{
		{"dns-custom-reject", "reject", "", "default"},
		{"dns-custom-direct", "route", "dns-alidns", ""},
		{"dns-custom-proxy", "route", "dns-cloudflare", ""},
		{"dns-upstream-reject", "reject", "", "default"},
		{"dns-upstream-direct", "route", "dns-alidns", ""},
		{"dns-upstream-proxy", "route", "dns-cloudflare", ""},
	} {
		if outputs[expected.tag].count() == 0 {
			if containsDNSRule(config.DNS.Rules, expected.tag) {
				return fmt.Errorf("empty DNS rule set %q is still referenced", expected.tag)
			}
			continue
		}
		if expected.action == "reject" {
			if !dnsRuleRejects(config.DNS.Rules, expected.tag, expected.method) {
				return fmt.Errorf("DNS rules for %s must reject with method %s", expected.tag, expected.method)
			}
		} else if !dnsRuleRoutesTo(config.DNS.Rules, expected.tag, expected.server) {
			return fmt.Errorf("DNS rules for %s must route to %s", expected.tag, expected.server)
		}
	}
	return nil
}

var ruleSetTagPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func validateRuleSetReference(ref setReference) (string, error) {
	if !ruleSetTagPattern.MatchString(ref.Tag) || ref.Type != "local" || ref.Format != "binary" {
		return "", fmt.Errorf("invalid local binary rule-set reference: %+v", ref)
	}
	wantPath := "config/" + ref.Tag + ".srs"
	if ref.Path != wantPath {
		return "", fmt.Errorf("rule-set %q path = %q, want %q", ref.Tag, ref.Path, wantPath)
	}
	return ref.Tag + ".srs", nil
}

func checkArtifactFiles(dir string, config runtimeConfig) error {
	if err := pathcheck.CheckDirectory(dir); err != nil {
		return fmt.Errorf("inspect Artifact directory %q: %w", dir, err)
	}
	expected := map[string]struct{}{"sing-box.runtime.template.json": {}}
	for _, ref := range config.Route.RuleSet {
		name, err := validateRuleSetReference(ref)
		if err != nil {
			return err
		}
		expected[name] = struct{}{}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	actual := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if _, ok := expected[entry.Name()]; !ok {
			return fmt.Errorf("unexpected Artifact file %q", entry.Name())
		}
		entryPath := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(entryPath)
		if err != nil {
			return fmt.Errorf("inspect Artifact entry %q: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unexpected non-regular output entry %q", entry.Name())
		}
		actual[entry.Name()] = struct{}{}
	}
	for name := range expected {
		if _, ok := actual[name]; !ok {
			return fmt.Errorf("Artifact is missing expected file %q", name)
		}
	}
	return nil
}

func newMatcherSets() matcherSets {
	sets := make(matcherSets, len(matcherTypes))
	for _, kind := range matcherTypes {
		sets[kind] = make(map[string]struct{})
	}
	return sets
}

func withoutCovered(candidate, higher matcherSets) matcherSets {
	result := newMatcherSets()
	for kind, values := range candidate {
		for value := range values {
			switch kind {
			case "ip_cidr":
				for _, remainder := range subtractCoveredCIDR(value, higher[kind]) {
					result[kind][remainder] = struct{}{}
				}
			case "port", "source_port":
				if !matcherCovered(kind, value, higher) {
					result[kind][value] = struct{}{}
				}
			case "port_range", "source_port_range":
				for _, remainder := range subtractCoveredPortRange(kind, value, higher) {
					result[kind][remainder] = struct{}{}
				}
			default:
				if !matcherCovered(kind, value, higher) {
					result[kind][value] = struct{}{}
				}
			}
		}
	}
	return result
}

func subtractCoveredCIDR(value string, blockers map[string]struct{}) []string {
	base, err := netip.ParsePrefix(value)
	if err != nil {
		return nil
	}
	remaining := []netip.Prefix{base.Masked()}
	for raw := range blockers {
		blocked, err := netip.ParsePrefix(raw)
		if err != nil || blocked.Addr().Is6() != base.Addr().Is6() {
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
	if candidate.Addr().Is6() != blocked.Addr().Is6() || (!candidate.Contains(blocked.Addr()) && !blocked.Contains(candidate.Addr())) {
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

func subtractCoveredPortRange(kind, value string, higher matcherSets) []string {
	start, end, ok := parsePortRange(value)
	if !ok {
		return nil
	}
	base := strings.TrimSuffix(kind, "_range")
	blocked := make([][2]int, 0, len(higher[base])+len(higher[kind]))
	for raw := range higher[base] {
		port, err := strconv.Atoi(raw)
		if err == nil {
			blocked = append(blocked, [2]int{port, port})
		}
	}
	for raw := range higher[kind] {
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

func mergeMatcherSets(sources ...matcherSets) matcherSets {
	merged := newMatcherSets()
	for _, source := range sources {
		for _, kind := range matcherTypes {
			for value := range source[kind] {
				merged[kind][value] = struct{}{}
			}
		}
	}
	return merged
}

func addUnique(sets matcherSets, kind, value, setName string) error {
	switch kind {
	case "domain", "domain_suffix", "domain_keyword":
		value = strings.ToLower(value)
	case "ip_cidr":
		if prefix, err := netip.ParsePrefix(value); err == nil {
			value = prefix.Masked().String()
		}
	case "port", "source_port":
		if port, err := strconv.Atoi(value); err == nil {
			value = strconv.Itoa(port)
		}
	case "port_range", "source_port_range":
		if start, end, valid := parsePortRange(value); valid {
			value = fmt.Sprintf("%d:%d", start, end)
		}
	}
	if _, exists := sets[kind][value]; exists {
		return fmt.Errorf("%s contains duplicate %s matcher %q", setName, kind, value)
	}
	sets[kind][value] = struct{}{}
	return nil
}

func (sets matcherSets) count() int {
	total := 0
	for _, values := range sets {
		total += len(values)
	}
	return total
}

func selectDomainMatchers(sources ...matcherSets) matcherSets {
	result := newMatcherSets()
	for _, source := range sources {
		for _, kind := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"} {
			for value := range source[kind] {
				result[kind][value] = struct{}{}
			}
		}
	}
	return result
}

func sameMatchers(left, right matcherSets) bool {
	for _, kind := range matcherTypes {
		if len(left[kind]) != len(right[kind]) {
			return false
		}
		for value := range left[kind] {
			if _, ok := right[kind][value]; !ok {
				return false
			}
		}
	}
	return true
}

func matcherDifferenceSummary(want, got matcherSets) string {
	var differences []string
	for _, kind := range matcherTypes {
		missing := make([]string, 0)
		unexpected := make([]string, 0)
		for value := range want[kind] {
			if _, ok := got[kind][value]; !ok {
				missing = append(missing, value)
			}
		}
		for value := range got[kind] {
			if _, ok := want[kind][value]; !ok {
				unexpected = append(unexpected, value)
			}
		}
		if len(missing) == 0 && len(unexpected) == 0 {
			continue
		}
		missingCount, unexpectedCount := len(missing), len(unexpected)
		sort.Strings(missing)
		sort.Strings(unexpected)
		if len(missing) > 3 {
			missing = missing[:3]
		}
		if len(unexpected) > 3 {
			unexpected = unexpected[:3]
		}
		differences = append(differences, fmt.Sprintf("%s missing %d (e.g. %v), unexpected %d (e.g. %v)", kind, missingCount, missing, unexpectedCount, unexpected))
	}
	return strings.Join(differences, "; ")
}

func countCovered(lower, higher matcherSets) int {
	count := 0
	for kind, values := range lower {
		for value := range values {
			if matcherCovered(kind, value, higher) {
				count++
			}
		}
	}
	return count
}

func matcherCovered(kind, value string, higher matcherSets) bool {
	if _, ok := higher[kind][value]; ok {
		return true
	}
	switch kind {
	case "domain":
		for candidate := value; candidate != ""; {
			if _, ok := higher["domain_suffix"][candidate]; ok {
				return true
			}
			dot := strings.IndexByte(candidate, '.')
			if dot < 0 {
				break
			}
			candidate = candidate[dot+1:]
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
	case "domain_suffix":
		for candidate := value; candidate != ""; {
			if _, ok := higher["domain_suffix"][candidate]; ok {
				return true
			}
			dot := strings.IndexByte(candidate, '.')
			if dot < 0 {
				break
			}
			candidate = candidate[dot+1:]
		}
		for keyword := range higher["domain_keyword"] {
			if strings.Contains(value, keyword) {
				return true
			}
		}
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
		prefix, err := netip.ParsePrefix(value)
		if err == nil {
			for bits := 0; bits <= prefix.Bits(); bits++ {
				ancestor := netip.PrefixFrom(prefix.Addr(), bits).Masked().String()
				if _, ok := higher[kind][ancestor]; ok {
					return true
				}
			}
		}
	case "port", "source_port":
		port, err := strconv.Atoi(value)
		if err == nil {
			for rangeValue := range higher[kind+"_range"] {
				start, end, valid := parsePortRange(rangeValue)
				if valid && start <= port && port <= end {
					return true
				}
			}
		}
	case "port_range", "source_port_range":
		start, end, valid := parsePortRange(value)
		if !valid {
			return false
		}
		base := strings.TrimSuffix(kind, "_range")
		for raw := range higher[base] {
			port, err := strconv.Atoi(raw)
			if err == nil && start <= port && port <= end {
				return true
			}
		}
		for raw := range higher[kind] {
			low, high, valid := parsePortRange(raw)
			if valid && start <= high && low <= end {
				return true
			}
		}
	}
	return false
}

func checkUnresolvedDomainIntersections(candidate, higher matcherSets) error {
	var unresolved []string
	for keyword := range candidate["domain_keyword"] {
		if matcherCovered("domain_keyword", keyword, higher) {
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
		if matcherCovered("domain_suffix", suffix, higher) {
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
		if matcherCovered("domain_regex", pattern, higher) {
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

func parsePortRange(value string) (int, int, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	start, startErr := strconv.Atoi(parts[0])
	end, endErr := strconv.Atoi(parts[1])
	return start, end, startErr == nil && endErr == nil && start >= 1 && end <= 65535 && end >= start
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsDNSRule(rules []dnsRule, tag string) bool {
	for _, rule := range rules {
		if contains(rule.RuleSet, tag) {
			return true
		}
	}
	return false
}

func dnsRuleRoutesTo(rules []dnsRule, tag, server string) bool {
	for _, rule := range rules {
		if contains(rule.RuleSet, tag) {
			return rule.Action == "route" && rule.Server == server
		}
	}
	return false
}

func dnsRuleRejects(rules []dnsRule, tag, method string) bool {
	for _, rule := range rules {
		if contains(rule.RuleSet, tag) {
			return rule.Action == "reject" && rule.Method == method && rule.NoDrop
		}
	}
	return false
}
