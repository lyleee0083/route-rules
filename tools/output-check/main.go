package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/domainmatch"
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
	Port   uint16 `json:"server_port"`
	Path   string `json:"path"`
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Server string `json:"server"`
	Detour string `json:"detour"`
	TLS    struct {
		Enabled    bool   `json:"enabled"`
		Insecure   bool   `json:"insecure"`
		ServerName string `json:"server_name"`
	} `json:"tls"`
}

type dnsRule struct {
	RuleSet []string `json:"rule_set"`
	Action  string   `json:"action"`
	Server  string   `json:"server"`
	Method  string   `json:"method"`
	NoDrop  bool     `json:"no_drop"`
	Race    bool     `json:"race"`
}

type outboundSecurity struct {
	Members []string `json:"outbounds"`
	Default string   `json:"default"`
	Detour  string   `json:"detour"`
	Type    string   `json:"type"`
	Tag     string   `json:"tag"`
	TLS     struct {
		Insecure bool `json:"insecure"`
	} `json:"tls"`
}

// Policy predicates affect which connections can match. Reject additional
// fields instead of silently ignoring them when checking the template.
func (r *routeRule) UnmarshalJSON(data []byte) error {
	type plain routeRule
	return decodeFields(data, (*plain)(r))
}

func (r *dnsRule) UnmarshalJSON(data []byte) error {
	type plain dnsRule
	return decodeFields(data, (*plain)(r))
}

func decodeFields(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

type runtimeConfig struct {
	Services []struct {
		Type      string `json:"type"`
		Listen    string `json:"listen"`
		Port      int    `json:"listen_port"`
		Dashboard bool   `json:"dashboard"`
	} `json:"services"`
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
		Resolver            string         `json:"default_domain_resolver"`
		AutoDetectInterface bool           `json:"auto_detect_interface"`
		RuleSet             []setReference `json:"rule_set"`
		Rules               []routeRule    `json:"rules"`
		Final               string         `json:"final"`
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
	if err := checkDNSDomainSets(sources); err != nil {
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
	outbounds := make(map[string]outboundSecurity)
	for _, ob := range config.Outbounds {
		if _, ok := outbounds[ob.Tag]; ok {
			return fmt.Errorf("duplicate outbound tag %q", ob.Tag)
		}
		outbounds[ob.Tag] = ob
	}
	if direct := outbounds["DIRECT"]; direct.Type != "direct" || direct.Detour != "" {
		return errors.New("DIRECT must use the direct outbound without a detour")
	}
	proxy := outbounds["PROXY"]
	if proxy.Type != "selector" || len(proxy.Members) == 0 || !slices.Contains(proxy.Members, proxy.Default) {
		return errors.New("PROXY must select a configured proxy by default")
	}
	members := make(map[string]bool)
	for _, tag := range proxy.Members {
		ob, exists := outbounds[tag]
		if !exists || members[tag] || ob.Type == "direct" || ob.Type == "selector" || ob.Type == "block" || ob.Type == "dns" {
			return fmt.Errorf("unexpected or repeated PROXY member %q", tag)
		}
		members[tag] = true
	}
	if len(config.Services) != 1 {
		return errors.New("expected one native API service")
	}
	api := config.Services[0]
	if api.Type != "api" || api.Listen != "127.0.0.1" || api.Port != 9090 || !api.Dashboard {
		return errors.New("native Dashboard must listen on 127.0.0.1:9090")
	}
	if config.Route.Resolver != "dns-alidns" || !config.Route.AutoDetectInterface {
		return errors.New("route must use dns-alidns for outbound resolution and detect the interface")
	}
	if !config.DNS.ReverseMapping {
		return errors.New("DNS reverse_mapping must be enabled so resolved IP connections can use domain route policy")
	}
	if config.Route.Final != "PROXY" {
		return fmt.Errorf("route.final = %q, want PROXY", config.Route.Final)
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
	if config.DNS.Final != "dns-cloudflare" {
		return fmt.Errorf("dns.final = %q, want dns-cloudflare", config.DNS.Final)
	}
	if config.DNS.DisableCache || config.DNS.DisableExpire || config.DNS.CacheCapacity != 65535 {
		return errors.New("DNS cache must be enabled, expire by upstream TTL, and use a shared capacity of 65535")
	}
	if !config.DNS.Optimistic.Enabled || config.DNS.Optimistic.Timeout != "1d" {
		return errors.New("optimistic DNS cache must be enabled with a 1d stale-response window")
	}
	if len(config.DNS.Servers) != 2 {
		return errors.New("expected exactly two DoH servers")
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
	if server.Type != "https" || server.Path != "/dns-query" || server.Port != 443 || !server.TLS.Enabled || server.TLS.Insecure || server.Server != address || server.Detour != detour || server.TLS.ServerName != serverName {
		return fmt.Errorf("DNS server %q does not match required address, DoH transport, TLS name, and detour", tag)
	}
	return nil
}

// The compiler emits one matcher kind per headless rule. Flattening a
// conjunction (for example, domain AND port) would change its meaning.
func readMatchers(file string) (matcherSets, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var source ruleSetDocument
	if !json.Valid(data) {
		return nil, fmt.Errorf("invalid JSON in %s", file)
	}
	if err := decodeFields(data, &source); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	if source.Version != 2 {
		return nil, fmt.Errorf("%s has rule-set version %d, want 2", file, source.Version)
	}
	set := newMatcherSets()
	for i, rule := range source.Rules {
		fields := map[string]stringList{
			"domain": rule.Domain, "domain_suffix": rule.DomainSuffix, "domain_keyword": rule.DomainKeyword, "domain_regex": rule.DomainRegex,
			"ip_cidr": rule.IPCIDR, "port_range": rule.PortRange, "source_port_range": rule.SourcePortRange,
		}
		for _, port := range rule.Port {
			fields["port"] = append(fields["port"], strconv.Itoa(int(port)))
		}
		for _, port := range rule.SourcePort {
			fields["source_port"] = append(fields["source_port"], strconv.Itoa(int(port)))
		}
		kinds := 0
		for kind, values := range fields {
			if len(values) == 0 {
				continue
			}
			kinds++
			for _, value := range values {
				if err := addUnique(set, kind, value, file); err != nil {
					return nil, err
				}
			}
		}
		if kinds != 1 {
			return nil, fmt.Errorf("%s rule %d must contain exactly one matcher kind", file, i)
		}
	}
	return set, nil
}

func loadFinalSets(dir string) (map[string]matcherSets, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sets := make(map[string]matcherSets)
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		set, err := readMatchers(file)
		if err != nil {
			return nil, err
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
		set, err := readMatchers(file)
		if err != nil {
			return nil, err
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
	}
	for name := range sets {
		if _, ok := refs[name]; !ok {
			return fmt.Errorf("SRS output %q is not referenced by the runtime config", name)
		}
	}
	for _, rule := range config.Route.Rules {
		for _, tag := range rule.RuleSet {
			if _, ok := refs[tag]; !ok {
				return fmt.Errorf("route rule references missing set %q", tag)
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
	return nil
}

func checkPriority(sets map[string]matcherSets) error {
	customReject := sets["custom-reject"]
	customDirect := sets["custom-direct"]
	customProxy := sets["custom-proxy"]
	rejectUpstream := sets["route-upstream-reject-source"]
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
		{"upstream reject", rejectUpstream, []matcherSets{customReject}},
		{"upstream direct", directUpstream, []matcherSets{customReject, rejectUpstream}},
		{"deferred GeoSite direct", deferredDirect, []matcherSets{customReject, rejectUpstream, customDirect, directUpstream}},
		{"upstream proxy", proxyUpstream, []matcherSets{customReject, rejectUpstream, customDirect, directUpstream, deferredDirect}},
	}
	for _, check := range checks {
		for _, higher := range check.higher {
			if countCovered(check.lower, higher) > 0 {
				return fmt.Errorf("%s output still contains matchers covered by a higher-priority action", check.name)
			}
		}
	}
	if proxyExceptions.count() > 0 && countCovered(proxyExceptions, deferredDirect) != proxyExceptions.count() {
		return errors.New("GeoSite overlap audit entries must each be covered by a direct parent")
	}
	return nil
}

func checkAggregateSets(sources, outputs map[string]matcherSets) error {
	wantRouteReject := sources["route-upstream-reject-source"]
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
		{"route-upstream-reject", "route-upstream-reject-source", nil},
		{"route-upstream-direct", "route-upstream-direct-source", wantRouteDirect},
		{"route-upstream-proxy", "route-upstream-proxy-source", wantRouteProxy},
		{"dns-upstream-reject", "dns-upstream-reject-source", wantDNSReject},
		{"dns-upstream-direct", "dns-upstream-direct-source", wantDNSDirect},
		{"dns-upstream-proxy", "dns-upstream-proxy-source", wantDNSProxy},
	} {
		grouped := sources[expected.sourceName]
		if expected.set != nil && !sameMatchers(expected.set, grouped) {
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
	if _, ok := outputs["route-custom-direct"]["port"]["123"]; !ok {
		return errors.New("route-custom-direct must include destination port 123")
	}
	var declarations []string
	var dns []dnsRule
	for _, purpose := range []string{"dns", "route"} {
		for _, action := range []string{"reject", "direct", "proxy"} {
			for _, source := range []string{"custom", "upstream"} {
				tag := purpose + "-" + source + "-" + action
				if outputs[tag].count() == 0 {
					continue
				}
				declarations = append(declarations, tag)
				if purpose != "dns" {
					continue
				}
				rule := dnsRule{RuleSet: []string{tag}, Action: "route"}
				switch action {
				case "reject":
					rule.Action, rule.Method, rule.NoDrop = "reject", "default", true
				case "direct":
					rule.Server = "dns-alidns"
				case "proxy":
					rule.Server = "dns-cloudflare"
				}
				dns = append(dns, rule)
			}
		}
	}
	var actual []string
	for _, ref := range config.Route.RuleSet {
		actual = append(actual, ref.Tag)
	}
	if len(outputs) != len(declarations) || !slices.Equal(actual, declarations) {
		return fmt.Errorf("rule-set declarations must match non-empty policy sets in order: got %v, want %v", actual, declarations)
	}
	for _, rule := range config.DNS.Rules {
		if rule.Race {
			return errors.New("DNS race rules cannot be used with global action priority")
		}
		if len(rule.RuleSet) == 0 {
			return errors.New("DNS policy rules must reference a policy rule-set")
		}
	}
	if !slices.EqualFunc(config.DNS.Rules, dns, func(a, b dnsRule) bool { return reflect.DeepEqual(a, b) }) {
		return fmt.Errorf("unsupported DNS policy action/server or incorrect reject > direct > proxy order: got %v, want %v", config.DNS.Rules, dns)
	}
	// Compare complete rules. A port or IP condition on a policy rule can
	// silently narrow its match even when the action order is correct.
	routes := []routeRule{
		{Action: "reject", IPCIDR: []string{"::/0"}},
		{Action: "hijack-dns", IPCIDR: []string{"172.19.0.2/32"}, Port: []uint16{53}},
		{Action: "sniff"},
	}
	for _, tag := range []string{
		"dns-custom-reject", "dns-upstream-reject", "route-custom-reject", "route-upstream-reject",
		"route-custom-direct", "dns-custom-direct", "dns-upstream-direct", "route-upstream-direct",
		"dns-custom-proxy", "dns-upstream-proxy", "route-custom-proxy", "route-upstream-proxy",
	} {
		if outputs[tag].count() == 0 {
			continue
		}
		rule := routeRule{RuleSet: []string{tag}, Action: "route"}
		switch {
		case strings.HasSuffix(tag, "-reject"):
			rule.Action = "reject"
		case strings.HasSuffix(tag, "-direct"):
			rule.Outbound = "DIRECT"
		default:
			rule.Outbound = "PROXY"
		}
		routes = append(routes, rule)
	}
	routes = append(routes, routeRule{Action: "route", Outbound: "PROXY", DomainRegex: stringList{".+"}})
	if len(routes) != len(config.Route.Rules) {
		return fmt.Errorf("unsupported route action/outbound or missing policy: got %d rules, want %d", len(config.Route.Rules), len(routes))
	}
	for i, want := range routes {
		if got := config.Route.Rules[i]; !reflect.DeepEqual(got, want) {
			return fmt.Errorf("route rule %d violates reject > direct > proxy policy: got %+v, want %+v", i, got, want)
		}
	}
	return nil
}

func checkDNSDomainSets(sources map[string]matcherSets) error {
	wantReject := mergeMatcherSets(sources["custom-reject"], sources["route-upstream-reject-source"])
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
		if addr, err := netip.ParseAddr(value); err == nil && addr.Is4() {
			value += "/32"
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			return fmt.Errorf("%s contains invalid IPv4 CIDR %q", setName, value)
		}
		value = prefix.Masked().String()
	case "port", "source_port":
		if value == "0" {
			return fmt.Errorf("%s contains port zero", setName)
		}
	case "port_range", "source_port_range":
		start, end, valid := parsePortRange(value)
		if !valid {
			return fmt.Errorf("%s contains invalid port range %q", setName, value)
		}
		value = fmt.Sprintf("%d:%d", start, end)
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
	case "domain_suffix":
		if hasCoveringDomainSuffix(value, higher["domain_suffix"]) {
			return true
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
		return hasCoveringDomainSuffix(domainmatch.RegexSuffix(value), higher["domain_suffix"])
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

func parsePortRange(value string) (int, int, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	start, startErr := strconv.Atoi(parts[0])
	end, endErr := strconv.Atoi(parts[1])
	return start, end, startErr == nil && endErr == nil && start >= 1 && end <= 65535 && end >= start
}
