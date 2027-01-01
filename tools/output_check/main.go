package main

import (
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"

	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/ad_block"
	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

type setReference struct {
	Tag    string `json:"tag"`
	Path   string `json:"path"`
	Format string `json:"format"`
	Type   string `json:"type"`
}

type routeRule struct {
	IPCIDR   []string `json:"ip_cidr"`
	Port     []uint16 `json:"port"`
	RuleSet  []string `json:"rule_set"`
	Action   string   `json:"action"`
	Outbound string   `json:"outbound"`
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
	QueryType []string `json:"query_type"`
	RuleSet   []string `json:"rule_set"`
	Action    string   `json:"action"`
	Server    string   `json:"server"`
	Method    string   `json:"method"`
	Rcode     string   `json:"rcode"`
	NoDrop    bool     `json:"no_drop"`
	Race      bool     `json:"race"`
}

type exampleEndpoint struct {
	Server         string `json:"server"`
	Port           uint16 `json:"server_port"`
	Password       string `json:"password"`
	UUID           string `json:"uuid"`
	Method         string `json:"method"`
	PacketEncoding string `json:"packet_encoding"`
}

type outboundSecurity struct {
	exampleEndpoint
	IdleInterval string   `json:"idle_session_check_interval"`
	IdleTimeout  string   `json:"idle_session_timeout"`
	MinIdle      int      `json:"min_idle_session"`
	Members      []string `json:"outbounds"`
	Default      string   `json:"default"`
	Detour       string   `json:"detour"`
	Type         string   `json:"type"`
	Tag          string   `json:"tag"`
	TLS          struct {
		ServerName string   `json:"server_name"`
		ALPN       []string `json:"alpn"`
		UTLS       struct {
			Enabled     bool   `json:"enabled"`
			Fingerprint string `json:"fingerprint"`
		} `json:"utls"`
		Enabled  bool `json:"enabled"`
		Insecure bool `json:"insecure"`
	} `json:"tls"`
}

// Validate the entire public configuration. TUN exclusions and DNS options
// can change traffic handling before any policy rule is evaluated.
func decodeFields(data []byte, dst any) error {
	return json.Unmarshal(data, dst, json.RejectUnknownMembers(true))
}

type runtimeConfig struct {
	Log struct {
		Level    string `json:"level"`
		Disabled bool   `json:"disabled"`
	} `json:"log"`
	Services []struct {
		Type      string `json:"type"`
		Listen    string `json:"listen"`
		Port      int    `json:"listen_port"`
		Dashboard bool   `json:"dashboard"`
	} `json:"services"`
	Outbounds []outboundSecurity `json:"outbounds"`
	Inbounds  []struct {
		Tag         string   `json:"tag"`
		Address     []string `json:"address"`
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
		Resolver struct {
			Server   string `json:"server"`
			Strategy string `json:"strategy"`
		} `json:"default_domain_resolver"`
		AutoDetectInterface bool           `json:"auto_detect_interface"`
		RuleSet             []setReference `json:"rule_set"`
		Rules               []routeRule    `json:"rules"`
		Final               string         `json:"final"`
	} `json:"route"`
}

var matcherTypes = policy.MatcherTypes()

func main() {
	artifactDir := flag.String("artifact-dir", "dist", "Runtime artifact root containing config/ and notices/")
	compiler := flag.String("sing-box", "work/sing_box/sing_box", "Verified sing-box compiler used for this build")
	sourceDir := flag.String("source-dir", "work/rule_sets", "Directory containing merged intermediate rule sources")
	examplesPath := flag.String("examples", "", "Optional outbound example JSON to check for disabled TLS verification")
	flag.Parse()

	if err := check(*artifactDir, *compiler, *sourceDir, *examplesPath); err != nil {
		fmt.Fprintln(os.Stderr, "output-check:", err)
		os.Exit(1)
	}
}

const runtimeFile = "sing_box_runtime.template.json"

// Inspect the entire upload tree and read the exact JSON that will be published.
func readArtifactConfig(root string) ([]byte, error) {
	if err := pathcheck.CheckDirectory(root); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	if len(entries) != 2 || entries[0].Name() != "config" || !entries[0].IsDir() ||
		entries[1].Name() != "notices" || !entries[1].IsDir() {
		return nil, errors.New("runtime artifact must contain only the config and notices directories")
	}
	path := filepath.Join(root, "config", runtimeFile)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("runtime JSON must be a regular file")
	}
	return os.ReadFile(path)
}

// The published notices must be the maintained copies, with no extra files.
func checkArtifactNotices(root, sourceRoot string) error {
	dir := filepath.Join(root, "notices")
	sources := map[string]string{
		"notice.md":           "licenses/artifact_notice.md",
		"project_gpl_2.0.txt": "LICENSE",
		"gpl_3.0.txt":         "licenses/gpl_3.0.txt",
	}
	if err := checkFiles(dir, sources); err != nil {
		return err
	}
	for name, source := range sources {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		want, err := os.ReadFile(filepath.Join(sourceRoot, source))
		if err != nil {
			return err
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("artifact notice %q differs from %s", name, source)
		}
	}
	return nil
}

func check(artifactDir, compiler, sourceDir, examplesPath string) error {
	rulesDir := filepath.Join(artifactDir, "config")
	configData, err := readArtifactConfig(artifactDir)
	if err != nil {
		return fmt.Errorf("read runtime JSON: %w", err)
	}
	if err := checkArtifactNotices(artifactDir, "."); err != nil {
		return fmt.Errorf("check runtime notices: %w", err)
	}
	var config runtimeConfig
	if err := decodeFields(configData, &config); err != nil {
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

	if err := checkArtifactFiles(rulesDir, config); err != nil {
		return err
	}
	sources, err := loadSourceSets(sourceDir)
	if err != nil {
		return err
	}
	if err := checkPriority(sources.sets, sources.layers); err != nil {
		return err
	}
	sets, err := loadFinalSets(rulesDir, config.Route.RuleSet, sources.layers, func(input, output string) error {
		cmd := exec.Command(compiler, "rule-set", "decompile", input, "-o", output)
		cmd.Stderr = os.Stderr
		return cmd.Run()
	})
	if err != nil {
		return err
	}
	if err := checkPolicySets(sources.sets, sets); err != nil {
		return err
	}
	if err := checkDNSDomainRouting(config, sets); err != nil {
		return err
	}

	for name, set := range sets {
		fmt.Printf("Validated %s: %d unique matchers\n", name, set.Count())
	}
	fmt.Println("Final runtime JSON and SRS outputs satisfy route, IPv6, DNS, priority, reference, and uniqueness checks.")
	return nil
}

func checkRuntime(config runtimeConfig) error {
	if config.Log.Disabled || config.Log.Level != "warn" {
		return errors.New("runtime template must enable logging at warn level")
	}
	if err := checkPublicOutbounds(config.Outbounds, true); err != nil {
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
	for tag := range outbounds {
		if tag != "DIRECT" && tag != "PROXY" && !members[tag] {
			return fmt.Errorf("unused template outbound %q", tag)
		}
	}
	if len(config.Services) != 1 {
		return errors.New("expected one native API service")
	}
	api := config.Services[0]
	if api.Type != "api" || api.Listen != "127.0.0.1" || api.Port != 9090 || !api.Dashboard {
		return errors.New("native Dashboard must listen on 127.0.0.1:9090")
	}
	if config.Route.Resolver.Server != "dns-alidns" || config.Route.Resolver.Strategy != "ipv4_only" || !config.Route.AutoDetectInterface {
		return errors.New("route must use dns-alidns with ipv4_only for outbound resolution and detect the interface")
	}
	if config.DNS.ReverseMapping {
		return errors.New("disable DNS reverse_mapping to keep TUN routing independent of previous DNS answers")
	}
	if config.Route.Final != "PROXY" {
		return fmt.Errorf("route.final = %q, want PROXY", config.Route.Final)
	}
	if len(config.Inbounds) != 1 || config.Inbounds[0].Type != "tun" {
		return errors.New("runtime template must have exactly one TUN inbound")
	}
	tun := config.Inbounds[0]
	if !slices.Equal(tun.Address, []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}) {
		return errors.New("TUN must retain the template IPv4 and IPv6 addresses")
	}
	if tun.Tag != "tun-in" || !tun.AutoRoute || !tun.StrictRoute || tun.DNSMode != "native" || !slices.Equal(tun.DNSAddress, []string{"172.19.0.2"}) {
		return errors.New("tun-in must enable auto_route/strict_route and native DNS at 172.19.0.2")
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
	if err := decodeFields(data, &config); err != nil {
		return fmt.Errorf("parse outbound examples: %w", err)
	}
	if len(config.Outbounds) == 0 {
		return errors.New("outbound examples contain no outbounds")
	}
	return checkPublicOutbounds(config.Outbounds, false)
}

// Never print endpoint or credential values when a public placeholder changes.
func checkPublicOutbounds(outbounds []outboundSecurity, runtime bool) error {
	if err := checkOutboundTLS(outbounds); err != nil {
		return err
	}
	expected := map[string]exampleEndpoint{
		"anytls":      {Server: "anytls.example.invalid", Port: 443, Password: "REDACTED_ANYTLS_PASSWORD"},
		"shadowsocks": {Server: "ss.example.invalid", Port: 8388, Password: "REDACTED_SHADOWSOCKS_PASSWORD", Method: "chacha20-ietf-poly1305"},
		"vless":       {Server: "vless.example.invalid", Port: 443, UUID: "00000000-0000-4000-8000-000000000000", PacketEncoding: "xudp"},
	}
	for i, ob := range outbounds {
		if runtime && (ob.Tag == "PROXY" || ob.Tag == "DIRECT") {
			if !isPublicGroup(ob) {
				return fmt.Errorf("outbound %d differs from the public group", i+1)
			}
			continue
		}
		endpoint, ok := expected[ob.Type]
		if !ok {
			return fmt.Errorf("outbound %d differs from the public placeholder", i+1)
		}
		want := outboundSecurity{exampleEndpoint: endpoint, Type: ob.Type, Tag: "example-" + ob.Type}
		switch ob.Type {
		case "anytls":
			want.TLS.Enabled = true
			want.TLS.ServerName = endpoint.Server
			want.TLS.ALPN = []string{"h2", "http/1.1"}
			want.TLS.UTLS.Enabled = true
			want.TLS.UTLS.Fingerprint = "chrome"
			if !runtime {
				want.IdleInterval, want.IdleTimeout = "30s", "30s"
			}
		case "vless":
			want.TLS.Enabled = true
			want.TLS.ServerName = endpoint.Server
			want.TLS.ALPN = []string{"h2"}
			if !runtime {
				want.TLS.UTLS.Enabled = true
				want.TLS.UTLS.Fingerprint = "chrome"
			}
		}
		if !reflect.DeepEqual(ob, want) {
			return fmt.Errorf("outbound %d differs from the public placeholder", i+1)
		}
		delete(expected, ob.Type)
	}
	if len(expected) != 0 {
		return errors.New("missing public outbound example")
	}
	return nil
}

func isPublicGroup(ob outboundSecurity) bool {
	want := outboundSecurity{Tag: ob.Tag}
	switch ob.Tag {
	case "DIRECT":
		want.Type = "direct"
	case "PROXY":
		want.Type = "selector"
		allowed := []string{"example-anytls", "example-shadowsocks", "example-vless"}
		if len(ob.Members) != len(allowed) || !slices.Contains(ob.Members, ob.Default) {
			return false
		}
		for _, tag := range allowed {
			if !slices.Contains(ob.Members, tag) {
				return false
			}
		}
		want.Members, want.Default = ob.Members, ob.Default
	default:
		return false
	}
	return reflect.DeepEqual(ob, want)
}

func checkOutboundTLS(outbounds []outboundSecurity) error {
	for i, outbound := range outbounds {
		if (outbound.Type == "anytls" || outbound.Type == "vless") && !outbound.TLS.Enabled {
			return fmt.Errorf("outbound %d must enable TLS", i+1)
		}
		if outbound.TLS.Insecure {
			return fmt.Errorf("outbound %d disables TLS certificate verification", i+1)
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

type compilerInputs struct {
	sets   map[string]ruleset.Sets
	layers adblock.Layers
}

// Decode each source and packaged rule set once. Only domain rejects may
// contain logic. Keep each exclusion separate from its enclosing match.
func readMatchers(file, tag string) (ruleset.Sets, adblock.Layers, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	source, err := ruleset.Decode(data, ruleset.GeneratedVersion)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", file, err)
	}
	if tag == "upstream-reject-domain" && len(source.Rules) > 0 {
		if len(source.Rules) != 1 {
			return nil, nil, fmt.Errorf("%s: unexpected independent reject rules", file)
		}
		layers, err := readLayers(source.Rules[0])
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", tag, err)
		}
		return layers[0], layers, nil
	}
	set := ruleset.NewSets()
	for _, rule := range source.Rules {
		kind, values, err := rule.Matcher()
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", file, err)
		}
		for _, value := range values {
			if err := addUnique(set, kind, value, file); err != nil {
				return nil, nil, err
			}
		}
	}
	return set, nil, nil
}

// Validate the complete expression, including every operator, inversion,
// label boundary and child count. A flat block list has a single level.
func readLayers(rule ruleset.Rule) (adblock.Layers, error) {
	var layers adblock.Layers
	for {
		depth := len(layers)
		leaf := rule
		more := rule.Mode == "and"
		switch {
		case depth >= 4:
			return nil, errors.New("too many reject levels")
		case more && len(rule.Rules) == 2 && rule.Invert == (depth > 0):
			leaf = rule.Rules[0]
		case depth > 0 && rule.Mode == "or" && rule.Invert && len(rule.Rules) == 1:
			leaf = rule.Rules[0]
		case depth == 0 && rule.Type == "":
		default:
			return nil, errors.New("invalid logical reject expression")
		}
		if len(leaf.DomainSuffix) == 0 {
			return nil, errors.New("expected domain suffixes")
		}
		level := ruleset.NewSets()
		for _, v := range leaf.DomainSuffix {
			if err := addUnique(level, "domain_suffix", v, "reject level"); err != nil {
				return nil, err
			}
			if depth > 0 && !layers[depth-1].Covers("domain_suffix", v) {
				return nil, errors.New("unrelated exception or override")
			}
			if depth > 0 {
				if _, same := layers[depth-1]["domain_suffix"][v]; same {
					return nil, errors.New("cancelled reject level")
				}
			}
		}
		level.Compact()
		if level.Count() != len(leaf.DomainSuffix) {
			return nil, errors.New("redundant reject suffixes")
		}
		layers = append(layers, level)
		if !more {
			return layers, nil
		}
		rule = rule.Rules[1]
	}
}

// Decode the validated artifact files in a fresh directory. A previous build's
// JSON must never stand in for the SRS files being published.
func loadFinalSets(dir string, refs []setReference, expected adblock.Layers, decompile func(input, output string) error) (map[string]ruleset.Sets, error) {
	if err := pathcheck.EnsureDirectory("work"); err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp("work", "output_check_")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	sets := make(map[string]ruleset.Sets, len(refs))
	for _, ref := range refs {
		input := filepath.Join(dir, policy.FileStem(ref.Tag)+".srs")
		output := filepath.Join(scratch, policy.FileStem(ref.Tag)+".json")
		if err := decompile(input, output); err != nil {
			return nil, fmt.Errorf("decompile %s: %w", input, err)
		}
		set, layers, err := readMatchers(output, ref.Tag)
		if err != nil {
			return nil, err
		}
		if ref.Tag == "upstream-reject-domain" && !reflect.DeepEqual(expected, layers) {
			return nil, errors.New("compiled domain rejects differ from their source expression")
		}
		if set.Count() == 0 {
			return nil, fmt.Errorf("empty SRS output %q must not be published", ref.Tag)
		}
		sets[ref.Tag] = set
	}
	return sets, nil
}

func loadSourceSets(dir string) (*compilerInputs, error) {
	expected := make(map[string]policy.RuleSet)
	for _, spec := range policy.RuleSets() {
		expected[spec.Stem+".json"] = spec
	}
	if err := checkFiles(dir, expected); err != nil {
		return nil, fmt.Errorf("compiler inputs: %w", err)
	}
	inputs := &compilerInputs{sets: make(map[string]ruleset.Sets, len(expected))}
	for name, src := range expected {
		path := filepath.Join(dir, name)
		set, layers, err := readMatchers(path, src.Tag)
		if err != nil {
			return nil, err
		}
		for kind, values := range set {
			if len(values) > 0 && !slices.Contains(src.Family.Matchers, kind) {
				return nil, fmt.Errorf("%s contains unexpected %s matchers", src.Tag, kind)
			}
		}
		// The filter importer supports IPv4 hosts only. The binary compiler
		// may coalesce adjacent hosts, so enforce this on source JSON.
		switch src.Tag {
		case "upstream-reject-ip":
			for value := range set["ip_cidr"] {
				if !strings.HasSuffix(value, "/32") {
					return nil, fmt.Errorf("%s requires IPv4 host prefixes", src.Tag)
				}
			}
		case "upstream-reject-port":
			if set.Count() != 0 {
				return nil, fmt.Errorf("%s has no port source", src.Tag)
			}
		}
		if len(layers) > 0 {
			inputs.layers = layers
		} else {
			before := set.Count()
			set.Compact()
			if removed := before - set.Count(); removed != 0 {
				return nil, fmt.Errorf("%s contains %d redundant matchers", src.Tag, removed)
			}
		}
		inputs.sets[src.Tag] = set
	}
	return inputs, nil
}

func checkPriority(sets map[string]ruleset.Sets, layers adblock.Layers) error {
	order := policy.ActionGroups()
	for _, family := range policy.Families() {
		for i, group := range order {
			tag := group + "-" + family.Name
			for _, earlier := range order[:i] {
				higher := earlier + "-" + family.Name
				if family.Name == "ip" {
					if overlapsIPv4(sets[tag]["ip_cidr"], sets[higher]["ip_cidr"]) {
						return fmt.Errorf("%s contains IP addresses already matched by %s", tag, higher)
					}
					continue
				}
				if higher == "upstream-reject-domain" && len(layers) > 0 {
					for kind, values := range sets[tag] {
						for value := range values {
							if layers.Covers(kind, value) {
								return fmt.Errorf("%s contains %s covered by %s", tag, kind, higher)
							}
						}
					}
					continue
				}
				if kind, value, found := firstCovered(sets[tag], sets[higher]); found {
					return fmt.Errorf("%s matcher %s=%q is covered by %s", tag, kind, value, higher)
				}
			}
		}
	}
	return nil
}

// Compare each compiled set to the exact input used by the compiler.
func checkPolicySets(sources, outputs map[string]ruleset.Sets) error {
	for tag, source := range sources {
		output, exists := outputs[tag]
		if source.Count() == 0 {
			if exists {
				return fmt.Errorf("unexpected %s.srs for empty input", tag)
			}
			continue
		}
		if !exists {
			return fmt.Errorf("missing %s.srs", tag)
		}
		if !sameMatchersExceptCIDR(source, output) || !sameCIDRUnion(source["ip_cidr"], output["ip_cidr"]) {
			return fmt.Errorf("%s.srs differs from its compiler input: %s", tag, matcherDifferenceSummary(source, output))
		}
	}
	return nil
}

func firstCovered(lower, higher ruleset.Sets) (string, string, bool) {
	for kind, values := range lower {
		for value := range values {
			if matcherCovered(kind, value, higher) {
				return kind, value, true
			}
		}
	}
	return "", "", false
}

func sameMatchersExceptCIDR(left, right ruleset.Sets) bool {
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
	return slices.Equal(cidrRanges(left), cidrRanges(right))
}

// Clipping must remove all shared addresses, including a higher-priority
// host or subnet nested inside a broader lower-priority prefix.
func overlapsIPv4(left, right map[string]struct{}) bool {
	if len(left) == 0 || len(right) == 0 {
		return false
	}
	a, b := cidrRanges(left), cidrRanges(right)
	for len(a) > 0 && len(b) > 0 {
		switch {
		case a[0].end < b[0].start:
			a = a[1:]
		case b[0].end < a[0].start:
			b = b[1:]
		default:
			return true
		}
	}
	return false
}

func cidrRanges(values map[string]struct{}) []ipRange {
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
	return merged
}

func checkDNSDomainRouting(config runtimeConfig, outputs map[string]ruleset.Sets) error {
	if !outputs["custom-direct-port"].Covers("port", "123") && !outputs["custom-reject-port"].Covers("port", "123") {
		return errors.New("custom-direct-port must include destination port 123 unless custom reject covers the entire port")
	}
	var declarations []string
	dns := []dnsRule{
		{QueryType: []string{"AAAA"}, Action: "predefined", Rcode: "NOERROR"},
	}
	routes := []routeRule{
		{Action: "hijack-dns", IPCIDR: []string{"172.19.0.2/32"}, Port: []uint16{53}},
		{Action: "reject", IPCIDR: []string{"::/0"}},
	}
	// DNS final serves upstream proxy domains. Keep the domain route for
	// destinations supplied by name, ahead of IP and port fallbacks.
	for _, stage := range policy.Routes() {
		var tags []string
		for _, tag := range stage.Tags {
			if outputs[tag].Count() == 0 {
				continue
			}
			declarations = append(declarations, tag)
			tags = append(tags, tag)
			if !strings.HasSuffix(tag, "-domain") || tag == "upstream-proxy-domain" {
				continue
			}
			rule := dnsRule{RuleSet: []string{tag}, Action: "route"}
			switch stage.Action {
			case "reject":
				rule.Action, rule.Method, rule.NoDrop = "reject", "default", true
			case "direct":
				rule.Server = "dns-alidns"
			case "proxy":
				rule.Server = "dns-cloudflare"
			}
			dns = append(dns, rule)
		}
		if len(tags) == 0 {
			continue
		}
		rule := routeRule{RuleSet: tags, Action: "reject"}
		if stage.Action != "reject" {
			rule.Action, rule.Outbound = "route", strings.ToUpper(stage.Action)
		}
		routes = append(routes, rule)
	}
	var actual []string
	for _, ref := range config.Route.RuleSet {
		actual = append(actual, ref.Tag)
	}
	if len(outputs) != len(declarations) || !slices.Equal(actual, declarations) {
		return fmt.Errorf("rule-set declarations must match non-empty policy sets in order: got %v, want %v", actual, declarations)
	}
	for i, rule := range config.DNS.Rules {
		if rule.Race {
			return errors.New("DNS race rules cannot be used with first-match source priority")
		}
		if i > 0 && len(rule.RuleSet) == 0 {
			return errors.New("DNS policy rules must reference a policy rule-set")
		}
	}
	if !slices.EqualFunc(config.DNS.Rules, dns, func(a, b dnsRule) bool { return reflect.DeepEqual(a, b) }) {
		return fmt.Errorf("unsupported DNS policy action/server or incorrect custom-first reject > direct > proxy order: got %v, want %v", config.DNS.Rules, dns)
	}
	// Compare complete rules. A port or IP condition on a policy rule can
	// silently narrow its match even when the action order is correct.
	if len(routes) != len(config.Route.Rules) {
		return fmt.Errorf("unsupported route action/outbound or missing policy: got %d rules, want %d", len(config.Route.Rules), len(routes))
	}
	for i, want := range routes {
		if got := config.Route.Rules[i]; !reflect.DeepEqual(got, want) {
			return fmt.Errorf("route rule %d violates custom reject > direct > proxy or upstream domain > IP > port order: got %+v, want %+v", i, got, want)
		}
	}
	return nil
}

var ruleSetTagPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func validateRuleSetReference(ref setReference) (string, error) {
	if !ruleSetTagPattern.MatchString(ref.Tag) || ref.Type != "local" || ref.Format != "binary" {
		return "", fmt.Errorf("invalid local binary rule-set reference: %+v", ref)
	}
	name := policy.FileStem(ref.Tag) + ".srs"
	wantPath := "config/" + name
	if ref.Path != wantPath {
		return "", fmt.Errorf("rule-set %q path = %q, want %q", ref.Tag, ref.Path, wantPath)
	}
	return name, nil
}

func checkArtifactFiles(dir string, config runtimeConfig) error {
	expected := map[string]struct{}{runtimeFile: {}}
	for _, ref := range config.Route.RuleSet {
		name, err := validateRuleSetReference(ref)
		if err != nil {
			return err
		}
		if _, exists := expected[name]; exists {
			return fmt.Errorf("duplicate rule-set tag %q", ref.Tag)
		}
		expected[name] = struct{}{}
	}
	return checkFiles(dir, expected)
}

// Require exactly the expected nonempty regular files in a real directory.
func checkFiles[T any](dir string, expected map[string]T) error {
	if err := pathcheck.CheckDirectory(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	actual := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if _, ok := expected[entry.Name()]; !ok {
			return fmt.Errorf("unexpected file %q", entry.Name())
		}
		entryPath := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(entryPath)
		if err != nil {
			return fmt.Errorf("inspect entry %q: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unexpected non-regular entry %q", entry.Name())
		}
		if info.Size() == 0 {
			return fmt.Errorf("empty file %q", entry.Name())
		}
		actual[entry.Name()] = struct{}{}
	}
	for name := range expected {
		if _, ok := actual[name]; !ok {
			return fmt.Errorf("missing expected file %q", name)
		}
	}
	return nil
}

func addUnique(sets ruleset.Sets, kind, value, setName string) error {
	// Decompilation can abbreviate IPv4 host prefixes.
	if kind == "ip_cidr" {
		if addr, err := netip.ParseAddr(value); err == nil && addr.Is4() {
			value += "/32"
		}
	}
	canonical, err := ruleset.Normalize(kind, value)
	if err != nil {
		return fmt.Errorf("%s: %w", setName, err)
	}
	if canonical != value {
		return fmt.Errorf("%s contains noncanonical %s matcher %q", setName, kind, value)
	}
	if _, exists := sets[kind][value]; exists {
		return fmt.Errorf("%s contains duplicate %s matcher %q", setName, kind, value)
	}
	sets[kind][value] = struct{}{}
	return nil
}

func matcherDifferenceSummary(want, got ruleset.Sets) string {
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

func matcherCovered(kind, value string, higher ruleset.Sets) bool {
	if kind != "port_range" && kind != "source_port_range" {
		return higher.Covers(kind, value)
	}
	start, end, valid := ruleset.ParsePortRange(value)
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
		low, high, valid := ruleset.ParsePortRange(raw)
		if valid && start <= high && low <= end {
			return true
		}
	}
	return false
}
