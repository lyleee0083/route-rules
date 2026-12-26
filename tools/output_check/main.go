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

	"github.com/lyleee0083/route-rules/internal/domain_match"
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
		Resolver            string         `json:"default_domain_resolver"`
		AutoDetectInterface bool           `json:"auto_detect_interface"`
		RuleSet             []setReference `json:"rule_set"`
		Rules               []routeRule    `json:"rules"`
		Final               string         `json:"final"`
	} `json:"route"`
}

type matcherSets map[string]map[string]struct{}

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
	if err := pathcheck.CheckDirectory(dir); err != nil {
		return err
	}
	sources := map[string]string{
		"notice.md":           "licenses/artifact_notice.md",
		"project_gpl_2.0.txt": "LICENSE",
		"gpl_3.0.txt":         "licenses/gpl_3.0.txt",
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != len(sources) {
		return errors.New("artifact notices must contain exactly the maintained notice and license files")
	}
	for _, entry := range entries {
		source, ok := sources[entry.Name()]
		if !ok {
			return fmt.Errorf("unexpected artifact notice %q", entry.Name())
		}
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("artifact notice %q must be a regular file", entry.Name())
		}
		got, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		want, err := os.ReadFile(filepath.Join(sourceRoot, source))
		if err != nil {
			return err
		}
		if len(want) == 0 || !slices.Equal(got, want) {
			return fmt.Errorf("artifact notice %q differs from %s", entry.Name(), source)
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
	sets, err := loadFinalSets(rulesDir, config.Route.RuleSet, func(input, output string) error {
		cmd := exec.Command(compiler, "rule-set", "decompile", input, "-o", output)
		cmd.Stderr = os.Stderr
		return cmd.Run()
	})
	if err != nil {
		return err
	}
	sources, err := loadSourceSets(sourceDir)
	if err != nil {
		return err
	}
	if err := checkPriority(sources); err != nil {
		return err
	}
	if err := checkPolicySets(sources, sets); err != nil {
		return err
	}
	if err := checkDNSDomainRouting(config, sets); err != nil {
		return err
	}

	for name, set := range sets {
		fmt.Printf("Validated %s: %d unique matchers\n", name, set.count())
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
	if config.Route.Resolver != "dns-alidns" || !config.Route.AutoDetectInterface {
		return errors.New("route must use dns-alidns for outbound resolution and detect the interface")
	}
	if !config.DNS.ReverseMapping {
		return errors.New("DNS reverse_mapping must be enabled so resolved IP connections can use domain route policy")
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

// The compiler emits one matcher kind per headless rule. Flattening a
// conjunction (for example, domain AND port) would change its meaning.
func readMatchers(file string) (matcherSets, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	source, err := ruleset.Decode(data, ruleset.GeneratedVersion)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	set := newMatcherSets()
	for i, rule := range source.Rules {
		kind, values, err := rule.Matcher()
		if err != nil {
			return nil, fmt.Errorf("%s rule %d: %w", file, i, err)
		}
		for _, value := range values {
			if err := addUnique(set, kind, value, file); err != nil {
				return nil, err
			}
		}
	}
	return set, nil
}

// Decode the validated artifact files in a fresh directory. A previous build's
// JSON must never stand in for the SRS files being published.
func loadFinalSets(dir string, refs []setReference, decompile func(input, output string) error) (map[string]matcherSets, error) {
	if err := pathcheck.EnsureDirectory("work"); err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp("work", "output_check_")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	sets := make(map[string]matcherSets, len(refs))
	for _, ref := range refs {
		input := filepath.Join(dir, policy.FileStem(ref.Tag)+".srs")
		output := filepath.Join(scratch, policy.FileStem(ref.Tag)+".json")
		if err := decompile(input, output); err != nil {
			return nil, fmt.Errorf("decompile %s: %w", input, err)
		}
		set, err := readMatchers(output)
		if err != nil {
			return nil, err
		}
		if set.count() == 0 {
			return nil, fmt.Errorf("empty SRS output %q must not be published", ref.Tag)
		}
		sets[ref.Tag] = set
	}
	return sets, nil
}

func loadSourceSets(dir string) (map[string]matcherSets, error) {
	sets := make(map[string]matcherSets)
	for _, group := range policy.ActionGroups() {
		for _, family := range policy.Families() {
			tag := group + "-" + family.Name
			set, err := readMatchers(filepath.Join(dir, policy.FileStem(tag)+".json"))
			if err != nil {
				return nil, err
			}
			for kind, values := range set {
				if len(values) > 0 && !slices.Contains(family.Matchers, kind) {
					return nil, fmt.Errorf("%s contains unexpected %s matchers", tag, kind)
				}
			}
			sets[tag] = set
		}
	}
	return sets, nil
}

func checkPriority(sets map[string]matcherSets) error {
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
				if kind, value, found := firstCovered(sets[tag], sets[higher]); found {
					return fmt.Errorf("%s matcher %s=%q is covered by %s", tag, kind, value, higher)
				}
			}
		}
	}
	return nil
}

// Compare each compiled set to the exact input used by the compiler.
func checkPolicySets(sources, outputs map[string]matcherSets) error {
	for tag, source := range sources {
		output, exists := outputs[tag]
		if source.count() == 0 {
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

func checkDNSDomainRouting(config runtimeConfig, outputs map[string]matcherSets) error {
	if _, ok := outputs["custom-direct-port"]["port"]["123"]; !ok && !matcherCovered("port", "123", outputs["custom-reject-port"]) {
		return errors.New("custom-direct-port must include destination port 123 unless custom reject covers the entire port")
	}
	var declarations []string
	dns := []dnsRule{
		{QueryType: []string{"AAAA"}, Action: "predefined", Rcode: "NOERROR"},
	}
	routes := []routeRule{
		{Action: "hijack-dns", IPCIDR: []string{"172.19.0.2/32"}, Port: []uint16{53}},
		{Action: "reject", IPCIDR: []string{"::/0"}},
		{Action: "sniff"},
	}
	// Each domain tag is declared once and referenced by both policies.
	for _, stage := range policy.Routes() {
		var tags []string
		for _, tag := range stage.Tags {
			if outputs[tag].count() == 0 {
				continue
			}
			declarations = append(declarations, tag)
			tags = append(tags, tag)
			if !strings.HasSuffix(tag, "-domain") {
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
	if err := pathcheck.CheckDirectory(dir); err != nil {
		return fmt.Errorf("inspect Artifact directory %q: %w", dir, err)
	}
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
		if info.Size() == 0 {
			return fmt.Errorf("empty runtime artifact file %q", entry.Name())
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
