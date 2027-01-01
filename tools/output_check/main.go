package main

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/lyleee0083/route-rules/internal/ad_block"
	"github.com/lyleee0083/route-rules/internal/mrs_domain"
	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

const (
	runtimeFile   = "mihomo_runtime.template.yaml"
	alidnsURL     = "https://223.5.5.5/dns-query#disable-ipv6=true"
	cloudflareURL = "https://1.1.1.1/dns-query#PROXY&disable-ipv6=true"
)

type providerConfig struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	Format   string `yaml:"format"`
	Path     string `yaml:"path"`
}

type orderedMap[V any] struct {
	Keys   []string
	Values map[string]V
}

func (o *orderedMap[V]) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("expected YAML mapping")
	}
	o.Keys = make([]string, 0, len(value.Content)/2)
	o.Values = make(map[string]V, len(value.Content)/2)
	for i := 0; i+1 < len(value.Content); i += 2 {
		key := value.Content[i].Value
		if _, exists := o.Values[key]; exists {
			return fmt.Errorf("duplicate YAML key %q", key)
		}
		var item V
		raw, err := yaml.Dump(value.Content[i+1])
		if err != nil {
			return err
		}
		if err := yaml.Load(raw, &item, yaml.WithKnownFields(), yaml.WithUniqueKeys()); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		o.Keys = append(o.Keys, key)
		o.Values[key] = item
	}
	return nil
}

type proxySecurity struct {
	Name                     string   `yaml:"name"`
	Type                     string   `yaml:"type"`
	Server                   string   `yaml:"server"`
	Port                     uint16   `yaml:"port"`
	Password                 string   `yaml:"password"`
	Cipher                   string   `yaml:"cipher"`
	UUID                     string   `yaml:"uuid"`
	UDP                      bool     `yaml:"udp"`
	PacketEncoding           string   `yaml:"packet-encoding"`
	TLS                      bool     `yaml:"tls"`
	SkipCertVerify           bool     `yaml:"skip-cert-verify"`
	SNI                      string   `yaml:"sni"`
	ServerName               string   `yaml:"servername"`
	ALPN                     []string `yaml:"alpn"`
	ClientFingerprint        string   `yaml:"client-fingerprint"`
	IdleSessionCheckInterval int      `yaml:"idle-session-check-interval"`
	IdleSessionTimeout       int      `yaml:"idle-session-timeout"`
	MinIdleSession           int      `yaml:"min-idle-session"`
}

type proxyGroup struct {
	Name    string   `yaml:"name"`
	Type    string   `yaml:"type"`
	Proxies []string `yaml:"proxies"`
}

type runtimeConfig struct {
	Mode                   string `yaml:"mode"`
	LogLevel               string `yaml:"log-level"`
	IPv6                   bool   `yaml:"ipv6"`
	FindProcessMode        string `yaml:"find-process-mode"`
	ExternalController     string `yaml:"external-controller"`
	ExternalUI             string `yaml:"external-ui"`
	Secret                 string `yaml:"secret"`
	ExternalControllerCors struct {
		AllowOrigins        []string `yaml:"allow-origins"`
		AllowPrivateNetwork bool     `yaml:"allow-private-network"`
	} `yaml:"external-controller-cors"`
	Sniffer struct {
		Enable bool `yaml:"enable"`
	} `yaml:"sniffer"`
	Tun struct {
		Enable              bool     `yaml:"enable"`
		Stack               string   `yaml:"stack"`
		AutoRoute           bool     `yaml:"auto-route"`
		StrictRoute         bool     `yaml:"strict-route"`
		AutoDetectInterface bool     `yaml:"auto-detect-interface"`
		DNSMode             string   `yaml:"dns-mode"`
		DNSHijack           []string `yaml:"dns-hijack"`
		Inet6Address        []string `yaml:"inet6-address"`
	} `yaml:"tun"`
	DNS struct {
		Enable                       bool                 `yaml:"enable"`
		IPv6                         bool                 `yaml:"ipv6"`
		EnhancedMode                 string               `yaml:"enhanced-mode"`
		CacheAlgorithm               string               `yaml:"cache-algorithm"`
		CacheMaxSize                 int                  `yaml:"cache-max-size"`
		DefaultNameserver            []string             `yaml:"default-nameserver"`
		DirectNameserver             []string             `yaml:"direct-nameserver"`
		DirectNameserverFollowPolicy bool                 `yaml:"direct-nameserver-follow-policy"`
		ProxyServerNameserver        []string             `yaml:"proxy-server-nameserver"`
		Nameserver                   []string             `yaml:"nameserver"`
		NameserverPolicy             orderedMap[[]string] `yaml:"nameserver-policy"`
	} `yaml:"dns"`
	Proxies       []proxySecurity            `yaml:"proxies"`
	ProxyGroups   []proxyGroup               `yaml:"proxy-groups"`
	RuleProviders orderedMap[providerConfig] `yaml:"rule-providers"`
	Rules         []string                   `yaml:"rules"`
}

func decodeStrictYAML(data []byte, dst any) error {
	return yaml.Load(data, dst, yaml.WithKnownFields(), yaml.WithUniqueKeys())
}

func main() {
	artifactDir := flag.String("artifact-dir", "dist", "Runtime artifact root containing config/ and notices/")
	mihomoBin := flag.String("mihomo", "work/mihomo/mihomo", "Verified Mihomo executable used for this build")
	sourceDir := flag.String("source-dir", "work/rule_sets", "Directory containing merged intermediate provider inputs")
	examplesPath := flag.String("examples", "", "Optional outbound example YAML to check for disabled TLS verification")
	flag.Parse()

	if err := check(*artifactDir, *mihomoBin, *sourceDir, *examplesPath); err != nil {
		fmt.Fprintln(os.Stderr, "output-check:", err)
		os.Exit(1)
	}
}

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
		return nil, errors.New("runtime YAML must be a regular file")
	}
	return os.ReadFile(path)
}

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

func check(artifactDir, mihomoBin, sourceDir, examplesPath string) error {
	rulesDir := filepath.Join(artifactDir, "config")
	configData, err := readArtifactConfig(artifactDir)
	if err != nil {
		return fmt.Errorf("read runtime YAML: %w", err)
	}
	if err := checkArtifactNotices(artifactDir, "."); err != nil {
		return fmt.Errorf("check runtime notices: %w", err)
	}
	var config runtimeConfig
	if err := decodeStrictYAML(configData, &config); err != nil {
		return fmt.Errorf("parse runtime YAML: %w", err)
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

	sources, err := loadSourceInputs(sourceDir)
	if err != nil {
		return err
	}
	if err := checkPriority(sources); err != nil {
		return err
	}
	if err := checkRoutingAndDNS(config, sources); err != nil {
		return err
	}
	if err := verifyPackagedProviders(rulesDir, sourceDir, config, sources, func(behavior, input, output string) error {
		cmd := exec.Command(mihomoBin, "convert-ruleset", behavior, "mrs", input, output)
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}); err != nil {
		return err
	}

	for _, name := range config.RuleProviders.Keys {
		fmt.Printf("Validated %s: %d rules\n", name, sources.counts[name])
	}
	fmt.Println("Final Mihomo runtime YAML and rule providers satisfy route, IPv6, DNS, priority, reference, and uniqueness checks.")
	return nil
}

func checkRuntime(config runtimeConfig) error {
	if config.Mode != "rule" {
		return fmt.Errorf("mode = %q, want rule", config.Mode)
	}
	if config.LogLevel != "warning" {
		return fmt.Errorf("log-level = %q, want warning", config.LogLevel)
	}
	if !config.IPv6 {
		return errors.New("top-level ipv6 must be true so TUN intercepts and rejects IPv6 traffic")
	}
	if config.FindProcessMode != "off" {
		return fmt.Errorf("find-process-mode = %q, want off", config.FindProcessMode)
	}
	if config.ExternalController != "127.0.0.1:9090" || config.ExternalUI != "ui" || config.Secret != "" {
		return errors.New("external-controller must listen on 127.0.0.1:9090 with external-ui: ui and no secret")
	}
	if !slices.Equal(config.ExternalControllerCors.AllowOrigins, []string{"http://127.0.0.1:9090"}) || config.ExternalControllerCors.AllowPrivateNetwork {
		return errors.New("external-controller-cors must restrict origins to http://127.0.0.1:9090 with allow-private-network: false")
	}
	if config.Sniffer.Enable {
		return errors.New("sniffer must remain disabled to keep TUN routing independent of client payload inspection")
	}
	tun := config.Tun
	if !tun.Enable || tun.Stack != "mips" || !tun.AutoRoute || !tun.StrictRoute || !tun.AutoDetectInterface ||
		tun.DNSMode != "native" || !slices.Equal(tun.DNSHijack, []string{"198.18.0.2:53"}) ||
		!slices.Equal(tun.Inet6Address, []string{"fdfe:dcba:9876::1/126"}) {
		return errors.New("tun must enable mips stack, auto-route, strict-route, auto-detect-interface, native dns-mode, 198.18.0.2:53 hijack, and template IPv6 address")
	}
	dns := config.DNS
	if !dns.Enable || dns.IPv6 || dns.EnhancedMode != "normal" {
		return errors.New("dns must be enabled with ipv6: false and enhanced-mode: normal")
	}
	if dns.CacheAlgorithm != "arc" || dns.CacheMaxSize != 65535 {
		return errors.New("dns cache must use arc algorithm with cache-max-size 65535")
	}
	if !slices.Equal(dns.DefaultNameserver, []string{alidnsURL}) ||
		!slices.Equal(dns.DirectNameserver, []string{alidnsURL}) ||
		dns.DirectNameserverFollowPolicy ||
		!slices.Equal(dns.ProxyServerNameserver, []string{alidnsURL}) ||
		!slices.Equal(dns.Nameserver, []string{cloudflareURL}) {
		return errors.New("dns servers must use direct IPv4-only AliDNS DoH for bootstrap/direct/proxy-server and Cloudflare DoH via PROXY as default")
	}
	if err := checkPublicProxies(config.Proxies, true); err != nil {
		return err
	}
	if len(config.ProxyGroups) != 1 {
		return errors.New("runtime template must declare exactly one PROXY selector group")
	}
	group := config.ProxyGroups[0]
	allowed := []string{"example-anytls", "example-shadowsocks", "example-vless"}
	if group.Name != "PROXY" || group.Type != "select" || len(group.Proxies) != len(allowed) {
		return errors.New("PROXY group must be a select group containing all public example proxies")
	}
	for _, member := range allowed {
		if !slices.Contains(group.Proxies, member) {
			return errors.New("PROXY group is missing a public example proxy")
		}
	}
	return nil
}

func checkOutboundExamples(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read outbound examples: %w", err)
	}
	var config struct {
		Proxies []proxySecurity `yaml:"proxies"`
	}
	if err := decodeStrictYAML(data, &config); err != nil {
		return fmt.Errorf("parse outbound examples: %w", err)
	}
	if len(config.Proxies) == 0 {
		return errors.New("outbound examples contain no proxies")
	}
	return checkPublicProxies(config.Proxies, false)
}

// Never print endpoint or credential values when a public placeholder changes.
func checkPublicProxies(proxies []proxySecurity, runtime bool) error {
	if err := checkProxyTLS(proxies); err != nil {
		return err
	}
	expected := map[string]proxySecurity{
		"anytls": {
			Name:              "example-anytls",
			Type:              "anytls",
			Server:            "anytls.example.invalid",
			Port:              443,
			Password:          "REDACTED_ANYTLS_PASSWORD",
			SNI:               "anytls.example.invalid",
			ALPN:              []string{"h2", "http/1.1"},
			ClientFingerprint: "chrome",
			UDP:               true,
		},
		"ss": {
			Name:     "example-shadowsocks",
			Type:     "ss",
			Server:   "ss.example.invalid",
			Port:     8388,
			Cipher:   "chacha20-ietf-poly1305",
			Password: "REDACTED_SHADOWSOCKS_PASSWORD",
			UDP:      true,
		},
		"vless": {
			Name:           "example-vless",
			Type:           "vless",
			Server:         "vless.example.invalid",
			Port:           443,
			UUID:           "00000000-0000-4000-8000-000000000000",
			UDP:            true,
			PacketEncoding: "xudp",
			TLS:            true,
			ServerName:     "vless.example.invalid",
			ALPN:           []string{"h2"},
		},
	}
	if !runtime {
		a := expected["anytls"]
		a.IdleSessionCheckInterval = 30
		a.IdleSessionTimeout = 30
		a.MinIdleSession = 0
		expected["anytls"] = a

		v := expected["vless"]
		v.ClientFingerprint = "chrome"
		expected["vless"] = v
	}
	for i, p := range proxies {
		want, ok := expected[p.Type]
		if !ok || !reflect.DeepEqual(p, want) {
			return fmt.Errorf("proxy %d differs from the public placeholder", i+1)
		}
		delete(expected, p.Type)
	}
	if len(expected) != 0 {
		return errors.New("missing public proxy example")
	}
	return nil
}

func checkProxyTLS(proxies []proxySecurity) error {
	for i, p := range proxies {
		if p.Type == "vless" && !p.TLS {
			return fmt.Errorf("proxy %d must enable TLS", i+1)
		}
		if p.SkipCertVerify {
			return fmt.Errorf("proxy %d disables TLS certificate verification", i+1)
		}
	}
	return nil
}

func checkArtifactFiles(rulesDir string, config runtimeConfig) error {
	specs := providerSpecMap()
	expected := map[string]bool{runtimeFile: true}
	for _, name := range config.RuleProviders.Keys {
		spec, ok := specs[name]
		if !ok {
			return fmt.Errorf("unknown rule-provider %q", name)
		}
		prov := config.RuleProviders.Values[name]
		wantPath := "config/" + spec.FileName()
		if prov.Type != "file" || prov.Behavior != spec.Behavior || prov.Format != spec.Format || prov.Path != wantPath {
			return fmt.Errorf("rule-provider %q must be type=file behavior=%s format=%s path=%s", name, spec.Behavior, spec.Format, wantPath)
		}
		expected[spec.FileName()] = true
	}
	if err := checkFiles(rulesDir, expected); err != nil {
		return err
	}
	for name := range expected {
		info, err := os.Lstat(filepath.Join(rulesDir, name))
		if err != nil {
			return err
		}
		if info.Size() == 0 {
			return fmt.Errorf("empty artifact file %s", name)
		}
	}
	return nil
}

func checkFiles[V any](dir string, expected map[string]V) error {
	if err := pathcheck.CheckDirectory(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	found := make(map[string]bool, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if _, ok := expected[name]; !ok {
			return fmt.Errorf("unexpected file %q in %s", name, dir)
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected regular file for %s", filepath.Join(dir, name))
		}
		found[name] = true
	}
	for name := range expected {
		if !found[name] {
			return fmt.Errorf("missing expected file %q in %s", name, dir)
		}
	}
	return nil
}

type sourceInputs struct {
	providerSets   map[string]ruleset.Sets
	classicalLines map[string][]string
	counts         map[string]int
	groups         map[string]ruleset.Sets // combined per action group & family (group+"-"+family)
	layers         adblock.Layers
}

func loadSourceInputs(dir string) (*sourceInputs, error) {
	specs := policy.Providers()
	expected := make(map[string]policy.ProviderSpec, len(specs))
	for _, spec := range specs {
		expected[spec.Stem+".txt"] = spec
	}
	if err := checkFiles(dir, expected); err != nil {
		return nil, fmt.Errorf("provider inputs: %w", err)
	}
	inputs := &sourceInputs{
		providerSets:   make(map[string]ruleset.Sets, len(specs)),
		classicalLines: make(map[string][]string),
		counts:         make(map[string]int, len(specs)),
		groups:         make(map[string]ruleset.Sets),
	}
	for _, group := range policy.ActionGroups() {
		for _, fam := range policy.Families() {
			inputs.groups[group+"-"+fam.Name] = ruleset.NewSets()
		}
	}

	layerSets := make([]ruleset.Sets, 4)
	for _, spec := range specs {
		path := filepath.Join(dir, spec.Stem+".txt")
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		switch spec.Role {
		case "reject-layer":
			set, err := ruleset.DecodeDomainText(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", spec.Name, err)
			}
			if len(set["domain"]) > 0 {
				return nil, fmt.Errorf("%s: reject layers may contain only domain_suffix entries", spec.Name)
			}
			inputs.providerSets[spec.Name] = set
			inputs.counts[spec.Name] = set.Count()
			layerSets[spec.Layer] = set
		case "dns-exception-direct":
			set, err := ruleset.DecodeDomainText(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", spec.Name, err)
			}
			inputs.providerSets[spec.Name] = set
			inputs.counts[spec.Name] = set.Count()
		case "dns-exception-direct-classical":
			lines, err := parseStrictLogicLines(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", spec.Name, err)
			}
			inputs.classicalLines[spec.Name] = lines
			inputs.counts[spec.Name] = len(lines)
		case "classical":
			set, err := ruleset.DecodeClassicalText(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", spec.Name, err)
			}
			for kind, values := range set {
				if len(values) > 0 && kind != "domain_keyword" && kind != "domain_regex" {
					return nil, fmt.Errorf("%s: unexpected %s in classical domain provider", spec.Name, kind)
				}
			}
			inputs.providerSets[spec.Name] = set
			inputs.counts[spec.Name] = set.Count()
			inputs.groups[spec.Group+"-domain"].Merge(set)
		case "primary":
			var set ruleset.Sets
			switch spec.Family {
			case "domain":
				set, err = ruleset.DecodeDomainText(data)
			case "ip":
				set, err = ruleset.DecodeIPCIDRText(data, false)
			case "port":
				set, err = ruleset.DecodeClassicalText(data)
				if err == nil {
					for kind, values := range set {
						if len(values) > 0 && kind != "port" && kind != "port_range" && kind != "source_port" && kind != "source_port_range" {
							err = fmt.Errorf("unexpected %s in port provider", kind)
							break
						}
					}
				}
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", spec.Name, err)
			}
			if spec.Name == "upstream-reject-ip" {
				for value := range set["ip_cidr"] {
					if !strings.HasSuffix(value, "/32") {
						return nil, fmt.Errorf("%s requires IPv4 host prefixes", spec.Name)
					}
				}
			}
			inputs.providerSets[spec.Name] = set
			inputs.counts[spec.Name] = set.Count()
			inputs.groups[spec.Group+"-"+spec.Family].Merge(set)
		}
	}

	// Validate AdGuard layer structure: contiguous non-empty prefix, strict nesting, non-redundant.
	for i, set := range layerSets {
		if set.Count() == 0 {
			for j := i + 1; j < len(layerSets); j++ {
				if layerSets[j].Count() > 0 {
					return nil, fmt.Errorf("reject layer %d is non-empty while layer %d is empty", j, i)
				}
			}
			break
		}
		if i > 0 {
			for suffix := range set["domain_suffix"] {
				if !layerSets[i-1].Covers("domain_suffix", suffix) {
					return nil, fmt.Errorf("reject layer %d suffix %q is not covered by layer %d", i, suffix, i-1)
				}
				if _, same := layerSets[i-1]["domain_suffix"][suffix]; same {
					return nil, fmt.Errorf("reject layer %d cancels layer %d suffix %q", i, i-1, suffix)
				}
			}
		}
		compacted := cloneSets(set)
		compacted.Compact()
		if compacted.Count() != set.Count() {
			return nil, fmt.Errorf("reject layer %d contains redundant suffixes", i)
		}
		inputs.layers = append(inputs.layers, set)
	}
	if len(inputs.layers) > 0 {
		inputs.groups["upstream-reject-domain"] = inputs.layers[0]
	}

	// Verify each non-layer group has zero internal redundancy.
	for key, set := range inputs.groups {
		if key == "upstream-reject-domain" {
			continue
		}
		compacted := cloneSets(set)
		compacted.Compact()
		if removed := set.Count() - compacted.Count(); removed != 0 {
			return nil, fmt.Errorf("%s contains %d redundant matchers", key, removed)
		}
	}

	// Verify DNS exception-direct intersections match L1/L3 ∩ upstream-direct-domain exactly.
	layers := policy.RejectLayerNames()
	directDom := inputs.groups["upstream-direct-domain"]
	for _, idx := range []int{1, 3} {
		wantDom, wantCls, err := inputs.layers.DirectIntersection(idx, directDom)
		if err != nil {
			return nil, err
		}
		domName := layers[idx] + "-direct"
		clsName := layers[idx] + "-direct-classical"
		if !sameMatchersExceptCIDR(wantDom, inputs.providerSets[domName]) {
			return nil, fmt.Errorf("%s differs from expected exception-direct intersection", domName)
		}
		if !slices.Equal(wantCls, inputs.classicalLines[clsName]) {
			return nil, fmt.Errorf("%s differs from expected classical exception-direct intersection", clsName)
		}
	}
	return inputs, nil
}

func checkPriority(sources *sourceInputs) error {
	order := policy.ActionGroups()
	for _, family := range policy.Families() {
		for i, group := range order {
			tag := group + "-" + family.Name
			for _, earlier := range order[:i] {
				higher := earlier + "-" + family.Name
				if family.Name == "ip" {
					if overlapsIPv4(sources.groups[tag]["ip_cidr"], sources.groups[higher]["ip_cidr"]) {
						return fmt.Errorf("%s contains IP addresses already matched by %s", tag, higher)
					}
					continue
				}
				if higher == "upstream-reject-domain" && len(sources.layers) > 0 {
					for kind, values := range sources.groups[tag] {
						for value := range values {
							if sources.layers.Covers(kind, value) {
								return fmt.Errorf("%s contains %s covered by %s", tag, kind, higher)
							}
						}
					}
					continue
				}
				if kind, value, found := firstCovered(sources.groups[tag], sources.groups[higher]); found {
					return fmt.Errorf("%s matcher %s=%q is covered by %s", tag, kind, value, higher)
				}
			}
		}
	}
	return nil
}

func checkRoutingAndDNS(config runtimeConfig, sources *sourceInputs) error {
	if !sources.groups["custom-direct-port"].Covers("port", "123") && !sources.groups["custom-reject-port"].Covers("port", "123") {
		return errors.New("custom-direct-port must include destination port 123 unless custom reject covers the entire port")
	}
	present := make(map[string]bool)
	var wantProviders []string
	for _, spec := range policy.Providers() {
		if sources.counts[spec.Name] > 0 {
			present[spec.Name] = true
			wantProviders = append(wantProviders, spec.Name)
		}
	}
	if !slices.Equal(config.RuleProviders.Keys, wantProviders) {
		return fmt.Errorf("rule-providers order/membership mismatch: got %v, want %v", config.RuleProviders.Keys, wantProviders)
	}

	var wantDNSKeys []string
	wantDNSServers := make(map[string][]string)
	for _, entry := range policy.DNSPolicyOrder() {
		if !present[entry.Provider] {
			continue
		}
		key := "rule-set:" + entry.Provider
		wantDNSKeys = append(wantDNSKeys, key)
		switch entry.Action {
		case "reject":
			wantDNSServers[key] = []string{"rcode://refused"}
		case "direct":
			wantDNSServers[key] = []string{alidnsURL}
		case "proxy":
			wantDNSServers[key] = []string{cloudflareURL}
		}
	}
	if !slices.Equal(config.DNS.NameserverPolicy.Keys, wantDNSKeys) {
		return fmt.Errorf("dns.nameserver-policy keys/order mismatch: got %v, want %v", config.DNS.NameserverPolicy.Keys, wantDNSKeys)
	}
	for _, key := range wantDNSKeys {
		if !slices.Equal(config.DNS.NameserverPolicy.Values[key], wantDNSServers[key]) {
			return fmt.Errorf("dns.nameserver-policy[%q] = %v, want %v", key, config.DNS.NameserverPolicy.Values[key], wantDNSServers[key])
		}
	}

	wantRules := policy.ConnectionRules(present)
	if !slices.Equal(config.Rules, wantRules) {
		return fmt.Errorf("rules mismatch:\n got %v\nwant %v", config.Rules, wantRules)
	}
	return nil
}

func verifyPackagedProviders(rulesDir, sourceDir string, config runtimeConfig, sources *sourceInputs, decompile func(behavior, input, output string) error) error {
	if err := pathcheck.EnsureDirectory("work"); err != nil {
		return err
	}
	scratch, err := os.MkdirTemp("work", "output_check_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)

	specs := providerSpecMap()
	for _, name := range config.RuleProviders.Keys {
		spec := specs[name]
		packagedPath := filepath.Join(rulesDir, spec.FileName())
		sourcePath := filepath.Join(sourceDir, spec.Stem+".txt")
		switch spec.Format {
		case "text":
			gotBytes, err := os.ReadFile(packagedPath)
			if err != nil {
				return err
			}
			wantBytes, err := os.ReadFile(sourcePath)
			if err != nil {
				return err
			}
			if !bytes.Equal(gotBytes, wantBytes) {
				return fmt.Errorf("%s differs from its compiler input", spec.FileName())
			}
		case "mrs":
			dumped := filepath.Join(scratch, spec.Stem+".txt")
			if err := decompile(spec.Behavior, packagedPath, dumped); err != nil {
				return fmt.Errorf("decompile %s: %w", spec.FileName(), err)
			}
			dumpedBytes, err := os.ReadFile(dumped)
			if err != nil {
				return err
			}
			switch spec.Behavior {
			case "domain":
				gotSet, err := ruleset.DecodeDomainText(dumpedBytes)
				if err != nil {
					return fmt.Errorf("parse decompiled %s: %w", spec.FileName(), err)
				}
				if !sameMatchersExceptCIDR(sources.providerSets[name], gotSet) {
					return fmt.Errorf("%s differs from compiler input (decompiled via Mihomo)", spec.FileName())
				}
				// Independently decode domain MRS without trusting Mihomo's dumper alone.
				matchers, err := mrsdomain.Read(packagedPath)
				if err != nil {
					return fmt.Errorf("independent MRS decode %s: %w", spec.FileName(), err)
				}
				indep := ruleset.NewSets()
				for _, m := range matchers {
					indep.Add(m.Kind, m.Value)
				}
				if !sameMatchersExceptCIDR(sources.providerSets[name], indep) {
					return fmt.Errorf("%s differs from compiler input (independent MRS decode)", spec.FileName())
				}
			case "ipcidr":
				gotSet, err := ruleset.DecodeIPCIDRText(dumpedBytes, true)
				if err != nil {
					return fmt.Errorf("parse decompiled %s: %w", spec.FileName(), err)
				}
				if !sameCIDRUnion(sources.providerSets[name]["ip_cidr"], gotSet["ip_cidr"]) {
					return fmt.Errorf("%s IPv4 coverage differs from compiler input", spec.FileName())
				}
			default:
				return fmt.Errorf("unsupported MRS behavior %q", spec.Behavior)
			}
		default:
			return fmt.Errorf("unsupported provider format %q", spec.Format)
		}
	}
	return nil
}

func parseStrictLogicLines(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if strings.Contains(string(data), "\r") || !strings.HasSuffix(string(data), "\n") {
		return nil, errors.New("expected LF-terminated text with final newline")
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	seen := make(map[string]bool, len(lines))
	for i, line := range lines {
		if !strings.HasPrefix(line, "AND,((DOMAIN-SUFFIX,") || !strings.HasSuffix(line, "))") {
			return nil, fmt.Errorf("line %d: unexpected logic rule %q", i+1, line)
		}
		if seen[line] {
			return nil, fmt.Errorf("line %d: duplicate logic rule", i+1)
		}
		seen[line] = true
	}
	return lines, nil
}

func providerSpecMap() map[string]policy.ProviderSpec {
	m := make(map[string]policy.ProviderSpec)
	for _, spec := range policy.Providers() {
		m[spec.Name] = spec
	}
	return m
}

func cloneSets(src ruleset.Sets) ruleset.Sets {
	dst := ruleset.NewSets()
	for k, v := range src {
		maps.Copy(dst[k], v)
	}
	return dst
}

func firstCovered(lower, higher ruleset.Sets) (string, string, bool) {
	for kind, values := range lower {
		for value := range values {
			if higher.Covers(kind, value) {
				return kind, value, true
			}
		}
	}
	return "", "", false
}

func sameMatchersExceptCIDR(left, right ruleset.Sets) bool {
	for _, kind := range policy.MatcherTypes() {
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
		addrBytes := prefix.Addr().As4()
		var start uint64
		for _, b := range addrBytes {
			start = start<<8 | uint64(b)
		}
		size := uint64(1) << uint(32-prefix.Bits())
		ranges = append(ranges, ipRange{start: start, end: start + size - 1})
	}
	slices.SortFunc(ranges, func(a, b ipRange) int { return cmp.Compare(a.start, b.start) })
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
