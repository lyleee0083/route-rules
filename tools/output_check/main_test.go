package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func makeReferenceFixture(t *testing.T) (runtimeConfig, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "mihomo_runtime.template.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var config runtimeConfig
	if err := decodeStrictYAML(data, &config); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	rulesDir := filepath.Join(root, "config")
	if err := os.Mkdir(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, runtimeFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range config.RuleProviders.Keys {
		prov := config.RuleProviders.Values[name]
		path := filepath.Join(root, filepath.FromSlash(prov.Path))
		if err := os.WriteFile(path, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return config, rulesDir
}

func makeEmptySourceDir(t *testing.T) (string, func(name, content string)) {
	t.Helper()
	dir := t.TempDir()
	specs := providerSpecMap()
	for _, spec := range specs {
		if err := os.WriteFile(filepath.Join(dir, spec.Stem+".txt"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string) {
		t.Helper()
		spec, ok := specs[name]
		if !ok {
			t.Fatalf("unknown provider %q", name)
		}
		if err := os.WriteFile(filepath.Join(dir, spec.Stem+".txt"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, write
}

func TestRuntimeTemplateAndExamplesPassValidation(t *testing.T) {
	config, rulesDir := makeReferenceFixture(t)
	if err := checkRuntime(config); err != nil {
		t.Fatalf("checkRuntime() failed on maintained template: %v", err)
	}
	if err := checkArtifactFiles(rulesDir, config); err != nil {
		t.Fatalf("checkArtifactFiles() failed on maintained template: %v", err)
	}
	if err := checkOutboundExamples("../../config/mihomo_outbound_examples.yaml"); err != nil {
		t.Fatalf("checkOutboundExamples() failed on maintained examples: %v", err)
	}
}

func TestRejectStrictYAMLDuplicatesAndUnknownFields(t *testing.T) {
	data, err := os.ReadFile("../../config/mihomo_runtime.template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"unknown top-level", "mode: rule", "mode: rule\nexperimental: {}"},
		{"duplicate top-level", "log-level: warning", "log-level: info\nlog-level: warning"},
		{"tun route exclude bypass", "strict-route: true", "strict-route: true\n  route-exclude-address:\n    - 192.0.2.0/24"},
		{"dns fallback bypass", "enhanced-mode: normal", "enhanced-mode: normal\n  fallback:\n    - 8.8.8.8"},
		{"multi-doc", "MATCH,PROXY", "MATCH,PROXY\n---\nmode: direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := strings.Replace(string(data), tc.from, tc.to, 1)
			if changed == string(data) {
				t.Fatalf("fixture unchanged for %s", tc.name)
			}
			if decodeStrictYAML([]byte(changed), &runtimeConfig{}) == nil {
				t.Errorf("accepted %s", tc.name)
			}
		})
	}
}

func TestPublicProxiesRejectPrivateOptionsAndRedactsValues(t *testing.T) {
	const private = "https://example.org/sub?sig=synthetic_private_value"
	for _, fixture := range []struct {
		name    string
		path    string
		runtime bool
	}{
		{"runtime", "../../config/mihomo_runtime.template.yaml", true},
		{"examples", "../../config/mihomo_outbound_examples.yaml", false},
	} {
		data, err := os.ReadFile(fixture.path)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name   string
			mutate func([]proxySecurity)
		}{
			{"server", func(ps []proxySecurity) { ps[0].Server = private }},
			{"password", func(ps []proxySecurity) { ps[1].Password = private }},
			{"uuid", func(ps []proxySecurity) { ps[2].UUID = private }},
			{"alpn", func(ps []proxySecurity) { ps[0].ALPN = []string{private} }},
			{"udp disabled", func(ps []proxySecurity) { ps[0].UDP = false }},
			{"skip-cert-verify", func(ps []proxySecurity) { ps[0].SkipCertVerify = true }},
			{"vless tls disabled", func(ps []proxySecurity) { ps[2].TLS = false }},
			{"vless packet-encoding", func(ps []proxySecurity) { ps[2].PacketEncoding = private }},
		} {
			t.Run(fixture.name+"/"+tc.name, func(t *testing.T) {
				var proxies []proxySecurity
				if fixture.runtime {
					var cfg runtimeConfig
					if err := decodeStrictYAML(data, &cfg); err != nil {
						t.Fatal(err)
					}
					proxies = cfg.Proxies
				} else {
					var cfg struct {
						Proxies []proxySecurity `yaml:"proxies"`
					}
					if err := decodeStrictYAML(data, &cfg); err != nil {
						t.Fatal(err)
					}
					proxies = cfg.Proxies
				}
				tc.mutate(proxies)
				err := checkPublicProxies(proxies, fixture.runtime)
				if err == nil || strings.Contains(err.Error(), private) {
					t.Fatalf("expected redacted failure, got %v", err)
				}
			})
		}
	}
}

func TestRejectRuntimeDrift(t *testing.T) {
	for name, change := range map[string]func(*runtimeConfig){
		"wrong mode":         func(c *runtimeConfig) { c.Mode = "global" },
		"wrong log level":    func(c *runtimeConfig) { c.LogLevel = "info" },
		"ipv6 false":         func(c *runtimeConfig) { c.IPv6 = false },
		"find-process on":    func(c *runtimeConfig) { c.FindProcessMode = "strict" },
		"exposed controller": func(c *runtimeConfig) { c.ExternalController = "0.0.0.0:9090" },
		"wildcard cors":      func(c *runtimeConfig) { c.ExternalControllerCors.AllowOrigins = []string{"*"} },
		"private net cors":   func(c *runtimeConfig) { c.ExternalControllerCors.AllowPrivateNetwork = true },
		"sniffer enabled":    func(c *runtimeConfig) { c.Sniffer.Enable = true },
		"wrong tun stack":    func(c *runtimeConfig) { c.Tun.Stack = "gvisor" },
		"wrong dns-mode":     func(c *runtimeConfig) { c.Tun.DNSMode = "hijack" },
		"broad dns-hijack":   func(c *runtimeConfig) { c.Tun.DNSHijack = []string{"any:53"} },
		"missing tun ipv6":   func(c *runtimeConfig) { c.Tun.Inet6Address = nil },
		"dns ipv6 enabled":   func(c *runtimeConfig) { c.DNS.IPv6 = true },
		"redir-host mode":    func(c *runtimeConfig) { c.DNS.EnhancedMode = "redir-host" },
		"fake-ip mode":       func(c *runtimeConfig) { c.DNS.EnhancedMode = "fake-ip" },
		"lru cache":          func(c *runtimeConfig) { c.DNS.CacheAlgorithm = "lru" },
		"small cache":        func(c *runtimeConfig) { c.DNS.CacheMaxSize = 4096 },
		"direct follow pol":  func(c *runtimeConfig) { c.DNS.DirectNameserverFollowPolicy = true },
		"wrong default dns":  func(c *runtimeConfig) { c.DNS.Nameserver = []string{alidnsURL} },
		"proxy bypass":       func(c *runtimeConfig) { c.ProxyGroups[0].Proxies = append(c.ProxyGroups[0].Proxies, "DIRECT") },
		"extra proxy group":  func(c *runtimeConfig) { c.ProxyGroups = append(c.ProxyGroups, c.ProxyGroups[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := makeReferenceFixture(t)
			change(&c)
			if checkRuntime(c) == nil {
				t.Fatalf("accepted modified runtime (%s)", name)
			}
		})
	}
}

func TestLayerValidationAndExceptionDirectIntersection(t *testing.T) {
	dir, write := makeEmptySourceDir(t)
	write("custom-direct-port", "DST-PORT,123\n")
	write("upstream-reject-domain", "+.example.org\n")
	write("upstream-reject-domain-exception", "+.safe.example.org\n")
	write("upstream-reject-domain-exception-direct", "+.safe.example.org\n")
	write("upstream-direct-domain", "+.example.org\n")

	inputs, err := loadSourceInputs(dir)
	if err != nil {
		t.Fatalf("valid layered fixture failed: %v", err)
	}
	if err := checkPriority(inputs); err != nil {
		t.Fatalf("checkPriority failed: %v", err)
	}

	// Missing exception-direct intersection must fail.
	write("upstream-reject-domain-exception-direct", "")
	if _, err := loadSourceInputs(dir); err == nil {
		t.Fatal("accepted missing DNS exception-direct intersection")
	}
	write("upstream-reject-domain-exception-direct", "+.safe.example.org\n")

	// Shadowed direct domain under blocked L0 (not exempt) must fail priority check.
	write("upstream-direct-domain", "ads.example.org\n")
	write("upstream-reject-domain-exception-direct", "")
	inputs, err = loadSourceInputs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if checkPriority(inputs) == nil {
		t.Fatal("accepted direct domain shadowed by upstream-reject-domain")
	}

	// Unrelated exception outside L0 must fail.
	write("upstream-direct-domain", "")
	write("upstream-reject-domain-exception", "+.unrelated.net\n")
	if _, err := loadSourceInputs(dir); err == nil {
		t.Fatal("accepted exception unrelated to L0")
	}
}

func TestRejectArtifactAndNoticeTampering(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	noticesDir := filepath.Join(root, "notices")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(noticesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, runtimeFile), []byte("mode: rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readArtifactConfig(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readArtifactConfig(root); err == nil {
		t.Fatal("accepted extra file at artifact root")
	}

	for name, src := range map[string]string{
		"notice.md":           "../../licenses/artifact_notice.md",
		"project_gpl_2.0.txt": "../../LICENSE",
		"gpl_3.0.txt":         "../../licenses/gpl_3.0.txt",
	} {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(noticesDir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkArtifactNotices(root, "../.."); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noticesDir, "notice.md"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if checkArtifactNotices(root, "../..") == nil {
		t.Fatal("accepted tampered notice")
	}
}

func TestRejectMissingPort123AndRoutingDrift(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	sources := &sourceInputs{
		counts: make(map[string]int),
		groups: make(map[string]ruleset.Sets),
	}
	for _, group := range policy.ActionGroups() {
		for _, fam := range policy.Families() {
			sources.groups[group+"-"+fam.Name] = ruleset.NewSets()
		}
	}
	for _, spec := range policy.Providers() {
		sources.counts[spec.Name] = 1
	}
	sources.groups["custom-direct-port"].Add("port", "123")
	if err := checkRoutingAndDNS(config, sources); err != nil {
		t.Fatalf("valid full template rejected: %v", err)
	}
	// Missing port 123 must fail.
	delete(sources.groups["custom-direct-port"]["port"], "123")
	if checkRoutingAndDNS(config, sources) == nil {
		t.Fatal("accepted missing destination port 123")
	}
	// Custom reject covering port 123 is permitted.
	sources.groups["custom-reject-port"].Add("port_range", "120:125")
	if err := checkRoutingAndDNS(config, sources); err != nil {
		t.Fatal(err)
	}
	// Reordered DNS policy must fail.
	badDNS := config
	badDNS.DNS.NameserverPolicy.Keys = slices.Clone(config.DNS.NameserverPolicy.Keys)
	badDNS.DNS.NameserverPolicy.Keys[0], badDNS.DNS.NameserverPolicy.Keys[1] = badDNS.DNS.NameserverPolicy.Keys[1], badDNS.DNS.NameserverPolicy.Keys[0]
	if checkRoutingAndDNS(badDNS, sources) == nil {
		t.Fatal("accepted reordered dns.nameserver-policy")
	}
	// Reordered rules must fail.
	badRules := config
	badRules.Rules = slices.Clone(config.Rules)
	badRules.Rules[0], badRules.Rules[1] = badRules.Rules[1], badRules.Rules[0]
	if checkRoutingAndDNS(badRules, sources) == nil {
		t.Fatal("accepted IPv6 reject after custom rules")
	}
}

func TestIPv4OverlapAndUnionChecks(t *testing.T) {
	a := map[string]struct{}{"192.0.2.0/25": {}, "192.0.2.128/25": {}}
	b := map[string]struct{}{"192.0.2.0/24": {}}
	if !sameCIDRUnion(a, b) {
		t.Fatal("adjacent /25 prefixes must equal /24 union")
	}
	if !overlapsIPv4(map[string]struct{}{"192.0.2.0/24": {}}, map[string]struct{}{"192.0.2.42/32": {}}) {
		t.Fatal("missed nested /32 overlap")
	}
	if overlapsIPv4(map[string]struct{}{"192.0.2.0/25": {}}, map[string]struct{}{"192.0.2.128/25": {}}) {
		t.Fatal("false overlap on adjacent disjoint subnets")
	}
}
