package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestRejectExpressionValidation(t *testing.T) {
	dir, write := sourceFixture(t)
	const tag = "upstream-reject-domain"
	const rule = `{"type":"logical","mode":"and","rules":[{"domain_suffix":"example.org"},{"type":"logical","mode":"or","invert":true,"rules":[{"domain_suffix":"safe.example.org"}]}]}`
	write(tag, "["+rule+"]")
	write("upstream-direct-domain", `[{"domain":"safe.example.org"}]`)
	inputs, err := loadSourceSets(dir, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPriority(inputs.sets, inputs.layers); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	flattened := func(_, path string) error {
		return os.WriteFile(path, []byte(`{"version":5,"rules":[{"domain_suffix":"example.org"}]}`), 0600)
	}
	if _, err := loadFinalSets("config", []setReference{{Tag: tag}}, inputs.layers, 5, flattened); err == nil || !strings.Contains(err.Error(), "source expression") {
		t.Fatalf("expected missing exception failure, got %v", err)
	}
	inputs.sets["upstream-direct-domain"].Add("domain", "ads.example.org")
	if checkPriority(inputs.sets, inputs.layers) == nil {
		t.Fatal("accepted a shadowed fallback")
	}
	for _, bad := range []string{
		strings.Replace(rule, "true", "false", 1), strings.Replace(rule, "and", "or", 1),
		strings.Replace(rule, "safe.example.org", "unrelated.org", 1),
		strings.Replace(rule, "safe.example.org", "example.org", 1),
		rule + "," + rule,
	} {
		write(tag, "["+bad+"]")
		if _, err := loadSourceSets(dir, 5); err == nil {
			t.Fatal("accepted invalid logical reject")
		}
	}
}

func TestPublicOutboundsRejectPrivateOptions(t *testing.T) {
	const private = "https://example.org/sub?sig=synthetic_private_value"
	for _, fixture := range []struct {
		name    string
		path    string
		runtime bool
	}{
		{"runtime", "../../config/sing_box_runtime.template.json", true},
		{"examples", "../../config/sing_box_outbound_examples.json", false},
	} {
		data, err := os.ReadFile(fixture.path)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name   string
			mutate func([]outboundSecurity)
		}{
			{"ALPN", func(obs []outboundSecurity) { obs[0].TLS.ALPN = []string{private} }},
			{"uTLS fingerprint", func(obs []outboundSecurity) { obs[0].TLS.UTLS.Fingerprint = private }},
			{"idle interval", func(obs []outboundSecurity) { obs[0].IdleInterval = private }},
			{"idle timeout", func(obs []outboundSecurity) { obs[0].IdleTimeout = private }},
			{"members", func(obs []outboundSecurity) { obs[0].Members = []string{private} }},
			{"default", func(obs []outboundSecurity) { obs[0].Default = private }},
		} {
			t.Run(fixture.name+"/"+tc.name, func(t *testing.T) {
				var config struct {
					Outbounds []outboundSecurity `json:"outbounds"`
				}
				if fixture.runtime {
					var runtime runtimeConfig
					if err := decodeFields(data, &runtime); err != nil {
						t.Fatal(err)
					}
					config.Outbounds = runtime.Outbounds
				} else if err := decodeFields(data, &config); err != nil {
					t.Fatal(err)
				}
				if err := checkPublicOutbounds(config.Outbounds, fixture.runtime); err != nil {
					t.Fatalf("valid fixture: %v", err)
				}
				tc.mutate(config.Outbounds)
				err := checkPublicOutbounds(config.Outbounds, fixture.runtime)
				if err == nil || strings.Contains(err.Error(), private) {
					t.Fatalf("expected redacted failure, got %v", err)
				}
			})
		}
	}
}

func TestRuntimeDirectAndSelectorRejectPrivateOptions(t *testing.T) {
	data, err := os.ReadFile("../../config/sing_box_runtime.template.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"DIRECT", "PROXY"} {
		var config runtimeConfig
		if err := decodeFields(data, &config); err != nil {
			t.Fatal(err)
		}
		for i := range config.Outbounds {
			if config.Outbounds[i].Tag == tag {
				config.Outbounds[i].TLS.ALPN = []string{"synthetic-private-value"}
			}
		}
		if err := checkPublicOutbounds(config.Outbounds, true); err == nil {
			t.Errorf("accepted private ALPN on %s", tag)
		}
	}
}

func TestRuntimeRequiresEachGroupOnce(t *testing.T) {
	c, _ := makeReferenceFixture(t)
	for i, ob := range c.Outbounds {
		if ob.Tag != "DIRECT" && ob.Tag != "PROXY" {
			continue
		}
		missing := slices.Delete(slices.Clone(c.Outbounds), i, i+1)
		if checkPublicOutbounds(missing, true) == nil || checkPublicOutbounds(append(slices.Clone(c.Outbounds), ob), true) == nil {
			t.Errorf("accepted missing or repeated %s", ob.Tag)
		}
	}
}

func TestCheckOutboundTLSRequiresCertificateVerification(t *testing.T) {
	var insecure outboundSecurity
	insecure.Type = "anytls"
	insecure.Tag = "example-anytls"
	insecure.TLS.Enabled = true
	insecure.TLS.Insecure = true
	if err := checkOutboundTLS([]outboundSecurity{insecure}); err == nil {
		t.Fatal("checkOutboundTLS() accepted an outbound with certificate verification disabled")
	}

	for _, kind := range []string{"anytls", "vless"} {
		example := outboundSecurity{Type: kind}
		if checkOutboundTLS([]outboundSecurity{example}) == nil {
			t.Fatalf("accepted %s example without TLS", kind)
		}
		example.TLS.Enabled = true
		if err := checkOutboundTLS([]outboundSecurity{example}); err != nil {
			t.Fatalf("rejected secure %s example: %v", kind, err)
		}
	}
}

func TestCheckArtifactFilesRejectsMismatchedRuleSetFiles(t *testing.T) {
	config, rulesDir := makeReferenceFixture(t)

	var rejectIndex, directIndex = -1, -1
	for index, ref := range config.Route.RuleSet {
		switch ref.Tag {
		case "custom-reject-domain":
			rejectIndex = index
		case "custom-direct-domain":
			directIndex = index
		}
	}
	if rejectIndex < 0 || directIndex < 0 {
		t.Fatal("runtime template must reference both custom reject and direct sets")
	}
	config.Route.RuleSet[rejectIndex].Path, config.Route.RuleSet[directIndex].Path =
		config.Route.RuleSet[directIndex].Path, config.Route.RuleSet[rejectIndex].Path

	if err := checkArtifactFiles(rulesDir, config); err == nil {
		t.Fatal("checkArtifactFiles() accepted reject and direct tags pointing to each other's SRS files")
	}
}

func TestCheckArtifactFilesRejectsSymlinkedRuleSetFile(t *testing.T) {
	config, rulesDir := makeReferenceFixture(t)
	const tag = "custom-reject-domain"
	output := filepath.Join(rulesDir, policy.FileStem(tag)+".srs")
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.srs")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, output); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := checkArtifactFiles(rulesDir, config); err == nil {
		t.Fatal("checkArtifactFiles() accepted a symlinked rule-set output")
	}
}

func TestCheckArtifactFilesRejectsSymlinkedOutputDirectoryParent(t *testing.T) {
	config, rulesDir := makeReferenceFixture(t)
	linkedParent := filepath.Join(t.TempDir(), "linked-output")
	if err := os.Symlink(filepath.Dir(rulesDir), linkedParent); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := checkArtifactFiles(filepath.Join(linkedParent, "config"), config); err == nil {
		t.Fatal("checkArtifactFiles() accepted an output directory under a symlinked parent")
	}
}

func TestRuntimeArtifactLayout(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "config")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "notices"), 0700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, runtimeFile)
	if err := os.WriteFile(config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readArtifactConfig(root); err != nil || string(got) != "{}" {
		t.Fatalf("readArtifactConfig() = %q, %v", got, err)
	}
	for _, name := range []string{"stale.srs", ".local.json"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("extra"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readArtifactConfig(root); err == nil {
			t.Errorf("accepted %s next to config/", name)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "backup"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := readArtifactConfig(root); err == nil {
		t.Fatal("accepted extra directory")
	}
}

func TestRuntimeArtifactRejectsLinksBeforeReading(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "notices"), 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "config")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, runtimeFile), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dir); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if _, err := readArtifactConfig(root); err == nil {
		t.Fatal("accepted linked config directory")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, runtimeFile), filepath.Join(dir, runtimeFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := readArtifactConfig(root); err == nil {
		t.Fatal("accepted linked runtime template")
	}
}

func TestArtifactNoticesMatchSources(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "notices")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{
		"notice.md":           "../../licenses/artifact_notice.md",
		"project_gpl_2.0.txt": "../../LICENSE",
		"gpl_3.0.txt":         "../../licenses/gpl_3.0.txt",
	} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkArtifactNotices(root, "../.."); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "notice.md")
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if checkArtifactNotices(root, "../..") == nil {
		t.Fatal("accepted a modified notice")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if checkArtifactNotices(root, "../..") == nil {
		t.Fatal("accepted a missing notice")
	}
}

func TestCheckArtifactFilesRejectsEmptySRS(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, runtimeFile), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "custom_direct_port.srs"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkArtifactFiles(dir, runtimeConfigWithRuleSet("custom-direct-port")); err == nil {
		t.Fatal("accepted empty SRS file")
	}
}

func TestCheckArtifactFilesRejectsUnexpectedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sing_box_runtime.template.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"custom_reject_domain.srs", "stale_rules.srs"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := checkArtifactFiles(dir, runtimeConfigWithRuleSet("custom-reject-domain")); err == nil {
		t.Fatal("checkArtifactFiles() accepted an unexpected stale SRS file")
	}
}

func runtimeConfigWithRuleSet(tag string) runtimeConfig {
	var config runtimeConfig
	config.Route.RuleSet = []setReference{{
		Tag:    tag,
		Path:   "config/" + policy.FileStem(tag) + ".srs",
		Type:   "local",
		Format: "binary",
	}}
	return config
}

func makeReferenceFixture(t *testing.T) (runtimeConfig, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "sing_box_runtime.template.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config runtimeConfig
	if err := decodeFields(data, &config); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	rulesDir := filepath.Join(root, "config")
	if err := os.Mkdir(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, runtimeFile), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, ref := range config.Route.RuleSet {
		path := filepath.Join(root, filepath.FromSlash(ref.Path))
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return config, rulesDir
}

func TestCheckOutboundExamplesRejectsDisabledVerification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "examples.json")
	data := []byte(`{"outbounds":[{"type":"anytls","tag":"unsafe","tls":{"enabled":true,"insecure":true}}]}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOutboundExamples(path); err == nil || !strings.Contains(err.Error(), "disables TLS certificate verification") {
		t.Fatalf("checkOutboundExamples() error = %v, want TLS verification error", err)
	}
}

func TestCheckOutboundExamplesRejectsEmptyOutbounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "examples.json")
	if err := os.WriteFile(path, []byte(`{"outbounds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOutboundExamples(path); err == nil || !strings.Contains(err.Error(), "no outbounds") {
		t.Fatalf("checkOutboundExamples() error = %v, want empty outbound error", err)
	}
}

func TestDNSProxyFallback(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	if config.DNS.Final != "dns-cloudflare" {
		t.Fatal("unmatched and upstream proxy domains must use Cloudflare")
	}
	for _, rule := range config.DNS.Rules {
		if slices.Contains(rule.RuleSet, "upstream-proxy-domain") {
			t.Fatal("redundant lookup before the same DNS final server")
		}
	}
	outputs := makePolicyOutputFixture(config)
	config.DNS.Rules = slices.DeleteFunc(config.DNS.Rules, func(rule dnsRule) bool {
		return slices.Contains(rule.RuleSet, "custom-proxy-domain")
	})
	if checkDNSDomainRouting(config, outputs) == nil {
		t.Fatal("custom proxy must still precede upstream reject and direct")
	}
}

func TestCheckDNSDomainRoutingEnforcesSourcePriorityAndPort123(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(config)

	if err := checkDNSDomainRouting(config, outputs); err != nil {
		t.Fatalf("checkDNSDomainRouting() rejected custom-first reject > direct > proxy order: %v", err)
	}
}

// Model simultaneous matches against the template independently of the
// policy helpers used by the validator.
func TestFirstMatchingRoute(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	for _, tc := range []struct {
		name    string
		matches []string
		want    string
	}{
		{"reject before NTP", []string{"custom-direct-port", "custom-reject-ip"}, "reject"},
		{"NTP before custom proxy", []string{"custom-proxy-domain", "custom-direct-port"}, "DIRECT"},
		{"custom proxy before upstream reject", []string{"upstream-reject-domain", "custom-proxy-ip"}, "PROXY"},
		{"known proxy domain", []string{"upstream-direct-ip", "upstream-direct-port", "upstream-proxy-domain"}, "PROXY"},
		{"known proxy IP", []string{"upstream-direct-port", "upstream-proxy-ip"}, "PROXY"},
		{"explicit provider port", []string{"upstream-direct-port"}, "DIRECT"},
		{"unmatched", nil, "PROXY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := config.Route.Final
			for _, rule := range config.Route.Rules {
				if !slices.ContainsFunc(rule.RuleSet, func(tag string) bool { return slices.Contains(tc.matches, tag) }) {
					continue
				}
				got = rule.Outbound
				if rule.Action == "reject" {
					got = "reject"
				}
				break
			}
			if got != tc.want {
				t.Errorf("matches %v routed to %s, want %s", tc.matches, got, tc.want)
			}
		})
	}
}

func routeIndex(t *testing.T, rules []routeRule, tag string) int {
	t.Helper()
	for i, rule := range rules {
		if slices.Contains(rule.RuleSet, tag) {
			return i
		}
	}
	t.Fatalf("runtime template missing route for %s", tag)
	return -1
}

func swapRoutes(t *testing.T, rules []routeRule, first, second string) {
	t.Helper()
	i, j := routeIndex(t, rules, first), routeIndex(t, rules, second)
	rules[i], rules[j] = rules[j], rules[i]
}

func TestRejectUpstreamBeforeCustomProxy(t *testing.T) {
	for _, part := range []string{"dns", "route", "declarations"} {
		t.Run(part, func(t *testing.T) {
			c, _ := makeReferenceFixture(t)
			outputs := makePolicyOutputFixture(c)
			switch part {
			case "dns":
				r := c.DNS.Rules
				r[3], r[4] = r[4], r[3]
			case "route":
				swapRoutes(t, c.Route.Rules, "custom-proxy-domain", "upstream-reject-domain")
			case "declarations":
				r := c.Route.RuleSet
				r[6], r[9] = r[9], r[6]
			}
			if checkDNSDomainRouting(c, outputs) == nil {
				t.Fatal("accepted upstream reject before custom proxy")
			}
		})
	}
}

func TestRejectShadowedUpstreamMatcher(t *testing.T) {
	for _, name := range []string{"upstream-reject-domain", "upstream-direct-domain", "upstream-proxy-domain"} {
		custom, upstream := ruleset.NewSets(), ruleset.NewSets()
		custom["domain_suffix"]["example.org"] = struct{}{}
		upstream["domain"]["sub.example.org"] = struct{}{}
		if checkPriority(map[string]ruleset.Sets{"custom-proxy-domain": custom, name: upstream}, nil) == nil {
			t.Errorf("accepted %s matcher covered by custom proxy", name)
		}
	}
}

func TestPortOnlyCustomDirect(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(config)
	delete(outputs, "custom-direct-domain")
	delete(outputs, "custom-direct-ip")
	config.DNS.Rules = slices.DeleteFunc(config.DNS.Rules, func(rule dnsRule) bool {
		return slices.Contains(rule.RuleSet, "custom-direct-domain")
	})
	config.Route.RuleSet = slices.DeleteFunc(config.Route.RuleSet, func(ref setReference) bool {
		return outputs[ref.Tag] == nil
	})
	i := routeIndex(t, config.Route.Rules, "custom-direct-port")
	config.Route.Rules[i].RuleSet = []string{"custom-direct-port"}
	if err := checkDNSDomainRouting(config, outputs); err != nil {
		t.Fatalf("port-only direct rule rejected: %v", err)
	}
	config.Route.Rules = slices.Delete(config.Route.Rules, i, i+1)
	if checkDNSDomainRouting(config, outputs) == nil {
		t.Fatal("dropping empty domain and IP sets also removed the direct port rule")
	}
}

func TestCheckDNSDomainRoutingRejectsProxyBeforeDirect(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(config)
	swapRoutes(t, config.Route.Rules, "custom-direct-domain", "custom-proxy-domain")

	if err := checkDNSDomainRouting(config, outputs); err == nil || !strings.Contains(err.Error(), "reject > direct > proxy") {
		t.Fatalf("checkDNSDomainRouting() error = %v, want source and action priority error", err)
	}
}

func TestCheckDNSDomainRoutingRejectsDirectBeforeReject(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(config)
	swapRoutes(t, config.Route.Rules, "custom-reject-domain", "custom-direct-domain")

	if err := checkDNSDomainRouting(config, outputs); err == nil || !strings.Contains(err.Error(), "reject > direct > proxy") {
		t.Fatalf("checkDNSDomainRouting() error = %v, want source and action priority error", err)
	}
}

func TestCheckDNSDomainRoutingRejectsUnclassifiedActions(t *testing.T) {
	t.Run("DNS rule without a policy set", func(t *testing.T) {
		config, _ := makeReferenceFixture(t)
		outputs := makePolicyOutputFixture(config)
		config.DNS.Rules = append(config.DNS.Rules, dnsRule{Action: "route", Server: "dns-alidns"})

		if err := checkDNSDomainRouting(config, outputs); err == nil || !strings.Contains(err.Error(), "must reference a policy rule-set") {
			t.Fatalf("checkDNSDomainRouting() error = %v, want untagged DNS rule error", err)
		}
	})

	t.Run("DNS server", func(t *testing.T) {
		config, _ := makeReferenceFixture(t)
		outputs := makePolicyOutputFixture(config)
		config.DNS.Rules = append(config.DNS.Rules, dnsRule{
			RuleSet: []string{"custom-direct-domain"},
			Action:  "route",
			Server:  "dns-unknown",
		})

		if err := checkDNSDomainRouting(config, outputs); err == nil || !strings.Contains(err.Error(), "unsupported DNS policy action/server") {
			t.Fatalf("checkDNSDomainRouting() error = %v, want unknown DNS action/server error", err)
		}
	})

	t.Run("route outbound", func(t *testing.T) {
		config, _ := makeReferenceFixture(t)
		outputs := makePolicyOutputFixture(config)
		config.Route.Rules = append(config.Route.Rules, routeRule{Action: "route", Outbound: "BYPASS"})

		if err := checkDNSDomainRouting(config, outputs); err == nil || !strings.Contains(err.Error(), "unsupported route action/outbound") {
			t.Fatalf("checkDNSDomainRouting() error = %v, want unknown route action/outbound error", err)
		}
	})
}

func TestCheckDNSDomainRoutingRejectsRaceRules(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(config)
	config.DNS.Rules[1].Race = true

	if err := checkDNSDomainRouting(config, outputs); err == nil || !strings.Contains(err.Error(), "race rules") {
		t.Fatalf("checkDNSDomainRouting() error = %v, want DNS race rule error", err)
	}
}

func TestCheckDNSDomainRoutingRequiresPort123Matcher(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(config)
	delete(outputs["custom-direct-port"]["port"], "123")

	if err := checkDNSDomainRouting(config, outputs); err == nil || !strings.Contains(err.Error(), "destination port 123") {
		t.Fatalf("checkDNSDomainRouting() error = %v, want port 123 direct error", err)
	}
}

func TestOnlyCustomRejectMaySupersedePort123(t *testing.T) {
	c, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(c)
	delete(outputs["custom-direct-port"]["port"], "123")
	outputs["custom-direct-port"]["port"]["456"] = struct{}{}
	outputs["upstream-direct-port"]["port"]["123"] = struct{}{}
	if checkDNSDomainRouting(c, outputs) == nil {
		t.Fatal("upstream direct displaced custom direct")
	}
	delete(outputs["upstream-direct-port"]["port"], "123")
	outputs["custom-reject-port"]["port_range"]["122:124"] = struct{}{}
	if err := checkDNSDomainRouting(c, outputs); err != nil {
		t.Fatal(err)
	}
}

func makePolicyOutputFixture(config runtimeConfig) map[string]ruleset.Sets {
	outputs := make(map[string]ruleset.Sets, len(config.Route.RuleSet))
	for i, ref := range config.Route.RuleSet {
		set := ruleset.NewSets()
		switch {
		case ref.Tag == "custom-direct-port":
			set["port"]["123"] = struct{}{}
		case strings.HasSuffix(ref.Tag, "-port"):
			set["port"][strconv.Itoa(5000+i)] = struct{}{}
		case strings.HasSuffix(ref.Tag, "-ip"):
			set["ip_cidr"]["192.0.2."+strconv.Itoa(i)+"/32"] = struct{}{}
		default:
			set["domain"][ref.Tag+".example"] = struct{}{}
		}
		outputs[ref.Tag] = set
	}
	return outputs
}

func TestRejectBypassBeforePolicyMatching(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "sing_box_runtime.template.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, to string }{
		{`"auto_route": true`, `"auto_route": true, "route_exclude_address":["192.0.2.0/24"]`},
		{`"disable_cache": false`, `"disable_cache": false, "strategy":"ipv6_only"`},
		{`"server": "223.5.5.5"`, `"server": "223.5.5.5", "domain_resolver": "dns-alidns"`},
		{`"tag": "dns-alidns",
        "server": "223.5.5.5",
        "server_port": 443,
        "path": "/dns-query",
        "tls": {
          "enabled": true
        }`, `"tag": "dns-alidns",
        "server": "223.5.5.5",
        "server_port": 443,
        "path": "/dns-query",
        "tls": {
          "enabled": true,
          "server_name": "dns.alidns.com"
        }`},
		{`"type": "direct"`, `"type": "direct", "domain_resolver":{"server":"dns-alidns","strategy":"prefer_ipv6"}`},
		{`"type": "direct"`, `"type": "direct", "domain_strategy":"ipv6_only"`},
		{`"level": "warn"`, `"level":"debug","level":"warn"`},
		{`"services":`, `"experimental":{"clash_api":{}}, "services":`},
	} {
		changed := strings.Replace(string(data), tc.from, tc.to, 1)
		if changed == string(data) || decodeFields([]byte(changed), &runtimeConfig{}) == nil {
			t.Errorf("unchecked mutation %s", tc.to)
		}
	}
}

func TestPublicExamples(t *testing.T) {
	path := filepath.Join("..", "..", "config", "sing_box_outbound_examples.json")
	if err := checkOutboundExamples(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"anytls.example.invalid", "REDACTED_SHADOWSOCKS_PASSWORD", "00000000-0000-4000-8000-000000000000", "xudp"} {
		changed := strings.Replace(string(data), field, "changed-value", 1)
		file := filepath.Join(t.TempDir(), "examples.json")
		if err := os.WriteFile(file, []byte(changed), 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkOutboundExamples(file); err == nil || strings.Contains(err.Error(), "changed-value") {
			t.Errorf("expected redacted error for %s", field)
		}
	}
}

func TestRejectRuntimeDrift(t *testing.T) {
	for name, change := range map[string]func(*runtimeConfig){
		"TUN tag":            func(c *runtimeConfig) { c.Inbounds[0].Tag = "other" },
		"changed endpoint":   func(c *runtimeConfig) { c.Outbounds[0].Server = "other.example.invalid" },
		"changed TLS name":   func(c *runtimeConfig) { c.Outbounds[0].TLS.ServerName = "other.example.invalid" },
		"unexpected detour":  func(c *runtimeConfig) { c.Outbounds[0].Detour = "DIRECT" },
		"no IPv6 address":    func(c *runtimeConfig) { c.Inbounds[0].Address = c.Inbounds[0].Address[:1] },
		"wrong IPv4 network": func(c *runtimeConfig) { c.Inbounds[0].Address[0] = "192.0.2.1/30" },
		"extra inbound":      func(c *runtimeConfig) { c.Inbounds = append(c.Inbounds, c.Inbounds[0]) },
		"exposed Dashboard":  func(c *runtimeConfig) { c.Services[0].Listen = "0.0.0.0" },
		"selector order": func(c *runtimeConfig) {
			for _, ob := range c.Outbounds {
				if ob.Tag == "PROXY" {
					ob.Members[0], ob.Members[1] = ob.Members[1], ob.Members[0]
				}
			}
		},
		"selector default": func(c *runtimeConfig) {
			for i, ob := range c.Outbounds {
				if ob.Tag == "PROXY" {
					c.Outbounds[i].Default = "example-vless"
				}
			}
		},
		"proxy bypass": func(c *runtimeConfig) {
			for i, ob := range c.Outbounds {
				if ob.Tag == "PROXY" {
					c.Outbounds[i].Members = append(ob.Members, "DIRECT")
				}
			}
		},
		"insecure DNS":      func(c *runtimeConfig) { c.DNS.Servers[0].TLS.Insecure = true },
		"wrong log level":   func(c *runtimeConfig) { c.Log.Level = "info" },
		"missing log level": func(c *runtimeConfig) { c.Log.Level = "" },
		"disabled logging":  func(c *runtimeConfig) { c.Log.Disabled = true },
		"unused outbound": func(c *runtimeConfig) {
			c.Outbounds = append(c.Outbounds, outboundSecurity{Tag: "stale", Type: "shadowsocks"})
		},
		"reverse mapping":           func(c *runtimeConfig) { c.DNS.ReverseMapping = true },
		"wrong resolver":            func(c *runtimeConfig) { c.Route.Resolver.Server = "dns-cloudflare" },
		"missing resolver strategy": func(c *runtimeConfig) { c.Route.Resolver.Strategy = "" },
		"dual stack resolver":       func(c *runtimeConfig) { c.Route.Resolver.Strategy = "prefer_ipv4" },
		"missing route final":       func(c *runtimeConfig) { c.Route.Final = "" },
		"direct route final":        func(c *runtimeConfig) { c.Route.Final = "DIRECT" },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := makeReferenceFixture(t)
			if err := checkRuntime(c); err != nil {
				t.Fatal(err)
			}
			change(&c)
			if checkRuntime(c) == nil {
				t.Fatal("accepted modified runtime")
			}
		})
	}
}

func TestRejectPolicyDrift(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *runtimeConfig){
		"missing route": func(t *testing.T, c *runtimeConfig) {
			i := routeIndex(t, c.Route.Rules, "custom-proxy-domain")
			c.Route.Rules = slices.Delete(c.Route.Rules, i, i+1)
		},
		"repeated route": func(t *testing.T, c *runtimeConfig) {
			i := routeIndex(t, c.Route.Rules, "custom-proxy-domain")
			c.Route.Rules[i] = c.Route.Rules[i+1]
		},
		"scoped reject": func(t *testing.T, c *runtimeConfig) { c.Route.Rules[1].Port = []uint16{123} },
		"reordered hijack and IPv6 reject": func(t *testing.T, c *runtimeConfig) {
			c.Route.Rules[0], c.Route.Rules[1] = c.Route.Rules[1], c.Route.Rules[0]
		},
		"traffic sniffing": func(t *testing.T, c *runtimeConfig) {
			if slices.ContainsFunc(c.Route.Rules, func(r routeRule) bool { return r.Action == "sniff" }) {
				t.Fatal("TUN template already enables sniffing")
			}
			c.Route.Rules = slices.Insert(c.Route.Rules, 2, routeRule{Action: "sniff"})
		},
		"IPv6 reject after custom policy": func(t *testing.T, c *runtimeConfig) {
			c.Route.Rules[1], c.Route.Rules[2] = c.Route.Rules[2], c.Route.Rules[1]
		},
		"conditional direct": func(t *testing.T, c *runtimeConfig) {
			for i, r := range c.Route.Rules {
				if r.Outbound == "DIRECT" {
					c.Route.Rules[i].IPCIDR = []string{"192.0.2.0/24"}
					break
				}
			}
		},
		"unknown DNS set": func(t *testing.T, c *runtimeConfig) { c.DNS.Rules[1].RuleSet = []string{"removed-domain"} },
		"unknown route set": func(t *testing.T, c *runtimeConfig) {
			c.Route.Rules[routeIndex(t, c.Route.Rules, "custom-reject-domain")].RuleSet = []string{"removed-domain"}
		},
		"IP set in DNS":   func(t *testing.T, c *runtimeConfig) { c.DNS.Rules[1].RuleSet = []string{"custom-reject-ip"} },
		"port set in DNS": func(t *testing.T, c *runtimeConfig) { c.DNS.Rules[2].RuleSet = []string{"custom-direct-port"} },
		"IP before proxy domain": func(t *testing.T, c *runtimeConfig) {
			swapRoutes(t, c.Route.Rules, "upstream-proxy-domain", "upstream-direct-ip")
		},
		"port before proxy IP": func(t *testing.T, c *runtimeConfig) {
			swapRoutes(t, c.Route.Rules, "upstream-proxy-ip", "upstream-direct-port")
		},
		"duplicate domain": func(t *testing.T, c *runtimeConfig) {
			r := &c.Route.Rules[routeIndex(t, c.Route.Rules, "custom-direct-domain")]
			r.RuleSet = append(r.RuleSet, "custom-direct-domain")
		},
		"missing custom reject IP and port": func(t *testing.T, c *runtimeConfig) {
			c.Route.Rules[routeIndex(t, c.Route.Rules, "custom-reject-domain")].RuleSet = []string{"custom-reject-domain"}
		},
		"missing AAAA rule":       func(t *testing.T, c *runtimeConfig) { c.DNS.Rules = c.DNS.Rules[1:] },
		"wrong AAAA rcode":        func(t *testing.T, c *runtimeConfig) { c.DNS.Rules[0].Rcode = "NXDOMAIN" },
		"reordered AAAA rule":     func(t *testing.T, c *runtimeConfig) { c.DNS.Rules[0], c.DNS.Rules[1] = c.DNS.Rules[1], c.DNS.Rules[0] },
		"missing DNS policy rule": func(t *testing.T, c *runtimeConfig) { c.DNS.Rules = append(c.DNS.Rules[:1], c.DNS.Rules[2:]...) },
		"missing DNS declaration": func(t *testing.T, c *runtimeConfig) { c.Route.RuleSet = c.Route.RuleSet[1:] },
		"wrong DNS response":      func(t *testing.T, c *runtimeConfig) { c.DNS.Rules[1].NoDrop = false },
		"scoped proxy":            func(t *testing.T, c *runtimeConfig) { c.Route.Rules[len(c.Route.Rules)-1].Port = []uint16{443} },
		"redundant proxy route": func(t *testing.T, c *runtimeConfig) {
			c.Route.Rules = append(c.Route.Rules, routeRule{Action: "route", Outbound: "PROXY"})
		},
		"reordered declarations": func(t *testing.T, c *runtimeConfig) { refs := c.Route.RuleSet; refs[0], refs[1] = refs[1], refs[0] },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := makeReferenceFixture(t)
			outs := makePolicyOutputFixture(c)
			change(t, &c)
			if checkDNSDomainRouting(c, outs) == nil {
				t.Fatal("accepted modified policy")
			}
		})
	}
}

func TestRejectUnmodeledConditions(t *testing.T) {
	if decodeFields([]byte(`{"domain_regex":[".*"],"action":"route","outbound":"PROXY"}`), &routeRule{}) == nil {
		t.Fatal("accepted an inline domain fallback in addition to route.final")
	}
	if decodeFields([]byte(`{"query_type":["AAAA"],"action":"predefined","rcode":"NOERROR","answer":["example. 60 IN AAAA ::1"]}`), &dnsRule{}) == nil {
		t.Fatal("accepted predefined DNS answer records")
	}
	for _, dst := range []any{&dnsRule{}, &routeRule{}} {
		if decodeFields([]byte(`{"rule_set":["custom-direct-domain"],"invert":true}`), dst) == nil {
			t.Fatal("ignored inverted policy")
		}
	}
	file := filepath.Join(t.TempDir(), "compound.json")
	if err := os.WriteFile(file, []byte(`{"version":5,"rules":[{"domain":"example.org","port":123}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readMatchers(file, "custom-direct-domain", 5, false); err == nil {
		t.Fatal("accepted conditional port rule")
	}
}

func TestMatchingPolicySourcesAndOutputs(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	for tag, set := range makePolicyOutputFixture(config) {
		t.Run(tag, func(t *testing.T) {
			source := map[string]ruleset.Sets{tag: ruleset.NewSets()}
			output := map[string]ruleset.Sets{}
			if err := checkPolicySets(source, output); err != nil {
				t.Fatal(err)
			}
			output[tag] = ruleset.NewSets()
			if checkPolicySets(source, output) == nil {
				t.Fatal("accepted empty SRS")
			}
			source[tag] = set
			if checkPolicySets(source, output) == nil {
				t.Fatal("accepted stale SRS")
			}
			delete(output, tag)
			if checkPolicySets(source, output) == nil {
				t.Fatal("accepted missing SRS")
			}
			output[tag] = set
			if err := checkPolicySets(source, output); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func sourceFixture(t *testing.T) (string, func(string, string)) {
	t.Helper()
	config, _ := makeReferenceFixture(t)
	dir := t.TempDir()
	write := func(tag, rules string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, policy.FileStem(tag)+".json"), []byte(`{"version":5,"rules":`+rules+"}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, ref := range config.Route.RuleSet {
		write(ref.Tag, "[]")
	}
	if _, err := loadSourceSets(dir, 5); err != nil {
		t.Fatal(err)
	}
	return dir, write
}

func TestRejectStaleCompilerInputs(t *testing.T) {
	dir, _ := sourceFixture(t)
	for _, name := range []string{"custom-direct-domain.json", "route_upstream_direct_source.json", "upstream_reject_port.json", "upstream_proxy_port.json", "backup.json"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(`{"version":5,"rules":[]}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSourceSets(dir, 5); err == nil {
			t.Errorf("accepted stale compiler input %q", name)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRejectUnsupportedCompilerMatchers(t *testing.T) {
	dir, write := sourceFixture(t)
	for tag, rules := range map[string]string{
		"custom-reject-domain": `[{"domain":"example.org"},{"port":123}]`,
		"upstream-direct-ip":   `[{"domain_suffix":"example.org"}]`,
		"upstream-direct-port": `[{"ip_cidr":"192.0.2.0/24"}]`,
		"upstream-reject-ip":   `[{"ip_cidr":"192.0.2.0/24"}]`,
	} {
		write(tag, rules)
		if _, err := loadSourceSets(dir, 5); err == nil || !strings.Contains(err.Error(), tag) {
			t.Errorf("expected compiler input check to reject %s, got %v", tag, err)
		}
		write(tag, "[]")
	}
}

func TestRejectLinkedCompilerInputs(t *testing.T) {
	dir, _ := sourceFixture(t)
	linked := filepath.Join(t.TempDir(), "inputs")
	if err := os.Symlink(dir, linked); err != nil {
		t.Skip(err)
	}
	if _, err := loadSourceSets(linked, 5); err == nil {
		t.Error("accepted redirected compiler input directory")
	}
	file := filepath.Join(dir, "custom_direct_domain.json")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "custom_proxy_domain.json"), file); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSourceSets(dir, 5); err == nil {
		t.Error("accepted linked compiler input")
	}
}

func TestPriorityAllowsExplicitProviderPorts(t *testing.T) {
	for _, port := range []string{"53", "80", "443", "3478", "19302"} {
		set := ruleset.NewSets()
		set["source_port"][port] = struct{}{}
		set["port"][port] = struct{}{}
		if err := checkPriority(map[string]ruleset.Sets{"upstream-direct-port": set}, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPriorityRequiresDisjointIPv4Sets(t *testing.T) {
	for _, tc := range []struct {
		higher, lower string
		overlap       bool
	}{
		{"192.0.2.7/32", "192.0.2.0/24", true},
		{"192.0.2.0/24", "192.0.2.7/32", true},
		{"192.0.2.0/24", "192.0.2.0/24", true},
		{"192.0.2.0/25", "192.0.2.128/25", false},
		{"255.255.255.255/32", "0.0.0.0/0", true},
	} {
		higher, lower := ruleset.NewSets(), ruleset.NewSets()
		higher["ip_cidr"][tc.higher] = struct{}{}
		lower["ip_cidr"][tc.lower] = struct{}{}
		err := checkPriority(map[string]ruleset.Sets{"custom-proxy-ip": higher, "upstream-direct-ip": lower}, nil)
		if (err != nil) != tc.overlap {
			t.Errorf("higher %s, lower %s: overlap=%v, err=%v", tc.higher, tc.lower, tc.overlap, err)
		}
	}
}

func TestRejectDuplicateArtifactTag(t *testing.T) {
	config, dir := makeReferenceFixture(t)
	if err := checkArtifactFiles(dir, config); err != nil {
		t.Fatal(err)
	}
	config.Route.RuleSet = append(config.Route.RuleSet, config.Route.RuleSet[0])
	if checkArtifactFiles(dir, config) == nil {
		t.Fatal("accepted a duplicate declaration")
	}
}

func TestValidateCurrentSRSInsteadOfStaleJSON(t *testing.T) {
	t.Chdir(t.TempDir())
	const tag = "custom-direct-port"
	refs := runtimeConfigWithRuleSet(tag).Route.RuleSet
	if err := os.MkdirAll("config", 0700); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join("config", policy.FileStem(tag)+".srs")
	// Use a stand-in decoder so the test needs no downloaded executable.
	decode := func(src, dst string) error {
		if src != input {
			t.Fatalf("unexpected input: %s", src)
		}
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0600)
	}
	source := ruleset.NewSets()
	source["port"]["123"] = struct{}{}
	for _, port := range []string{"123", "456"} {
		b := []byte(`{"version":5,"rules":[{"port":` + port + `}]}`)
		if err := os.WriteFile(input, b, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := loadFinalSets("config", refs, nil, 5, decode)
		if err != nil {
			t.Fatal(err)
		}
		err = checkPolicySets(map[string]ruleset.Sets{tag: source}, got)
		if (err == nil) != (port == "123") {
			t.Fatalf("port %s: %v", port, err)
		}
	}
	for _, version := range []string{"2", "4", "6"} {
		raw := []byte(`{"version":` + version + `,"rules":[{"port":123}]}`)
		if err := os.WriteFile(input, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadFinalSets("config", refs, nil, 5, decode); err == nil || !strings.Contains(err.Error(), "rule-set version") {
			t.Errorf("expected version mismatch for SRS version %s, got %v", version, err)
		}
	}
	if _, err := loadFinalSets("config", refs, nil, 5, func(string, string) error { return nil }); err == nil {
		t.Fatal("accepted missing decoder output")
	}
	if entries, err := os.ReadDir("work"); err != nil || len(entries) != 0 {
		t.Fatalf("temporary files remain: %v, %v", entries, err)
	}
}

func TestRejectRedundantCompilerInputs(t *testing.T) {
	dir, write := sourceFixture(t)
	for tag, rules := range map[string]string{
		"custom-direct-domain": `[{"domain_suffix":"example.org"},{"domain":"mail.example.org"}]`,
		"custom-direct-ip":     `[{"ip_cidr":["192.0.2.0/24","192.0.2.1/32"]}]`,
		"custom-direct-port":   `[{"port_range":["120:125","124:129"]}]`,
		"custom-proxy-port":    `[{"port_range":["120:125","126:129"]}]`,
	} {
		write(tag, rules)
		if _, err := loadSourceSets(dir, 5); err == nil || !strings.Contains(err.Error(), tag) {
			t.Errorf("expected redundant matcher error for %s, got %v", tag, err)
		}
		write(tag, "[]")
	}
}

func TestDirectRangeCoversPort123(t *testing.T) {
	config, _ := makeReferenceFixture(t)
	outputs := makePolicyOutputFixture(config)
	delete(outputs["custom-direct-port"]["port"], "123")
	outputs["custom-direct-port"].Add("source_port_range", "120:129")
	if err := checkDNSDomainRouting(config, outputs); err == nil {
		t.Fatal("source range cannot guarantee direct destination port 123")
	}
	outputs["custom-direct-port"].Add("port_range", "120:129")
	if err := checkDNSDomainRouting(config, outputs); err != nil {
		t.Fatal(err)
	}
}

func TestRejectMalformedCompilerInputs(t *testing.T) {
	dir, write := sourceFixture(t)
	for _, raw := range []string{
		`[{"domain_regex":"["}]`, `[{"domain":"bad..example"}]`, `[{"domain":"Example.Org."}]`,
	} {
		write("custom-direct-domain", raw)
		if _, err := loadSourceSets(dir, 5); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	write("custom-direct-domain", "[]")
	write("custom-direct-ip", `[{"ip_cidr":["192.0.2.1"]}]`)
	if _, err := loadSourceSets(dir, 5); err == nil {
		t.Error("accepted bare IPv4 without /32 in compiler source input")
	}
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("config", 0700); err != nil {
		t.Fatal(err)
	}
	const tag = "custom-direct-ip"
	refs := runtimeConfigWithRuleSet(tag).Route.RuleSet
	decode := func(_, dst string) error {
		return os.WriteFile(dst, []byte(`{"version":5,"rules":[{"ip_cidr":"192.0.2.1"}]}`), 0600)
	}
	got, err := loadFinalSets("config", refs, nil, 5, decode)
	if err != nil {
		t.Fatalf("rejected abbreviated IPv4 host from decompiled SRS: %v", err)
	}
	if _, ok := got[tag]["ip_cidr"]["192.0.2.1/32"]; !ok {
		t.Fatalf("unexpected decompiled IPv4 set: %v", got[tag])
	}
}
