package main

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/lyleee0083/route-rules/internal/ad_block"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestEveryEarlierGroupWins(t *testing.T) {
	order := []string{"custom-reject", "custom-direct", "custom-proxy", "upstream-reject", "upstream-direct", "upstream-proxy"}
	for i, first := range order {
		for j := i + 1; j < len(order); j++ {
			t.Run(first+"-over-"+order[j], func(t *testing.T) {
				const domain = "overlap.example"
				var custom []inputRule
				var rejects []adblock.Record
				direct, proxy := ruleset.NewSets(), ruleset.NewSets()
				for _, index := range []int{j, i} {
					switch index {
					case 0, 1, 2:
						custom = append(custom, inputRule{Type: "domain_suffix", Values: []string{domain}, Action: []string{"reject", "direct", "proxy"}[index]})
					case 3:
						rejects = append(rejects, adblock.Record{Kind: "domain_suffix", Value: domain, Action: adblock.Block})
					case 4:
						direct.Add("domain_suffix", domain)
					case 5:
						proxy.Add("domain_suffix", domain)
					}
				}
				groups, layers, _, err := mergeRules(custom, adblock.Batches{rejects}, direct, proxy)
				if err != nil {
					t.Fatal(err)
				}
				if len(layers) > 0 {
					groups["upstream-reject"] = layers[0]
				}
				for _, name := range order {
					if _, ok := groups[name]["domain_suffix"][domain]; ok != (name == first) {
						t.Fatalf("unexpected presence in %s: %v", name, ok)
					}
				}
			})
		}
	}
}

func TestCustomPortAndAddressOverrides(t *testing.T) {
	custom := []inputRule{
		{Type: "port", Values: []string{"123"}, Action: "direct"},
		{Type: "ip_cidr", Values: []string{"192.0.2.0/25"}, Action: "proxy"},
	}
	direct := ruleset.NewSets()
	for kind, value := range map[string]string{"port": "123", "port_range": "121:125", "source_port": "123", "ip_cidr": "192.0.2.0/24", "domain": "blocked.example"} {
		direct.Add(kind, value)
	}
	groups, _, _, err := mergeRules(custom, nil, direct, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := groups["upstream-direct"]
	if r.Count() != 5 || groups["custom-direct"].Count() != 1 || groups["custom-proxy"].Count() != 1 {
		t.Fatalf("unexpected matcher counts: %v", groups)
	}
	for kind, values := range map[string][]string{"port_range": {"121:122", "124:125"}, "source_port": {"123"}, "ip_cidr": {"192.0.2.128/25"}, "domain": {"blocked.example"}} {
		for _, value := range values {
			if _, ok := r[kind][value]; !ok {
				t.Errorf("missing %s %s", kind, value)
			}
		}
	}
}

func TestGenerateKeepsSourcePriorityAndRendersTemplate(t *testing.T) {
	root := t.TempDir()
	writeJSON := func(name string, value any) string {
		t.Helper()
		path := filepath.Join(root, name)
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeSource := func(name string, set ruleset.Sets) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := set.Write(path); err != nil {
			t.Fatal(err)
		}
		return path
	}

	customPath := writeJSON("custom.json", inputFile{Rules: []inputRule{
		{Type: "port", Values: []string{"123"}, Action: "direct"},
		{Type: "domain", Values: []string{"direct-over-proxy.example"}, Action: "direct"},
		{Type: "ip_cidr", Values: []string{"192.0.2.0/24"}, Action: "direct"},
		{Type: "domain_suffix", Values: []string{"suffix.example"}, Action: "direct"},
		{Type: "domain_keyword", Values: []string{"keyword"}, Action: "direct"},
		{Type: "domain_regex", Values: []string{"^regex"}, Action: "direct"},
		{Type: "domain", Values: []string{"proxy-over-direct.example"}, Action: "proxy"},
	}})
	upstreamRejectPath := filepath.Join(root, "upstream_reject.jsonl")
	if err := os.WriteFile(upstreamRejectPath, []byte(`{"kind":"domain_suffix","value":"example.org","action":"exception","important":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newSet := func(entries ...struct{ kind, value string }) ruleset.Sets {
		set := ruleset.NewSets()
		for _, entry := range entries {
			set.Add(entry.kind, entry.value)
		}
		return set
	}
	directPath := writeSource("direct.json", newSet(
		struct{ kind, value string }{"domain", "proxy-over-direct.example"},
		struct{ kind, value string }{"port", "7844"},
		struct{ kind, value string }{"port_range", "81:442"},
		struct{ kind, value string }{"source_port_range", "81:442"},
		struct{ kind, value string }{"port_range", "3479:19301"},
		struct{ kind, value string }{"source_port", "7844"},
	))
	proxyPath := writeSource("proxy.json", newSet(struct{ kind, value string }{"domain", "direct-over-proxy.example"}))
	cnPath := filepath.Join(root, "cn.txt")
	if err := os.WriteFile(cnPath, []byte("192.0.2.1/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(root, "rules")
	rendered := filepath.Join(root, "rendered.yaml")

	stats, err := generate(customPath, []string{upstreamRejectPath, upstreamRejectPath}, rulesDir,
		cnPath, cnPath, directPath, proxyPath, "../../config/mihomo_runtime.template.yaml", rendered)
	if err != nil {
		t.Fatal(err)
	}

	specs := policy.Providers()
	files, err := os.ReadDir(rulesDir)
	if err != nil || len(files) != len(specs) {
		t.Fatalf("expected %d provider inputs, got %d, err=%v", len(specs), len(files), err)
	}
	wantCounts := map[string]int{
		"custom-direct-domain":           2,
		"custom-direct-domain-classical": 2,
		"custom-direct-ip":               1,
		"custom-direct-port":             1,
		"custom-proxy-domain":            1,
		"upstream-direct-port":           5,
	}
	for i, spec := range specs {
		if item := stats.inputs[i]; item.name != spec.Name || item.stem != spec.Stem || item.count != wantCounts[spec.Name] {
			t.Errorf("unexpected provider input %+v (want count %d)", item, wantCounts[spec.Name])
		}
	}
	portBytes, err := os.ReadFile(filepath.Join(rulesDir, "upstream_direct_port.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	gotPorts, err := ruleset.DecodeClassicalYAML(portBytes)
	if err != nil {
		t.Fatal(err)
	}
	for kind, values := range map[string][]string{
		"port_range":        {"81:122", "124:442", "3479:19301"},
		"source_port":       {"7844"},
		"source_port_range": {"81:442"},
	} {
		for _, v := range values {
			if _, ok := gotPorts[kind][v]; !ok {
				t.Errorf("upstream-direct-port missing %s=%s", kind, v)
			}
		}
	}
	// Verify rendered YAML pruned all empty providers cleanly.
	renderedBytes, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		RuleProviders map[string]any `yaml:"rule-providers"`
		Rules         []string       `yaml:"rules"`
	}
	if err := yaml.Unmarshal(renderedBytes, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.RuleProviders) != len(wantCounts) {
		t.Fatalf("rendered %d providers, want %d: %v", len(doc.RuleProviders), len(wantCounts), doc.RuleProviders)
	}
}

func TestRejectCompoundUpstreamMatchers(t *testing.T) {
	_, err := upstreamMatchers([]ruleset.Rule{{Domain: []string{"blocked.example"}, Port: []uint16{123}}})
	if err == nil {
		t.Fatal("compound reject would block every connection on the port")
	}
}

func TestPartialDomainLabelMustSurviveClipping(t *testing.T) {
	higher := ruleset.NewSets()
	higher.Add("domain_suffix", "example.org")
	if higher.Covers("domain_regex", `example\.org$`) {
		t.Fatal("suffix does not cover notexample.org")
	}
	if !higher.Covers("domain_regex", `^example\.org$`) {
		t.Fatal("exact domain should be covered")
	}
}

func TestRejectAmbiguousInputs(t *testing.T) {
	for _, raw := range []string{
		`{"rules":[{"action":"reject","action":"direct"}]}`,
		`{"rules":[{"action":"reject","Action":"direct"}]}`,
		`{"rules":[], "rules":[]}`,
		`{"rules":[]} {}`,
	} {
		if err := decodeStrict([]byte(raw), &inputFile{}); err == nil {
			t.Errorf("accepted ambiguous input %s", raw)
		}
	}
}

func TestNormalizedBuildMatchers(t *testing.T) {
	d, err := ruleset.Decode([]byte(`{"rules":[{"domain_keyword":["Track."]},{"domain_keyword":[".ad."]},{"domain":["Example.Org."]},{"ip_cidr":["192.0.2.1/32"]},{"source_port":[995]},{"port":[123]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	set, err := upstreamMatchers(d.Rules)
	if err != nil {
		t.Fatal(err)
	}
	if set.Count() != 6 {
		t.Fatalf("unexpected matchers: %v", set)
	}
	for _, m := range [][2]string{{"domain_keyword", "track."}, {"domain_keyword", ".ad."}, {"domain", "example.org"}, {"ip_cidr", "192.0.2.1/32"}, {"source_port", "995"}, {"port", "123"}} {
		if _, ok := set[m[0]][m[1]]; !ok {
			t.Errorf("missing matcher %v", m)
		}
	}
}

type domainCase struct{ host, port, dns, route string }

// Simulate the Mihomo template's exact ordered dns.nameserver-policy and rules
// evaluation for an A query and a domain-bearing connection on port.
func checkMihomoDomainPolicy(t *testing.T, groups map[string]ruleset.Sets, layers adblock.Layers, cases []domainCase) {
	t.Helper()
	data, err := os.ReadFile("../../config/mihomo_runtime.template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	dnsPolicyNode := mappingValue(mappingValue(root, "dns"), "nameserver-policy")
	var rulesList []string
	if err := mappingValue(root, "rules").Decode(&rulesList); err != nil {
		t.Fatal(err)
	}

	directDomains := ruleset.NewSets()
	for _, kind := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"} {
		for v := range groups["upstream-direct"][kind] {
			directDomains.Add(kind, v)
		}
	}
	excDirect := map[int]ruleset.Sets{}
	for _, idx := range []int{1, 3} {
		dom, _, err := layers.DirectIntersection(idx, directDomains)
		if err != nil {
			t.Fatal(err)
		}
		excDirect[idx] = dom
	}

	matchProvider := func(name, host, port string) bool {
		switch name {
		case "upstream-reject-domain":
			return len(layers) > 0 && layers[0].Covers("domain", host)
		case "upstream-reject-domain-exception":
			return len(layers) > 1 && layers[1].Covers("domain", host)
		case "upstream-reject-domain-exception-direct":
			return excDirect[1].Covers("domain", host)
		case "upstream-reject-domain-important":
			return len(layers) > 2 && layers[2].Covers("domain", host)
		case "upstream-reject-domain-important-exception":
			return len(layers) > 3 && layers[3].Covers("domain", host)
		case "upstream-reject-domain-important-exception-direct":
			return excDirect[3].Covers("domain", host)
		}
		if group, ok := strings.CutSuffix(name, "-domain-classical"); ok {
			return groups[group].Covers("domain", host)
		}
		if group, ok := strings.CutSuffix(name, "-domain"); ok {
			return groups[group].Covers("domain", host)
		}
		if group, ok := strings.CutSuffix(name, "-port"); ok && port != "" {
			return groups[group].Covers("port", port)
		}
		return false
	}

	evalDNS := func(host string) string {
		for i := 0; i+1 < len(dnsPolicyNode.Content); i += 2 {
			key := dnsPolicyNode.Content[i].Value
			name := strings.TrimPrefix(key, "rule-set:")
			if !matchProvider(name, host, "") {
				continue
			}
			var servers []string
			if err := dnsPolicyNode.Content[i+1].Decode(&servers); err != nil {
				t.Fatal(err)
			}
			switch servers[0] {
			case "rcode://refused":
				return "refused"
			case "https://223.5.5.5/dns-query#disable-ipv6=true":
				return "alidns"
			case "https://1.1.1.1/dns-query#PROXY&disable-ipv6=true":
				return "cloudflare"
			default:
				return servers[0]
			}
		}
		return "cloudflare"
	}

	evalRoute := func(host, port string) string {
		for _, rule := range rulesList {
			switch {
			case rule == "IP-CIDR6,::/0,REJECT,no-resolve":
				continue
			case rule == "MATCH,PROXY":
				return "PROXY"
			case strings.HasPrefix(rule, "AND,"):
				if layers.Matches(host) {
					return "REJECT"
				}
			case strings.HasPrefix(rule, "RULE-SET,"):
				parts := strings.Split(rule, ",")
				if matchProvider(parts[1], host, port) {
					return parts[2]
				}
			}
		}
		return "PROXY"
	}

	for _, tc := range cases {
		dns := evalDNS(tc.host)
		route := evalRoute(tc.host, tc.port)
		if dns != tc.dns || route != tc.route {
			t.Errorf("%s:%s got DNS %s and route %s, want %s and %s", tc.host, tc.port, dns, route, tc.dns, tc.route)
		}
	}
}

func TestCommittedCustomRules(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "custom", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var input inputFile
	if err := decodeStrict(data, &input); err != nil {
		t.Fatal(err)
	}
	if input.Rules == nil {
		t.Fatal("missing custom rules array")
	}
	direct := ruleset.NewSets()
	for _, suffix := range []string{"apple.com", "applemusic.com", "atianqi.com", "kuyun.com", "microsoft.com", "microsoft", "xiaomi.com"} {
		direct.Add("domain_suffix", suffix)
	}
	proxy := ruleset.NewSets()
	for _, cidr := range []string{"149.154.160.0/20", "91.108.4.0/22", "91.108.56.0/22"} {
		proxy.Add("ip_cidr", cidr)
	}
	groups, layers, _, err := mergeRules(input.Rules, nil, direct, proxy)
	if err != nil {
		t.Fatal(err)
	}
	var cases []domainCase
	for _, host := range []string{
		"gvod.aiseejapp.atianqi.com", "stat.pandora.xiaomi.com",
		"upgrade.mishop.pandora.xiaomi.com", "logonext.tv.kuyun.com",
		"config.kuyun.com", "mishop.pandora.xiaomi.com", "dvb.pandora.xiaomi.com",
		"api.ad.xiaomi.com", "de.pandora.xiaomi.com", "data.mistat.xiaomi.com",
		"jellyfish.pandora.xiaomi.com", "gallery.pandora.xiaomi.com",
		"o2o.api.xiaomi.com", "bss.pandora.xiaomi.com",
	} {
		if _, ok := groups["custom-reject"]["domain"][host]; !ok {
			t.Errorf("missing custom reject domain %s", host)
		}
		cases = append(cases, domainCase{host, "443", "refused", "REJECT"})
	}
	for _, cidr := range []string{
		"149.154.160.0/20", "67.198.55.0/24", "91.108.4.0/22",
		"91.108.56.0/22", "109.239.140.0/24",
	} {
		if _, ok := groups["custom-proxy"]["ip_cidr"][cidr]; !ok {
			t.Errorf("missing custom proxy CIDR %s", cidr)
		}
		if _, ok := groups["upstream-proxy"]["ip_cidr"][cidr]; ok {
			t.Errorf("upstream-proxy retained clipped custom CIDR %s", cidr)
		}
	}
	for _, host := range []string{
		"tv.apple.com", "play.tv.apple.com", "tv.applemusic.com",
		"apple-tv-plus-press.apple.com", "hls.itunes.apple.com", "hls-amt.itunes.apple.com",
		"np-edge.itunes.apple.com", "play-edge.itunes.apple.com", "uts-api.itunes.apple.com",
		"copilot.microsoft.com", "api.copilot.microsoft.com", "copilot.cloud.microsoft",
	} {
		cases = append(cases, domainCase{host, "443", "cloudflare", "PROXY"})
	}
	checkMihomoDomainPolicy(t, groups, layers, cases)
}

func TestDomainOverridesAndAdblockExceptions(t *testing.T) {
	custom := []inputRule{
		{Type: "domain_suffix", Values: []string{"tv.example.org"}, Action: "proxy"},
		{Type: "domain", Values: []string{"media.example.org"}, Action: "proxy"},
		{Type: "domain", Values: []string{"tv.example.org"}, Action: "direct"},
		{Type: "domain", Values: []string{"ads.tv.example.org"}, Action: "reject"},
		{Type: "port", Values: []string{"123"}, Action: "direct"},
	}
	adRecords := adblock.Batches{{
		{Kind: "domain_suffix", Value: "ad.example.org", Action: adblock.Block},
		{Kind: "domain_suffix", Value: "ok.ad.example.org", Action: adblock.Exception},
		{Kind: "domain_suffix", Value: "bad.ok.ad.example.org", Action: adblock.Block, Important: true},
		{Kind: "domain_suffix", Value: "good.bad.ok.ad.example.org", Action: adblock.Exception, Important: true},
		{Kind: "domain_suffix", Value: "ads.other.net", Action: adblock.Block},
		{Kind: "domain_suffix", Value: "ok.ads.other.net", Action: adblock.Exception},
	}}
	direct := ruleset.NewSets()
	direct.Add("domain_suffix", "example.org")
	groups, layers, _, err := mergeRules(custom, adRecords, direct, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkMihomoDomainPolicy(t, groups, layers, []domainCase{
		{"tv.example.org", "443", "alidns", "DIRECT"},
		{"play.tv.example.org", "443", "cloudflare", "PROXY"},
		{"play.tv.example.org", "123", "cloudflare", "DIRECT"},
		{"ads.tv.example.org", "443", "refused", "REJECT"},
		{"notv.example.org", "443", "alidns", "DIRECT"},
		{"media.example.org", "443", "cloudflare", "PROXY"},
		{"other.media.example.org", "443", "alidns", "DIRECT"},
		{"music.example.org", "443", "alidns", "DIRECT"},
		// 4-layer AdGuard precedence with direct parent (example.org):
		{"ad.example.org", "443", "refused", "REJECT"},
		{"ok.ad.example.org", "443", "alidns", "DIRECT"},
		{"bad.ok.ad.example.org", "443", "refused", "REJECT"},
		{"good.bad.ok.ad.example.org", "443", "alidns", "DIRECT"},
		// Non-direct AdGuard exception falls back to Cloudflare / PROXY:
		{"ads.other.net", "443", "refused", "REJECT"},
		{"ok.ads.other.net", "443", "cloudflare", "PROXY"},
	})
}

func TestDirectCNRequiresIPv4Prefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "all_cn.txt")
	for _, body := range []string{"", "# comment\n192.0.2.0/24\n", "2001:db8::/32\n"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readDirectCN([]string{path}); err == nil {
			t.Errorf("accepted invalid Clang input %q", body)
		}
	}
}

func TestMergeRemovesOnlyCoveredMatchersWithinGroup(t *testing.T) {
	custom := []inputRule{
		{Type: "domain_suffix", Values: []string{"example.org", "a.example.org", "b.a.example.org"}, Action: "direct"},
		{Type: "domain", Values: []string{"example.org", "c.example.org", "notexample.org"}, Action: "direct"},
		{Type: "domain_regex", Values: []string{`example\.org[0-9]+$`}, Action: "direct"},
		{Type: "ip_cidr", Values: []string{"192.0.2.0/25", "192.0.2.0/26", "192.0.2.127/32", "192.0.2.128/32"}, Action: "direct"},
		{Type: "port_range", Values: []string{"120:130", "125:135", "126:129"}, Action: "direct"},
		{Type: "port", Values: []string{"123", "136"}, Action: "direct"},
		{Type: "source_port", Values: []string{"123"}, Action: "direct"},
		{Type: "port", Values: []string{"130"}, Action: "reject"},
	}
	groups, _, _, err := mergeRules(custom, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := groups["custom-direct"]
	for kind, values := range map[string][]string{
		"domain_suffix": {"example.org"}, "domain": {"notexample.org"},
		"domain_regex": {`example\.org[0-9]+$`}, "ip_cidr": {"192.0.2.0/25", "192.0.2.128/32"},
		"port_range": {"120:129", "131:135"}, "port": {"136"}, "source_port": {"123"},
	} {
		if len(got[kind]) != len(values) {
			t.Errorf("%s: got %v, want %v", kind, got[kind], values)
		}
		for _, value := range values {
			if _, ok := got[kind][value]; !ok {
				t.Errorf("missing %s=%q", kind, value)
			}
		}
	}
}

func BenchmarkReadAdblockRecords(b *testing.B) {
	var paths []string
	for _, source := range adblock.Sources() {
		paths = append(paths, filepath.Join("../../upstream/records/217_heidai", source.Rules))
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := readAdblockRecords(paths...); err != nil {
			b.Fatal(err)
		}
	}
}

func TestExceptionFallback(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	custom := write("custom.json", `{"rules":[{"type":"domain_suffix","values":["custom.example"],"action":"proxy"}]}`)
	dns := write("dns.jsonl", `{"kind":"domain_suffix","value":"custom.example","action":"block","important":true}
{"kind":"domain_suffix","value":"example.org","action":"block","important":false}
{"kind":"ip_cidr","value":"192.0.2.1/32","action":"block","important":false}
`)
	filters := write("filters.jsonl", `{"kind":"domain_suffix","value":"safe.example.org","action":"exception","important":false}
{"kind":"ip_cidr","value":"192.0.2.1/32","action":"exception","important":false}
`)
	cn := write("cn.txt", "192.0.2.0/24\n")
	direct := write("direct.json", `{"rules":[{"domain":["safe.example.org","other.example.org"]}]}`)
	proxy := write("proxy.json", `{"rules":[{"domain_suffix":["safe.example.org"]}]}`)
	dir := filepath.Join(root, "rules")
	stats, err := generate(custom, []string{dns, filters}, dir, cn, cn, direct, proxy, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if stats.upstreamInputValues != 5 || stats.upstreamRemaining != 1 {
		t.Fatalf("unexpected counts across both sources: %+v", stats)
	}
	readDom := func(stem string) ruleset.Sets {
		b, err := os.ReadFile(filepath.Join(dir, stem+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := ruleset.DecodeDomainText(b)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	readIP := func(stem string) ruleset.Sets {
		b, err := os.ReadFile(filepath.Join(dir, stem+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := ruleset.DecodeIPCIDRText(b, false)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got := readDom("upstream_direct_domain"); got.Count() != 1 || !got.Covers("domain", "safe.example.org") {
		t.Errorf("upstream_direct_domain = %v", got)
	}
	if got := readDom("upstream_reject_domain_exception_direct"); got.Count() != 1 || !got.Covers("domain", "safe.example.org") {
		t.Errorf("upstream_reject_domain_exception_direct = %v", got)
	}
	if got := readIP("upstream_direct_ip"); got.Count() != 1 || !got.Covers("ip_cidr", "192.0.2.0/24") {
		t.Errorf("upstream_direct_ip = %v", got)
	}
	if got := readDom("upstream_proxy_domain"); got.Count() != 1 || !got.Covers("domain_suffix", "safe.example.org") {
		t.Errorf("upstream_proxy_domain = %v", got)
	}
	if got := readIP("upstream_reject_ip"); got.Count() != 0 {
		t.Errorf("upstream_reject_ip = %v, want empty", got)
	}
	if got := readDom("upstream_reject_domain"); got.Covers("domain", "custom.example") {
		t.Errorf("custom override was not clipped: %v", got)
	}
	batches, err := readAdblockRecords(dns, filters)
	if err != nil || len(batches) != 2 || len(batches[0]) != 3 || len(batches[1]) != 2 {
		t.Fatalf("expected separate source batches of 3 and 2 records, got %v, %v", batches, err)
	}
	bad := write("invalid.jsonl", "{}\n")
	if batches, err := readAdblockRecords(dns, bad); err == nil || !strings.Contains(err.Error(), bad) || batches != nil {
		t.Fatalf("expected failure identifying the invalid second file, got %v, %v", batches, err)
	}
}

func TestRejectTemplateDriftBeforePruning(t *testing.T) {
	template, err := os.ReadFile("../../config/mihomo_runtime.template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"rule-set:custom-reject-domain-classical", "  custom-reject-domain-classical:"} {
		changed := strings.Replace(string(template), key, strings.Replace(key, "custom", "stale", 1), 1)
		if changed == string(template) {
			t.Fatal("missing fixture key", key)
		}
		dir := t.TempDir()
		src, dst := filepath.Join(dir, "template.yaml"), filepath.Join(dir, "rendered.yaml")
		if err := os.WriteFile(src, []byte(changed), 0600); err != nil {
			t.Fatal(err)
		}
		present := policy.AllPresent()
		delete(present, "custom-reject-domain-classical")
		if renderRuntimeTemplate(src, dst, present) == nil {
			t.Errorf("silently dropped unexpected key replacing %s", key)
		}
	}
}
