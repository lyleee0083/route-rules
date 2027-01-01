package main

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestGenerateKeepsSourcePriorityAndPort123(t *testing.T) {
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
		if err := set.Write(path, 5); err != nil {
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

	stats, err := generate(5, customPath, []string{upstreamRejectPath, upstreamRejectPath}, rulesDir,
		cnPath, cnPath, directPath, proxyPath)
	if err != nil {
		t.Fatal(err)
	}

	files, err := os.ReadDir(rulesDir)
	if err != nil || len(files) != 16 {
		t.Fatalf("expected 16 compiler inputs, got %d, err=%v", len(files), err)
	}
	// A single domain file serves both DNS and route. Directional port
	// ranges only lose port 123 on the destination side.
	want := map[string]map[string][]string{
		"custom-direct-domain": {
			"domain": {"direct-over-proxy.example"}, "domain_suffix": {"suffix.example"},
			"domain_keyword": {"keyword"}, "domain_regex": {"^regex"},
		},
		"custom-direct-ip":    {"ip_cidr": {"192.0.2.0/24"}},
		"custom-direct-port":  {"port": {"123"}},
		"custom-proxy-domain": {"domain": {"proxy-over-direct.example"}},
		"upstream-direct-port": {
			"port_range":  {"81:122", "124:442", "3479:19301"},
			"source_port": {"7844"}, "source_port_range": {"81:442"},
		},
	}
	if len(stats.inputs) != len(files) {
		t.Fatalf("reported %d of %d inputs", len(stats.inputs), len(files))
	}
	for i, spec := range policy.RuleSets() {
		tag := spec.Tag
		if input := stats.inputs[i]; input.tag != tag || input.stem != spec.Stem || input.count != len(want[tag]) {
			t.Errorf("unexpected compiler input %+v for %s", input, tag)
		}
		got, err := readMatcherRuleSet(filepath.Join(rulesDir, policy.FileStem(tag)+".json"), 5)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for kind, values := range want[tag] {
			for _, value := range values {
				count++
				if _, ok := got[kind][value]; !ok {
					t.Errorf("%s missing %s=%s", tag, kind, value)
				}
			}
		}
		if got.Count() != count {
			t.Errorf("%s got %v, want %v", tag, got, want[tag])
		}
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
	d, err := ruleset.Decode([]byte(`{"version":5,"rules":[{"domain_keyword":"Track."},{"domain_keyword":".ad."},{"domain":"Example.Org."},{"ip_cidr":"192.0.2.1/32"},{"source_port":995},{"port":123}]}`), 5)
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

func TestReadMatcherRuleSetRequiresRecordedVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.json")
	for _, raw := range []string{
		`{"version":2,"rules":[{"domain":["example.org"]}]}`,
		`{"version":6,"rules":[{"domain":["example.org"]}]}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readMatcherRuleSet(path, 5); err == nil {
			t.Fatalf("accepted mismatched build record %s", raw)
		}
	}
}

// Follow the template independently for an A query and an IPv4 connection
// with a known domain. These fixtures have no IP or source-port matches.
type templatePolicy struct {
	Rules []struct {
		Tags     []string `json:"rule_set"`
		Action   string   `json:"action"`
		Server   string   `json:"server"`
		Outbound string   `json:"outbound"`
	} `json:"rules"`
	Final string `json:"final"`
}

func (p templatePolicy) firstMatch(groups map[string]ruleset.Sets, host, port string) string {
	for _, rule := range p.Rules {
		for _, tag := range rule.Tags {
			var matches bool
			if group, ok := strings.CutSuffix(tag, "-domain"); ok {
				matches = groups[group].Covers("domain", host)
			} else if group, ok := strings.CutSuffix(tag, "-port"); ok && port != "" {
				matches = groups[group].Covers("port", port)
			}
			if !matches {
				continue
			}
			if rule.Action == "reject" {
				return "reject"
			}
			if rule.Server != "" {
				return rule.Server
			}
			return rule.Outbound
		}
	}
	return p.Final
}

func checkDomainPolicy(t *testing.T, groups map[string]ruleset.Sets, cases []domainCase) {
	t.Helper()
	data, err := os.ReadFile("../../config/sing_box_runtime.template.json")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		DNS   templatePolicy `json:"dns"`
		Route templatePolicy `json:"route"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		dns := config.DNS.firstMatch(groups, tc.host, "")
		route := config.Route.firstMatch(groups, tc.host, tc.port)
		if dns != tc.dns || route != tc.route {
			t.Errorf("%s:%s got DNS %s and route %s, want %s and %s", tc.host, tc.port, dns, route, tc.dns, tc.route)
		}
	}
}

type domainCase struct{ host, port, dns, route string }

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
	// A direct parent makes a missing override observable even though
	// the default resolver and outbound also use the proxy.
	direct := ruleset.NewSets()
	for _, suffix := range []string{"apple.com", "applemusic.com", "atianqi.com", "kuyun.com", "microsoft.com", "microsoft", "xiaomi.com"} {
		direct.Add("domain_suffix", suffix)
	}
	proxy := ruleset.NewSets()
	for _, cidr := range []string{"149.154.160.0/20", "91.108.4.0/22", "91.108.56.0/22"} {
		proxy.Add("ip_cidr", cidr)
	}
	groups, _, _, err := mergeRules(input.Rules, nil, direct, proxy)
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
		cases = append(cases, domainCase{host, "443", "reject", "reject"})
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
		cases = append(cases, domainCase{host, "443", "dns-cloudflare", "PROXY"})
	}
	checkDomainPolicy(t, groups, cases)
}

func TestDomainOverridesAndBoundaries(t *testing.T) {
	custom := []inputRule{
		{Type: "domain_suffix", Values: []string{"tv.example.org"}, Action: "proxy"},
		{Type: "domain", Values: []string{"media.example.org"}, Action: "proxy"},
		{Type: "domain", Values: []string{"tv.example.org"}, Action: "direct"},
		{Type: "domain", Values: []string{"ads.tv.example.org"}, Action: "reject"},
		{Type: "port", Values: []string{"123"}, Action: "direct"},
	}
	direct := ruleset.NewSets()
	direct.Add("domain_suffix", "example.org")
	groups, _, _, err := mergeRules(custom, nil, direct, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkDomainPolicy(t, groups, []domainCase{
		{"tv.example.org", "443", "dns-alidns", "DIRECT"},
		{"play.tv.example.org", "443", "dns-cloudflare", "PROXY"},
		{"play.tv.example.org", "123", "dns-cloudflare", "DIRECT"},
		{"ads.tv.example.org", "443", "reject", "reject"},
		{"notv.example.org", "443", "dns-alidns", "DIRECT"},
		{"media.example.org", "443", "dns-cloudflare", "PROXY"},
		{"other.media.example.org", "443", "dns-alidns", "DIRECT"},
		{"music.example.org", "443", "dns-alidns", "DIRECT"},
	})
	custom = append(custom, inputRule{Type: "domain", Values: []string{"music.example.org"}, Action: "proxy"})
	groups, _, _, err = mergeRules(custom, nil, direct, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkDomainPolicy(t, groups, []domainCase{{"music.example.org", "443", "dns-cloudflare", "PROXY"}})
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
	direct := write("direct.json", `{"version":5,"rules":[{"domain":["safe.example.org","other.example.org"]}]}`)
	proxy := write("proxy.json", `{"version":5,"rules":[{"domain_suffix":"safe.example.org"}]}`)
	dir := filepath.Join(root, "rules")
	stats, err := generate(5, custom, []string{dns, filters}, dir, cn, cn, direct, proxy)
	if err != nil {
		t.Fatal(err)
	}
	if stats.upstreamInputValues != 5 || stats.upstreamRemaining != 1 {
		t.Fatalf("unexpected counts across both sources: %+v", stats)
	}
	for name, want := range map[string]struct{ kind, value string }{
		"direct_domain": {"domain", "safe.example.org"},
		"direct_ip":     {"ip_cidr", "192.0.2.0/24"},
		"proxy_domain":  {"domain_suffix", "safe.example.org"},
		"reject_ip":     {},
	} {
		got, err := readMatcherRuleSet(filepath.Join(dir, "upstream_"+name+".json"), 5)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if want.kind == "" {
			if got.Count() != 0 {
				t.Errorf("%s = %v, want empty", name, got)
			}
		} else if _, ok := got[want.kind][want.value]; !ok || got.Count() != 1 {
			t.Errorf("%s = %v, want only %v", name, got, want)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "upstream_reject_domain.json"))
	if err != nil || strings.Contains(string(data), "custom.example") {
		t.Errorf("custom override was not clipped: %v", err)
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
