package main

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/lyleee0083/route-rules/internal/ad_block"
	"github.com/lyleee0083/route-rules/internal/clang_cidr"
	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

type inputFile struct {
	Rules []inputRule `json:"rules"`
}

type inputRule struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
	Action string   `json:"action"`
}

func main() {
	inputPath := flag.String("input", "custom/rules.json", "Path to custom rules JSON")
	recordsDir := flag.String("ad-block-dir", "upstream/records/217_heidai", "Directory containing both normalized filter lists")
	rulesOutputDir := flag.String("rules-output-dir", "work/rule_sets", "Directory for temporary Mihomo rule-provider input files")
	clangPrimaryPath := flag.String("clang-primary", "upstream/records/clang/all_cn.txt", "Clang primary China IPv4 CIDR source")
	clangSecondaryPath := flag.String("clang-secondary", "upstream/records/clang/all_cn_apnic.txt", "Clang secondary China IPv4 CIDR source")
	directUpstreamPath := flag.String("direct-upstream", "upstream/records/build/route_upstream_direct_source.json", "Merged upstream direct matcher JSON")
	proxyUpstreamPath := flag.String("proxy-upstream", "upstream/records/build/route_upstream_proxy_source.json", "Merged upstream proxy matcher JSON")
	templatePath := flag.String("template", "", "Optional Mihomo runtime YAML template to render")
	runtimeOutput := flag.String("runtime-output", "", "Optional destination for the rendered Mihomo runtime YAML")
	flag.Parse()

	if (*templatePath == "") != (*runtimeOutput == "") {
		fmt.Fprintln(os.Stderr, "route-rules: supply both -template and -runtime-output together")
		os.Exit(1)
	}

	var paths []string
	for _, source := range adblock.Sources() {
		paths = append(paths, filepath.Join(*recordsDir, source.Rules))
	}
	stats, err := generate(*inputPath, paths, *rulesOutputDir, *clangPrimaryPath, *clangSecondaryPath, *directUpstreamPath, *proxyUpstreamPath, *templatePath, *runtimeOutput)
	if err != nil {
		fmt.Fprintln(os.Stderr, "route-rules:", err)
		os.Exit(1)
	}
	for _, item := range stats.inputs {
		fmt.Printf("%s\t%s\t%s\t%s\t%d\n", item.name, item.stem, item.behavior, item.format, item.count)
	}
	fmt.Fprintf(os.Stderr, "Generated Mihomo provider inputs; ad block records %d, effective block entries %d; custom values %d; upstream direct values %d; upstream proxy values %d.\n",
		stats.upstreamInputValues, stats.upstreamRemaining, stats.customValues, stats.directValues, stats.proxyValues)
}

type providerInput struct {
	name, stem, behavior, format string
	count                        int
}

type generationStats struct {
	inputs              []providerInput
	upstreamInputValues int
	upstreamRemaining   int
	customValues        int
	directValues        int
	proxyValues         int
}

func generate(inputPath string, paths []string, rulesOutputDir, clangPrimaryPath, clangSecondaryPath, directUpstreamPath, proxyUpstreamPath, templatePath, runtimeOutput string) (generationStats, error) {
	var stats generationStats
	inputData, err := os.ReadFile(inputPath)
	if err != nil {
		return stats, fmt.Errorf("read custom input: %w", err)
	}
	var input inputFile
	if err := decodeStrict(inputData, &input); err != nil {
		return stats, fmt.Errorf("parse custom input: %w", err)
	}
	if input.Rules == nil {
		return stats, errors.New("missing or null custom rules array")
	}
	upstreamRecords, err := readAdblockRecords(paths...)
	if err != nil {
		return stats, err
	}
	directUpstream, err := readMatcherRuleSet(directUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream direct rules: %w", err)
	}
	proxyUpstream, err := readMatcherRuleSet(proxyUpstreamPath)
	if err != nil {
		return stats, fmt.Errorf("read upstream proxy rules: %w", err)
	}
	directCN, err := readDirectCN([]string{clangPrimaryPath, clangSecondaryPath})
	if err != nil {
		return stats, err
	}
	directUpstream.Merge(directCN)
	groups, domains, stats, err := mergeRules(input.Rules, upstreamRecords, directUpstream, proxyUpstream)
	if err != nil {
		return stats, err
	}
	stats.directValues = groups["upstream-direct"].Count()
	stats.proxyValues = groups["upstream-proxy"].Count()

	// Precompute exact exception-layer intersections with upstream direct domains
	// so Mihomo's ordered dns.nameserver-policy resolves exempt direct domains via AliDNS.
	excDirectDomain := map[int]ruleset.Sets{}
	excDirectClassical := map[int][]string{}
	for _, layerIndex := range []int{1, 3} {
		dom, cls, err := domains.DirectIntersection(layerIndex, groups["upstream-direct"])
		if err != nil {
			return stats, fmt.Errorf("compute DNS exception-direct layer %d: %w", layerIndex, err)
		}
		excDirectDomain[layerIndex] = dom
		excDirectClassical[layerIndex] = cls
	}

	present := make(map[string]bool)
	for _, spec := range policy.Providers() {
		data, count, err := encodeProviderInput(spec, groups, domains, excDirectDomain, excDirectClassical)
		if err != nil {
			return stats, fmt.Errorf("prepare %s: %w", spec.Name, err)
		}
		path := filepath.Join(rulesOutputDir, spec.InputFileName())
		if err := pathcheck.WriteFile(path, data); err != nil {
			return stats, fmt.Errorf("write %s: %w", spec.Name, err)
		}
		if count > 0 {
			present[spec.Name] = true
		}
		stats.inputs = append(stats.inputs, providerInput{
			name:     spec.Name,
			stem:     spec.Stem,
			behavior: spec.Behavior,
			format:   spec.Format,
			count:    count,
		})
	}
	if templatePath != "" {
		if err := renderRuntimeTemplate(templatePath, runtimeOutput, present); err != nil {
			return stats, fmt.Errorf("render runtime template: %w", err)
		}
	}
	return stats, nil
}

func encodeProviderInput(spec policy.ProviderSpec, groups map[string]ruleset.Sets, layers adblock.Layers, excDom map[int]ruleset.Sets, excCls map[int][]string) ([]byte, int, error) {
	switch spec.Role {
	case "reject-layer":
		if spec.Layer >= len(layers) {
			return nil, 0, nil
		}
		return ruleset.EncodeDomainText(layers[spec.Layer])
	case "dns-exception-direct":
		return ruleset.EncodeDomainText(excDom[spec.Layer])
	case "dns-exception-direct-classical":
		lines := excCls[spec.Layer]
		data, err := ruleset.EncodeClassicalLinesYAML(lines)
		return data, len(lines), err
	case "classical":
		return ruleset.EncodeClassicalDomainYAML(groups[spec.Group])
	case "primary":
		switch spec.Family {
		case "domain":
			return ruleset.EncodeDomainText(groups[spec.Group])
		case "ip":
			return ruleset.EncodeIPCIDRText(groups[spec.Group])
		case "port":
			return ruleset.EncodeClassicalPortYAML(groups[spec.Group])
		}
	}
	return nil, 0, fmt.Errorf("unsupported provider spec %+v", spec)
}

func renderRuntimeTemplate(templatePath, outputPath string, present map[string]bool) error {
	raw, err := os.ReadFile(templatePath)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Load(raw, &doc, yaml.WithUniqueKeys()); err != nil {
		return err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("expected a single YAML mapping document")
	}
	root := doc.Content[0]
	// Prune dns.nameserver-policy in template order.
	dnsNode := mappingValue(root, "dns")
	if dnsNode == nil || dnsNode.Kind != yaml.MappingNode {
		return errors.New("missing dns mapping in template")
	}
	policyNode := mappingValue(dnsNode, "nameserver-policy")
	if policyNode == nil || policyNode.Kind != yaml.MappingNode {
		return errors.New("missing dns.nameserver-policy mapping in template")
	}
	var dnsNames []string
	for _, entry := range policy.DNSPolicyOrder() {
		dnsNames = append(dnsNames, entry.Provider)
	}
	if err := filterMapping(policyNode, "rule-set:", dnsNames, present); err != nil {
		return fmt.Errorf("dns.nameserver-policy: %w", err)
	}

	providersNode := mappingValue(root, "rule-providers")
	if providersNode == nil || providersNode.Kind != yaml.MappingNode {
		return errors.New("missing rule-providers mapping in template")
	}
	var providers []string
	for _, spec := range policy.Providers() {
		providers = append(providers, spec.Name)
	}
	if err := filterMapping(providersNode, "", providers, present); err != nil {
		return fmt.Errorf("rule-providers: %w", err)
	}

	// Validate template rules match the complete policy, then replace with active rules.
	rulesNode := mappingValue(root, "rules")
	if rulesNode == nil || rulesNode.Kind != yaml.SequenceNode {
		return errors.New("missing rules sequence in template")
	}
	var templateRules []string
	if err := rulesNode.Decode(&templateRules); err != nil {
		return err
	}
	if !slices.Equal(templateRules, policy.ConnectionRules(policy.AllPresent())) {
		return errors.New("template rules do not match the canonical full policy order")
	}
	activeRules := policy.ConnectionRules(present)
	rulesNode.Content = make([]*yaml.Node, 0, len(activeRules))
	for _, rule := range activeRules {
		rulesNode.Content = append(rulesNode.Content, &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: rule,
		})
	}

	out, err := yaml.Dump(&doc, yaml.WithIndent(2), yaml.WithCompactSeqIndent(false), yaml.WithLineWidth(-1))
	if err != nil {
		return err
	}
	return pathcheck.WriteFile(outputPath, out)
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

// Validate the complete template before an empty provider can hide a stale key.
func filterMapping(mapping *yaml.Node, prefix string, names []string, present map[string]bool) error {
	if len(mapping.Content) != 2*len(names) {
		return fmt.Errorf("expected %d template entries, got %d", len(names), len(mapping.Content)/2)
	}
	filtered := mapping.Content[:0]
	for i, name := range names {
		key := mapping.Content[2*i]
		if key.Kind != yaml.ScalarNode || key.Value != prefix+name {
			return fmt.Errorf("expected %q at entry %d", prefix+name, i+1)
		}
		if present[name] {
			filtered = append(filtered, key, mapping.Content[2*i+1])
		}
	}
	mapping.Content = filtered
	return nil
}

func readAdblockRecords(paths ...string) (adblock.Batches, error) {
	batches := make(adblock.Batches, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read upstream source %s: %w", path, err)
		}
		parsed, err := adblock.DecodeJSONL(data)
		if err != nil {
			return nil, fmt.Errorf("parse upstream source %s: %w", path, err)
		}
		batches = append(batches, parsed)
	}
	return batches, nil
}

func readDirectCN(paths []string) (ruleset.Sets, error) {
	sets := ruleset.NewSets()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read direct IP upstream %s: %w", path, err)
		}
		canonical, err := clangcidr.Normalize(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("validate %s: %w", path, err)
		}
		for line := range strings.Lines(string(canonical)) {
			sets.Add("ip_cidr", strings.TrimSuffix(line, "\n"))
		}
	}
	return sets, nil
}

func readMatcherRuleSet(path string) (ruleset.Sets, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	source, err := ruleset.Decode(data)
	if err != nil {
		return nil, err
	}
	return upstreamMatchers(source.Rules)
}

func upstreamMatchers(rules []ruleset.Rule) (ruleset.Sets, error) {
	sets := ruleset.NewSets()
	for i, rule := range rules {
		kind, values, err := rule.Matcher()
		if err != nil {
			return nil, fmt.Errorf("upstream rule %d: %w", i+1, err)
		}
		for _, raw := range values {
			value, err := ruleset.Normalize(kind, raw)
			if err != nil {
				return nil, fmt.Errorf("upstream rule %d: %w", i+1, err)
			}
			sets.Add(kind, value)
		}
	}
	return sets, nil
}

func decodeStrict(data []byte, destination any) error {
	return json.Unmarshal(data, destination, json.RejectUnknownMembers(true))
}

func mergeRules(custom []inputRule, records adblock.Batches, direct, proxy ruleset.Sets) (map[string]ruleset.Sets, adblock.Layers, generationStats, error) {
	var stats generationStats
	var domains adblock.Layers
	policies := map[string]ruleset.Sets{
		"reject": ruleset.NewSets(),
		"direct": ruleset.NewSets(),
		"proxy":  ruleset.NewSets(),
	}

	for ruleIndex, rule := range custom {
		typeName := strings.ToLower(strings.TrimSpace(rule.Type))
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if _, ok := policies["reject"][typeName]; !ok {
			return nil, nil, stats, fmt.Errorf("custom rule %d: unsupported type %q", ruleIndex+1, rule.Type)
		}
		if _, ok := policies[action]; !ok {
			return nil, nil, stats, fmt.Errorf("custom rule %d: unsupported action %q", ruleIndex+1, rule.Action)
		}
		if len(rule.Values) == 0 {
			return nil, nil, stats, fmt.Errorf("custom rule %d: values must not be empty", ruleIndex+1)
		}
		for _, raw := range rule.Values {
			value, err := ruleset.Normalize(typeName, raw)
			if err != nil {
				return nil, nil, stats, fmt.Errorf("custom rule %d: %w", ruleIndex+1, err)
			}
			policies[action].Add(typeName, value)
		}
	}
	stats.upstreamInputValues = records.Count()

	groups := map[string]ruleset.Sets{
		"custom-reject":   policies["reject"],
		"custom-direct":   policies["direct"],
		"custom-proxy":    policies["proxy"],
		"upstream-reject": ruleset.NewSets(),
		"upstream-direct": direct,
		"upstream-proxy":  proxy,
	}
	// Clip only when coverage can be established. Cross-kind intersections
	// (such as a custom port and an upstream domain) use runtime order.
	higher := ruleset.NewSets()
	order := policy.ActionGroups()
	for i, name := range order {
		if name == "upstream-reject" {
			var ips ruleset.Sets
			domains, ips = records.Resolve(higher)
			groups[name] = withoutCovered(ips, higher, nil)
		} else if i > 0 {
			groups[name] = withoutCovered(groups[name], higher, domains)
		}
		groups[name].Compact()
		if strings.HasPrefix(name, "custom-") {
			stats.customValues += groups[name].Count()
		}
		if i+1 < len(order) {
			higher.Merge(groups[name])
		}
	}
	stats.upstreamRemaining = groups["upstream-reject"].Count()
	for i, layer := range domains {
		if i%2 == 0 {
			stats.upstreamRemaining += layer.Count()
		}
	}
	return groups, domains, stats, nil
}

func withoutCovered(candidate, higher ruleset.Sets, domains adblock.Layers) ruleset.Sets {
	result := ruleset.NewSets()
	for typeName, values := range candidate {
		switch typeName {
		case "ip_cidr", "port", "source_port", "port_range", "source_port_range":
			maps.Copy(result[typeName], values)
		default:
			for value := range values {
				if !higher.Covers(typeName, value) && !domains.Covers(typeName, value) {
					result.Add(typeName, value)
				}
			}
		}
	}
	result.ExcludePrefixes(higher)
	result.ExcludePorts("port", higher)
	result.ExcludePorts("source_port", higher)
	return result
}
