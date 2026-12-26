package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/geo_data"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/record_path"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func main() {
	dataDir := flag.String("data-dir", "work/upstream", "Directory containing downloaded upstream data")
	policyPath := flag.String("policy", "upstream/aether_sailor_policy_map.json", "Fixed action mapping")
	geoDir := flag.String("geo-dir", "upstream/data/loyal_soldier", "Verified release metadata and DAT files")
	outputDir := flag.String("output-dir", "work/rule_sets", "Temporary rule-set source directory")
	recordsDir := flag.String("records-dir", "", "Directory for normalized per-source data records")
	flag.Parse()

	if err := importSources(*dataDir, *policyPath, *geoDir, *outputDir, *recordsDir); err != nil {
		fmt.Fprintln(os.Stderr, "upstream-import:", err)
		os.Exit(1)
	}
}

func importSources(dataDir, policyPath, geoDir, outputDir, recordsDir string) error {
	mapping, err := policy.Read(policyPath)
	if err != nil {
		return err
	}
	geo, err := geodata.Load(geoDir, mapping)
	if err != nil {
		return err
	}
	excludedPorts, err := policy.DirectPortExclusions(mapping.DirectPortRanges)
	if err != nil {
		return err
	}
	if recordsDir != "" {
		if err := geo.WriteRecords(filepath.Join(recordsDir, "loyal_soldier")); err != nil {
			return err
		}
	}
	direct, proxy := ruleset.NewSets(), ruleset.NewSets()
	var parents []*geodata.Selection
	for _, selection := range geo.Selections {
		if len(selection.Remaining) > 0 {
			parents = append(parents, selection)
			continue
		}
		dest := direct
		if selection.Action == "proxy" {
			dest = proxy
		}
		for item := range selection.Items {
			dest.Add(item.Kind, item.Value)
		}
	}
	for _, action := range []struct {
		name string
		refs []string
		set  ruleset.Sets
	}{{"direct", mapping.Direct, direct}, {"proxy", mapping.Proxy, proxy}} {
		for _, ref := range action.refs {
			if !strings.HasPrefix(ref, "URL:") {
				continue
			}
			downloadURL := mapping.Downloads[ref]
			name := filepath.Base(strings.SplitN(downloadURL, "?", 2)[0])
			path := filepath.Join(dataDir, recordpath.PayloadSnapshotName(name))
			sourceMatchers := ruleset.NewSets()
			switch strings.ToLower(filepath.Ext(name)) {
			case ".mrs":
				path += ".txt"
				if err := addMihomoDomainText(path, sourceMatchers); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
			case ".yaml", ".yml":
				if err := addClassicalYAML(path, sourceMatchers); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
			default:
				return fmt.Errorf("unsupported mapped source %q", ref)
			}
			if recordsDir != "" {
				recordName := recordpath.ForSource(name)
				if err := sourceMatchers.Write(filepath.Join(recordsDir, "aether_sailor", "rules", recordName)); err != nil {
					return fmt.Errorf("write Aethersailor record %s: %w", name, err)
				}
			}
			// Preserve the full source record before applying build-only filters.
			filterForBuild(sourceMatchers, name, excludedPorts)
			action.set.Merge(sourceMatchers)
		}
	}
	// Fold broad direct parents into the same build record. Drop only
	// matchers already covered by the other direct domain sources.
	if len(parents) > 0 {
		domains := map[geodata.Item]struct{}{}
		for kind, values := range direct {
			if !strings.HasPrefix(kind, "domain") {
				continue
			}
			for value := range values {
				domains[geodata.Item{Kind: kind, Value: value}] = struct{}{}
			}
		}
		idx := geodata.BuildIndex(domains)
		for _, s := range parents {
			for item := range s.Items {
				if !idx.Covers(item) {
					direct.Add(item.Kind, item.Value)
				}
			}
		}
	}
	if err := direct.Write(filepath.Join(outputDir, "route_upstream_direct_source.json")); err != nil {
		return fmt.Errorf("write direct rules: %w", err)
	}
	if err := proxy.Write(filepath.Join(outputDir, "route_upstream_proxy_source.json")); err != nil {
		return fmt.Errorf("write proxy rules: %w", err)
	}
	return nil
}

func addMihomoDomainText(path string, destination ruleset.Sets) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		value := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		typeName := "domain"
		prefix, rest, typed := strings.Cut(value, ",")
		switch {
		case strings.HasPrefix(value, "+."):
			typeName, value = "domain_suffix", value[2:]
		case strings.HasPrefix(value, "."):
			return fmt.Errorf("line %d: unsupported subdomain-only pattern %q", lineNumber+1, value)
		case strings.HasPrefix(value, "full:"):
			typeName, value = "domain", value[len("full:"):]
		case strings.HasPrefix(value, "keyword:"):
			typeName, value = "domain_keyword", value[len("keyword:"):]
		case strings.HasPrefix(value, "regexp:"):
			typeName, value = "domain_regex", value[len("regexp:"):]
		case typed:
			switch strings.ToUpper(strings.TrimSpace(prefix)) {
			case "DOMAIN":
				value = rest
			case "DOMAIN-SUFFIX":
				typeName, value = "domain_suffix", strings.TrimPrefix(strings.TrimSpace(rest), "+.")
			case "DOMAIN-KEYWORD":
				typeName, value = "domain_keyword", rest
			case "DOMAIN-REGEX":
				typeName, value = "domain_regex", rest
			default:
				return fmt.Errorf("line %d: unknown matcher %q", lineNumber+1, prefix)
			}
		}
		if err := addDomainMatcher(destination, typeName, value); err != nil {
			return fmt.Errorf("line %d: %w", lineNumber+1, err)
		}
	}
	return nil
}

func addDomainMatcher(destination ruleset.Sets, kind, raw string) error {
	if kind != "domain_regex" && strings.Contains(raw, ",") {
		return fmt.Errorf("unexpected options in %s %q", kind, raw)
	}
	value, err := ruleset.Normalize(kind, raw)
	if err != nil {
		return err
	}
	destination.Add(kind, value)
	return nil
}

func addClassicalYAML(path string, destination ruleset.Sets) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	payload, hasRules := false, false
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(raw, "\r"), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !payload && line == "payload:" {
			payload = true
			continue
		}
		if !payload || !strings.HasPrefix(line, "- ") {
			return fmt.Errorf("line %d: unexpected YAML structure %q", lineNumber+1, line)
		}
		hasRules = true
		line = strings.TrimSpace(line[2:])
		if strings.ContainsAny(line, "\"'") {
			return fmt.Errorf("line %d: expected a plain YAML matcher", lineNumber+1)
		}
		rawKind, rest, ok := strings.Cut(line, ",")
		if !ok {
			return fmt.Errorf("line %d: malformed matcher %q", lineNumber+1, line)
		}
		kind, value := strings.ToUpper(strings.TrimSpace(rawKind)), strings.TrimSpace(rest)
		switch kind {
		case "IP-CIDR6", "IP-CIDR":
			cidrValue, option, hasOption := strings.Cut(value, ",")
			if hasOption && strings.TrimSpace(option) != "no-resolve" {
				return fmt.Errorf("line %d: unsupported %s options %q", lineNumber+1, kind, option)
			}
			prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrValue))
			if err != nil || kind == "IP-CIDR6" && !prefix.Addr().Is6() {
				return fmt.Errorf("line %d: invalid %s %q", lineNumber+1, kind, value)
			}
			destination.Add("ip_cidr", prefix.Masked().String())
		case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX":
			if kind == "DOMAIN-SUFFIX" {
				value = strings.TrimPrefix(value, "+.")
			}
			if kind == "DOMAIN-REGEX" && strings.HasSuffix(value, ",no-resolve") {
				return fmt.Errorf("line %d: unsupported DOMAIN-REGEX option no-resolve", lineNumber+1)
			}
			matcher := strings.ReplaceAll(strings.ToLower(kind), "-", "_")
			if err := addDomainMatcher(destination, matcher, value); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		case "DST-PORT", "SRC-PORT":
			portType := "port"
			if kind == "SRC-PORT" {
				portType = "source_port"
			}
			if err := addPortValue(destination, portType, value); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		default:
			return fmt.Errorf("line %d: unsupported Aethersailor rule %q", lineNumber+1, kind)
		}
	}
	if !hasRules {
		return errors.New("missing or empty YAML payload")
	}
	return nil
}

func addPortValue(destination ruleset.Sets, kind, value string) error {
	for _, part := range strings.Split(value, ",") {
		matcher := kind
		if strings.Contains(part, "-") {
			matcher += "_range"
		}
		normalized, err := ruleset.Normalize(matcher, part)
		if err != nil {
			return err
		}
		destination.Add(matcher, normalized)
	}
	return nil
}

func filterForBuild(s ruleset.Sets, name string, excluded []int) {
	for cidr := range s["ip_cidr"] {
		if strings.Contains(cidr, ":") {
			delete(s["ip_cidr"], cidr)
		}
	}
	if name != "Custom_Port_Direct.yaml" {
		return
	}
	for _, port := range excluded {
		delete(s["port"], strconv.Itoa(port))
	}
	ranges := s["port_range"]
	s["port_range"] = make(map[string]struct{})
	for raw := range ranges {
		// The YAML parser has already validated and normalized each range.
		start, end, _ := ruleset.ParsePortRange(raw)
		addPortRangeExcluding(s, start, end, excluded)
	}
}

func addPortRangeExcluding(destination ruleset.Sets, start, end int, excludedPorts []int) {
	cursor := start
	for _, excludedPort := range excludedPorts {
		if excludedPort < cursor || excludedPort > end {
			continue
		}
		if cursor < excludedPort {
			destination.Add("port_range", fmt.Sprintf("%d:%d", cursor, excludedPort-1))
		}
		cursor = excludedPort + 1
	}
	if cursor <= end {
		destination.Add("port_range", fmt.Sprintf("%d:%d", cursor, end))
	}
}
