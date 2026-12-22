package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/geodata"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/recordpath"
	"github.com/lyleee0083/route-rules/internal/ruleset"
)

type sets map[string]map[string]struct{}

func main() {
	dataDir := flag.String("data-dir", "work/upstream", "Directory containing downloaded upstream data")
	policyPath := flag.String("policy", "upstream/aethersailor-policy-map.json", "Fixed action mapping")
	geoDir := flag.String("geo-dir", "upstream/data/loyalsoldier", "Verified release metadata and DAT files")
	outputDir := flag.String("output-dir", "work/rulesets", "Temporary rule-set source directory")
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
	if recordsDir != "" {
		if err := geo.WriteRecords(filepath.Join(recordsDir, "loyalsoldier")); err != nil {
			return err
		}
	}
	direct, proxy := newSets(), newSets()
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
			dest.add(item.Kind, item.Value)
		}
	}
	for _, action := range []struct {
		name string
		refs []string
		set  sets
	}{{"direct", mapping.Direct, direct}, {"proxy", mapping.Proxy, proxy}} {
		for _, ref := range action.refs {
			if !strings.HasPrefix(ref, "URL:") {
				continue
			}
			downloadURL := mapping.Downloads[ref]
			name := filepath.Base(strings.SplitN(downloadURL, "?", 2)[0])
			path := filepath.Join(dataDir, name)
			sourceMatchers := newSets()
			buildMatchers := newSets()
			switch strings.ToLower(filepath.Ext(name)) {
			case ".mrs":
				path += ".txt"
				if err := addMihomoDomainText(path, sourceMatchers); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
				mergeSets(buildMatchers, sourceMatchers)
			case ".yaml", ".yml":
				excludedDestinationPorts := customPortDirectExcludedPorts(name)
				if err := addClassicalYAML(path, sourceMatchers, nil, true); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
				if err := addClassicalYAML(path, buildMatchers, excludedDestinationPorts, false); err != nil {
					return fmt.Errorf("%s source %s for build: %w", action.name, name, err)
				}
			default:
				return fmt.Errorf("unsupported mapped source %q", ref)
			}
			mergeSets(action.set, buildMatchers)
			if recordsDir != "" {
				recordName := recordpath.ForSource(name)
				if err := writeRuleSet(filepath.Join(recordsDir, "aethersailor", "rules", recordName), sourceMatchers); err != nil {
					return fmt.Errorf("write Aethersailor record %s: %w", name, err)
				}
			}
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
					direct.add(item.Kind, item.Value)
				}
			}
		}
	}
	if err := writeRuleSet(filepath.Join(outputDir, "route-upstream-direct-source.json"), direct); err != nil {
		return fmt.Errorf("write direct rules: %w", err)
	}
	if err := writeRuleSet(filepath.Join(outputDir, "route-upstream-proxy-source.json"), proxy); err != nil {
		return fmt.Errorf("write proxy rules: %w", err)
	}
	return nil
}

func addMihomoDomainText(path string, destination sets) error {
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
			typeName, value = "domain_suffix", value[1:]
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
				typeName, value = "domain_suffix", strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(rest), "+."), ".")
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

func addDomainMatcher(destination sets, kind, raw string) error {
	value := strings.TrimSpace(raw)
	if value == "" {
		return errors.New("empty domain matcher")
	}
	if kind == "domain_regex" {
		if _, err := regexp.Compile(value); err != nil {
			return fmt.Errorf("invalid domain_regex %q: %w", raw, err)
		}
		destination.add(kind, value)
		return nil
	}
	value = strings.ToLower(value)
	if kind != "domain_keyword" {
		value = strings.TrimSuffix(value, ".")
		if value == "" || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
			return fmt.Errorf("invalid %s %q", kind, raw)
		}
	}
	if strings.ContainsAny(value, ",/:* @\t\r\n") {
		return fmt.Errorf("invalid %s %q", kind, raw)
	}
	destination.add(kind, value)
	return nil
}

func addClassicalYAML(path string, destination sets, excludedDestinationPorts []int, retainIPv6 bool) error {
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
		case "IP-CIDR6":
			cidrValue, option, hasOption := strings.Cut(value, ",")
			if hasOption && strings.TrimSpace(option) != "no-resolve" {
				return fmt.Errorf("line %d: unsupported IP-CIDR6 options %q", lineNumber+1, option)
			}
			prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrValue))
			if err != nil || !prefix.Addr().Is6() {
				return fmt.Errorf("line %d: invalid IPv6 CIDR %q", lineNumber+1, value)
			}
			if retainIPv6 {
				destination.add("ip_cidr", prefix.Masked().String())
			}
			continue
		case "IP-CIDR":
			cidrValue, option, hasOption := strings.Cut(value, ",")
			if hasOption && strings.TrimSpace(option) != "no-resolve" {
				return fmt.Errorf("line %d: unsupported IP-CIDR options %q", lineNumber+1, option)
			}
			prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrValue))
			if err != nil {
				return fmt.Errorf("line %d: invalid IP-CIDR %q: %w", lineNumber+1, value, err)
			}
			if prefix.Addr().Is6() {
				if retainIPv6 {
					destination.add("ip_cidr", prefix.Masked().String())
				}
				continue
			}
			destination.add("ip_cidr", prefix.Masked().String())
		case "DOMAIN":
			if _, option, hasOption := strings.Cut(value, ","); hasOption {
				return fmt.Errorf("line %d: unsupported DOMAIN options %q", lineNumber+1, option)
			}
			if err := addDomainMatcher(destination, "domain", value); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		case "DOMAIN-SUFFIX":
			if _, option, hasOption := strings.Cut(value, ","); hasOption {
				return fmt.Errorf("line %d: unsupported DOMAIN-SUFFIX options %q", lineNumber+1, option)
			}
			suffix := strings.TrimPrefix(strings.TrimPrefix(value, "+."), ".")
			if err := addDomainMatcher(destination, "domain_suffix", suffix); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		case "DOMAIN-KEYWORD":
			if _, option, hasOption := strings.Cut(value, ","); hasOption {
				return fmt.Errorf("line %d: unsupported DOMAIN-KEYWORD options %q", lineNumber+1, option)
			}
			if err := addDomainMatcher(destination, "domain_keyword", value); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		case "DOMAIN-REGEX":
			if strings.HasSuffix(value, ",no-resolve") {
				return fmt.Errorf("line %d: unsupported DOMAIN-REGEX options %q", lineNumber+1, "no-resolve")
			}
			if err := addDomainMatcher(destination, "domain_regex", value); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		case "DST-PORT", "SRC-PORT":
			portType := "port"
			if kind == "SRC-PORT" {
				portType = "source_port"
			}
			if err := addPortValue(destination, portType, value, excludedDestinationPorts); err != nil {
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

func addPortValue(destination sets, kind, value string, excludedDestinationPorts []int) error {
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return fmt.Errorf("invalid %s range %q", kind, part)
			}
			start, errStart := strconv.Atoi(bounds[0])
			end, errEnd := strconv.Atoi(bounds[1])
			if errStart != nil || errEnd != nil || start < 1 || end > 65535 || end < start {
				return fmt.Errorf("invalid %s range %q", kind, part)
			}
			if kind == "port" && len(excludedDestinationPorts) > 0 {
				addPortRangeExcluding(destination, kind, start, end, excludedDestinationPorts)
			} else {
				destination.add(kind+"_range", fmt.Sprintf("%d:%d", start, end))
			}
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid %s %q", kind, part)
		}
		if kind != "port" || !containsInt(excludedDestinationPorts, port) {
			destination.add(kind, strconv.Itoa(port))
		}
	}
	return nil
}

func customPortDirectExcludedPorts(name string) []int {
	if name == "Custom_Port_Direct.yaml" {
		return []int{53, 80, 443, 3478, 19302}
	}
	return nil
}

func addPortRangeExcluding(destination sets, kind string, start, end int, excludedPorts []int) {
	cursor := start
	for _, excludedPort := range excludedPorts {
		if excludedPort < cursor || excludedPort > end {
			continue
		}
		if cursor < excludedPort {
			destination.add(kind+"_range", fmt.Sprintf("%d:%d", cursor, excludedPort-1))
		}
		cursor = excludedPort + 1
	}
	if cursor <= end {
		destination.add(kind+"_range", fmt.Sprintf("%d:%d", cursor, end))
	}
}

func containsInt(values []int, target int) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func newSets() sets {
	return sets{"domain": {}, "domain_suffix": {}, "domain_keyword": {}, "domain_regex": {}, "ip_cidr": {}, "source_port": {}, "source_port_range": {}, "port": {}, "port_range": {}}
}

func (s sets) add(kind, value string) { s[kind][value] = struct{}{} }

func mergeSets(destination, source sets) {
	for kind, values := range source {
		for value := range values {
			destination.add(kind, value)
		}
	}
}

func writeRuleSet(path string, values sets) error {
	result := ruleset.Document{Version: 2, Rules: []ruleset.Rule{}}
	for _, kind := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "source_port", "source_port_range", "port", "port_range"} {
		list := make([]string, 0, len(values[kind]))
		for value := range values[kind] {
			list = append(list, value)
		}
		sort.Strings(list)
		if len(list) == 0 {
			continue
		}
		entry := ruleset.Rule{}
		switch kind {
		case "domain":
			entry.Domain = list
		case "domain_suffix":
			entry.DomainSuffix = list
		case "domain_keyword":
			entry.DomainKeyword = list
		case "domain_regex":
			entry.DomainRegex = list
		case "ip_cidr":
			entry.IPCIDR = list
		case "source_port":
			entry.SourcePort = toPorts(list)
		case "source_port_range":
			entry.SourcePortRange = list
		case "port":
			entry.Port = toPorts(list)
		case "port_range":
			entry.PortRange = list
		}
		result.Rules = append(result.Rules, entry)
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(encoded, '\n'), 0o644)
}

func toPorts(values []string) []uint16 {
	ports := make([]uint16, 0, len(values))
	for _, value := range values {
		n, _ := strconv.Atoi(value)
		ports = append(ports, uint16(n))
	}
	return ports
}
