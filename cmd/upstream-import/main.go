package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type ruleSet struct {
	Version int       `json:"version"`
	Rules   []matcher `json:"rules"`
}

type matcher struct {
	Domain          []string `json:"domain,omitempty"`
	DomainSuffix    []string `json:"domain_suffix,omitempty"`
	DomainKeyword   []string `json:"domain_keyword,omitempty"`
	DomainRegex     []string `json:"domain_regex,omitempty"`
	IPCIDR          []string `json:"ip_cidr,omitempty"`
	SourcePort      []uint16 `json:"source_port,omitempty"`
	SourcePortRange []string `json:"source_port_range,omitempty"`
	Port            []uint16 `json:"port,omitempty"`
	PortRange       []string `json:"port_range,omitempty"`
}

type sourcePolicy struct {
	Direct            []string            `json:"direct"`
	Proxy             []string            `json:"proxy"`
	Downloads         map[string]string   `json:"downloads"`
	GeoSiteExclusions map[string][]string `json:"geosite_exclusions"`
}

type geoSiteSelection struct {
	name       string
	attribute  string
	actionName string
	matchers   sets
	action     sets
}

type geoIPSelection struct {
	actionName string
	matchers   sets
	action     sets
}

type categoryDigest struct {
	Category     string `json:"category"`
	Attribute    string `json:"attribute,omitempty"`
	Action       string `json:"action"`
	MatcherCount int    `json:"matcher_count"`
	SHA256       string `json:"sha256"`
}

type artifactDigest struct {
	SHA256           string           `json:"sha256"`
	SizeBytes        int              `json:"size_bytes"`
	MappedCategories []categoryDigest `json:"mapped_categories"`
}

type geodataSnapshot struct {
	SchemaVersion       int               `json:"schema_version"`
	LoyalsoldierRelease string            `json:"loyalsoldier_release,omitempty"`
	Provenance          map[string]string `json:"observed_source_heads,omitempty"`
	GeoSite             artifactDigest    `json:"geosite"`
	GeoIP               artifactDigest    `json:"geoip"`
}

type sets map[string]map[string]struct{}

func main() {
	dataDir := flag.String("data-dir", "work/upstream", "Directory containing downloaded upstream data")
	policyPath := flag.String("policy", "upstream/aethersailor-policy-map.json", "Fixed action mapping")
	geoSitePath := flag.String("geosite", "work/geosite.dat", "Loyalsoldier geosite.dat")
	geoIPPath := flag.String("geoip", "work/geoip.dat", "Loyalsoldier geoip.dat")
	outputDir := flag.String("output-dir", "work/rulesets", "Temporary rule-set source directory")
	snapshotOutput := flag.String("snapshot-output", "", "Write a content snapshot for mapped GeoSite and GeoIP categories")
	snapshotOnly := flag.Bool("snapshot-only", false, "Only decode GeoSite/GeoIP data and write the snapshot")
	releaseTag := flag.String("release-tag", "", "Loyalsoldier v2ray-rules-dat release tag for the downloaded artifacts")
	provenancePath := flag.String("provenance", "", "JSON file with observed upstream source HEAD commits")
	flag.Parse()

	if err := importSources(*dataDir, *policyPath, *geoSitePath, *geoIPPath, *outputDir, *snapshotOutput, *snapshotOnly, *releaseTag, *provenancePath); err != nil {
		fmt.Fprintln(os.Stderr, "upstream-import:", err)
		os.Exit(1)
	}
}

func importSources(dataDir, policyPath, geoSitePath, geoIPPath, outputDir, snapshotOutput string, snapshotOnly bool, releaseTag, provenancePath string) error {
	policyData, err := os.ReadFile(policyPath)
	if err != nil {
		return fmt.Errorf("read policy map: %w", err)
	}
	var policy sourcePolicy
	if err := json.Unmarshal(policyData, &policy); err != nil {
		return fmt.Errorf("parse policy map: %w", err)
	}
	if snapshotOnly && snapshotOutput == "" {
		return errors.New("-snapshot-output is required with -snapshot-only")
	}
	snapshot := geodataSnapshot{SchemaVersion: 1, LoyalsoldierRelease: releaseTag}
	if provenancePath != "" {
		data, err := os.ReadFile(provenancePath)
		if err != nil {
			return fmt.Errorf("read source provenance: %w", err)
		}
		if err := json.Unmarshal(data, &snapshot.Provenance); err != nil {
			return fmt.Errorf("parse source provenance: %w", err)
		}
	}
	geositeDirect, geositeProxy := newSets(), newSets()
	geoipDirect, geoipProxy := newSets(), newSets()
	var geositeDigest, geoipDigest *artifactDigest
	if snapshotOutput != "" {
		geositeDigest = &snapshot.GeoSite
		geoipDigest = &snapshot.GeoIP
	}
	if err := addGeoSite(geoSitePath, policy, geositeDirect, geositeProxy, geositeDigest); err != nil {
		return err
	}
	if err := addGeoIP(geoIPPath, policy, geoipDirect, geoipProxy, geoipDigest); err != nil {
		return err
	}
	if snapshotOutput != "" {
		if err := writeGeodataSnapshot(snapshotOutput, snapshot); err != nil {
			return fmt.Errorf("write geodata content snapshot: %w", err)
		}
	}
	if snapshotOnly {
		return nil
	}
	direct, proxy := newSets(), newSets()
	mergeSets(direct, geositeDirect)
	mergeSets(direct, geoipDirect)
	mergeSets(proxy, geositeProxy)
	mergeSets(proxy, geoipProxy)
	for _, action := range []struct {
		name string
		refs []string
		set  sets
	}{{"direct", policy.Direct, direct}, {"proxy", policy.Proxy, proxy}} {
		for _, ref := range action.refs {
			if !strings.HasPrefix(ref, "URL:") {
				continue
			}
			downloadURL := policy.Downloads[ref]
			if downloadURL == "" {
				if strings.Contains(ref, "cdn.jsdelivr.net/gh/") {
					return fmt.Errorf("source %q has no GitHub-origin download mapping", ref)
				}
				downloadURL = strings.TrimPrefix(ref, "URL:")
			}
			name := filepath.Base(strings.SplitN(downloadURL, "?", 2)[0])
			path := filepath.Join(dataDir, name)
			switch strings.ToLower(filepath.Ext(name)) {
			case ".mrs":
				path += ".txt"
				if err := addMihomoDomainText(path, action.set); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
			case ".yaml", ".yml":
				var excludedDestinationPorts []int
				if name == "Custom_Port_Direct.yaml" {
					excludedDestinationPorts = []int{53, 3478, 19302}
				}
				if err := addClassicalYAML(path, action.set, excludedDestinationPorts); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
			default:
				return fmt.Errorf("unsupported mapped source %q", ref)
			}
		}
	}
	if err := writeRuleSet(filepath.Join(outputDir, "direct-upstream.json"), direct); err != nil {
		return fmt.Errorf("write direct rules: %w", err)
	}
	if err := writeRuleSet(filepath.Join(outputDir, "proxy-upstream.json"), proxy); err != nil {
		return fmt.Errorf("write proxy rules: %w", err)
	}
	return nil
}

func addGeoSite(path string, policy sourcePolicy, direct, proxy sets, digest *artifactDigest) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read geosite.dat: %w", err)
	}
	if digest != nil {
		setArtifactDigest(digest, data)
	}
	wanted := make(map[string][]geoSiteSelection)
	for _, entry := range policy.Direct {
		if strings.HasPrefix(entry, "GEOSITE:") {
			addGeoSiteSelection(wanted, strings.TrimPrefix(entry, "GEOSITE:"), "direct", direct)
		}
	}
	for _, entry := range policy.Proxy {
		if strings.HasPrefix(entry, "GEOSITE:") {
			addGeoSiteSelection(wanted, strings.TrimPrefix(entry, "GEOSITE:"), "proxy", proxy)
		}
	}
	found := make(map[string]bool)
	for _, selections := range wanted {
		for _, selection := range selections {
			found[selection.name] = false
		}
	}
	entries, err := bytesFields(data, 1)
	if err != nil {
		return fmt.Errorf("decode geosite.dat: %w", err)
	}
	for _, rawEntry := range entries {
		fields, err := protoFields(rawEntry)
		if err != nil {
			return fmt.Errorf("decode geosite entry: %w", err)
		}
		code := strings.ToLower(firstString(fields, 1))
		selections, ok := wanted[code]
		if !ok {
			continue
		}
		for _, selection := range selections {
			found[selection.name] = true
		}
		for _, rawDomain := range fields[2] {
			domainFields, err := protoFields(rawDomain)
			if err != nil {
				return fmt.Errorf("decode geosite %s domain: %w", code, err)
			}
			typeID := firstVarint(domainFields, 1)
			value := firstString(domainFields, 2)
			typeName := map[uint64]string{0: "domain_keyword", 1: "domain_regex", 2: "domain_suffix", 3: "domain"}[typeID]
			if typeName == "" || value == "" {
				continue
			}
			if typeName == "domain" || typeName == "domain_suffix" || typeName == "domain_keyword" {
				value = strings.TrimSuffix(strings.ToLower(value), ".")
			}
			for _, selection := range selections {
				if selection.attribute == "" || hasGeoSiteAttribute(domainFields[3], selection.attribute) {
					selection.matchers.add(typeName, value)
				}
			}
		}
	}
	for parent, children := range policy.GeoSiteExclusions {
		if len(wanted[parent]) == 0 {
			return fmt.Errorf("geosite exclusions reference unmapped parent category %q", parent)
		}
		for _, child := range children {
			if len(wanted[child]) == 0 {
				return fmt.Errorf("geosite exclusions for %q reference unmapped child category %q", parent, child)
			}
		}
	}
	for category, selections := range wanted {
		for _, selection := range selections {
			for _, child := range policy.GeoSiteExclusions[category] {
				for _, childSelection := range wanted[child] {
					subtractSets(selection.matchers, childSelection.matchers)
				}
			}
			if digest != nil {
				categorySnapshot, err := digestCategory(selection.name, selection.attribute, selection.actionName, selection.matchers)
				if err != nil {
					return fmt.Errorf("snapshot geosite category %q: %w", selection.name, err)
				}
				digest.MappedCategories = append(digest.MappedCategories, categorySnapshot)
			}
			mergeSets(selection.action, selection.matchers)
		}
	}
	if digest != nil {
		sortCategoryDigests(digest.MappedCategories)
	}
	return requireCategoryNames("geosite", found)
}

func addGeoSiteSelection(wanted map[string][]geoSiteSelection, raw, actionName string, destination sets) {
	name := strings.ToLower(raw)
	category, attribute, hasAttribute := strings.Cut(name, "@")
	selection := geoSiteSelection{name: name, actionName: actionName, matchers: newSets(), action: destination}
	if hasAttribute {
		selection.attribute = attribute
	}
	wanted[category] = append(wanted[category], selection)
}

func hasGeoSiteAttribute(rawAttributes [][]byte, wanted string) bool {
	for _, raw := range rawAttributes {
		fields, err := protoFields(raw)
		if err != nil || !strings.EqualFold(firstString(fields, 1), wanted) {
			continue
		}
		if len(fields[2]) == 0 || firstVarint(fields, 2) != 0 {
			return true
		}
	}
	return false
}

func addGeoIP(path string, policy sourcePolicy, direct, proxy sets, digest *artifactDigest) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read geoip.dat: %w", err)
	}
	if digest != nil {
		setArtifactDigest(digest, data)
	}
	wanted := make(map[string]geoIPSelection)
	for _, entry := range policy.Direct {
		if strings.HasPrefix(entry, "GEOIP:") {
			wanted[strings.ToLower(strings.TrimPrefix(entry, "GEOIP:"))] = geoIPSelection{actionName: "direct", matchers: newSets(), action: direct}
		}
	}
	for _, entry := range policy.Proxy {
		if strings.HasPrefix(entry, "GEOIP:") {
			wanted[strings.ToLower(strings.TrimPrefix(entry, "GEOIP:"))] = geoIPSelection{actionName: "proxy", matchers: newSets(), action: proxy}
		}
	}
	found := make(map[string]bool)
	for category := range wanted {
		found[category] = false
	}
	entries, err := bytesFields(data, 1)
	if err != nil {
		return fmt.Errorf("decode geoip.dat: %w", err)
	}
	for _, rawEntry := range entries {
		fields, err := protoFields(rawEntry)
		if err != nil {
			return fmt.Errorf("decode geoip entry: %w", err)
		}
		code := strings.ToLower(firstString(fields, 1))
		selection, ok := wanted[code]
		if !ok {
			continue
		}
		found[code] = true
		for _, rawCIDR := range fields[2] {
			cidrFields, err := protoFields(rawCIDR)
			if err != nil {
				return fmt.Errorf("decode geoip %s CIDR: %w", code, err)
			}
			ip := firstBytes(cidrFields, 1)
			prefix := firstVarint(cidrFields, 2)
			if len(ip) == 16 { // Only the runtime's global ::/0 reject is retained.
				continue
			}
			if len(ip) != 4 || prefix > 32 {
				return fmt.Errorf("geoip %s contains invalid IPv4 CIDR", code)
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				return fmt.Errorf("geoip %s contains invalid IP address", code)
			}
			selection.matchers.add("ip_cidr", netip.PrefixFrom(addr, int(prefix)).Masked().String())
		}
		wanted[code] = selection
	}
	for category, selection := range wanted {
		if digest != nil {
			categorySnapshot, err := digestCategory(category, "", selection.actionName, selection.matchers)
			if err != nil {
				return fmt.Errorf("snapshot geoip category %q: %w", category, err)
			}
			digest.MappedCategories = append(digest.MappedCategories, categorySnapshot)
		}
		mergeSets(selection.action, selection.matchers)
	}
	if digest != nil {
		sortCategoryDigests(digest.MappedCategories)
	}
	return requireCategoryNames("geoip", found)
}

func setArtifactDigest(digest *artifactDigest, data []byte) {
	sum := sha256.Sum256(data)
	digest.SHA256 = hex.EncodeToString(sum[:])
	digest.SizeBytes = len(data)
}

func digestCategory(category, attribute, action string, values sets) (categoryDigest, error) {
	canonical := make([]string, 0)
	for kind, entries := range values {
		for value := range entries {
			canonical = append(canonical, kind+":"+value)
		}
	}
	sort.Strings(canonical)
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return categoryDigest{}, err
	}
	sum := sha256.Sum256(encoded)
	return categoryDigest{Category: category, Attribute: attribute, Action: action, MatcherCount: len(canonical), SHA256: hex.EncodeToString(sum[:])}, nil
}

func sortCategoryDigests(categories []categoryDigest) {
	sort.Slice(categories, func(i, j int) bool {
		if categories[i].Action != categories[j].Action {
			return categories[i].Action < categories[j].Action
		}
		if categories[i].Category != categories[j].Category {
			return categories[i].Category < categories[j].Category
		}
		return categories[i].Attribute < categories[j].Attribute
	})
}

func writeGeodataSnapshot(path string, snapshot geodataSnapshot) error {
	encoded, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(encoded, '\n'), 0o644)
}

func requireCategoryNames(kind string, found map[string]bool) error {
	missing := make([]string, 0)
	for category := range found {
		if !found[category] {
			missing = append(missing, category)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("%s.dat is missing mapped categories: %s", kind, strings.Join(missing, ", "))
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
		if parts := strings.SplitN(value, ",", 2); len(parts) == 2 {
			switch strings.ToUpper(strings.TrimSpace(parts[0])) {
			case "DOMAIN":
				typeName, value = "domain", strings.TrimSpace(parts[1])
			case "DOMAIN-SUFFIX":
				typeName, value = "domain_suffix", strings.TrimSpace(parts[1])
			case "DOMAIN-KEYWORD":
				typeName, value = "domain_keyword", strings.TrimSpace(parts[1])
			case "DOMAIN-REGEX":
				typeName, value = "domain_regex", strings.TrimSpace(parts[1])
			}
		}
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
		}
		value = strings.TrimSpace(value)
		if value != "" {
			destination.add(typeName, value)
		} else {
			return fmt.Errorf("line %d: empty domain matcher", lineNumber+1)
		}
	}
	return nil
}

func addClassicalYAML(path string, destination sets, excludedDestinationPorts []int) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(raw, "\r"), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || line == "payload:" {
			continue
		}
		if !strings.HasPrefix(line, "-") {
			return fmt.Errorf("line %d: unexpected YAML structure %q", lineNumber+1, line)
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		line = strings.Trim(line, "\"'")
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			return fmt.Errorf("line %d: malformed matcher %q", lineNumber+1, line)
		}
		kind, value := strings.ToUpper(strings.TrimSpace(parts[0])), strings.TrimSpace(parts[1])
		switch kind {
		case "IP-CIDR6":
			if len(parts) > 3 || len(parts) == 3 && strings.TrimSpace(parts[2]) != "no-resolve" {
				return fmt.Errorf("line %d: unsupported IP-CIDR6 options %q", lineNumber+1, strings.Join(parts[2:], ","))
			}
			prefix, err := netip.ParsePrefix(strings.TrimSuffix(value, ",no-resolve"))
			if err != nil || !prefix.Addr().Is6() {
				return fmt.Errorf("line %d: invalid IPv6 CIDR %q", lineNumber+1, value)
			}
			continue
		case "IP-CIDR":
			if len(parts) > 3 || len(parts) == 3 && strings.TrimSpace(parts[2]) != "no-resolve" {
				return fmt.Errorf("line %d: unsupported IP-CIDR options %q", lineNumber+1, strings.Join(parts[2:], ","))
			}
			prefix, err := netip.ParsePrefix(strings.TrimSuffix(value, ",no-resolve"))
			if err != nil {
				return fmt.Errorf("line %d: invalid IP-CIDR %q: %w", lineNumber+1, value, err)
			}
			if prefix.Addr().Is6() {
				continue
			}
			destination.add("ip_cidr", prefix.Masked().String())
		case "DOMAIN":
			if len(parts) != 2 {
				return fmt.Errorf("line %d: unsupported DOMAIN options %q", lineNumber+1, strings.Join(parts[2:], ","))
			}
			destination.add("domain", strings.ToLower(value))
		case "DOMAIN-SUFFIX":
			if len(parts) != 2 {
				return fmt.Errorf("line %d: unsupported DOMAIN-SUFFIX options %q", lineNumber+1, strings.Join(parts[2:], ","))
			}
			destination.add("domain_suffix", strings.TrimPrefix(strings.ToLower(value), "."))
		case "DOMAIN-KEYWORD":
			if len(parts) != 2 {
				return fmt.Errorf("line %d: unsupported DOMAIN-KEYWORD options %q", lineNumber+1, strings.Join(parts[2:], ","))
			}
			destination.add("domain_keyword", strings.ToLower(value))
		case "DOMAIN-REGEX":
			if len(parts) != 2 {
				return fmt.Errorf("line %d: unsupported DOMAIN-REGEX options %q", lineNumber+1, strings.Join(parts[2:], ","))
			}
			destination.add("domain_regex", value)
		case "DST-PORT", "SRC-PORT":
			portType := "port"
			if kind == "SRC-PORT" {
				portType = "source_port"
			}
			if err := addPortValue(destination, portType, strings.Join(parts[1:], ","), excludedDestinationPorts); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		default:
			return fmt.Errorf("line %d: unsupported Aethersailor rule %q", lineNumber+1, kind)
		}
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

func subtractSets(destination, excluded sets) {
	for kind, values := range excluded {
		for value := range values {
			delete(destination[kind], value)
		}
	}
}

func writeRuleSet(path string, values sets) error {
	result := ruleSet{Version: 2}
	for _, kind := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "source_port", "source_port_range", "port", "port_range"} {
		list := make([]string, 0, len(values[kind]))
		for value := range values[kind] {
			list = append(list, value)
		}
		sort.Strings(list)
		if len(list) == 0 {
			continue
		}
		entry := matcher{}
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

// The DAT files use protobuf wire encoding. These helpers read the small subset
// of the V2Ray GeoSiteList/GeoIPList messages needed by this project.
func bytesFields(data []byte, wanted uint64) ([][]byte, error) {
	fields, err := protoFields(data)
	if err != nil {
		return nil, err
	}
	return fields[wanted], nil
}

func protoFields(data []byte) (map[uint64][][]byte, error) {
	fields := make(map[uint64][][]byte)
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return nil, errors.New("invalid protobuf tag")
		}
		data = data[n:]
		field, wire := tag>>3, tag&7
		if field == 0 {
			return nil, errors.New("invalid protobuf field number")
		}
		switch wire {
		case 0:
			value, n := binary.Uvarint(data)
			if n <= 0 {
				return nil, errors.New("invalid protobuf varint")
			}
			var buf [10]byte
			length := binary.PutUvarint(buf[:], value)
			fields[field] = append(fields[field], append([]byte(nil), buf[:length]...))
			data = data[n:]
		case 1:
			if len(data) < 8 {
				return nil, errors.New("truncated protobuf fixed64")
			}
			data = data[8:]
		case 2:
			length, n := binary.Uvarint(data)
			if n <= 0 || length > uint64(len(data)-n) {
				return nil, errors.New("invalid protobuf bytes field")
			}
			start := n
			fields[field] = append(fields[field], append([]byte(nil), data[start:start+int(length)]...))
			data = data[start+int(length):]
		case 5:
			if len(data) < 4 {
				return nil, errors.New("truncated protobuf fixed32")
			}
			data = data[4:]
		default:
			return nil, fmt.Errorf("unsupported protobuf wire type %d", wire)
		}
	}
	return fields, nil
}

func firstString(fields map[uint64][][]byte, field uint64) string {
	values := fields[field]
	if len(values) == 0 {
		return ""
	}
	return string(values[0])
}

func firstBytes(fields map[uint64][][]byte, field uint64) []byte {
	values := fields[field]
	if len(values) == 0 {
		return nil
	}
	return values[0]
}

func firstVarint(fields map[uint64][][]byte, field uint64) uint64 {
	values := fields[field]
	if len(values) == 0 {
		return 0
	}
	value, _ := binary.Uvarint(values[0])
	return value
}
