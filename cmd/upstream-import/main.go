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
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/recordpath"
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
	recordsDir := flag.String("records-dir", "", "Directory for normalized per-source data records")
	flag.Parse()

	if err := importSources(*dataDir, *policyPath, *geoSitePath, *geoIPPath, *outputDir, *snapshotOutput, *snapshotOnly, *releaseTag, *provenancePath, *recordsDir); err != nil {
		fmt.Fprintln(os.Stderr, "upstream-import:", err)
		os.Exit(1)
	}
}

func importSources(dataDir, policyPath, geoSitePath, geoIPPath, outputDir, snapshotOutput string, snapshotOnly bool, releaseTag, provenancePath, recordsDir string) error {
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
	geositeDeferredDirect, geositeProxyExceptions := newSets(), newSets()
	var geositeDigest, geoipDigest *artifactDigest
	if snapshotOutput != "" {
		geositeDigest = &snapshot.GeoSite
		geoipDigest = &snapshot.GeoIP
	}
	if err := addGeoSite(geoSitePath, policy, geositeDirect, geositeProxy, geositeDeferredDirect, geositeProxyExceptions, geositeDigest); err != nil {
		return err
	}
	if err := addGeoIP(geoIPPath, policy, geoipDirect, geoipProxy, geoipDigest); err != nil {
		return err
	}
	if recordsDir != "" {
		if err := writeGeoSiteRecords(geoSitePath, filepath.Join(recordsDir, "loyalsoldier", "geosite.jsonl")); err != nil {
			return fmt.Errorf("write GeoSite data records: %w", err)
		}
		if err := writeGeoIPRecords(geoIPPath, filepath.Join(recordsDir, "loyalsoldier", "geoip.jsonl")); err != nil {
			return fmt.Errorf("write GeoIP data records: %w", err)
		}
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
			sourceMatchers := newSets()
			buildMatchers := newSets()
			switch strings.ToLower(filepath.Ext(name)) {
			case ".mrs":
				path += ".txt"
				if err := addMihomoDomainText(path, sourceMatchers); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
				if err := addMihomoDomainText(path, buildMatchers); err != nil {
					return fmt.Errorf("%s source %s for build: %w", action.name, name, err)
				}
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
	if err := writeRuleSet(filepath.Join(outputDir, "route-upstream-direct-source.json"), direct); err != nil {
		return fmt.Errorf("write direct rules: %w", err)
	}
	if err := writeRuleSet(filepath.Join(outputDir, "route-upstream-proxy-source.json"), proxy); err != nil {
		return fmt.Errorf("write proxy rules: %w", err)
	}
	if err := writeRuleSet(filepath.Join(outputDir, "route-geosite-direct-deferred.json"), geositeDeferredDirect); err != nil {
		return fmt.Errorf("write deferred GeoSite direct rules: %w", err)
	}
	if err := writeRuleSet(filepath.Join(outputDir, "route-geosite-proxy-exceptions.json"), geositeProxyExceptions); err != nil {
		return fmt.Errorf("write GeoSite proxy exceptions: %w", err)
	}
	return nil
}

func addGeoSite(path string, policy sourcePolicy, direct, proxy, deferredDirect, proxyExceptions sets, digest *artifactDigest) error {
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

	// Calculate every category's effective entries from immutable raw sets first.
	// This avoids map iteration order changing nested exclusion results.
	effective := effectiveGeoSiteSelections(wanted, policy.GeoSiteExclusions)

	deferredParents := make(map[string]bool)
	for parent, children := range policy.GeoSiteExclusions {
		for _, parentSelection := range effective[parent] {
			if parentSelection.actionName != "direct" {
				continue
			}
			for _, child := range children {
				for _, childSelection := range effective[child] {
					if childSelection.actionName != "proxy" {
						continue
					}
					if unresolved := unsupportedGeoSiteIntersections(parentSelection.matchers, childSelection.matchers); len(unresolved) > 0 {
						return fmt.Errorf("GeoSite proxy child %q overlaps direct parent %q with matchers whose intersection cannot be represented safely: %s", childSelection.name, parentSelection.name, strings.Join(unresolved, ", "))
					}
					intersections := intersectGeoSiteMatchers(parentSelection.matchers, childSelection.matchers)
					mergeSets(proxyExceptions, intersections)
					if matcherCount(intersections) > 0 {
						deferredParents[parent] = true
					}
				}
			}
		}
	}

	for category, selections := range effective {
		for _, selection := range selections {
			if digest != nil {
				categorySnapshot, err := digestCategory(selection.name, selection.attribute, selection.actionName, selection.matchers)
				if err != nil {
					return fmt.Errorf("snapshot geosite category %q: %w", selection.name, err)
				}
				digest.MappedCategories = append(digest.MappedCategories, categorySnapshot)
			}
			destination := selection.action
			if selection.actionName == "direct" && deferredParents[category] {
				destination = deferredDirect
			}
			mergeSets(destination, selection.matchers)
		}
	}
	if digest != nil {
		sortCategoryDigests(digest.MappedCategories)
	}
	return requireCategoryNames("geosite", found)
}

func writeGeoSiteRecords(path, output string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	entries, err := bytesFields(data, 1)
	if err != nil {
		return fmt.Errorf("decode geosite.dat: %w", err)
	}
	unique := make(map[string]struct{})
	for _, rawEntry := range entries {
		fields, err := protoFields(rawEntry)
		if err != nil {
			return fmt.Errorf("decode geosite entry: %w", err)
		}
		category := strings.ToLower(firstString(fields, 1))
		for _, rawDomain := range fields[2] {
			domainFields, err := protoFields(rawDomain)
			if err != nil {
				return fmt.Errorf("decode geosite %s domain: %w", category, err)
			}
			typeName := map[uint64]string{0: "domain_keyword", 1: "domain_regex", 2: "domain_suffix", 3: "domain"}[firstVarint(domainFields, 1)]
			value := firstString(domainFields, 2)
			if typeName == "" || value == "" {
				continue
			}
			if typeName == "domain" || typeName == "domain_suffix" || typeName == "domain_keyword" {
				value = strings.TrimSuffix(strings.ToLower(value), ".")
			}
			record := map[string]any{"category": category, "type": typeName, "value": value}
			attributes := make([]string, 0, len(domainFields[3]))
			for _, rawAttribute := range domainFields[3] {
				attributeFields, err := protoFields(rawAttribute)
				if err != nil {
					return fmt.Errorf("decode geosite %s attributes: %w", category, err)
				}
				name := strings.ToLower(firstString(attributeFields, 1))
				if name == "" || len(attributeFields[2]) > 0 && firstVarint(attributeFields, 2) == 0 {
					continue
				}
				attributes = append(attributes, name)
			}
			sort.Strings(attributes)
			attributes = uniqueStrings(attributes)
			if len(attributes) > 0 {
				record["attributes"] = attributes
			}
			encoded, err := json.Marshal(record)
			if err != nil {
				return err
			}
			unique[string(encoded)] = struct{}{}
		}
	}
	lines := make([]string, 0, len(unique))
	for line := range unique {
		lines = append(lines, line)
	}
	sort.Strings(lines)
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(output, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func writeGeoIPRecords(path, output string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	entries, err := bytesFields(data, 1)
	if err != nil {
		return fmt.Errorf("decode geoip.dat: %w", err)
	}
	unique := make(map[string]struct{})
	for _, rawEntry := range entries {
		fields, err := protoFields(rawEntry)
		if err != nil {
			return fmt.Errorf("decode geoip entry: %w", err)
		}
		category := strings.ToLower(firstString(fields, 1))
		for _, rawCIDR := range fields[2] {
			cidrFields, err := protoFields(rawCIDR)
			if err != nil {
				return fmt.Errorf("decode geoip %s CIDR: %w", category, err)
			}
			ip := firstBytes(cidrFields, 1)
			bits := int(firstVarint(cidrFields, 2))
			if len(ip) == 4 && bits <= 32 {
				addr, ok := netip.AddrFromSlice(ip)
				if !ok {
					return fmt.Errorf("geoip %s contains invalid IPv4 address", category)
				}
				unique[category+"|"+netip.PrefixFrom(addr, bits).Masked().String()] = struct{}{}
			} else if len(ip) == 16 && bits <= 128 {
				addr, ok := netip.AddrFromSlice(ip)
				if !ok {
					return fmt.Errorf("geoip %s contains invalid IPv6 address", category)
				}
				unique[category+"|"+netip.PrefixFrom(addr, bits).Masked().String()] = struct{}{}
			} else {
				return fmt.Errorf("geoip %s contains invalid CIDR", category)
			}
		}
	}
	lines := make([]string, 0, len(unique))
	for line := range unique {
		category, cidr, _ := strings.Cut(line, "|")
		encoded, err := json.Marshal(map[string]string{"category": category, "cidr": cidr})
		if err != nil {
			return err
		}
		lines = append(lines, string(encoded))
	}
	sort.Strings(lines)
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(output, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func cloneSets(source sets) sets {
	clone := newSets()
	mergeSets(clone, source)
	return clone
}

func effectiveGeoSiteSelections(wanted map[string][]geoSiteSelection, exclusions map[string][]string) map[string][]geoSiteSelection {
	effective := make(map[string][]geoSiteSelection, len(wanted))
	for category, selections := range wanted {
		for _, selection := range selections {
			selection.matchers = cloneSets(selection.matchers)
			for _, child := range exclusions[category] {
				for _, childSelection := range wanted[child] {
					subtractGeoSiteMatchers(selection.matchers, childSelection.matchers)
				}
			}
			effective[category] = append(effective[category], selection)
		}
	}
	return effective
}

func subtractGeoSiteMatchers(parent, child sets) {
	for kind, values := range parent {
		for value := range values {
			if geoSiteMatcherCovered(kind, value, child) {
				delete(parent[kind], value)
			}
		}
	}
}

func geoSiteMatcherCovered(kind, value string, other sets) bool {
	if _, ok := other[kind][value]; ok {
		return true
	}
	switch kind {
	case "domain":
		if _, ok := other["domain_suffix"][value]; ok {
			return true
		}
		for index := 0; ; {
			dot := strings.IndexByte(value[index:], '.')
			if dot < 0 {
				break
			}
			index += dot + 1
			if _, ok := other["domain_suffix"][value[index:]]; ok {
				return true
			}
		}
		for keyword := range other["domain_keyword"] {
			if strings.Contains(value, keyword) {
				return true
			}
		}
		for pattern := range other["domain_regex"] {
			if matched, err := regexp.MatchString(pattern, value); err == nil && matched {
				return true
			}
		}
	case "domain_suffix":
		for suffix := range other["domain_suffix"] {
			if domainMatchesSuffix(value, suffix) {
				return true
			}
		}
	case "domain_keyword":
		for keyword := range other["domain_keyword"] {
			if strings.Contains(value, keyword) {
				return true
			}
		}
	case "domain_regex":
		// Different regular expressions are not assumed to be equivalent.
	}
	return false
}

func domainMatchesSuffix(domain, suffix string) bool {
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func intersectGeoSiteMatchers(left, right sets) sets {
	result := newSets()
	for domain := range left["domain"] {
		if geoSiteMatcherCovered("domain", domain, right) {
			result.add("domain", domain)
		}
	}
	for domain := range right["domain"] {
		if geoSiteMatcherCovered("domain", domain, left) {
			result.add("domain", domain)
		}
	}
	for leftSuffix := range left["domain_suffix"] {
		for rightSuffix := range right["domain_suffix"] {
			switch {
			case domainMatchesSuffix(leftSuffix, rightSuffix):
				result.add("domain_suffix", leftSuffix)
			case domainMatchesSuffix(rightSuffix, leftSuffix):
				result.add("domain_suffix", rightSuffix)
			}
		}
	}
	for suffix := range left["domain_suffix"] {
		for keyword := range right["domain_keyword"] {
			if strings.Contains(suffix, keyword) {
				result.add("domain_suffix", suffix)
			}
		}
		for pattern := range right["domain_regex"] {
			if regexCoveredBySuffix(pattern, suffix) {
				result.add("domain_regex", pattern)
			}
		}
	}
	for suffix := range right["domain_suffix"] {
		for keyword := range left["domain_keyword"] {
			if strings.Contains(suffix, keyword) {
				result.add("domain_suffix", suffix)
			}
		}
		for pattern := range left["domain_regex"] {
			if regexCoveredBySuffix(pattern, suffix) {
				result.add("domain_regex", pattern)
			}
		}
	}
	for leftKeyword := range left["domain_keyword"] {
		for rightKeyword := range right["domain_keyword"] {
			switch {
			case strings.Contains(leftKeyword, rightKeyword):
				result.add("domain_keyword", leftKeyword)
			case strings.Contains(rightKeyword, leftKeyword):
				result.add("domain_keyword", rightKeyword)
			}
		}
	}
	for pattern := range left["domain_regex"] {
		if _, ok := right["domain_regex"][pattern]; ok {
			result.add("domain_regex", pattern)
		}
	}
	return result
}

func unsupportedGeoSiteIntersections(left, right sets) []string {
	var unresolved []string
	for suffix := range left["domain_suffix"] {
		for pattern := range right["domain_regex"] {
			if regexMayPartiallyOverlapSuffix(pattern, suffix) {
				unresolved = append(unresolved, fmt.Sprintf("domain_suffix %q vs domain_regex %q", suffix, pattern))
			}
			if len(unresolved) >= 5 {
				break
			}
		}
		if len(unresolved) >= 5 {
			break
		}
	}
	for pattern := range left["domain_regex"] {
		for suffix := range right["domain_suffix"] {
			if regexMayPartiallyOverlapSuffix(pattern, suffix) {
				unresolved = append(unresolved, fmt.Sprintf("domain_regex %q vs domain_suffix %q", pattern, suffix))
			}
			if len(unresolved) >= 5 {
				break
			}
		}
		for keyword := range right["domain_keyword"] {
			unresolved = append(unresolved, fmt.Sprintf("domain_regex %q vs domain_keyword %q", pattern, keyword))
			if len(unresolved) >= 5 {
				break
			}
		}
		for childPattern := range right["domain_regex"] {
			if pattern != childPattern {
				unresolved = append(unresolved, fmt.Sprintf("domain_regex %q vs domain_regex %q", pattern, childPattern))
			}
			if len(unresolved) >= 5 {
				break
			}
		}
		if len(unresolved) >= 5 {
			break
		}
	}
	for keyword := range left["domain_keyword"] {
		for pattern := range right["domain_regex"] {
			unresolved = append(unresolved, fmt.Sprintf("domain_keyword %q vs domain_regex %q", keyword, pattern))
			if len(unresolved) >= 5 {
				break
			}
		}
		if len(unresolved) >= 5 {
			break
		}
	}
	for leftKeyword := range left["domain_keyword"] {
		for rightKeyword := range right["domain_keyword"] {
			if !strings.Contains(leftKeyword, rightKeyword) && !strings.Contains(rightKeyword, leftKeyword) {
				unresolved = append(unresolved, "overlapping domain_keyword values")
				break
			}
		}
		if len(unresolved) > 0 {
			break
		}
	}
	for suffix := range left["domain_suffix"] {
		for keyword := range right["domain_keyword"] {
			if !strings.Contains(suffix, keyword) {
				unresolved = append(unresolved, fmt.Sprintf("domain_suffix %q vs domain_keyword %q", suffix, keyword))
				break
			}
		}
		if len(unresolved) > 0 {
			break
		}
	}
	for suffix := range right["domain_suffix"] {
		for keyword := range left["domain_keyword"] {
			if !strings.Contains(suffix, keyword) {
				unresolved = append(unresolved, fmt.Sprintf("domain_keyword %q vs domain_suffix %q", keyword, suffix))
				break
			}
		}
		if len(unresolved) > 0 {
			break
		}
	}
	sort.Strings(unresolved)
	return uniqueStrings(unresolved)
}

func regexCoveredBySuffix(pattern, suffix string) bool {
	literalSuffix, ok := regexTrailingLiteral(pattern)
	return ok && domainMatchesSuffix(literalSuffix, suffix)
}

func regexMayPartiallyOverlapSuffix(pattern, suffix string) bool {
	if regexCoveredBySuffix(pattern, suffix) {
		return false
	}
	if literalSuffix, ok := regexTrailingLiteral(pattern); ok {
		return domainMatchesSuffix(suffix, literalSuffix) && !domainMatchesSuffix(literalSuffix, suffix)
	}
	return regexMayMatchDomainSuffix(pattern, suffix)
}

// regexMayMatchDomainSuffix checks whether an end-anchored GeoSite regex can
// match any hostname ending in the supplied suffix. The arbitrary prefix
// search uses the hostname alphabet; this is a conservative regular-language
// intersection check rather than a finite sample of example hostnames.
func regexMayMatchDomainSuffix(pattern, suffix string) bool {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return true
	}
	if matches, matchErr := regexp.MatchString(pattern, suffix); matchErr == nil && matches {
		return true
	}
	if containsRegexOp(parsed, syntax.OpWordBoundary) || containsRegexOp(parsed, syntax.OpNoWordBoundary) {
		return true
	}
	if !containsRegexOp(parsed, syntax.OpEndText) {
		return true
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return true
	}
	start := regexEpsilonClosure(prog, map[uint32]struct{}{uint32(prog.Start): {}}, true, false)
	queue := []map[uint32]struct{}{start}
	seen := map[string]struct{}{regexStateKey(start): {}}
	alphabet := ".-0123456789abcdefghijklmnopqrstuvwxyz"
	tail := "." + strings.TrimPrefix(strings.ToLower(suffix), ".")
	for len(queue) > 0 {
		states := queue[0]
		queue = queue[1:]
		current := states
		for _, char := range tail {
			current = regexStep(prog, current, char, false)
			if len(current) == 0 {
				break
			}
		}
		if regexHasMatch(prog, regexEpsilonClosure(prog, current, false, true)) {
			return true
		}
		for _, char := range alphabet {
			next := regexStep(prog, states, char, false)
			if len(next) == 0 {
				continue
			}
			key := regexStateKey(next)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			queue = append(queue, next)
		}
	}
	return false
}

func containsRegexOp(re *syntax.Regexp, op syntax.Op) bool {
	if re.Op == op {
		return true
	}
	for _, child := range re.Sub {
		if containsRegexOp(child, op) {
			return true
		}
	}
	return false
}

func regexEpsilonClosure(prog *syntax.Prog, states map[uint32]struct{}, atStart, atEnd bool) map[uint32]struct{} {
	closed := make(map[uint32]struct{})
	stack := make([]uint32, 0, len(states))
	for pc := range states {
		stack = append(stack, pc)
	}
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, ok := closed[pc]; ok || int(pc) >= len(prog.Inst) {
			continue
		}
		closed[pc] = struct{}{}
		inst := prog.Inst[pc]
		switch inst.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, inst.Out, inst.Arg)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, inst.Out)
		case syntax.InstEmptyWidth:
			required := syntax.EmptyOp(inst.Arg)
			if required&syntax.EmptyBeginText != 0 && !atStart || required&syntax.EmptyEndText != 0 && !atEnd {
				continue
			}
			if required&(syntax.EmptyWordBoundary|syntax.EmptyNoWordBoundary) != 0 {
				continue
			}
			stack = append(stack, inst.Out)
		}
	}
	return closed
}

func regexStep(prog *syntax.Prog, states map[uint32]struct{}, char rune, atEnd bool) map[uint32]struct{} {
	next := make(map[uint32]struct{})
	for pc := range states {
		inst := prog.Inst[pc]
		switch inst.Op {
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			if inst.MatchRune(char) {
				next[inst.Out] = struct{}{}
			}
		}
	}
	return regexEpsilonClosure(prog, next, false, atEnd)
}

func regexHasMatch(prog *syntax.Prog, states map[uint32]struct{}) bool {
	for pc := range states {
		if prog.Inst[pc].Op == syntax.InstMatch {
			return true
		}
	}
	return false
}

func regexStateKey(states map[uint32]struct{}) string {
	pcs := make([]int, 0, len(states))
	for pc := range states {
		pcs = append(pcs, int(pc))
	}
	sort.Ints(pcs)
	var key strings.Builder
	for _, pc := range pcs {
		key.WriteString(strconv.Itoa(pc))
		key.WriteByte(',')
	}
	return key.String()
}

func regexTrailingLiteral(pattern string) (string, bool) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || parsed.Op != syntax.OpConcat || len(parsed.Sub) == 0 || parsed.Sub[len(parsed.Sub)-1].Op != syntax.OpEndText {
		return "", false
	}
	var literals []string
	for index := len(parsed.Sub) - 2; index >= 0; index-- {
		literal, ok := fixedRegexLiteral(parsed.Sub[index])
		if !ok {
			break
		}
		literals = append(literals, literal)
	}
	var suffix strings.Builder
	for index := len(literals) - 1; index >= 0; index-- {
		suffix.WriteString(literals[index])
	}
	value := strings.TrimPrefix(strings.ToLower(suffix.String()), ".")
	return value, value != ""
}

func fixedRegexLiteral(parsed *syntax.Regexp) (string, bool) {
	switch parsed.Op {
	case syntax.OpLiteral:
		return string(parsed.Rune), true
	case syntax.OpCapture:
		if len(parsed.Sub) == 1 {
			return fixedRegexLiteral(parsed.Sub[0])
		}
	case syntax.OpRepeat:
		if parsed.Min == parsed.Max && len(parsed.Sub) == 1 {
			literal, ok := fixedRegexLiteral(parsed.Sub[0])
			if ok {
				return strings.Repeat(literal, parsed.Min), true
			}
		}
	}
	return "", false
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	sort.Strings(values)
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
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

func addClassicalYAML(path string, destination sets, excludedDestinationPorts []int, retainIPv6 bool) error {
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
			if retainIPv6 {
				destination.add("ip_cidr", prefix.Masked().String())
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
				if retainIPv6 {
					destination.add("ip_cidr", prefix.Masked().String())
				}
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

func matcherCount(values sets) int {
	count := 0
	for _, entries := range values {
		count += len(entries)
	}
	return count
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
