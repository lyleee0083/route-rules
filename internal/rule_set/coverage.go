package ruleset

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/domain_match"
)

// Covers checks individual domain and port matchers. Subnet and range
// intersections need separate handling because coverage may be partial.
func (s Sets) Covers(kind, value string) bool {
	if _, ok := s[kind][value]; ok {
		return true
	}
	if kind == "port" || kind == "source_port" {
		return s.portInRange(kind, value)
	}
	if s.coveredByBroaderDomain(kind, value) {
		return true
	}
	if kind == "domain" {
		for pattern := range s["domain_regex"] {
			if matched, err := regexp.MatchString(pattern, value); err == nil && matched {
				return true
			}
		}
	}
	return false
}

// Ignore the matcher itself so this also works inside one group.
func (s Sets) coveredByBroaderDomain(kind, value string) bool {
	var suffix string
	switch kind {
	case "domain":
		suffix = value
	case "domain_regex":
		return hasCoveringDomainSuffix(domainmatch.RegexSuffix(value), s["domain_suffix"])
	case "domain_suffix":
		_, suffix, _ = strings.Cut(value, ".")
	case "domain_keyword":
		// Keywords match substrings independently of label boundaries.
	default:
		return false
	}
	if hasCoveringDomainSuffix(suffix, s["domain_suffix"]) {
		return true
	}
	for keyword := range s["domain_keyword"] {
		if (kind != "domain_keyword" || value != keyword) && strings.Contains(value, keyword) {
			return true
		}
	}
	return false
}

func hasCoveringDomainSuffix(domain string, suffixes map[string]struct{}) bool {
	for candidate := domain; candidate != ""; {
		if _, ok := suffixes[candidate]; ok {
			return true
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}
	return false
}

func (higher Sets) portInRange(typeName, value string) bool {
	port, err := strconv.Atoi(value)
	if err != nil {
		return false
	}
	for rangeValue := range higher[typeName+"_range"] {
		start, end, ok := ParsePortRange(rangeValue)
		if ok && start <= port && port <= end {
			return true
		}
	}
	return false
}

// Compact removes proven redundancy inside a normalized action group.
// Preserve full provider records by calling it only on compiler inputs.
func (s Sets) Compact() {
	for _, kind := range []string{"domain", "domain_regex", "domain_suffix", "domain_keyword"} {
		maps.DeleteFunc(s[kind], func(value string, _ struct{}) bool {
			return s.coveredByBroaderDomain(kind, value)
		})
	}
	for pattern := range s["domain_regex"] {
		re := regexp.MustCompile(pattern)
		maps.DeleteFunc(s["domain"], func(domain string, _ struct{}) bool { return re.MatchString(domain) })
	}
	s.compactPrefixes()
	for _, kind := range []string{"port", "source_port"} {
		s.compactPorts(kind)
	}
}

func (s Sets) disjointPrefixes() []netip.Prefix {
	// Masked prefixes sort parents before children. Overlapping CIDRs nest.
	prefixes := make([]netip.Prefix, 0, len(s["ip_cidr"]))
	for raw := range s["ip_cidr"] {
		prefixes = append(prefixes, netip.MustParsePrefix(raw))
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	disjoint := prefixes[:0]
	for _, prefix := range prefixes {
		if len(disjoint) == 0 || !disjoint[len(disjoint)-1].Contains(prefix.Addr()) {
			disjoint = append(disjoint, prefix)
		}
	}
	return disjoint
}

func (s Sets) compactPrefixes() {
	prefixes := s.disjointPrefixes()
	if len(prefixes) == len(s["ip_cidr"]) {
		return
	}
	clear(s["ip_cidr"])
	for _, prefix := range prefixes {
		s.Add("ip_cidr", prefix.String())
	}
}

// ExcludePrefixes walks both IPv4 lists in address order. Nested input
// prefixes cannot contribute any addresses beyond their parent.
func (s Sets) ExcludePrefixes(higher Sets) {
	if len(s["ip_cidr"]) == 0 || len(higher["ip_cidr"]) == 0 {
		return
	}
	candidates, blockers := s.disjointPrefixes(), higher.disjointPrefixes()
	clear(s["ip_cidr"])
	for _, prefix := range candidates {
		blockers = s.addUnblocked(prefix, blockers)
	}
}

// Keep a covering blocker for later siblings. Only a strictly smaller
// blocker inside the candidate requires splitting it into two children.
func (s Sets) addUnblocked(prefix netip.Prefix, blockers []netip.Prefix) []netip.Prefix {
	for len(blockers) > 0 && blockers[0].Addr().Less(prefix.Addr()) {
		if blockers[0].Contains(prefix.Addr()) {
			return blockers
		}
		blockers = blockers[1:]
	}
	if len(blockers) == 0 || !prefix.Contains(blockers[0].Addr()) {
		s.Add("ip_cidr", prefix.String())
		return blockers
	}
	if blockers[0].Bits() <= prefix.Bits() {
		return blockers
	}
	bit := prefix.Bits()
	right := prefix.Addr().As4()
	right[bit/8] |= 1 << (7 - bit%8)
	blockers = s.addUnblocked(netip.PrefixFrom(prefix.Addr(), bit+1), blockers)
	return s.addUnblocked(netip.PrefixFrom(netip.AddrFrom4(right), bit+1), blockers)
}

func (s Sets) compactPorts(kind string) {
	ranges := s[kind+"_range"]
	if len(ranges) == 0 {
		return
	}
	merged := intervals(ranges, nil)
	if len(merged) < len(ranges) {
		clear(ranges)
		for _, span := range merged {
			s.Add(kind+"_range", fmt.Sprintf("%d:%d", span.start, span.end))
		}
	}
	for port := range s[kind] {
		if s.portInRange(kind, port) {
			delete(s[kind], port)
		}
	}
}

type interval struct{ start, end int }

func intervals(ranges, ports map[string]struct{}) []interval {
	spans := make([]interval, 0, len(ranges)+len(ports))
	for raw := range ports {
		port, _ := strconv.Atoi(raw)
		spans = append(spans, interval{port, port})
	}
	for raw := range ranges {
		start, end, _ := ParsePortRange(raw)
		spans = append(spans, interval{start, end})
	}
	slices.SortFunc(spans, func(a, b interval) int { return a.start - b.start })
	merged := spans[:0]
	for _, span := range spans {
		last := len(merged) - 1
		if last >= 0 && span.start <= merged[last].end+1 {
			merged[last].end = max(merged[last].end, span.end)
		} else {
			merged = append(merged, span)
		}
	}
	return merged
}

// ExcludePorts subtracts higher-priority ports in one direction only.
func (s Sets) ExcludePorts(kind string, higher Sets) {
	ranges := kind + "_range"
	if len(higher[kind])+len(higher[ranges]) == 0 || len(s[kind])+len(s[ranges]) == 0 {
		return
	}
	for port := range s[kind] {
		if higher.Covers(kind, port) {
			delete(s[kind], port)
		}
	}
	if len(s[ranges]) == 0 {
		return
	}
	blocked := intervals(higher[ranges], higher[kind])
	original := s[ranges]
	s[ranges] = make(map[string]struct{})
	for raw := range original {
		cursor, end, _ := ParsePortRange(raw)
		for _, span := range blocked {
			if span.start > end {
				break
			}
			if cursor < span.start {
				s.Add(ranges, fmt.Sprintf("%d:%d", cursor, span.start-1))
			}
			cursor = max(cursor, span.end+1)
		}
		if cursor <= end {
			s.Add(ranges, fmt.Sprintf("%d:%d", cursor, end))
		}
	}
}
