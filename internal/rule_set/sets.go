package ruleset

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/domain_match"
	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/policy"
)

// Sets groups normalized, unique values by matcher kind.
type Sets map[string]map[string]struct{}

func NewSets() Sets {
	sets := make(Sets)
	for _, kind := range policy.MatcherTypes() {
		sets[kind] = make(map[string]struct{})
	}
	return sets
}

func (s Sets) Add(kind, value string) { s[kind][value] = struct{}{} }

func (s Sets) Merge(other Sets) {
	for kind, values := range other {
		maps.Copy(s[kind], values)
	}
}

func (s Sets) Count() int {
	total := 0
	for _, values := range s {
		total += len(values)
	}
	return total
}

// Write emits one rule per kind. Sort ports numerically and strings lexically.
func (s Sets) Write(path string) error {
	doc := Document{Version: GeneratedVersion, Rules: []Rule{}}
	for _, kind := range policy.MatcherTypes() {
		values := s[kind]
		if len(values) == 0 {
			continue
		}
		var rule Rule
		if kind == "port" || kind == "source_port" {
			ports := make([]uint16, 0, len(values))
			for raw := range values {
				n, err := strconv.ParseUint(raw, 10, 16)
				if err != nil || n == 0 {
					return fmt.Errorf("invalid %s %q", kind, raw)
				}
				ports = append(ports, uint16(n))
			}
			slices.Sort(ports)
			if kind == "port" {
				rule.Port = ports
			} else {
				rule.SourcePort = ports
			}
		} else {
			list := slices.Sorted(maps.Keys(values))
			switch kind {
			case "domain":
				rule.Domain = list
			case "domain_suffix":
				rule.DomainSuffix = list
			case "domain_keyword":
				rule.DomainKeyword = list
			case "domain_regex":
				rule.DomainRegex = list
			case "ip_cidr":
				rule.IPCIDR = list
			case "source_port_range":
				rule.SourcePortRange = list
			case "port_range":
				rule.PortRange = list
			default:
				return fmt.Errorf("unsupported matcher %q", kind)
			}
		}
		doc.Rules = append(doc.Rules, rule)
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return pathcheck.WriteFile(path, append(encoded, '\n'))
}

// Covers checks individual domain and port matchers. Subnet and range
// intersections need separate handling because coverage may be partial.
func (s Sets) Covers(kind, value string) bool {
	if _, ok := s[kind][value]; ok {
		return true
	}
	switch kind {
	case "port", "source_port":
		return s.PortInRange(kind, value)
	case "domain_regex":
		return hasCoveringDomainSuffix(domainmatch.RegexSuffix(value), s["domain_suffix"])
	case "domain", "domain_suffix", "domain_keyword":
		if kind != "domain_keyword" && hasCoveringDomainSuffix(value, s["domain_suffix"]) {
			return true
		}
		for keyword := range s["domain_keyword"] {
			if strings.Contains(value, keyword) {
				return true
			}
		}
		if kind == "domain" {
			for pattern := range s["domain_regex"] {
				if matched, err := regexp.MatchString(pattern, value); err == nil && matched {
					return true
				}
			}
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

func (higher Sets) PortInRange(typeName, value string) bool {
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
