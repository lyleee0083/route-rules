package ruleset

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"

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
