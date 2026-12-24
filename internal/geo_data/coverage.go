package geodata

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"strings"

	"github.com/lyleee0083/route-rules/internal/domain_match"
)

// Coverage is directional. A single provable covering matcher suffices.
// Never infer an include directive from overlapping flattened lists.
type Index struct {
	items    map[Item]struct{}
	keywords []string
	patterns []*regexp.Regexp
	prefixes map[netip.Prefix]bool
}

func BuildIndex(items map[Item]struct{}) Index {
	idx := Index{items: items, prefixes: map[netip.Prefix]bool{}}
	for item := range items {
		switch item.Kind {
		case "domain_keyword":
			idx.keywords = append(idx.keywords, item.Value)
		case "domain_regex":
			idx.patterns = append(idx.patterns, regexp.MustCompile(item.Value))
		case "ip_cidr":
			idx.prefixes[netip.MustParsePrefix(item.Value)] = true
		}
	}
	return idx
}

func (i Index) Covers(item Item) bool {
	if _, ok := i.items[item]; ok {
		return true
	}
	v := item.Value
	switch item.Kind {
	case "ip_cidr":
		p := netip.MustParsePrefix(v)
		for n := p.Bits() - 1; n >= 0; n-- {
			if i.prefixes[netip.PrefixFrom(p.Addr(), n).Masked()] {
				return true
			}
		}
		return false
	case "domain":
		for _, pattern := range i.patterns {
			if pattern.MatchString(v) {
				return true
			}
		}
	case "domain_regex":
		v = domainmatch.RegexSuffix(v)
	}
	for _, keyword := range i.keywords {
		if strings.Contains(v, keyword) {
			return true
		}
	}
	if item.Kind == "domain_keyword" {
		return false
	}
	for v != "" {
		if _, ok := i.items[Item{Kind: "domain_suffix", Value: v}]; ok {
			return true
		}
		_, v, _ = strings.Cut(v, ".")
	}
	return false
}

// A boundary only removes the kinds of matchers explicitly handled by
// the fixed policy. In particular, keep regexes unless identical.
func (i Index) excludes(item Item) bool {
	if item.Kind == "domain_regex" {
		_, ok := i.items[item]
		return ok
	}
	if item.Kind == "domain_suffix" {
		i.keywords = nil
	}
	return i.Covers(item)
}

func applyBoundaries(selected []*Selection, exclusions map[string][]string) error {
	byName := map[string]*Selection{}
	for _, s := range selected {
		s.Raw = s.Items
		if strings.HasPrefix(s.Source, "GEOSITE:") {
			byName[strings.TrimPrefix(s.Source, "GEOSITE:")] = s
		}
	}
	// Validate the entire graph before subtracting from immutable inputs.
	visiting, done := map[string]bool{}, map[string]bool{}
	var visit func(string) error
	visit = func(name string) error {
		if byName[name] == nil {
			return fmt.Errorf("unmapped boundary selector %q", name)
		}
		if visiting[name] {
			return fmt.Errorf("cycle at %q", name)
		}
		if done[name] {
			return nil
		}
		visiting[name] = true
		seen := map[string]bool{}
		for _, child := range exclusions[name] {
			if seen[child] {
				return fmt.Errorf("duplicate boundary %s -> %s", name, child)
			}
			seen[child] = true
			if err := visit(child); err != nil {
				return err
			}
		}
		visiting[name] = false
		done[name] = true
		return nil
	}
	for name, children := range exclusions {
		if len(children) == 0 {
			return fmt.Errorf("empty boundary for %q", name)
		}
		if err := visit(name); err != nil {
			return err
		}
	}
	for name, children := range exclusions {
		s := byName[name]
		s.Items = maps.Clone(s.Raw)
		s.Exclusions = map[string]int{}
		for _, child := range children {
			idx := BuildIndex(byName[child].Raw)
			s.Exclusions[child] = 0
			for item := range s.Raw {
				if idx.excludes(item) {
					delete(s.Items, item)
					s.Exclusions[child]++
					if s.Action == "direct" && byName[child].Action == "proxy" {
						s.BoundaryItems = append(s.BoundaryItems, child+" excluded "+item.Kind+" "+item.Value)
					}
				}
			}
		}
		if len(s.Items) == 0 {
			return fmt.Errorf("%s has no matchers after exclusions", s.Source)
		}
	}
	// Preserve broad direct matches that still cover narrower proxy items.
	// Record their counts separately from the excluded parent items.
	for name, children := range exclusions {
		s := byName[name]
		if s.Action != "direct" {
			continue
		}
		idx := BuildIndex(s.Items)
		s.Remaining = map[string]int{}
		for _, child := range children {
			if byName[child].Action != "proxy" {
				continue
			}
			for item := range byName[child].Items {
				if idx.Covers(item) {
					s.Remaining[child]++
					s.BoundaryItems = append(s.BoundaryItems, child+" still covered "+item.Kind+" "+item.Value)
				}
			}
		}
	}
	return nil
}
