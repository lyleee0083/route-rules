package adblock

import (
	"fmt"
	"maps"
	"slices"

	"github.com/lyleee0083/route-rules/internal/policy"
	ruleset "github.com/lyleee0083/route-rules/internal/rule_set"
)

// EffectiveDocument builds the provider reject rule for one matcher family.
// Normal exceptions suppress normal blocks. Important blocks override normal
// exceptions, while important exceptions override both. Higher-priority local
// matchers are excluded because the runtime evaluates them first.
func EffectiveDocument(records []Record, family policy.Family, higher ruleset.Sets) (ruleset.Document, error) {
	normalBlocks, importantBlocks := splitImportant(records, family, Block)
	normalExceptions, importantExceptions := splitImportant(records, family, Exception)
	excluded := make(map[string]map[string]struct{})
	for _, kind := range family.Matchers {
		if len(higher[kind]) == 0 {
			continue
		}
		excluded[kind] = make(map[string]struct{}, len(higher[kind]))
		maps.Copy(excluded[kind], higher[kind])
	}
	if len(excluded) != 0 {
		normalExceptions = mergeKinds(normalExceptions, excluded)
		importantExceptions = mergeKinds(importantExceptions, excluded)
	}

	if len(importantBlocks) == 0 && len(normalExceptions) == 0 && len(importantExceptions) == 0 {
		return documentFromMatchers(normalBlocks, family)
	}
	if len(normalBlocks) == 0 && len(importantBlocks) == 0 {
		return ruleset.Document{Version: ruleset.GeneratedVersion, Rules: []ruleset.Rule{}}, nil
	}

	var alternatives []ruleset.Rule
	if len(importantBlocks) != 0 {
		rule, err := matcherGroup(importantBlocks, family, "or", false)
		if err != nil {
			return ruleset.Document{}, err
		}
		alternatives = append(alternatives, rule)
	}
	if len(normalBlocks) != 0 {
		blockRule, err := matcherGroup(normalBlocks, family, "or", false)
		if err != nil {
			return ruleset.Document{}, err
		}
		if len(normalExceptions) == 0 {
			alternatives = append(alternatives, blockRule)
		} else {
			exceptionRule, err := matcherGroup(normalExceptions, family, "or", true)
			if err != nil {
				return ruleset.Document{}, err
			}
			alternatives = append(alternatives, ruleset.Logical("and", []ruleset.Rule{blockRule, exceptionRule}, false))
		}
	}

	effective := ruleset.Logical("or", alternatives, false)
	if len(importantExceptions) != 0 {
		exceptionRule, err := matcherGroup(importantExceptions, family, "or", true)
		if err != nil {
			return ruleset.Document{}, err
		}
		effective = ruleset.Logical("and", []ruleset.Rule{effective, exceptionRule}, false)
	}
	return ruleset.Document{Version: ruleset.GeneratedVersion, Rules: []ruleset.Rule{effective}}, nil
}

func splitImportant(records []Record, family policy.Family, action Action) (map[string]map[string]struct{}, map[string]map[string]struct{}) {
	normal, important := make(map[string]map[string]struct{}), make(map[string]map[string]struct{})
	for _, record := range records {
		if record.Action != action || !slices.Contains(family.Matchers, record.Kind) {
			continue
		}
		target := normal
		if record.Important {
			target = important
		}
		if target[record.Kind] == nil {
			target[record.Kind] = make(map[string]struct{})
		}
		target[record.Kind][record.Value] = struct{}{}
	}
	return normal, important
}

func mergeKinds(left, right map[string]map[string]struct{}) map[string]map[string]struct{} {
	merged := make(map[string]map[string]struct{}, len(left)+len(right))
	for kind, values := range left {
		merged[kind] = make(map[string]struct{}, len(values))
		maps.Copy(merged[kind], values)
	}
	for kind, values := range right {
		if merged[kind] == nil {
			merged[kind] = make(map[string]struct{}, len(values))
		}
		maps.Copy(merged[kind], values)
	}
	return merged
}

func documentFromMatchers(groups map[string]map[string]struct{}, family policy.Family) (ruleset.Document, error) {
	rules, err := matcherLeaves(groups, family)
	if err != nil {
		return ruleset.Document{}, err
	}
	if rules == nil {
		rules = []ruleset.Rule{}
	}
	return ruleset.Document{Version: ruleset.GeneratedVersion, Rules: rules}, nil
}

func matcherGroup(groups map[string]map[string]struct{}, family policy.Family, mode string, invert bool) (ruleset.Rule, error) {
	rules, err := matcherLeaves(groups, family)
	if err != nil {
		return ruleset.Rule{}, err
	}
	if len(rules) == 0 {
		return ruleset.Rule{}, fmt.Errorf("empty %s matcher group", mode)
	}
	return ruleset.Logical(mode, rules, invert), nil
}

func matcherLeaves(groups map[string]map[string]struct{}, family policy.Family) ([]ruleset.Rule, error) {
	var rules []ruleset.Rule
	for _, kind := range family.Matchers {
		values := slices.Sorted(maps.Keys(groups[kind]))
		if len(values) == 0 {
			continue
		}
		rule, err := ruleset.RuleForMatcher(kind, values)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}
