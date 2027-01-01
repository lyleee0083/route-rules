// Package policy defines the first-match order shared by DNS and connection routing.
package policy

import "strings"

var actions = []string{"reject", "direct", "proxy"}

// ActionGroups is the clipping order within any one matcher family.
// Intersections across families are resolved by Routes at runtime.
func ActionGroups() []string {
	var groups []string
	for _, source := range []string{"custom", "upstream"} {
		for _, action := range actions {
			groups = append(groups, source+"-"+action)
		}
	}
	return groups
}

type Family struct {
	Name     string
	Matchers []string
}

func Families() []Family {
	return []Family{
		{"domain", []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"}},
		{"ip", []string{"ip_cidr"}},
		{"port", []string{"source_port", "source_port_range", "port", "port_range"}},
	}
}

// RuleSet identifies one compiler input, including groups with no matchers.
type RuleSet struct {
	Group  string
	Family Family
	Tag    string
	Stem   string
}

func RuleSets() []RuleSet {
	var sets []RuleSet
	for _, group := range ActionGroups() {
		for _, family := range Families() {
			if !hasRuleSet(group, family.Name) {
				continue
			}
			tag := group + "-" + family.Name
			sets = append(sets, RuleSet{Group: group, Family: family, Tag: tag, Stem: FileStem(tag)})
		}
	}
	return sets
}

// MatcherTypes lists all supported matchers in compiler output order.
func MatcherTypes() []string {
	var kinds []string
	for _, family := range Families() {
		kinds = append(kinds, family.Matchers...)
	}
	return kinds
}

// Upstream filters reject domains and IPs only. After upstream direct
// ports the final proxy already covers every remaining connection.
func hasRuleSet(group, family string) bool {
	return family != "port" || group != "upstream-reject" && group != "upstream-proxy"
}

type Route struct {
	Name   string
	Action string
	Tags   []string
}

// Routes groups custom sets by action and evaluates upstream sets by family.
func Routes() []Route {
	var routes []Route
	for _, action := range actions {
		name := "custom-" + action
		route := Route{Name: name, Action: action}
		for _, family := range Families() {
			route.Tags = append(route.Tags, name+"-"+family.Name)
		}
		routes = append(routes, route)
	}
	for _, family := range Families() {
		for _, action := range actions {
			group := "upstream-" + action
			if !hasRuleSet(group, family.Name) {
				continue
			}
			tag := group + "-" + family.Name
			routes = append(routes, Route{Name: tag, Action: action, Tags: []string{tag}})
		}
	}
	return routes
}

// Groups lists the route stages used in the fixed map and index report.
func Groups() []string {
	var names []string
	for _, route := range Routes() {
		names = append(names, route.Name)
	}
	return names
}

// FileStem keeps public rule-set tags separate from portable file names.
func FileStem(tag string) string {
	return strings.ReplaceAll(tag, "-", "_")
}
