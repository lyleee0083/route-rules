package adblock

import (
	"maps"
	"slices"
	"strings"

	"github.com/lyleee0083/route-rules/internal/domain_match"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

// Layers alternate between rejected suffixes and exceptions. Each entry
// changes the inherited decision, so the same suffix cannot occur twice.
type Layers []ruleset.Sets

type priority uint8

const (
	normalBlock priority = iota + 1
	normalException
	importantBlock
	importantException
)

func (p priority) blocks() bool { return p == normalBlock || p == importantBlock }

func (r Record) priority() priority {
	if r.Important {
		if r.Action == Exception {
			return importantException
		}
		return importantBlock
	}
	if r.Action == Exception {
		return normalException
	}
	return normalBlock
}

// Batches keeps each source's validated records in its original slice.
type Batches [][]Record

func (b Batches) Count() int {
	total := 0
	for _, records := range b {
		total += len(records)
	}
	return total
}

// Resolve selects the strongest directive across all sources before
// evaluating inherited decisions. IPv4 inputs are individual hosts.
func (b Batches) Resolve(custom ruleset.Sets) (Layers, ruleset.Sets) {
	hosts, addresses := make(map[string]priority), make(map[string]priority)
	for _, records := range b {
		for _, r := range records {
			target := hosts
			if r.Kind == "ip_cidr" {
				target = addresses
			}
			target[r.Value] = max(target[r.Value], r.priority())
		}
	}
	ips := ruleset.NewSets()
	for addr, p := range addresses {
		if p.blocks() {
			ips.Add("ip_cidr", addr)
		}
	}
	for suffix := range custom["domain_suffix"] {
		hosts[suffix] = importantException
	}
	// A keyword that matches a suffix also matches every descendant.
	for host := range hosts {
		for keyword := range custom["domain_keyword"] {
			if strings.Contains(host, keyword) {
				hosts[host] = importantException
				break
			}
		}
	}
	var layers Layers
	for host := range hosts {
		inherited, depth := ancestors(host, hosts)
		if hosts[host] <= inherited || hosts[host].blocks() == inherited.blocks() {
			continue
		}
		for len(layers) <= depth {
			layers = append(layers, ruleset.NewSets())
		}
		layers[depth].Add("domain_suffix", host)
	}
	return layers, ips
}

// Walk complete labels from the root towards the host, counting changes
// only when a stronger rule reverses the previous decision.
func ancestors(host string, hosts map[string]priority) (priority, int) {
	_, parent, ok := strings.Cut(host, ".")
	if !ok {
		return 0, 0
	}
	p, depth := ancestors(parent, hosts)
	next := max(p, hosts[parent])
	if next.blocks() != p.blocks() {
		depth++
	}
	return next, depth
}

// Covers removes a fallback only if it cannot serve an exception. A
// suffix or regex may still match an exempt subtree below its own root.
func (layers Layers) Covers(kind, value string) bool {
	suffix := value
	switch kind {
	case "domain", "domain_suffix":
	case "domain_regex":
		suffix = domainmatch.RegexSuffix(value)
	default:
		return false
	}
	for i, layer := range layers {
		if !layer.Covers("domain", suffix) {
			return i%2 == 1
		}
		if kind != "domain" && i%2 == 0 && i+1 < len(layers) {
			for exception := range layers[i+1]["domain_suffix"] {
				if strings.HasSuffix(exception, "."+suffix) {
					return false
				}
			}
		}
	}
	return len(layers)%2 == 1
}

// Render A AND NOT (B AND NOT (C AND NOT D)) with as many levels as needed.
func (layers Layers) Document() ruleset.Document {
	doc := ruleset.Document{Version: ruleset.GeneratedVersion, Rules: []ruleset.Rule{}}
	if len(layers) == 0 {
		return doc
	}
	var rule ruleset.Rule
	for i := len(layers) - 1; i >= 0; i-- {
		leaf := ruleset.Rule{DomainSuffix: slices.Sorted(maps.Keys(layers[i]["domain_suffix"]))}
		if i == len(layers)-1 {
			rule = leaf
			if i > 0 {
				rule = ruleset.Logical("or", []ruleset.Rule{leaf}, true)
			}
		} else {
			rule = ruleset.Logical("and", []ruleset.Rule{leaf, rule}, i > 0)
		}
	}
	doc.Rules = append(doc.Rules, rule)
	return doc
}
