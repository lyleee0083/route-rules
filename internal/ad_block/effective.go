package adblock

import (
	"fmt"
	"maps"
	"regexp"
	"regexp/syntax"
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

// Matches evaluates L0 AND NOT (L1 AND NOT (L2 AND NOT L3)) for one host.
func (layers Layers) Matches(domain string) bool {
	if domain == "" {
		return false
	}
	for i, layer := range layers {
		if !layer.Covers("domain", domain) {
			return i%2 == 1
		}
	}
	return len(layers)%2 == 1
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

// DirectIntersection computes the exact intersection of an exception layer
// (index 1 or 3) with upstream direct domains so Mihomo's ordered
// dns.nameserver-policy routes exempt direct domains to AliDNS and all other
// exempt domains to Cloudflare without matching the broader block layer.
func (layers Layers) DirectIntersection(layerIndex int, direct ruleset.Sets) (ruleset.Sets, []string, error) {
	dom := ruleset.NewSets()
	if layerIndex >= len(layers) || layerIndex%2 != 1 {
		return dom, nil, nil
	}
	exc := layers[layerIndex]
	if exc.Count() == 0 || direct.Count() == 0 {
		return dom, nil, nil
	}
	for suffix := range exc["domain_suffix"] {
		if direct.Covers("domain_suffix", suffix) {
			dom.Add("domain_suffix", suffix)
		}
	}
	for d := range direct["domain"] {
		if exc.Covers("domain", d) {
			dom.Add("domain", d)
		}
	}
	for ds := range direct["domain_suffix"] {
		if exc.Covers("domain_suffix", ds) {
			dom.Add("domain_suffix", ds)
		}
	}
	dom.Compact()

	var classical []string
	keywords := slices.Sorted(maps.Keys(direct["domain_keyword"]))
	regexes := slices.Sorted(maps.Keys(direct["domain_regex"]))
	for _, suffix := range slices.Sorted(maps.Keys(exc["domain_suffix"])) {
		if dom.Covers("domain_suffix", suffix) {
			continue
		}
		for _, kw := range keywords {
			if _, err := ruleset.Normalize("domain_keyword", kw); err != nil {
				return nil, nil, err
			}
			classical = append(classical, fmt.Sprintf("AND,((DOMAIN-SUFFIX,%s),(DOMAIN-KEYWORD,%s))", suffix, kw))
		}
		for _, pattern := range regexes {
			if !RegexMayMatchSuffix(pattern, suffix) {
				continue
			}
			if err := ruleset.CheckMihomoLogicSafe(pattern); err != nil {
				return nil, nil, err
			}
			classical = append(classical, fmt.Sprintf("AND,((DOMAIN-SUFFIX,%s),(DOMAIN-REGEX,%s))", suffix, pattern))
		}
	}
	slices.Sort(classical)
	return dom, classical, nil
}

// RegexMayMatchSuffix conservatively checks whether pattern could match suffix
// or any descendant *.suffix. It only returns false when disjointness is proven.
func RegexMayMatchSuffix(pattern, suffix string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return true
	}
	re = re.Simplify()
	// A partial match can hit any single label of a multi-label name.
	if re.Op == syntax.OpConcat && re.Sub[0].Op == syntax.OpBeginText &&
		re.Sub[len(re.Sub)-1].Op == syntax.OpEndText && strings.Contains(suffix, ".") && !canMatchDot(re) {
		return false
	}
	tailPattern, dotCount, ok := anchoredTailLabels(re)
	if !ok || dotCount == 0 {
		return true
	}
	labels := strings.Split(suffix, ".")
	if len(labels) < dotCount {
		return true
	}
	tail := strings.Join(labels[len(labels)-dotCount:], ".")
	tailRe, err := regexp.Compile("(?i)^" + tailPattern + "$")
	if err != nil {
		return true
	}
	return tailRe.MatchString(tail)
}

func canMatchDot(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		return slices.Contains(re.Rune, '.')
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i] <= '.' && '.' <= re.Rune[i+1] {
				return true
			}
		}
		return false
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return true
	case syntax.OpConcat, syntax.OpAlternate, syntax.OpCapture,
		syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		return slices.ContainsFunc(re.Sub, canMatchDot)
	default:
		return false
	}
}

type tailToken struct {
	isDot  bool
	hasDot bool
	expr   string
}

// anchoredTailLabels extracts complete dot-separated tail labels preceding an
// end anchor ($) when no subexpression in those labels can match '.'.
func anchoredTailLabels(re *syntax.Regexp) (string, int, bool) {
	if re.Op != syntax.OpConcat || len(re.Sub) < 2 {
		return "", 0, false
	}
	last := re.Sub[len(re.Sub)-1]
	if last.Op != syntax.OpEndText && last.Op != syntax.OpEndLine {
		return "", 0, false
	}
	var tokens []tailToken
	for _, sub := range re.Sub[:len(re.Sub)-1] {
		if sub.Op == syntax.OpLiteral {
			parts := strings.Split(string(sub.Rune), ".")
			for i, part := range parts {
				if i > 0 {
					tokens = append(tokens, tailToken{isDot: true, expr: `\.`})
				}
				if part != "" {
					tokens = append(tokens, tailToken{expr: regexp.QuoteMeta(part)})
				}
			}
			continue
		}
		tokens = append(tokens, tailToken{hasDot: canMatchDot(sub), expr: sub.String()})
	}
	// Walk backwards from '$' collecting complete dot-preceded labels.
	var labelExprs []string
	var cur []string
	for _, tok := range slices.Backward(tokens) {
		if tok.hasDot {
			break
		}
		if tok.isDot {
			if len(cur) == 0 {
				break
			}
			slices.Reverse(cur)
			labelExprs = append(labelExprs, strings.Join(cur, ""))
			cur = nil
			continue
		}
		cur = append(cur, tok.expr)
	}
	if len(labelExprs) == 0 {
		return "", 0, false
	}
	slices.Reverse(labelExprs)
	return strings.Join(labelExprs, `\.`), len(labelExprs), true
}
