package ruleset

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// EncodeDomainText formats exact domains and inclusive suffixes for Mihomo's
// domain text format (and `mihomo convert-ruleset domain text`).
func EncodeDomainText(s Sets) ([]byte, int, error) {
	lines := make([]string, 0, len(s["domain"])+len(s["domain_suffix"]))
	for value := range s["domain"] {
		if _, err := Normalize("domain", value); err != nil {
			return nil, 0, err
		}
		lines = append(lines, value)
	}
	for value := range s["domain_suffix"] {
		if _, err := Normalize("domain_suffix", value); err != nil {
			return nil, 0, err
		}
		lines = append(lines, "+."+value)
	}
	slices.Sort(lines)
	return joinLines(lines), len(lines), nil
}

// DecodeDomainText strictly parses Mihomo domain text output.
func DecodeDomainText(data []byte) (Sets, error) {
	lines, err := splitStrictLines(data)
	if err != nil {
		return nil, err
	}
	set := NewSets()
	for i, line := range lines {
		kind := "domain"
		value := line
		if rest, ok := strings.CutPrefix(line, "+."); ok {
			kind, value = "domain_suffix", rest
		}
		if strings.ContainsAny(value, ",+*") || strings.HasPrefix(value, ".") {
			return nil, fmt.Errorf("line %d: unsupported domain entry %q", i+1, line)
		}
		normalized, err := Normalize(kind, value)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if normalized != value {
			return nil, fmt.Errorf("line %d: non-canonical domain %q", i+1, line)
		}
		if _, dup := set[kind][normalized]; dup {
			return nil, fmt.Errorf("line %d: duplicate domain %q", i+1, line)
		}
		set.Add(kind, normalized)
	}
	return set, nil
}

// EncodeIPCIDRText formats IPv4 CIDRs for Mihomo's ipcidr text format.
func EncodeIPCIDRText(s Sets) ([]byte, int, error) {
	lines := make([]string, 0, len(s["ip_cidr"]))
	for value := range s["ip_cidr"] {
		normalized, err := Normalize("ip_cidr", value)
		if err != nil {
			return nil, 0, err
		}
		if normalized != value {
			return nil, 0, fmt.Errorf("non-canonical ip_cidr %q", value)
		}
		lines = append(lines, value)
	}
	slices.Sort(lines)
	return joinLines(lines), len(lines), nil
}

// DecodeIPCIDRText strictly parses Mihomo ipcidr text output.
func DecodeIPCIDRText(data []byte, allowMerged bool) (Sets, error) {
	lines, err := splitStrictLines(data)
	if err != nil {
		return nil, err
	}
	set := NewSets()
	for i, line := range lines {
		normalized, err := Normalize("ip_cidr", line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if normalized != line {
			return nil, fmt.Errorf("line %d: non-canonical ip_cidr %q", i+1, line)
		}
		if !allowMerged {
			if _, dup := set["ip_cidr"][normalized]; dup {
				return nil, fmt.Errorf("line %d: duplicate ip_cidr %q", i+1, line)
			}
		}
		set.Add("ip_cidr", normalized)
	}
	return set, nil
}

// EncodeClassicalDomainText formats domain_keyword and domain_regex matchers
// for a Mihomo classical text rule provider.
func EncodeClassicalDomainText(s Sets) ([]byte, int, error) {
	var lines []string
	for _, value := range slices.Sorted(maps.Keys(s["domain_keyword"])) {
		if _, err := Normalize("domain_keyword", value); err != nil {
			return nil, 0, err
		}
		if strings.Contains(value, ",") {
			return nil, 0, fmt.Errorf("domain_keyword %q cannot contain a comma in Mihomo classical syntax", value)
		}
		lines = append(lines, "DOMAIN-KEYWORD,"+value)
	}
	for _, value := range slices.Sorted(maps.Keys(s["domain_regex"])) {
		if _, err := Normalize("domain_regex", value); err != nil {
			return nil, 0, err
		}
		if err := CheckMihomoRegexSafe(value); err != nil {
			return nil, 0, err
		}
		lines = append(lines, "DOMAIN-REGEX,"+value)
	}
	return joinLines(lines), len(lines), nil
}

// EncodeClassicalPortText formats source and destination port matchers for a
// Mihomo classical text rule provider.
func EncodeClassicalPortText(s Sets) ([]byte, int, error) {
	var lines []string
	addPorts := func(kind, ruleType string) error {
		ports := make([]uint16, 0, len(s[kind]))
		for raw := range s[kind] {
			n, err := strconv.ParseUint(raw, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("invalid %s %q", kind, raw)
			}
			ports = append(ports, uint16(n))
		}
		slices.Sort(ports)
		for _, port := range ports {
			lines = append(lines, fmt.Sprintf("%s,%d", ruleType, port))
		}
		return nil
	}
	addRanges := func(kind, ruleType string) error {
		type span struct{ start, end int }
		var spans []span
		for raw := range s[kind] {
			start, end, ok := ParsePortRange(raw)
			if !ok {
				return fmt.Errorf("invalid %s %q", kind, raw)
			}
			spans = append(spans, span{start, end})
		}
		slices.SortFunc(spans, func(a, b span) int {
			if a.start != b.start {
				return a.start - b.start
			}
			return a.end - b.end
		})
		for _, r := range spans {
			lines = append(lines, fmt.Sprintf("%s,%d-%d", ruleType, r.start, r.end))
		}
		return nil
	}
	if err := addPorts("source_port", "SRC-PORT"); err != nil {
		return nil, 0, err
	}
	if err := addRanges("source_port_range", "SRC-PORT"); err != nil {
		return nil, 0, err
	}
	if err := addPorts("port", "DST-PORT"); err != nil {
		return nil, 0, err
	}
	if err := addRanges("port_range", "DST-PORT"); err != nil {
		return nil, 0, err
	}
	return joinLines(lines), len(lines), nil
}

// DecodeClassicalText parses a Mihomo classical text rule provider containing
// domain keyword/regex or port rules.
func DecodeClassicalText(data []byte) (Sets, error) {
	lines, err := splitStrictLines(data)
	if err != nil {
		return nil, err
	}
	set := NewSets()
	for i, line := range lines {
		ruleType, payload, ok := strings.Cut(line, ",")
		if !ok || payload == "" {
			return nil, fmt.Errorf("line %d: malformed classical rule %q", i+1, line)
		}
		var kind, value string
		switch ruleType {
		case "DOMAIN-KEYWORD":
			if strings.Contains(payload, ",") {
				return nil, fmt.Errorf("line %d: unexpected comma in DOMAIN-KEYWORD", i+1)
			}
			kind, value = "domain_keyword", payload
		case "DOMAIN-REGEX":
			if err := CheckMihomoRegexSafe(payload); err != nil {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
			kind, value = "domain_regex", payload
		case "SRC-PORT", "DST-PORT":
			if strings.Contains(payload, ",") || strings.Contains(payload, "/") {
				return nil, fmt.Errorf("line %d: expected one port or range per line", i+1)
			}
			prefix := "port"
			if ruleType == "SRC-PORT" {
				prefix = "source_port"
			}
			if strings.Contains(payload, "-") {
				kind = prefix + "_range"
				value = strings.Replace(payload, "-", ":", 1)
			} else {
				kind = prefix
				value = payload
			}
		default:
			return nil, fmt.Errorf("line %d: unsupported classical rule type %q", i+1, ruleType)
		}
		normalized, err := Normalize(kind, value)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if normalized != value {
			return nil, fmt.Errorf("line %d: non-canonical classical value %q", i+1, line)
		}
		if _, dup := set[kind][normalized]; dup {
			return nil, fmt.Errorf("line %d: duplicate classical rule %q", i+1, line)
		}
		set.Add(kind, normalized)
	}
	return set, nil
}

// CheckMihomoRegexSafe rejects patterns that Mihomo's ParseRulePayload would alter
// (trimming spaces around commas) or that cannot live cleanly on one text line.
func CheckMihomoRegexSafe(pattern string) error {
	if strings.ContainsAny(pattern, "\r\n") {
		return fmt.Errorf("domain_regex %q contains line break", pattern)
	}
	if strings.HasPrefix(pattern, " ") || strings.HasSuffix(pattern, " ") {
		return fmt.Errorf("domain_regex %q has leading or trailing space", pattern)
	}
	for part := range strings.SplitSeq(pattern, ",") {
		if strings.HasPrefix(part, " ") || strings.HasSuffix(part, " ") {
			return fmt.Errorf("domain_regex %q has space adjacent to comma (trimmed by Mihomo)", pattern)
		}
	}
	return nil
}

// CheckMihomoLogicSafe verifies a regex can be embedded inside Mihomo's
// parenthesis-delimited AND(...) rule without breaking logic.format.
func CheckMihomoLogicSafe(pattern string) error {
	if err := CheckMihomoRegexSafe(pattern); err != nil {
		return err
	}
	depth := 0
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if i+1 < len(pattern) && (pattern[i+1] == '(' || pattern[i+1] == ')') {
				return fmt.Errorf("domain_regex %q contains escaped parenthesis unsupported in Mihomo logic rule", pattern)
			}
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return fmt.Errorf("domain_regex %q has unbalanced parenthesis", pattern)
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("domain_regex %q has unbalanced parenthesis", pattern)
	}
	return nil
}

// EncodeLines writes sorted classical logic lines as BOM-free UTF-8 LF text.
func EncodeLines(lines []string) []byte {
	sorted := slices.Clone(lines)
	slices.Sort(sorted)
	return joinLines(sorted)
}

func joinLines(lines []string) []byte {
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func splitStrictLines(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 rule text")
	}
	text := string(data)
	if strings.Contains(text, "\r") {
		return nil, errors.New("unexpected CRLF line ending in rule text")
	}
	if !strings.HasSuffix(text, "\n") {
		return nil, errors.New("missing final newline in rule text")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, line := range lines {
		if line == "" || strings.TrimSpace(line) != line {
			return nil, fmt.Errorf("line %d: blank or untrimmed rule line", i+1)
		}
	}
	return lines, nil
}
