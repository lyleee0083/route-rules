// Package adblock parses the host-wide subset of AdGuard filter syntax that
// can be represented by this repository's sing-box domain and IP matchers.
package adblock

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type Action string

const (
	Block     Action = "block"
	Exception Action = "exception"
)

type Record struct {
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Action    Action `json:"action"`
	Important bool   `json:"important"`
}

type Snapshot struct {
	Name string
	Data []byte
}

type Report struct {
	Lines           int            `json:"lines"`
	Imported        int            `json:"imported"`
	Disabled        int            `json:"disabled_by_badfilter"`
	Ignored         map[string]int `json:"ignored"`
	Matchers        map[string]int `json:"matchers"`
	OrphanBadfilter int            `json:"orphan_badfilter"`
}

type Parsed struct {
	Records []Record
	Report  Report
}

type candidate struct {
	Record  Record
	Key     string
	Disable bool
}

var hostRule = regexp.MustCompile(`^(?P<exception>@@)?\|\|(?P<host>[^|^$*]+)\^(?:\$(?P<modifiers>[^\s]+))?$`)

var cosmeticMarkers = []string{
	"#@?#", "#@#$", "#@$#", "#@%#", "#@#", "#?#", "#$#", "#%#", "##",
}

// ParseSnapshots parses each source independently, then applies exact
// $badfilter directives across the combined imported host-rule set.
func ParseSnapshots(snapshots []Snapshot) (map[string]Parsed, error) {
	if len(snapshots) == 0 {
		return nil, errors.New("no AdGuard snapshots supplied")
	}
	byName := make(map[string][]candidate, len(snapshots))
	reports := make(map[string]Report, len(snapshots))
	seenNames := make(map[string]bool, len(snapshots))
	results := make(map[string]Parsed, len(snapshots))
	var disabled = make(map[string]bool)
	for _, snapshot := range snapshots {
		if snapshot.Name == "" || seenNames[snapshot.Name] {
			return nil, fmt.Errorf("invalid or duplicate AdGuard snapshot name %q", snapshot.Name)
		}
		seenNames[snapshot.Name] = true
		entries, report, targets, err := parseSnapshot(snapshot)
		if err != nil {
			return nil, err
		}
		byName[snapshot.Name] = entries
		reports[snapshot.Name] = report
		for _, target := range targets {
			disabled[target] = true
		}
	}

	all := make(map[string]bool)
	for _, entries := range byName {
		for _, entry := range entries {
			if !entry.Disable {
				all[entry.Key] = true
			}
		}
	}
	for name, entries := range byName {
		kept := make([]Record, 0, len(entries))
		report := reports[name]
		for _, entry := range entries {
			if entry.Disable {
				if all[entry.Key] {
					continue
				}
				report.OrphanBadfilter++
				continue
			}
			if disabled[entry.Key] {
				report.Disabled++
				continue
			}
			kept = append(kept, entry.Record)
		}
		kept = uniqueSorted(kept)
		report.RecordsSummary(kept)
		reports[name] = report
		parsed := Parsed{Records: kept, Report: report}
		if reports[name].Lines == 0 {
			return nil, fmt.Errorf("%s is empty", name)
		}
		if parsed.Report.Imported == 0 {
			return nil, fmt.Errorf("%s produced no supported host rules", name)
		}
		results[name] = parsed
	}
	return results, nil
}

func parseSnapshot(snapshot Snapshot) ([]candidate, Report, []string, error) {
	if !utf8.Valid(snapshot.Data) {
		return nil, Report{}, nil, fmt.Errorf("%s is not valid UTF-8", snapshot.Name)
	}
	report := Report{Ignored: make(map[string]int), Matchers: make(map[string]int)}
	scanner := bufio.NewScanner(bytes.NewReader(snapshot.Data))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var entries []candidate
	var targets []string
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if lineNumber == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		report.Lines++
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "!") {
			report.Ignored["comment"]++
			continue
		}
		if hasAny(text, cosmeticMarkers) || strings.HasPrefix(text, "$$") {
			report.Ignored["cosmetic_or_scriptlet"]++
			continue
		}
		entry, modifier, key, matched, err := parseHostRule(text)
		if err != nil {
			return nil, Report{}, nil, fmt.Errorf("%s line %d: %w", snapshot.Name, lineNumber, err)
		}
		if matched {
			switch modifier {
			case "import":
				entries = append(entries, candidate{Record: entry, Key: key})
			case "badfilter":
				report.Ignored["badfilter_directive"]++
				targets = append(targets, key)
				entries = append(entries, candidate{Record: entry, Key: key, Disable: true})
			case "unsupported_modifier":
				report.Ignored["request_context_modifier"]++
			case "ipv6":
				report.Ignored["ipv6_rule"]++
			case "unsupported_pattern":
				report.Ignored["wildcard_or_invalid_host"]++
			}
			continue
		}
		if recognizedUnsupported(text) {
			report.Ignored[unsupportedCategory(text)]++
			continue
		}
		if !strings.ContainsAny(text, " \t") {
			report.Ignored["keyword_or_plain_rule"]++
			continue
		}
		return nil, Report{}, nil, fmt.Errorf("%s line %d has unrecognized filter syntax", snapshot.Name, lineNumber)
	}
	if err := scanner.Err(); err != nil {
		return nil, Report{}, nil, fmt.Errorf("read %s: %w", snapshot.Name, err)
	}
	return entries, report, targets, nil
}

func parseHostRule(text string) (Record, string, string, bool, error) {
	match := hostRule.FindStringSubmatch(text)
	if match == nil {
		return Record{}, "", "", false, nil
	}
	host := strings.ToLower(strings.TrimSuffix(match[2], "."))
	mods := match[3]
	action := Block
	if match[1] == "@@" {
		action = Exception
	}
	important := false
	disable := false
	if mods != "" {
		parts := strings.Split(strings.ToLower(mods), ",")
		for _, part := range parts {
			if part == "important" && !important {
				important = true
				continue
			}
			if part == "badfilter" && !disable {
				disable = true
				continue
			}
			return Record{}, "unsupported_modifier", "", true, nil
		}
		if disable && len(parts) != 1 && !(len(parts) == 2 && important) {
			return Record{}, "unsupported_modifier", "", true, nil
		}
	}

	kind := "domain_suffix"
	value := host
	if address, err := netip.ParseAddr(host); err == nil {
		if address.Is6() {
			return Record{}, "ipv6", "", true, nil
		}
		kind = "ip_cidr"
		value = netip.PrefixFrom(address, 32).String()
	} else if !validDomain(host) {
		return Record{}, "unsupported_pattern", "", true, nil
	}
	record := Record{Kind: kind, Value: value, Action: action, Important: important}
	key := recordKey(record)
	modifier := "import"
	if disable {
		modifier = "badfilter"
	}
	return record, modifier, key, true, nil
}

func validDomain(value string) bool {
	if value == "" || len(value) > 253 || !isASCII(value) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return false
			}
		}
	}
	return true
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return false
		}
	}
	return true
}

func recognizedUnsupported(text string) bool {
	if strings.HasPrefix(text, "||") || strings.HasPrefix(text, "@@") || strings.HasPrefix(text, "|") || strings.HasPrefix(text, "/") || strings.HasPrefix(text, ".") || strings.HasPrefix(text, "$") {
		return true
	}
	return strings.ContainsAny(text, "^$*/|@%?&=")
}

func unsupportedCategory(text string) string {
	if strings.Contains(text, "$domain=") || strings.Contains(text, "$third-party") || strings.Contains(text, "$~third-party") {
		return "domain_or_party_context"
	}
	if strings.Contains(text, "$important") || strings.Contains(text, "$badfilter") {
		return "non_host_priority_modifier"
	}
	if strings.ContainsAny(text, "*/%?&") {
		return "url_or_wildcard_pattern"
	}
	return "other_adguard_rule"
}

func hasAny(value string, candidates []string) bool {
	for _, candidate := range candidates {
		if strings.Contains(value, candidate) {
			return true
		}
	}
	return false
}

func recordKey(record Record) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%t", record.Kind, record.Value, record.Action, record.Important)
}

func uniqueSorted(records []Record) []Record {
	seen := make(map[string]bool, len(records))
	result := make([]Record, 0, len(records))
	for _, record := range records {
		key := recordKey(record)
		if !seen[key] {
			seen[key] = true
			result = append(result, record)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Kind != result[j].Kind {
			return result[i].Kind < result[j].Kind
		}
		if result[i].Value != result[j].Value {
			return result[i].Value < result[j].Value
		}
		if result[i].Action != result[j].Action {
			return result[i].Action < result[j].Action
		}
		return !result[i].Important && result[j].Important
	})
	return result
}

func (r *Report) RecordsSummary(records []Record) {
	r.Imported = len(records)
	for _, record := range records {
		r.Matchers[record.Kind+"_"+string(record.Action)]++
	}
}

func EncodeJSONL(records []Record) ([]byte, error) {
	var output bytes.Buffer
	for _, record := range uniqueSorted(records) {
		encoded, err := json.Marshal(record)
		if err != nil {
			return nil, err
		}
		output.Write(encoded)
		output.WriteByte('\n')
	}
	return output.Bytes(), nil
}

func DecodeJSONL(data []byte) ([]Record, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("record is not valid UTF-8")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var records []Record
	for line := 1; scanner.Scan(); line++ {
		if len(scanner.Bytes()) == 0 {
			return nil, fmt.Errorf("record line %d is empty", line)
		}
		var record Record
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return nil, fmt.Errorf("record line %d: %w", line, err)
		}
		if err := validateRecord(record); err != nil {
			return nil, fmt.Errorf("record line %d: %w", line, err)
		}
		records = append(records, record)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	canonical, err := EncodeJSONL(records)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(data, canonical) {
		return nil, errors.New("record is not sorted, unique, or canonical JSONL")
	}
	return records, nil
}

func validateRecord(record Record) error {
	if record.Action != Block && record.Action != Exception {
		return fmt.Errorf("unsupported action %q", record.Action)
	}
	switch record.Kind {
	case "domain_suffix":
		if !validDomain(record.Value) {
			return fmt.Errorf("invalid domain suffix %q", record.Value)
		}
	case "ip_cidr":
		prefix, err := netip.ParsePrefix(record.Value)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			return fmt.Errorf("invalid IPv4 prefix %q", record.Value)
		}
	default:
		return fmt.Errorf("unsupported matcher kind %q", record.Kind)
	}
	return nil
}

// Copy reports into stable JSON for the committed import summary.
func EncodeReport(report Report) ([]byte, error) {
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}
