// Package adblock parses the host-wide subset of AdGuard filter syntax that
// can be represented by this repository's sing-box domain and IP matchers.
package adblock

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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

const dnsFile = "ad_block_dns.txt"

type Source struct {
	Upstream, Snapshot, Rules, Report string
}

func Sources() []Source {
	return []Source{
		{"adblockdns.txt", dnsFile, "ad_block_dns_rules.jsonl", "ad_block_dns_import.json"},
		{"adblockfilters.txt", "ad_block_filters.txt", "ad_block_filter_rules.jsonl", "ad_block_filter_import.json"},
	}
}

type rawSnapshot struct {
	entries []candidate
	report  Report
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
	Disable bool
}

var hostRule = regexp.MustCompile(`^(?P<exception>@@)?\|\|(?P<host>[^|^$*]+)\^(?:\$(?P<modifiers>[^\s]+))?$`)

var cosmeticMarkers = []string{
	"#@?#", "#@#$", "#@$#", "#@%#", "#@#", "#?#", "#$#", "#%#", "##",
}

// ReadSources checks the release pair before deduplication or $badfilter
// processing can change the number of rules from either file.
func ReadSources(dir string) (map[string]Parsed, error) {
	inputs := make(map[string]rawSnapshot)
	var version string
	for _, source := range Sources() {
		name := source.Snapshot
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		entries, report, err := parseSnapshot(name, data)
		if err != nil {
			return nil, err
		}
		raw := rawSnapshot{entries, report}
		release, err := raw.checkHeader(data, name == dnsFile)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if version != "" && version != release {
			return nil, errors.New("filter snapshot versions differ")
		}
		version = release
		inputs[name] = raw
	}
	return resolveSnapshots(inputs)
}

func (raw rawSnapshot) checkHeader(data []byte, dns bool) (string, error) {
	fields := make(map[string]string)
	for line := range bytes.Lines(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))) {
		text := strings.TrimSpace(string(line))
		if text == "" {
			continue
		}
		if !strings.HasPrefix(text, "!") {
			break
		}
		key, value, ok := strings.Cut(strings.TrimSpace(text[1:]), ":")
		if !ok {
			continue
		}
		switch key {
		case "Version", "Blocked domains", "unBlocked domains", "Blocked Filters":
			if _, exists := fields[key]; exists {
				return "", fmt.Errorf("duplicate %s header", key)
			}
			fields[key] = strings.TrimSpace(value)
		}
	}
	version := fields["Version"]
	if version == "" {
		return "", errors.New("missing filter version")
	}
	lines := raw.report.Lines - raw.report.Ignored["comment"]
	if dns {
		if len(raw.entries) != lines {
			return "", errors.New("unsupported DNS rule")
		}
		exceptions := 0
		for _, entry := range raw.entries {
			if entry.Record.Action == Exception {
				exceptions++
			}
		}
		if fields["Blocked domains"] != strconv.Itoa(lines-exceptions) || fields["unBlocked domains"] != strconv.Itoa(exceptions) || len(fields) != 3 {
			return "", errors.New("DNS block or exception count differs from the header")
		}
	} else if fields["Blocked Filters"] != strconv.Itoa(lines) || len(fields) != 2 {
		return "", errors.New("filter count differs from the header")
	}
	return version, nil
}

// Apply exact $badfilter directives across both host-rule sets.
func resolveSnapshots(inputs map[string]rawSnapshot) (map[string]Parsed, error) {
	results := make(map[string]Parsed, len(inputs))
	// Keep the declaring sources until a matching rule is found. A nil
	// list still disables the rule but no longer counts as orphaned.
	disabled := make(map[Record][]string)
	for name, raw := range inputs {
		for _, entry := range raw.entries {
			if entry.Disable {
				disabled[entry.Record] = append(disabled[entry.Record], name)
			}
		}
	}
	for name, raw := range inputs {
		entries, report := raw.entries, raw.report
		kept := make([]Record, 0, len(entries))
		for _, entry := range entries {
			if entry.Disable {
				continue
			}
			if _, found := disabled[entry.Record]; found {
				disabled[entry.Record] = nil
				report.Disabled++
				continue
			}
			kept = append(kept, entry.Record)
		}
		slices.SortFunc(kept, compareRecords)
		kept = slices.Compact(kept)
		report.recordsSummary(kept)
		if report.Lines == 0 {
			return nil, fmt.Errorf("%s is empty", name)
		}
		if report.Imported == 0 {
			return nil, fmt.Errorf("%s produced no supported host rules", name)
		}
		results[name] = Parsed{Records: kept, Report: report}
	}
	for _, sources := range disabled {
		for _, name := range sources {
			item := results[name]
			item.Report.OrphanBadfilter++
			results[name] = item
		}
	}
	return results, nil
}

func parseSnapshot(name string, data []byte) ([]candidate, Report, error) {
	if !utf8.Valid(data) {
		return nil, Report{}, fmt.Errorf("%s is not valid UTF-8", name)
	}
	report := Report{Ignored: make(map[string]int), Matchers: make(map[string]int)}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var entries []candidate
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
		if entry, modifier := parseHostRule(text); modifier != "" {
			switch modifier {
			case "import":
				entries = append(entries, candidate{Record: entry})
			case "badfilter":
				report.Ignored["badfilter_directive"]++
				entries = append(entries, candidate{Record: entry, Disable: true})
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
		return nil, Report{}, fmt.Errorf("%s line %d has unrecognized filter syntax", name, lineNumber)
	}
	if err := scanner.Err(); err != nil {
		return nil, Report{}, fmt.Errorf("read %s: %w", name, err)
	}
	return entries, report, nil
}

func parseHostRule(text string) (Record, string) {
	match := hostRule.FindStringSubmatch(text)
	if match == nil {
		return Record{}, ""
	}
	if !isASCII(match[2]) {
		return Record{}, "unsupported_pattern"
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
		for part := range strings.SplitSeq(strings.ToLower(mods), ",") {
			if part == "important" && !important {
				important = true
				continue
			}
			if part == "badfilter" && !disable {
				disable = true
				continue
			}
			return Record{}, "unsupported_modifier"
		}
	}

	kind := "domain_suffix"
	value := host
	if address, err := netip.ParseAddr(host); err == nil {
		if address.Is6() {
			return Record{}, "ipv6"
		}
		kind = "ip_cidr"
		value = netip.PrefixFrom(address, 32).String()
	} else if !validDomain(host) {
		return Record{}, "unsupported_pattern"
	}
	record := Record{Kind: kind, Value: value, Action: action, Important: important}
	modifier := "import"
	if disable {
		modifier = "badfilter"
	}
	return record, modifier
}

func validDomain(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	for label := range strings.SplitSeq(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' || char == '_') {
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

func compareRecords(a, b Record) int {
	if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Value, b.Value); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Action, b.Action); c != 0 {
		return c
	}
	if a.Important == b.Important {
		return 0
	}
	if a.Important {
		return 1
	}
	return -1
}

func (r *Report) recordsSummary(records []Record) {
	r.Imported = len(records)
	for _, record := range records {
		r.Matchers[record.Kind+"_"+string(record.Action)]++
	}
}

func encodeLine(output *bytes.Buffer, records []Record, i int) error {
	if i > 0 && compareRecords(records[i-1], records[i]) >= 0 {
		return fmt.Errorf("record line %d is duplicated or out of order", i+1)
	}
	if err := json.MarshalWrite(output, records[i], json.Deterministic(true)); err != nil {
		return err
	}
	return output.WriteByte('\n')
}

func EncodeJSONL(records []Record) ([]byte, error) {
	var output bytes.Buffer
	for i := range records {
		if err := encodeLine(&output, records, i); err != nil {
			return nil, err
		}
	}
	return output.Bytes(), nil
}

func DecodeJSONL(data []byte) ([]Record, error) {
	if len(data) == 0 || !utf8.Valid(data) {
		return nil, errors.New("empty or invalid UTF-8 record")
	}
	// Bound the initial allocation even for input consisting only of newlines.
	records := make([]Record, 0, min(bytes.Count(data, []byte{'\n'}), len(data)/64))
	var canonical bytes.Buffer
	for line := range bytes.Lines(data) {
		i := len(records)
		if len(line) > 2*1024*1024 {
			return nil, fmt.Errorf("record line %d is too long", i+1)
		}
		var record Record
		if err := json.Unmarshal(line, &record); err != nil {
			return nil, fmt.Errorf("record line %d: %w", i+1, err)
		}
		if err := validateRecord(record); err != nil {
			return nil, fmt.Errorf("record line %d: %w", i+1, err)
		}
		records = append(records, record)
		// Compare one complete line, including its LF, without rebuilding the file.
		canonical.Reset()
		if err := encodeLine(&canonical, records, i); err != nil {
			return nil, err
		}
		if !bytes.Equal(line, canonical.Bytes()) {
			return nil, fmt.Errorf("record line %d is not canonical JSONL", i+1)
		}
	}
	return records, nil
}

func validateRecord(record Record) error {
	if record.Action != Block && record.Action != Exception {
		return fmt.Errorf("unsupported action %q", record.Action)
	}
	switch record.Kind {
	case "domain_suffix":
		if _, err := netip.ParseAddr(record.Value); err == nil || !validDomain(record.Value) {
			return fmt.Errorf("invalid domain suffix %q", record.Value)
		}
	case "ip_cidr":
		prefix, err := netip.ParsePrefix(record.Value)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() != 32 || prefix.String() != record.Value {
			return fmt.Errorf("invalid IPv4 prefix %q", record.Value)
		}
	default:
		return fmt.Errorf("unsupported matcher kind %q", record.Kind)
	}
	return nil
}

// Copy reports into stable JSON for the committed import summary.
func EncodeReport(report Report) ([]byte, error) {
	encoded, err := json.Marshal(report, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}
