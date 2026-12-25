package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/policy"
)

type entry struct {
	Target string `json:"target"`
	Source string `json:"source"`
}

type manifest struct {
	SchemaVersion int     `json:"schema_version"`
	Entries       []entry `json:"entries"`
}

func main() {
	currentPath := flag.String("current", "upstream/data/aether_sailor/custom_clash_full.ini", "Raw upstream index")
	baselinePath := flag.String("baseline", "upstream/aether_sailor_index_manifest.json", "Last accepted semantic index")
	policyPath := flag.String("policy", "upstream/aether_sailor_policy_map.json", "Maintainer-controlled action mapping")
	reportPath := flag.String("report", "work/index_change_report.md", "Review report output")
	recordPath := flag.String("record", "upstream/records/aether_sailor/index.json", "Normalized index to verify or export")
	initBaseline := flag.Bool("init-baseline", false, "Write the current semantic index as the accepted baseline")
	exportCurrent := flag.Bool("export-current", false, "Write the current semantic index record without comparing it")
	flag.Parse()

	if err := run(*currentPath, *baselinePath, *policyPath, *reportPath, *recordPath, *initBaseline, *exportCurrent); err != nil {
		fmt.Fprintln(os.Stderr, "index-check:", err)
		os.Exit(1)
	}
}

func run(currentPath, baselinePath, policyPath, reportPath, recordPath string, initBaseline, exportCurrent bool) error {
	current, err := parseIndex(currentPath)
	if err != nil {
		return err
	}
	if exportCurrent {
		return writeManifest(recordPath, current)
	}
	record, err := loadManifest(recordPath)
	if err != nil {
		return err
	}
	if !slices.Equal(record, current) {
		return fmt.Errorf("%s differs from normalized snapshot %s", recordPath, currentPath)
	}
	mapping, err := policy.Read(policyPath)
	if err != nil {
		return err
	}
	unmapped, stale := mappingDifferences(current, mapping)
	if initBaseline {
		if len(unmapped)+len(stale) > 0 {
			return fmt.Errorf("cannot accept %d unmapped sources and %d stale mappings", len(unmapped), len(stale))
		}
		return writeManifest(baselinePath, current)
	}
	baseline, err := loadManifest(baselinePath)
	if err != nil {
		return err
	}
	added, removed := diffEntries(baseline, current)
	report := renderReport(added, removed, unmapped, stale)
	if err := os.MkdirAll(filepath.Dir(reportPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(reportPath, []byte(report), 0o644); err != nil {
		return err
	}
	if summaryPath := os.Getenv("GITHUB_STEP_SUMMARY"); summaryPath != "" {
		file, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, writeErr := file.WriteString(report)
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if len(added) > 0 || len(removed) > 0 {
		fmt.Printf("Index semantics changed: %d added, %d removed. Review required.\n", len(added), len(removed))
		os.Exit(2)
	}
	if len(unmapped)+len(stale) > 0 {
		fmt.Printf("Review required: %d unmapped sources and %d stale mappings.\n", len(unmapped), len(stale))
		os.Exit(3)
	}
	fmt.Printf("Index semantics unchanged (%d declarations); all sources use the fixed manual mapping.\n", len(current))
	return nil
}

func parseIndex(path string) ([]entry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var entries []entry
	inCustom := false
	scanner := bufio.NewScanner(file)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inCustom = strings.EqualFold(strings.TrimSpace(line[1:len(line)-1]), "custom")
			continue
		}
		key, declaration, ok := strings.Cut(line, "=")
		if !inCustom || !ok || !strings.EqualFold(strings.TrimSpace(key), "ruleset") {
			continue
		}
		target, source, ok := strings.Cut(declaration, ",")
		if !ok || strings.TrimSpace(target) == "" || strings.TrimSpace(source) == "" {
			return nil, fmt.Errorf("%s:%d: malformed ruleset declaration", path, lineNumber)
		}
		entries = append(entries, entry{Target: strings.TrimSpace(target), Source: normalizeSource(source)})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	sortEntries(entries)
	return entries, nil
}

func normalizeSource(raw string) string {
	source := strings.TrimSpace(raw)
	parts := strings.Split(source, ",")
	if strings.HasPrefix(source, "clash-") && len(parts) > 1 && isNumber(strings.TrimSpace(parts[len(parts)-1])) {
		parts = parts[:len(parts)-1] // remote refresh interval is not semantic
	}
	source = strings.TrimSpace(strings.Join(parts, ","))
	if strings.HasPrefix(source, "[]GEOSITE,") {
		return "GEOSITE:" + strings.TrimSpace(strings.TrimPrefix(source, "[]GEOSITE,"))
	}
	if strings.HasPrefix(source, "[]GEOIP,") {
		value := strings.TrimSpace(strings.TrimPrefix(source, "[]GEOIP,"))
		if category, option, ok := strings.Cut(value, ","); ok && strings.TrimSpace(option) == "no-resolve" {
			value = category
		}
		return "GEOIP:" + strings.TrimSpace(value)
	}
	kind, value, _ := strings.Cut(source, ":")
	value = strings.TrimSpace(value)
	if (kind == "clash-domain" && strings.HasSuffix(value, ".mrs")) ||
		(kind == "clash-classic" && strings.HasSuffix(value, ".yaml")) {
		return "URL:" + value
	}
	if source == "[]FINAL" {
		return "FINAL"
	}
	// Unknown declarations must never alias a normalized record.
	return "RAW:" + source
}

func isNumber(value string) bool {
	_, err := strconv.Atoi(value)
	return err == nil
}

func loadManifest(path string) ([]entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var value manifest
	if err := jsonv2.Unmarshal(data, &value, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	if value.SchemaVersion != 1 || value.Entries == nil {
		return nil, fmt.Errorf("%s: unsupported or malformed manifest", path)
	}
	return value.Entries, nil
}

// A source can occur in multiple declarations. Compare distinct sources both ways.
func mappingDifferences(entries []entry, mapping policy.Map) (unmapped, stale []string) {
	active := make(map[string]bool)
	for _, item := range entries {
		active[item.Source] = true
	}
	for _, sources := range [][]string{mapping.Direct, mapping.Proxy, mapping.Fallback} {
		for _, source := range sources {
			if !active[source] {
				stale = append(stale, source)
			}
			delete(active, source)
		}
	}
	for source := range active {
		unmapped = append(unmapped, source)
	}
	slices.Sort(unmapped)
	slices.Sort(stale)
	return unmapped, stale
}

func diffEntries(old, current []entry) ([]entry, []entry) {
	oldCounts := countEntries(old)
	newCounts := countEntries(current)
	var added, removed []entry
	for key, count := range newCounts {
		for index := oldCounts[key]; index < count; index++ {
			added = append(added, key)
		}
	}
	for key, count := range oldCounts {
		for index := newCounts[key]; index < count; index++ {
			removed = append(removed, key)
		}
	}
	sortEntries(added)
	sortEntries(removed)
	return added, removed
}

func countEntries(entries []entry) map[entry]int {
	counts := make(map[entry]int)
	for _, item := range entries {
		counts[item]++
	}
	return counts
}

func sortEntries(entries []entry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Source == entries[j].Source {
			return entries[i].Target < entries[j].Target
		}
		return entries[i].Source < entries[j].Source
	})
}

// Reports may be uploaded to public Actions logs. Keep arbitrary upstream
// strings out of them, including URLs, target groups and malformed sources.
var reportCategory = regexp.MustCompile(`^(GEOSITE|GEOIP):[a-z0-9][a-z0-9_-]{0,31}$`)

func reportFingerprint(value string) string {
	digest := sha256.Sum256([]byte(value))
	return fmt.Sprintf("sha256:%x", digest[:8])
}

func reportSource(value string) string {
	if value == "FINAL" || reportCategory.MatchString(value) {
		return value
	}
	return reportFingerprint(value)
}

func renderReport(added, removed []entry, unmapped, stale []string) string {
	if len(added) == 0 && len(removed) == 0 && len(unmapped) == 0 && len(stale) == 0 {
		return "# Upstream index change report\n\nNo semantic changes in source categories or target groups. The fixed manual mapping remains in effect.\n"
	}
	var builder strings.Builder
	builder.WriteString("# Upstream index change report\n\n")
	builder.WriteString("Semantic changes were detected. Review them before publishing affected rules. Existing categories continue to use the repository's fixed manual action mapping.\n\n")
	builder.WriteString(fmt.Sprintf("- Added declarations: %d\n- Removed declarations: %d\n- Unmapped sources: %d\n- Stale mappings: %d\n\n", len(added), len(removed), len(unmapped), len(stale)))
	writeTable := func(title string, entries []entry) {
		builder.WriteString("## " + title + "\n\n")
		if len(entries) == 0 {
			builder.WriteString("None.\n\n")
			return
		}
		builder.WriteString("| Upstream target group | Source/category |\n| --- | --- |\n")
		for _, item := range entries {
			builder.WriteString(fmt.Sprintf("| `%s` | `%s` |\n", reportFingerprint(item.Target), reportSource(item.Source)))
		}
		builder.WriteString("\n")
	}
	writeTable("Added", added)
	writeTable("Removed", removed)
	if len(unmapped) > 0 {
		builder.WriteString("## Sources needing a manual action\n\n")
		for _, source := range unmapped {
			builder.WriteString("- `" + reportSource(source) + "`\n")
		}
		builder.WriteString("\n")
	}
	if len(stale) > 0 {
		builder.WriteString("## Mappings absent from the upstream index\n\n")
		for _, source := range stale {
			fmt.Fprintf(&builder, "- `%s`\n", reportSource(source))
		}
		builder.WriteString("\n")
	}
	builder.WriteString("## Repository precedence\n\nGlobal IPv6 reject → " + strings.Join(policy.Groups(), " > ") + " → default PROXY. Destination port 123 is custom direct, after custom reject and before every upstream rule. Do not infer or overwrite fixed actions from the upstream target group.\n")
	return builder.String()
}

func writeManifest(path string, entries []entry) error {
	if len(entries) == 0 {
		return errors.New("refusing to write an empty baseline")
	}
	sortEntries(entries)
	data, err := json.MarshalIndent(manifest{SchemaVersion: 1, Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
