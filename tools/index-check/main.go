package main

import (
	"bufio"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

type entry struct {
	Target string `json:"target"`
	Source string `json:"source"`
}

type manifest struct {
	SchemaVersion int     `json:"schema_version"`
	Entries       []entry `json:"entries"`
}

type policyMap struct {
	SchemaVersion         int               `json:"schema_version"`
	Precedence            []string          `json:"precedence"`
	ActionPriority        []string          `json:"action_priority"`
	DestinationPortDirect []uint16          `json:"destination_port_direct"`
	Direct                []string          `json:"direct"`
	Proxy                 []string          `json:"proxy"`
	Fallback              []string          `json:"fallback"`
	Downloads             map[string]string `json:"downloads"`
}

func main() {
	currentPath := flag.String("current", "upstream/records/aethersailor/index.json", "Current upstream index")
	baselinePath := flag.String("baseline", "upstream/aethersailor-index-manifest.json", "Last accepted semantic index")
	policyPath := flag.String("policy", "upstream/aethersailor-policy-map.json", "Maintainer-controlled action mapping")
	reportPath := flag.String("report", "work/index-change-report.md", "Review report output")
	recordOutput := flag.String("record-output", "", "Write the current semantic index as a normalized data record")
	initBaseline := flag.Bool("init-baseline", false, "Write the current semantic index as the accepted baseline")
	exportCurrent := flag.Bool("export-current", false, "Write the current semantic index record without comparing it")
	flag.Parse()

	if err := run(*currentPath, *baselinePath, *policyPath, *reportPath, *recordOutput, *initBaseline, *exportCurrent); err != nil {
		fmt.Fprintln(os.Stderr, "index-check:", err)
		os.Exit(1)
	}
}

func run(currentPath, baselinePath, policyPath, reportPath, recordOutput string, initBaseline, exportCurrent bool) error {
	current, err := parseCurrent(currentPath)
	if err != nil {
		return err
	}
	if exportCurrent {
		if filepath.Ext(currentPath) == ".json" {
			return errors.New("-export-current expects the raw upstream INI, not a JSON record")
		}
		if recordOutput == "" {
			return errors.New("-record-output is required with -export-current")
		}
		return writeManifest(recordOutput, current)
	}
	policy, err := loadPolicy(policyPath)
	if err != nil {
		return err
	}
	unmapped := unmappedSources(current, policy)
	if initBaseline {
		if len(unmapped) > 0 {
			return fmt.Errorf("cannot accept %d unmapped sources", len(unmapped))
		}
		return writeManifest(baselinePath, current)
	}
	baseline, err := loadManifest(baselinePath)
	if err != nil {
		return err
	}
	added, removed := diffEntries(baseline, current)
	report := renderReport(added, removed, unmapped)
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
	if len(unmapped) > 0 {
		fmt.Printf("Index contains %d source(s) without a fixed manual action mapping.\n", len(unmapped))
		os.Exit(3)
	}
	fmt.Printf("Index semantics unchanged (%d declarations); all sources use the fixed manual mapping.\n", len(current))
	return nil
}

func parseCurrent(path string) ([]entry, error) {
	if filepath.Ext(path) == ".json" {
		return loadManifest(path)
	}
	return parseIndex(path)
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
	if len(parts) > 1 && isNumber(strings.TrimSpace(parts[len(parts)-1])) {
		parts = parts[:len(parts)-1] // remote refresh interval is not semantic
	}
	source = strings.TrimSpace(strings.Join(parts, ","))
	if strings.HasPrefix(source, "[]GEOSITE,") {
		return "GEOSITE:" + strings.TrimSpace(strings.TrimPrefix(source, "[]GEOSITE,"))
	}
	if strings.HasPrefix(source, "[]GEOIP,") {
		value := strings.TrimSpace(strings.TrimPrefix(source, "[]GEOIP,"))
		value, _, _ = strings.Cut(value, ",") // no-resolve does not change the category identity
		return "GEOIP:" + strings.TrimSpace(value)
	}
	if strings.HasPrefix(source, "clash-domain:") || strings.HasPrefix(source, "clash-classic:") {
		_, value, _ := strings.Cut(source, ":")
		return "URL:" + strings.TrimSpace(value)
	}
	if source == "[]FINAL" {
		return "FINAL"
	}
	return source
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
	if err := jsonv2.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	if value.SchemaVersion != 1 || value.Entries == nil {
		return nil, fmt.Errorf("%s: unsupported or malformed manifest", path)
	}
	return value.Entries, nil
}

func loadPolicy(path string) (policyMap, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return policyMap{}, err
	}
	var value policyMap
	if err := jsonv2.Unmarshal(data, &value); err != nil {
		return policyMap{}, err
	}
	if value.SchemaVersion != 1 {
		return policyMap{}, fmt.Errorf("%s: unsupported policy map", path)
	}
	if err := validatePolicyPriority(value); err != nil {
		return policyMap{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := validateDownloadOrigins(value); err != nil {
		return policyMap{}, fmt.Errorf("%s: %w", path, err)
	}
	return value, nil
}

func validatePolicyPriority(policy policyMap) error {
	if !slices.Equal(policy.Precedence, []string{"global-ipv6-reject", "all-source-reject", "all-source-direct", "all-source-proxy", "default-proxy"}) {
		return errors.New("policy precedence must be global IPv6 reject, all-source reject, direct, proxy, then default PROXY")
	}
	if !slices.Equal(policy.ActionPriority, []string{"reject", "direct", "proxy"}) {
		return errors.New("action_priority must be reject, direct, proxy")
	}
	if len(policy.DestinationPortDirect) != 1 || policy.DestinationPortDirect[0] != 123 {
		return errors.New("destination_port_direct must contain only 123")
	}
	return nil
}

func validateDownloadOrigins(policy policyMap) error {
	if !slices.Equal(policy.Fallback, []string{"FINAL"}) {
		return errors.New("fallback must contain only FINAL")
	}
	const cdn = "URL:https://cdn.jsdelivr.net/gh/"
	seen := make(map[string]bool)
	for _, sources := range [][]string{policy.Direct, policy.Proxy} {
		for _, source := range sources {
			if seen[source] || source == "FINAL" {
				return fmt.Errorf("duplicate or conflicting action for %q", source)
			}
			seen[source] = true
			if !strings.HasPrefix(source, "URL:") {
				continue
			}
			repo, file, ok := strings.Cut(strings.TrimPrefix(source, cdn), "@")
			if !strings.HasPrefix(source, cdn) || !ok || policy.Downloads[source] != "https://raw.githubusercontent.com/"+repo+"/"+file {
				return fmt.Errorf("missing or mismatched GitHub origin for %q", source)
			}
		}
	}
	for ref := range policy.Downloads {
		if !seen[ref] || !strings.HasPrefix(ref, cdn) {
			return fmt.Errorf("unused download mapping for %q", ref)
		}
	}
	return nil
}

func unmappedSources(entries []entry, policy policyMap) []string {
	known := make(map[string]struct{})
	for _, source := range append(append(append([]string{}, policy.Direct...), policy.Proxy...), policy.Fallback...) {
		known[source] = struct{}{}
	}
	missing := make(map[string]struct{})
	for _, item := range entries {
		if _, ok := known[item.Source]; !ok {
			missing[item.Source] = struct{}{}
		}
	}
	result := make([]string, 0, len(missing))
	for source := range missing {
		result = append(result, source)
	}
	sort.Strings(result)
	return result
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

func renderReport(added, removed []entry, unmapped []string) string {
	if len(added) == 0 && len(removed) == 0 && len(unmapped) == 0 {
		return "# Upstream index change report\n\nNo semantic changes in source categories or target groups. The fixed manual mapping remains in effect.\n"
	}
	var builder strings.Builder
	builder.WriteString("# Upstream index change report\n\n")
	builder.WriteString("Semantic changes were detected. Review them before publishing affected rules. Existing categories continue to use the repository's fixed manual action mapping.\n\n")
	builder.WriteString(fmt.Sprintf("- Added declarations: %d\n- Removed declarations: %d\n- Unmapped sources: %d\n\n", len(added), len(removed), len(unmapped)))
	writeTable := func(title string, entries []entry) {
		builder.WriteString("## " + title + "\n\n")
		if len(entries) == 0 {
			builder.WriteString("None.\n\n")
			return
		}
		builder.WriteString("| Upstream target group | Source/category |\n| --- | --- |\n")
		for _, item := range entries {
			builder.WriteString(fmt.Sprintf("| `%s` | `%s` |\n", item.Target, item.Source))
		}
		builder.WriteString("\n")
	}
	writeTable("Added", added)
	writeTable("Removed", removed)
	if len(unmapped) > 0 {
		builder.WriteString("## Sources needing a manual action\n\n")
		for _, source := range unmapped {
			builder.WriteString("- `" + source + "`\n")
		}
		builder.WriteString("\n")
	}
	builder.WriteString("## Repository precedence\n\nGlobal IPv6 reject → all-source reject > direct > proxy → default PROXY. Destination port 123 is direct, after every reject and before every proxy. Apply this priority across custom and upstream rules; do not infer or overwrite fixed actions from the upstream target group.\n")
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
