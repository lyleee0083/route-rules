package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lyleee0083/route-rules/internal/pathcheck"
)

type policyMap struct {
	Direct            []string            `json:"direct"`
	Proxy             []string            `json:"proxy"`
	GeoSiteExclusions map[string][]string `json:"geosite_exclusions"`
}

type categoryRelation struct {
	Parent string `json:"parent"`
	Child  string `json:"child"`
}

type relevantInclude struct {
	Root       string `json:"mapped_root"`
	From       string `json:"from"`
	To         string `json:"to"`
	Attributes string `json:"attributes,omitempty"`
}

type snapshot struct {
	SchemaVersion  int                `json:"schema_version"`
	SourceRevision string             `json:"source_revision,omitempty"`
	Categories     []string           `json:"mapped_categories"`
	Relations      []categoryRelation `json:"mapped_relations"`
	Includes       []relevantInclude  `json:"reachable_include_edges"`
	MissingRoots   []string           `json:"missing_root_categories,omitempty"`
}

type includeEdge struct {
	child      string
	attributes string
}

func main() {
	sourceDir := flag.String("source-dir", "", "Directory containing domain-list-community category files")
	snapshotPath := flag.String("snapshot", "", "Committed GeoSite include snapshot to check")
	writeSnapshot := flag.String("write-snapshot", "", "Write a snapshot generated from source-dir")
	policyPath := flag.String("policy", "upstream/aethersailor-policy-map.json", "Fixed action and exclusion mapping")
	baselinePath := flag.String("baseline", "upstream/geosite-include-manifest.json", "Accepted GeoSite include baseline")
	reportPath := flag.String("report", "work/geosite-include-change-report.md", "Review report output")
	initBaseline := flag.Bool("init-baseline", false, "Accept the current snapshot as the baseline")
	sourceRevision := flag.String("source-revision", "", "Commit SHA of the domain-list-community source used for this snapshot")
	flag.Parse()

	if err := run(*sourceDir, *snapshotPath, *writeSnapshot, *policyPath, *baselinePath, *reportPath, *initBaseline, *sourceRevision); err != nil {
		fmt.Fprintln(os.Stderr, "geosite-include-check:", err)
		os.Exit(1)
	}
}

func run(sourceDir, snapshotPath, writeSnapshotPath, policyPath, baselinePath, reportPath string, initBaseline bool, sourceRevision string) error {
	policy, err := loadPolicy(policyPath)
	if err != nil {
		return err
	}

	var current snapshot
	if writeSnapshotPath != "" {
		if sourceDir == "" {
			return errors.New("-source-dir is required with -write-snapshot")
		}
		current, err = buildSnapshot(sourceDir, mappedCategories(policy), sourceRevision)
		if err != nil {
			return err
		}
		return writeJSON(writeSnapshotPath, current)
	}
	if snapshotPath == "" {
		return errors.New("-snapshot or -write-snapshot is required")
	}
	current, err = loadSnapshot(snapshotPath)
	if err != nil {
		return err
	}

	policyMissing, policyExtra := comparePolicy(current.Relations, policy.GeoSiteExclusions)
	if initBaseline {
		if len(policyMissing)+len(policyExtra) > 0 {
			return fmt.Errorf("policy exclusions do not match the current snapshot (%d missing, %d extra)", len(policyMissing), len(policyExtra))
		}
		return writeJSON(baselinePath, current)
	}
	baseline, err := loadSnapshot(baselinePath)
	if err != nil {
		return err
	}
	addedRelations, removedRelations := diffRelations(baseline.Relations, current.Relations)
	addedIncludes, removedIncludes := diffIncludes(baseline.Includes, current.Includes)
	addedCategories, removedCategories := diffStrings(baseline.Categories, current.Categories)
	addedMissingRoots, removedMissingRoots := diffStrings(baseline.MissingRoots, current.MissingRoots)
	report := renderReport(snapshotPath, current.MissingRoots, addedCategories, removedCategories, addedRelations, removedRelations, addedIncludes, removedIncludes, addedMissingRoots, removedMissingRoots, policyMissing, policyExtra)
	if err := writeReport(reportPath, report); err != nil {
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
	if hasChanges(addedCategories, removedCategories, addedRelations, removedRelations, addedIncludes, removedIncludes, addedMissingRoots, removedMissingRoots, policyMissing, policyExtra) {
		return errors.New("GeoSite include relationships changed or do not match the fixed exclusion mapping; review is required")
	}
	fmt.Printf("GeoSite include snapshot unchanged: %d mapped categories, %d recursive relationships.\n", len(current.Categories), len(current.Relations))
	return nil
}

func loadPolicy(path string) (policyMap, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return policyMap{}, fmt.Errorf("read policy map: %w", err)
	}
	var policy policyMap
	if err := json.Unmarshal(data, &policy); err != nil {
		return policyMap{}, fmt.Errorf("parse policy map: %w", err)
	}
	if policy.Direct == nil || policy.Proxy == nil || policy.GeoSiteExclusions == nil {
		return policyMap{}, fmt.Errorf("%s: missing direct, proxy, or geosite_exclusions", path)
	}
	return policy, nil
}

func mappedCategories(policy policyMap) []string {
	set := make(map[string]struct{})
	for _, refs := range [][]string{policy.Direct, policy.Proxy} {
		for _, ref := range refs {
			if !strings.HasPrefix(strings.ToUpper(ref), "GEOSITE:") {
				continue
			}
			category := strings.ToLower(strings.TrimPrefix(ref, "GEOSITE:"))
			category, _, _ = strings.Cut(category, "@")
			set[category] = struct{}{}
		}
	}
	result := make([]string, 0, len(set))
	for category := range set {
		result = append(result, category)
	}
	sort.Strings(result)
	return result
}

func buildSnapshot(sourceDir string, categories []string, sourceRevision string) (snapshot, error) {
	if err := pathcheck.CheckDirectory(sourceDir); err != nil {
		return snapshot{}, fmt.Errorf("inspect source directory %q: %w", sourceDir, err)
	}

	graph := make(map[string][]includeEdge)
	loaded := make(map[string]bool)
	missingRoots := make([]string, 0)
	for _, root := range categories {
		_, err := resolveCategoryPath(sourceDir, root)
		if errors.Is(err, os.ErrNotExist) {
			missingRoots = append(missingRoots, root)
			loaded[root] = true
			continue
		} else if err != nil {
			return snapshot{}, fmt.Errorf("resolve category %q: %w", root, err)
		}
		queue := []string{root}
		for len(queue) > 0 {
			category := queue[0]
			queue = queue[1:]
			if loaded[category] {
				continue
			}
			loaded[category] = true
			categoryPath, err := resolveCategoryPath(sourceDir, category)
			if err != nil {
				return snapshot{}, fmt.Errorf("resolve category %q: %w", category, err)
			}
			edges, err := readIncludes(categoryPath)
			if err != nil {
				return snapshot{}, fmt.Errorf("read category %q: %w", category, err)
			}
			graph[category] = edges
			for _, edge := range edges {
				if _, err := resolveCategoryPath(sourceDir, edge.child); errors.Is(err, os.ErrNotExist) {
					return snapshot{}, fmt.Errorf("category %q includes missing category %q", category, edge.child)
				} else if err != nil {
					return snapshot{}, fmt.Errorf("resolve included category %q: %w", edge.child, err)
				}
				queue = append(queue, edge.child)
			}
		}
	}

	mapped := make(map[string]struct{}, len(categories))
	for _, category := range categories {
		mapped[category] = struct{}{}
	}
	var relations []categoryRelation
	var relevant []relevantInclude
	for _, root := range categories {
		if loaded[root] && len(graph[root]) == 0 {
			if contains(missingRoots, root) {
				continue
			}
		}
		reachable := reachableFrom(root, graph)
		for from := range reachable {
			for _, edge := range graph[from] {
				relevant = append(relevant, relevantInclude{Root: root, From: from, To: edge.child, Attributes: edge.attributes})
			}
		}
		for child := range reachable {
			if child == root {
				continue
			}
			if _, ok := mapped[child]; !ok {
				continue
			}
			relations = append(relations, categoryRelation{Parent: root, Child: child})
		}
	}
	relations = uniqueRelations(relations)
	relevant = uniqueIncludes(relevant)
	sort.Strings(missingRoots)
	return snapshot{SchemaVersion: 1, SourceRevision: sourceRevision, Categories: categories, Relations: relations, Includes: relevant, MissingRoots: missingRoots}, nil
}

func resolveCategoryPath(sourceDir, category string) (string, error) {
	if !validIncludePath(category) {
		return "", fmt.Errorf("category must be a relative path within the source directory, got %q", category)
	}
	current := sourceDir
	parts := strings.Split(category, "/")
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("category path %q contains a symbolic link at %q", category, current)
		}
		if index < len(parts)-1 {
			if !info.IsDir() {
				return "", fmt.Errorf("category path component %q is not a directory", current)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("category path %q is not a regular file", current)
		}
	}
	return current, nil
}

func readIncludes(path string) ([]includeEdge, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	set := make(map[includeEdge]struct{})
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if index := strings.IndexByte(line, '#'); index >= 0 {
			line = strings.TrimSpace(line[:index])
		}
		if !strings.HasPrefix(line, "include:") {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "include:")))
		if len(fields) == 0 {
			return nil, fmt.Errorf("line %d: empty include directive", lineNumber+1)
		}
		child := strings.ToLower(fields[0])
		if !validIncludePath(child) {
			return nil, fmt.Errorf("line %d: include category must be a relative path within the data directory, got %q", lineNumber+1, child)
		}
		attributes := strings.Join(fields[1:], " ")
		set[includeEdge{child: child, attributes: attributes}] = struct{}{}
	}
	result := make([]includeEdge, 0, len(set))
	for edge := range set {
		result = append(result, edge)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].child == result[j].child {
			return result[i].attributes < result[j].attributes
		}
		return result[i].child < result[j].child
	})
	return result, nil
}

func validIncludePath(category string) bool {
	return category != "" && category != "." &&
		category != ".." && !strings.HasPrefix(category, "../") &&
		!strings.ContainsAny(category, "\\:") &&
		!path.IsAbs(category) && path.Clean(category) == category
}

func reachableFrom(root string, graph map[string][]includeEdge) map[string]struct{} {
	reachable := make(map[string]struct{})
	queue := []string{root}
	for len(queue) > 0 {
		category := queue[0]
		queue = queue[1:]
		if _, ok := reachable[category]; ok {
			continue
		}
		reachable[category] = struct{}{}
		for _, edge := range graph[category] {
			queue = append(queue, edge.child)
		}
	}
	return reachable
}

func comparePolicy(relations []categoryRelation, exclusions map[string][]string) ([]categoryRelation, []categoryRelation) {
	var missing, extra []categoryRelation
	current := make(map[categoryRelation]struct{}, len(relations))
	configured := make(map[categoryRelation]struct{})
	for _, relation := range relations {
		current[relation] = struct{}{}
	}
	for parent, children := range exclusions {
		for _, child := range children {
			configured[categoryRelation{Parent: strings.ToLower(parent), Child: strings.ToLower(child)}] = struct{}{}
		}
	}
	for relation := range current {
		if _, ok := configured[relation]; !ok {
			missing = append(missing, relation)
		}
	}
	for relation := range configured {
		if _, ok := current[relation]; !ok {
			extra = append(extra, relation)
		}
	}
	return uniqueRelations(missing), uniqueRelations(extra)
}

func diffRelations(old, current []categoryRelation) ([]categoryRelation, []categoryRelation) {
	oldSet, currentSet := make(map[categoryRelation]struct{}), make(map[categoryRelation]struct{})
	for _, item := range old {
		oldSet[item] = struct{}{}
	}
	for _, item := range current {
		currentSet[item] = struct{}{}
	}
	var added, removed []categoryRelation
	for item := range currentSet {
		if _, ok := oldSet[item]; !ok {
			added = append(added, item)
		}
	}
	for item := range oldSet {
		if _, ok := currentSet[item]; !ok {
			removed = append(removed, item)
		}
	}
	return uniqueRelations(added), uniqueRelations(removed)
}

func diffIncludes(old, current []relevantInclude) ([]relevantInclude, []relevantInclude) {
	oldSet, currentSet := make(map[relevantInclude]struct{}), make(map[relevantInclude]struct{})
	for _, item := range old {
		oldSet[item] = struct{}{}
	}
	for _, item := range current {
		currentSet[item] = struct{}{}
	}
	var added, removed []relevantInclude
	for item := range currentSet {
		if _, ok := oldSet[item]; !ok {
			added = append(added, item)
		}
	}
	for item := range oldSet {
		if _, ok := currentSet[item]; !ok {
			removed = append(removed, item)
		}
	}
	sortIncludes(added)
	sortIncludes(removed)
	return added, removed
}

func diffStrings(old, current []string) ([]string, []string) {
	oldSet, currentSet := stringSet(old), stringSet(current)
	var added, removed []string
	for item := range currentSet {
		if _, ok := oldSet[item]; !ok {
			added = append(added, item)
		}
	}
	for item := range oldSet {
		if _, ok := currentSet[item]; !ok {
			removed = append(removed, item)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func renderReport(snapshotPath string, missingRoots, addedCategories, removedCategories []string, addedRelations, removedRelations []categoryRelation, addedIncludes, removedIncludes []relevantInclude, addedMissingRoots, removedMissingRoots []string, policyMissing, policyExtra []categoryRelation) string {
	var builder strings.Builder
	builder.WriteString("# GeoSite include relationship review\n\n")
	builder.WriteString("The build uses the committed GeoSite include snapshot; it does not fetch category files during this check.\n\n")
	builder.WriteString(fmt.Sprintf("- Snapshot: `%s`\n- Added/removed mapped categories: %d/%d\n- Added/removed recursive mapped relationships: %d/%d\n- Added/removed include declarations in mapped category trees: %d/%d\n- Exclusion mappings missing/extra: %d/%d\n\n", snapshotPath, len(addedCategories), len(removedCategories), len(addedRelations), len(removedRelations), len(addedIncludes), len(removedIncludes), len(policyMissing), len(policyExtra)))
	writeStringSection(&builder, "Added mapped categories", addedCategories)
	writeStringSection(&builder, "Removed mapped categories", removedCategories)
	writeRelationSection(&builder, "Added recursive relationships", addedRelations)
	writeRelationSection(&builder, "Removed recursive relationships", removedRelations)
	writeIncludeSection(&builder, "Added include declarations in mapped category trees", addedIncludes)
	writeIncludeSection(&builder, "Removed include declarations in mapped category trees", removedIncludes)
	writeStringSection(&builder, "Newly unavailable root category files", addedMissingRoots)
	writeStringSection(&builder, "Restored root category files", removedMissingRoots)
	writeStringSection(&builder, "Mapped categories without source definitions", missingRoots)
	writeRelationSection(&builder, "Relationships missing from geosite_exclusions", policyMissing)
	writeRelationSection(&builder, "Stale relationships in geosite_exclusions", policyExtra)
	if !hasChanges(addedCategories, removedCategories, addedRelations, removedRelations, addedIncludes, removedIncludes, addedMissingRoots, removedMissingRoots, policyMissing, policyExtra) {
		builder.WriteString("No relevant GeoSite include changes detected. The committed exclusion mapping matches the committed source snapshot.\n")
	}
	return builder.String()
}

func writeStringSection(builder *strings.Builder, title string, values []string) {
	builder.WriteString("## " + title + "\n\n")
	if len(values) == 0 {
		builder.WriteString("None.\n\n")
		return
	}
	for _, value := range values {
		builder.WriteString("- `" + value + "`\n")
	}
	builder.WriteString("\n")
}

func writeRelationSection(builder *strings.Builder, title string, values []categoryRelation) {
	builder.WriteString("## " + title + "\n\n")
	if len(values) == 0 {
		builder.WriteString("None.\n\n")
		return
	}
	for _, item := range values {
		builder.WriteString(fmt.Sprintf("- `%s` includes `%s` recursively\n", item.Parent, item.Child))
	}
	builder.WriteString("\n")
}

func writeIncludeSection(builder *strings.Builder, title string, values []relevantInclude) {
	builder.WriteString("## " + title + "\n\n")
	if len(values) == 0 {
		builder.WriteString("None.\n\n")
		return
	}
	for _, item := range values {
		builder.WriteString(fmt.Sprintf("- mapped root `%s`: `%s` includes `%s`", item.Root, item.From, item.To))
		if item.Attributes != "" {
			builder.WriteString(" (" + item.Attributes + ")")
		}
		builder.WriteByte('\n')
	}
	builder.WriteString("\n")
}

func hasChanges(addedCategories, removedCategories []string, addedRelations, removedRelations []categoryRelation, addedIncludes, removedIncludes []relevantInclude, addedMissingRoots, removedMissingRoots []string, policyMissing, policyExtra []categoryRelation) bool {
	return len(addedCategories)+len(removedCategories)+len(addedRelations)+len(removedRelations)+len(addedIncludes)+len(removedIncludes)+len(addedMissingRoots)+len(removedMissingRoots)+len(policyMissing)+len(policyExtra) > 0
}

func loadSnapshot(path string) (snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return snapshot{}, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	var value snapshot
	if err := json.Unmarshal(data, &value); err != nil {
		return snapshot{}, fmt.Errorf("parse snapshot %s: %w", path, err)
	}
	if value.SchemaVersion != 1 || value.Categories == nil || value.Relations == nil || value.Includes == nil {
		return snapshot{}, fmt.Errorf("%s: unsupported or malformed GeoSite include snapshot", path)
	}
	return value, nil
}

func writeJSON(path string, value snapshot) error {
	if value.Relations == nil {
		value.Relations = []categoryRelation{}
	}
	if value.Includes == nil {
		value.Includes = []relevantInclude{}
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func writeReport(path, report string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(report), 0o644)
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func stringSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

func uniqueRelations(values []categoryRelation) []categoryRelation {
	set := make(map[categoryRelation]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	result := make([]categoryRelation, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Parent == result[j].Parent {
			return result[i].Child < result[j].Child
		}
		return result[i].Parent < result[j].Parent
	})
	return result
}

func uniqueIncludes(values []relevantInclude) []relevantInclude {
	set := make(map[relevantInclude]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	result := make([]relevantInclude, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sortIncludes(result)
	return result
}

func sortIncludes(values []relevantInclude) {
	sort.Slice(values, func(i, j int) bool {
		left, right := values[i], values[j]
		leftKey := strings.Join([]string{left.Root, left.From, left.To, left.Attributes}, "\x00")
		rightKey := strings.Join([]string{right.Root, right.From, right.To, right.Attributes}, "\x00")
		return leftKey < rightKey
	})
}
