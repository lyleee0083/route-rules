package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/record_path"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

type fileDigest struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

type recordManifest struct {
	SchemaVersion   int                 `json:"schema_version"`
	Tools           map[string]string   `json:"tools"`
	ToolSHA256      map[string]string   `json:"tool_sha256"`
	SourceRevisions map[string]string   `json:"source_revisions"`
	SourceRecords   map[string][]string `json:"source_records"`
	RawSnapshots    []fileDigest        `json:"raw_snapshots"`
	Records         []fileDigest        `json:"records"`
}

var (
	singBoxBeta = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-beta\.[0-9]+$`)
	mihomoAlpha = regexp.MustCompile(`^alpha-[a-f0-9]{7,40}$`)
	commitSHA   = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

func checkSourceRevisions(revisions map[string]string) error {
	if len(revisions) != 2 || !commitSHA.MatchString(revisions["217_heidai"]) || !commitSHA.MatchString(revisions["aether_sailor"]) {
		return errors.New("expected full GitHub commits for 217_heidai and aether_sailor")
	}
	return nil
}

func checkVersions(singBox, mihomo string) error {
	if !singBoxBeta.MatchString(singBox) || !mihomoAlpha.MatchString(mihomo) {
		return errors.New("expected a numbered sing-box Beta and a commit-specific Mihomo Alpha")
	}
	return nil
}

func main() {
	dataDir := flag.String("data-dir", "upstream/data", "Directory containing retained upstream snapshots")
	recordsDir := flag.String("records-dir", "upstream/records", "Directory containing normalized upstream data records")
	adblockJSON := flag.String("adblock-json", "work/ad_block_sing_box.json", "Decompiled upstream adblock SRS JSON")
	clangPrimary := flag.String("clang-primary", "upstream/data/clang/all_cn.txt", "Clang primary source")
	clangSecondary := flag.String("clang-secondary", "upstream/data/clang/all_cn_apnic.txt", "Clang secondary source")
	importDir := flag.String("import-dir", "work/rule_sets", "Directory with normalized Aethersailor/build matcher records")
	singBoxVersion := flag.String("sing-box-version", "", "sing-box version used to decompile SRS and compile output")
	mihomoVersion := flag.String("mihomo-version", "", "Mihomo version used to convert MRS")
	singBoxSHA256 := flag.String("sing-box-sha256", "", "SHA-256 of the sing-box release asset used")
	mihomoSHA256 := flag.String("mihomo-sha256", "", "SHA-256 of the Mihomo release asset used")
	aetherSailorRevision := flag.String("aether-sailor-revision", "", "Full commit of the Aethersailor snapshots")
	adblockRevision := flag.String("adblock-revision", "", "Full commit of the adblock snapshot")
	check := flag.Bool("check", false, "Verify raw snapshots and records against the committed manifest")
	checkAdblock := flag.String("check-adblock-json", "", "Also compare the adblock record with a verified sing-box decompilation")
	flag.Parse()

	var err error
	if *check {
		err = checkManifest(*dataDir, *recordsDir)
		if err == nil && *checkAdblock != "" {
			err = checkAdblockRecord(*checkAdblock, filepath.Join(*recordsDir, "217_heidai", "ad_block_sing_box.json"))
		}
	} else if *checkAdblock != "" {
		err = errors.New("-check-adblock-json requires -check")
	} else if !validSHA256(*singBoxSHA256) || !validSHA256(*mihomoSHA256) {
		err = errors.New("valid -sing-box-sha256/-mihomo-sha256 values are required when generating records")
	} else {
		err = generate(*dataDir, *recordsDir, *adblockJSON, *clangPrimary, *clangSecondary, *importDir, *singBoxVersion, *mihomoVersion, *singBoxSHA256, *mihomoSHA256, map[string]string{"217_heidai": *adblockRevision, "aether_sailor": *aetherSailorRevision})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "snapshot-records:", err)
		os.Exit(1)
	}
}

func generate(dataDir, recordsDir, adblockJSON, clangPrimary, clangSecondary, importDir, singBoxVersion, mihomoVersion, singBoxSHA256, mihomoSHA256 string, revisions map[string]string) error {
	if err := checkVersions(singBoxVersion, mihomoVersion); err != nil {
		return err
	}
	if err := checkSourceRevisions(revisions); err != nil {
		return err
	}
	if err := writeCanonicalJSON(adblockJSON, filepath.Join(recordsDir, "217_heidai", "ad_block_sing_box.json")); err != nil {
		return fmt.Errorf("record adblock SRS: %w", err)
	}
	for _, input := range []struct{ source, output string }{
		{clangPrimary, filepath.Join(recordsDir, "clang", "all_cn.txt")},
		{clangSecondary, filepath.Join(recordsDir, "clang", "all_cn_apnic.txt")},
	} {
		if err := normalizeCIDRs(input.source, input.output); err != nil {
			return fmt.Errorf("record IPv4 prefixes: %w", err)
		}
	}
	for _, name := range []string{
		"route_upstream_direct_source.json",
		"route_upstream_proxy_source.json",
	} {
		source := filepath.Join(importDir, name)
		if _, err := os.Stat(source); err != nil {
			return fmt.Errorf("missing normalized build record %s: %w", source, err)
		}
		if err := copyFile(source, filepath.Join(recordsDir, "build", name)); err != nil {
			return err
		}
	}
	raw, records, err := inspectRecords(dataDir, recordsDir)
	if err != nil {
		return err
	}
	manifest := recordManifest{
		SchemaVersion:   3,
		Tools:           map[string]string{"sing-box": singBoxVersion, "mihomo": mihomoVersion},
		ToolSHA256:      map[string]string{"sing-box": singBoxSHA256, "mihomo": mihomoSHA256},
		SourceRevisions: revisions,
		SourceRecords:   sourceMapping(),
		RawSnapshots:    raw,
		Records:         records,
	}
	return writeJSON(filepath.Join(recordsDir, "manifest.json"), manifest)
}

func sourceMapping() map[string][]string {
	sourceRecords := map[string][]string{
		"upstream/data/217_heidai/ad_block_sing_box.srs": {"upstream/records/217_heidai/ad_block_sing_box.json"},
		"upstream/data/clang/all_cn.txt":                 {"upstream/records/clang/all_cn.txt"},
		"upstream/data/clang/all_cn_apnic.txt":           {"upstream/records/clang/all_cn_apnic.txt"},
		"upstream/data/loyal_soldier/geo_site.dat":       {"upstream/records/loyal_soldier/geo_site.jsonl"},
		"upstream/data/loyal_soldier/geo_ip.dat":         {"upstream/records/loyal_soldier/geo_ip.jsonl"},
		"upstream/data/loyal_soldier/release.json":       {"upstream/records/loyal_soldier/geo_data_content_snapshot.json"},
		"upstream/data/aether_sailor/custom_clash_full.ini": {
			"upstream/records/aether_sailor/index.json",
		},
	}
	for _, name := range policy.PayloadNames() {
		sourceRecords["upstream/data/aether_sailor/rule/"+recordpath.PayloadSnapshotName(name)] = []string{
			"upstream/records/aether_sailor/rules/" + recordpath.ForSource(name),
		}
	}

	return sourceRecords
}

func validateSources(raw, records []fileDigest) error {
	paths := make(map[string]bool)
	for _, list := range [][]fileDigest{raw, records} {
		for _, entry := range list {
			paths[entry.Path] = true
		}
	}
	for _, name := range []string{"direct", "proxy"} {
		path := "upstream/records/build/route_upstream_" + name + "_source.json"
		if !paths[path] {
			return fmt.Errorf("missing build record %s", path)
		}
		delete(paths, path)
	}
	for source, outputs := range sourceMapping() {
		if !paths[source] {
			return fmt.Errorf("missing snapshot %s", source)
		}
		delete(paths, source)
		for _, output := range outputs {
			if !paths[output] {
				return fmt.Errorf("source %s has no record %s", source, output)
			}
			delete(paths, output)
		}
	}
	for path := range paths {
		return fmt.Errorf("unexpected upstream file %s", path)
	}
	return nil
}

// Run the same content checks before writing and before accepting a manifest.
func inspectRecords(dataDir, recordsDir string) ([]fileDigest, []fileDigest, error) {
	raw, err := snapshotDigests(dataDir)
	if err != nil {
		return nil, nil, err
	}
	records, err := digestTree(recordsDir, "upstream/records", map[string]bool{"manifest.json": true, "README.md": true})
	if err != nil {
		return nil, nil, err
	}
	if err := validateSources(raw, records); err != nil {
		return nil, nil, err
	}

	for _, entry := range records {
		name := strings.TrimPrefix(entry.Path, "upstream/records/")
		switch {
		case strings.HasPrefix(name, "clang/"):
			if err := checkCIDRRecord(filepath.Join(dataDir, name), filepath.Join(recordsDir, name)); err != nil {
				return nil, nil, err
			}
		case strings.HasPrefix(name, "217_heidai/"):
			if err := checkRuleRecord(filepath.Join(recordsDir, name), ruleset.AdblockVersion, true); err != nil {
				return nil, nil, err
			}
		case strings.HasPrefix(name, "aether_sailor/rules/"):
			if err := checkRuleRecord(filepath.Join(recordsDir, name), ruleset.GeneratedVersion, true); err != nil {
				return nil, nil, err
			}
		case strings.HasPrefix(name, "build/"):
			if err := checkRuleRecord(filepath.Join(recordsDir, name), ruleset.GeneratedVersion, false); err != nil {
				return nil, nil, err
			}
		}
	}
	return raw, records, nil
}

// The directory README is maintained documentation, not an upstream snapshot.
func snapshotDigests(dataDir string) ([]fileDigest, error) {
	return digestTree(dataDir, "upstream/data", map[string]bool{"README.md": true})
}

func checkCIDRRecord(input, record string) error {
	want, err := normalizedCIDRs(input)
	if err != nil {
		return err
	}
	got, err := os.ReadFile(record)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s differs from normalized snapshot %s", record, input)
	}
	return nil
}

// Required provider inputs must contain matchers. Derived policy groups may be empty.
// Repository-generated records always use rule-set version 2.
func checkRuleRecord(path string, version int, requireNonEmpty bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	source, err := ruleset.Decode(data, version)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if requireNonEmpty && len(source.Rules) == 0 {
		return fmt.Errorf("%s: empty provider rule set", path)
	}
	for i, rule := range source.Rules {
		if _, _, err := rule.Matcher(); err != nil {
			return fmt.Errorf("%s: rule %d: %w", path, i+1, err)
		}
	}
	return nil
}

func checkManifest(dataDir, recordsDir string) error {
	if err := pathcheck.CheckDirectory(recordsDir); err != nil {
		return err
	}
	path := filepath.Join(recordsDir, "manifest.json")
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("manifest must be a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	var expected recordManifest
	if err := jsonv2.Unmarshal(data, &expected, jsonv2.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	if expected.SchemaVersion != 3 || len(expected.SourceRecords) == 0 {
		return fmt.Errorf("unsupported or incomplete manifest schema %d", expected.SchemaVersion)
	}
	if len(expected.Tools) != 2 || len(expected.ToolSHA256) != 2 {
		return errors.New("manifest must list exactly sing-box and mihomo with their digests")
	}
	if err := checkVersions(expected.Tools["sing-box"], expected.Tools["mihomo"]); err != nil {
		return err
	}
	if err := checkSourceRevisions(expected.SourceRevisions); err != nil {
		return err
	}
	for _, name := range []string{"sing-box", "mihomo"} {
		if !validSHA256(expected.ToolSHA256[name]) {
			return fmt.Errorf("manifest is missing a valid %s SHA-256 digest", name)
		}
	}
	if !reflect.DeepEqual(expected.SourceRecords, sourceMapping()) {
		return errors.New("manifest source mapping differs from canonical input and record paths")
	}
	raw, records, err := inspectRecords(dataDir, recordsDir)
	if err != nil {
		return err
	}
	if !slices.Equal(raw, expected.RawSnapshots) {
		return errors.New("raw upstream snapshots do not match records manifest; regenerate data records")
	}
	if !slices.Equal(records, expected.Records) {
		return errors.New("upstream data records do not match records manifest")
	}
	return nil
}

func normalizedCIDRs(input string) ([]byte, error) {
	file, err := os.Open(input)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	values := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for line := 1; scanner.Scan(); line++ {
		value := strings.TrimSpace(scanner.Text())
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("%s:%d: expected IPv4 CIDR, got %q", input, line, value)
		}
		values[prefix.Masked().String()] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("%s: no IPv4 prefixes", input)
	}
	normalized := make([]string, 0, len(values))
	for value := range values {
		normalized = append(normalized, value)
	}
	sort.Strings(normalized)
	return []byte(strings.Join(normalized, "\n") + "\n"), nil
}

func normalizeCIDRs(input, output string) error {
	data, err := normalizedCIDRs(input)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(output, data, 0o644)
}

func canonicalJSON(input string) ([]byte, error) {
	data, err := os.ReadFile(input)
	if err != nil {
		return nil, err
	}
	var value any
	if err := jsonv2.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func writeCanonicalJSON(input, output string) error {
	data, err := canonicalJSON(input)
	if err != nil {
		return err
	}
	return writeFile(output, data)
}

// Compare the committed record with the exact output of the verified compiler.
func checkAdblockRecord(decoded, record string) error {
	want, err := canonicalJSON(decoded)
	if err != nil {
		return fmt.Errorf("read decompiled adblock snapshot: %w", err)
	}
	got, err := os.ReadFile(record)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s differs from the decompiled adblock snapshot", record)
	}
	return nil
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func copyFile(input, output string) error {
	data, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(output, data, 0o644)
}

func digestTree(root, prefix string, exclude map[string]bool) ([]fileDigest, error) {
	if err := pathcheck.CheckDirectory(root); err != nil {
		return nil, err
	}
	var result []fileDigest
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected non-regular file %q", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if exclude != nil && exclude[rel] {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) == 0 && rel != "README.md" {
			return fmt.Errorf("empty upstream file %s", path)
		}
		sum := sha256.Sum256(data)
		result = append(result, fileDigest{
			Path:      filepath.ToSlash(filepath.Join(prefix, rel)),
			SizeBytes: int64(len(data)),
			SHA256:    hex.EncodeToString(sum[:]),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
