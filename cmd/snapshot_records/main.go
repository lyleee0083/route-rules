package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/lyleee0083/route-rules/internal/adblock"
	"github.com/lyleee0083/route-rules/internal/clang_cidr"
	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/provenance"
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

func main() {
	dataDir := flag.String("data-dir", "upstream/data", "Directory containing retained upstream snapshots")
	recordsDir := flag.String("records-dir", "upstream/records", "Directory containing normalized upstream data records")
	singBoxVersion := flag.String("sing-box-version", "", "sing-box version used to decompile SRS and compile output")
	mihomoVersion := flag.String("mihomo-version", "", "Mihomo version used to convert MRS")
	singBoxSHA256 := flag.String("sing-box-sha256", "", "SHA-256 of the sing-box release asset used")
	mihomoSHA256 := flag.String("mihomo-sha256", "", "SHA-256 of the Mihomo release asset used")
	aetherSailorRevision := flag.String("aether-sailor-revision", "", "Full commit of the Aethersailor snapshots")
	adblockRevision := flag.String("adblock-revision", "", "Full commit of the adblock snapshot")
	check := flag.Bool("check", false, "Verify raw snapshots and records against the committed manifest")
	flag.Parse()

	var err error
	if *check {
		err = checkManifest(*dataDir, *recordsDir)
	} else {
		err = generate(*dataDir, *recordsDir, *singBoxVersion, *mihomoVersion, *singBoxSHA256, *mihomoSHA256, map[string]string{"217_heidai": *adblockRevision, "aether_sailor": *aetherSailorRevision})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "snapshot-records:", err)
		os.Exit(1)
	}
}

func generate(dataDir, recordsDir, singBoxVersion, mihomoVersion, singBoxSHA256, mihomoSHA256 string, revisions map[string]string) error {
	versions := map[string]string{"sing-box": singBoxVersion, "mihomo": mihomoVersion}
	digests := map[string]string{"sing-box": singBoxSHA256, "mihomo": mihomoSHA256}
	if err := provenance.CheckTools(versions, digests); err != nil {
		return err
	}
	if err := provenance.CheckSourceRevisions(revisions); err != nil {
		return err
	}
	if err := writeAdblockRecords(dataDir, recordsDir); err != nil {
		return err
	}
	for _, name := range []string{"all_cn.txt", "all_cn_apnic.txt"} {
		if err := normalizeCIDRs(filepath.Join(dataDir, "clang", name), filepath.Join(recordsDir, "clang", name)); err != nil {
			return fmt.Errorf("record IPv4 prefixes: %w", err)
		}
	}
	raw, records, err := inspectRecords(dataDir, recordsDir)
	if err != nil {
		return err
	}
	manifest := recordManifest{
		SchemaVersion:   3,
		Tools:           versions,
		ToolSHA256:      digests,
		SourceRevisions: revisions,
		SourceRecords:   sourceMapping(),
		RawSnapshots:    raw,
		Records:         records,
	}
	return writeJSON(filepath.Join(recordsDir, "manifest.json"), manifest)
}

func sourceMapping() map[string][]string {
	sourceRecords := map[string][]string{
		"upstream/data/217_heidai/ad_block_dns.txt":     {"upstream/records/217_heidai/ad_block_dns_rules.jsonl", "upstream/records/217_heidai/ad_block_dns_import.json"},
		"upstream/data/217_heidai/ad_block_filters.txt": {"upstream/records/217_heidai/ad_block_filter_rules.jsonl", "upstream/records/217_heidai/ad_block_filter_import.json"},
		"upstream/data/clang/all_cn.txt":                {"upstream/records/clang/all_cn.txt"},
		"upstream/data/clang/all_cn_apnic.txt":          {"upstream/records/clang/all_cn_apnic.txt"},
		"upstream/data/loyal_soldier/geo_site.dat":      {"upstream/records/loyal_soldier/geo_site.jsonl"},
		"upstream/data/loyal_soldier/geo_ip.dat":        {"upstream/records/loyal_soldier/geo_ip.jsonl"},
		"upstream/data/loyal_soldier/release.json":      {"upstream/records/loyal_soldier/geo_data_content_snapshot.json"},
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
		case strings.HasPrefix(name, "217_heidai/ad_block_"):
			continue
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
	if err := checkAdblockRecords(dataDir, recordsDir); err != nil {
		return nil, nil, err
	}
	return raw, records, nil
}

func adblockSources(dataDir string) ([]adblock.Snapshot, error) {
	snapshots := []adblock.Snapshot{}
	for _, item := range []struct{ name, file string }{{"ad_block_dns", "ad_block_dns.txt"}, {"ad_block_filters", "ad_block_filters.txt"}} {
		data, err := os.ReadFile(filepath.Join(dataDir, "217_heidai", item.file))
		if err != nil {
			return nil, fmt.Errorf("read adblock source %s: %w", item.file, err)
		}
		snapshots = append(snapshots, adblock.Snapshot{Name: item.name, Data: data})
	}
	return snapshots, nil
}

func writeAdblockRecords(dataDir, recordsDir string) error {
	snapshots, err := adblockSources(dataDir)
	if err != nil {
		return err
	}
	parsed, err := adblock.ParseSnapshots(snapshots)
	if err != nil {
		return err
	}
	for _, name := range []string{"ad_block_dns", "ad_block_filters"} {
		item := parsed[name]
		rawName := strings.TrimPrefix(name, "ad_block_")
		recordName := "ad_block_" + map[string]string{"dns": "dns", "filters": "filter"}[rawName]
		data, err := adblock.EncodeJSONL(item.Records)
		if err != nil {
			return err
		}
		if err := pathcheck.WriteFile(filepath.Join(recordsDir, "217_heidai", recordName+"_rules.jsonl"), data); err != nil {
			return err
		}
		report, err := adblock.EncodeReport(item.Report)
		if err != nil {
			return err
		}
		if err := pathcheck.WriteFile(filepath.Join(recordsDir, "217_heidai", recordName+"_import.json"), report); err != nil {
			return err
		}
	}
	return nil
}

func checkAdblockRecords(dataDir, recordsDir string) error {
	if err := pathcheck.EnsureDirectory("work"); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp("work", "adblock_records_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temporary)
	if err := writeAdblockRecords(dataDir, temporary); err != nil {
		return err
	}
	for _, name := range []string{"ad_block_dns_rules.jsonl", "ad_block_dns_import.json", "ad_block_filter_rules.jsonl", "ad_block_filter_import.json"} {
		want, err := os.ReadFile(filepath.Join(temporary, "217_heidai", name))
		if err != nil {
			return err
		}
		got, err := os.ReadFile(filepath.Join(recordsDir, "217_heidai", name))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("%s differs from normalized adblock snapshot", name)
		}
	}
	return nil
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
	if err := provenance.CheckTools(expected.Tools, expected.ToolSHA256); err != nil {
		return err
	}
	if err := provenance.CheckSourceRevisions(expected.SourceRevisions); err != nil {
		return err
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
	data, err := clangcidr.Normalize(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", input, err)
	}
	return data, nil
}

func normalizeCIDRs(input, output string) error {
	data, err := normalizedCIDRs(input)
	if err != nil {
		return err
	}
	return pathcheck.WriteFile(output, data)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return pathcheck.WriteFile(path, append(data, '\n'))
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
