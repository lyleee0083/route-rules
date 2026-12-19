package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/lyleee0083/route-rules/internal/pathcheck"
	"github.com/lyleee0083/route-rules/internal/recordpath"
)

type fileDigest struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

type recordManifest struct {
	SchemaVersion int                 `json:"schema_version"`
	Tools         map[string]string   `json:"tools"`
	ToolSHA256    map[string]string   `json:"tool_sha256"`
	SourceRecords map[string][]string `json:"source_records"`
	RawSnapshots  []fileDigest        `json:"raw_snapshots"`
	Records       []fileDigest        `json:"records"`
}

func main() {
	dataDir := flag.String("data-dir", "upstream/data", "Directory containing retained upstream snapshots")
	recordsDir := flag.String("records-dir", "upstream/records", "Directory containing normalized upstream data records")
	adblockJSON := flag.String("adblock-json", "work/adblocksingbox.json", "Decompiled upstream adblock SRS JSON")
	cnIPNetDB := flag.String("cn-ipnetdb", "upstream/data/clang/all_cn.txt", "Clang IPNetDB source")
	cnAPNIC := flag.String("cn-apnic", "upstream/data/clang/all_cn_apnic.txt", "Clang APNIC source")
	importDir := flag.String("import-dir", "work/rulesets", "Directory with normalized Aethersailor/build matcher records")
	singBoxVersion := flag.String("sing-box-version", "", "sing-box version used to decompile SRS and compile output")
	mihomoVersion := flag.String("mihomo-version", "", "Mihomo version used to convert MRS")
	singBoxSHA256 := flag.String("sing-box-sha256", "", "SHA-256 of the sing-box release asset used")
	mihomoSHA256 := flag.String("mihomo-sha256", "", "SHA-256 of the Mihomo release asset used")
	check := flag.Bool("check", false, "Verify raw snapshots and records against the committed manifest")
	flag.Parse()

	var err error
	if *check {
		err = checkManifest(*dataDir, *recordsDir)
	} else if *singBoxVersion == "" || *mihomoVersion == "" ||
		!validSHA256(*singBoxSHA256) || !validSHA256(*mihomoSHA256) {
		err = errors.New("versions and valid -sing-box-sha256/-mihomo-sha256 values are required when generating records")
	} else {
		err = generate(*dataDir, *recordsDir, *adblockJSON, *cnIPNetDB, *cnAPNIC, *importDir, *singBoxVersion, *mihomoVersion, *singBoxSHA256, *mihomoSHA256)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "snapshot-records:", err)
		os.Exit(1)
	}
}

func generate(dataDir, recordsDir, adblockJSON, cnIPNetDB, cnAPNIC, importDir, singBoxVersion, mihomoVersion, singBoxSHA256, mihomoSHA256 string) error {
	if err := writeCanonicalJSON(adblockJSON, filepath.Join(recordsDir, "217heidai", "adblocksingbox.json")); err != nil {
		return fmt.Errorf("record adblock SRS: %w", err)
	}
	for _, input := range []struct{ source, output string }{
		{cnIPNetDB, filepath.Join(recordsDir, "clang", "all_cn.txt")},
		{cnAPNIC, filepath.Join(recordsDir, "clang", "all_cn_apnic.txt")},
	} {
		if err := normalizeCIDRs(input.source, input.output); err != nil {
			return fmt.Errorf("record %s: %w", input.source, err)
		}
	}
	for _, input := range []struct{ source, output string }{
		{filepath.Join(dataDir, "v2fly", "geosite-include-snapshot.json"), filepath.Join(recordsDir, "v2fly", "geosite-include-snapshot.json")},
		{filepath.Join(dataDir, "loyalsoldier", "geodata-content-snapshot.json"), filepath.Join(recordsDir, "loyalsoldier", "geodata-content-snapshot.json")},
	} {
		if err := writeCanonicalJSON(input.source, input.output); err != nil {
			return fmt.Errorf("record %s: %w", input.source, err)
		}
	}
	for _, name := range []string{
		"route-upstream-direct-source.json",
		"route-upstream-proxy-source.json",
		"route-geosite-direct-deferred.json",
		"route-geosite-proxy-exceptions.json",
	} {
		source := filepath.Join(importDir, name)
		if _, err := os.Stat(source); err != nil {
			return fmt.Errorf("missing normalized build record %s: %w", source, err)
		}
		if err := copyFile(source, filepath.Join(recordsDir, "build", name)); err != nil {
			return err
		}
	}
	raw, err := digestTree(dataDir, "upstream/data", nil)
	if err != nil {
		return err
	}
	records, err := digestTree(recordsDir, "upstream/records", map[string]bool{"manifest.json": true, "README.md": true})
	if err != nil {
		return err
	}
	if err := validateSources(raw, records); err != nil {
		return err
	}
	manifest := recordManifest{
		SchemaVersion: 2,
		Tools:         map[string]string{"sing-box": singBoxVersion, "mihomo": mihomoVersion},
		ToolSHA256:    map[string]string{"sing-box": singBoxSHA256, "mihomo": mihomoSHA256},
		SourceRecords: sourceMapping(),
		RawSnapshots:  raw,
		Records:       records,
	}
	return writeJSON(filepath.Join(recordsDir, "manifest.json"), manifest)
}

func sourceMapping() map[string][]string {
	sourceRecords := map[string][]string{
		"upstream/data/217heidai/adblocksingbox.srs": {"upstream/records/217heidai/adblocksingbox.json"},
		"upstream/data/clang/all_cn.txt":             {"upstream/records/clang/all_cn.txt"},
		"upstream/data/clang/all_cn_apnic.txt":       {"upstream/records/clang/all_cn_apnic.txt"},
		"upstream/data/loyalsoldier/geosite.dat":     {"upstream/records/loyalsoldier/geosite.jsonl"},
		"upstream/data/loyalsoldier/geoip.dat":       {"upstream/records/loyalsoldier/geoip.jsonl"},
		"upstream/data/loyalsoldier/geodata-content-snapshot.json": {
			"upstream/records/loyalsoldier/geodata-content-snapshot.json",
		},
		"upstream/data/v2fly/geosite-include-snapshot.json": {
			"upstream/records/v2fly/geosite-include-snapshot.json",
		},
		"upstream/data/aethersailor/Custom_Clash_Full.ini": {
			"upstream/records/aethersailor/index.json",
		},
	}
	for _, name := range []string{
		"Custom_Direct_Domain.mrs",
		"Custom_Direct_Classical_IP.yaml",
		"Custom_Port_Direct.yaml",
		"Custom_Proxy_Classical_IP.yaml",
		"Custom_Proxy_Domain.mrs",
		"Steam_CDN_Classical.yaml",
	} {
		sourceRecords["upstream/data/aethersailor/rule/"+name] = []string{
			"upstream/records/aethersailor/rules/" + recordpath.ForSource(name),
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
	for source, outputs := range sourceMapping() {
		if !paths[source] {
			return fmt.Errorf("missing snapshot %s", source)
		}
		for _, output := range outputs {
			if !paths[output] {
				return fmt.Errorf("source %s has no record %s", source, output)
			}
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
	if err := json.Unmarshal(data, &expected); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	if expected.SchemaVersion != 2 || len(expected.SourceRecords) == 0 {
		return fmt.Errorf("unsupported or incomplete manifest schema %d", expected.SchemaVersion)
	}
	for _, name := range []string{"sing-box", "mihomo"} {
		if expected.Tools[name] == "" {
			return fmt.Errorf("manifest is missing the %s version", name)
		}
		if !validSHA256(expected.ToolSHA256[name]) {
			return fmt.Errorf("manifest is missing a valid %s SHA-256 digest", name)
		}
	}
	if !reflect.DeepEqual(expected.SourceRecords, sourceMapping()) {
		return errors.New("manifest source mapping differs from canonical input and record paths")
	}
	raw, err := digestTree(dataDir, "upstream/data", nil)
	if err != nil {
		return err
	}
	records, err := digestTree(recordsDir, "upstream/records", map[string]bool{"manifest.json": true, "README.md": true})
	if err != nil {
		return err
	}
	if err := validateSources(raw, records); err != nil {
		return err
	}
	if !equalDigests(raw, expected.RawSnapshots) {
		return errors.New("raw upstream snapshots do not match records manifest; regenerate data records")
	}
	if !equalDigests(records, expected.Records) {
		return errors.New("upstream data records do not match records manifest")
	}
	return nil
}

func normalizeCIDRs(input, output string) error {
	file, err := os.Open(input)
	if err != nil {
		return err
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
			return fmt.Errorf("%s:%d: expected IPv4 CIDR, got %q", input, line, value)
		}
		values[prefix.Masked().String()] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	normalized := make([]string, 0, len(values))
	for value := range values {
		normalized = append(normalized, value)
	}
	sort.Strings(normalized)
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(output, []byte(strings.Join(normalized, "\n")+"\n"), 0o644)
}

func writeCanonicalJSON(input, output string) error {
	data, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	return writeJSON(output, value)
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

func equalDigests(left, right []fileDigest) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
