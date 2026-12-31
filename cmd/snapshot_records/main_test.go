package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdblockRecordsReplayFromRawSnapshots(t *testing.T) {
	root := t.TempDir()
	dataDir, recordsDir := filepath.Join(root, "data"), filepath.Join(root, "records")
	for _, path := range []string{filepath.Join(dataDir, "217_heidai"), filepath.Join(recordsDir, "217_heidai"), filepath.Join(root, "work")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{"ad_block_dns.txt": "||EXAMPLE.org^\n@@||safe.example.org^\n||192.0.2.1^\n||disabled.example^\n", "ad_block_filters.txt": "||filter.example^\n||disabled.example^$badfilter\n"} {
		if err := os.WriteFile(filepath.Join(dataDir, "217_heidai", name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	if err := writeAdblockRecords(dataDir, recordsDir); err != nil {
		t.Fatal(err)
	}
	if err := checkAdblockRecords(dataDir, recordsDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(recordsDir, "217_heidai", "ad_block_dns_rules.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkAdblockRecords(dataDir, recordsDir); err == nil {
		t.Fatal("accepted a modified normalized source record")
	}
}

func TestRejectAmbiguousManifest(t *testing.T) {
	dir := t.TempDir()
	for _, doc := range []string{`{"schema_version":1,"schema_version":2}`, `{"obsolete":true}`} {
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkManifest(dir, dir); err == nil || !strings.Contains(err.Error(), "parse manifest") {
			t.Fatalf("expected a manifest parse error, got %v", err)
		}
	}
}

func TestManifestRejectsStaleToolMetadata(t *testing.T) {
	dir := t.TempDir()
	m := recordManifest{SchemaVersion: 3, SourceRecords: sourceMapping(), Tools: map[string]string{"sing-box": "1.15.0-beta.4", "mihomo": "alpha-9417623"}, ToolSHA256: map[string]string{"sing-box": strings.Repeat("1", 64), "mihomo": strings.Repeat("2", 64)}, SourceRevisions: map[string]string{"217_heidai": strings.Repeat("1", 40), "aether_sailor": strings.Repeat("2", 40)}}
	for _, fields := range []map[string]string{m.Tools, m.ToolSHA256} {
		fields["obsolete"] = "old"
		if err := writeJSON(filepath.Join(dir, "manifest.json"), m); err != nil {
			t.Fatal(err)
		}
		if err := checkManifest(dir, dir); err == nil || !strings.Contains(err.Error(), "exactly sing-box and mihomo") {
			t.Fatalf("expected tool metadata error, got %v", err)
		}
		delete(fields, "obsolete")
	}
}

func TestSourceMappingRequiresEveryRecord(t *testing.T) {
	var raw, records []fileDigest
	for k, v := range sourceMapping() {
		raw = append(raw, fileDigest{Path: k})
		for _, p := range v {
			records = append(records, fileDigest{Path: p})
		}
	}
	records = append(records, fileDigest{Path: "upstream/records/build/route_upstream_direct_source.json"}, fileDigest{Path: "upstream/records/build/route_upstream_proxy_source.json"})
	if validateSources(raw, append(records, fileDigest{Path: "upstream/records/obsolete.json"})) == nil {
		t.Fatal("unexpected record accepted")
	}
	if err := validateSources(raw, records); err != nil {
		t.Fatal(err)
	}
	if validateSources(raw, records[:len(records)-1]) == nil {
		t.Fatal("missing build aggregate accepted")
	}
	if validateSources(raw[1:], records) == nil || validateSources(raw, records[1:]) == nil {
		t.Fatal("incomplete mapping accepted")
	}
}

func TestDigestTreeRejectsLinks(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked.json")); err != nil {
		t.Skip(err)
	}
	if _, err := digestTree(root, "records", nil); err == nil {
		t.Fatal("accepted symlink")
	}
}

func TestSnapshotDigestsExcludeDirectoryDocumentation(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"README.md", "source.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := snapshotDigests(dir)
	if err != nil || len(entries) != 1 || entries[0].Path != "upstream/data/source.txt" {
		t.Fatalf("unexpected snapshot digests: %v, %v", entries, err)
	}
}

func TestCIDRRecordReplay(t *testing.T) {
	dir := t.TempDir()
	raw, record := filepath.Join(dir, "raw"), filepath.Join(dir, "record")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(raw, "\n198.51.100.1/24\n192.0.2.0/24\n198.51.100.0/24\n")
	if err := normalizeCIDRs(raw, record); err != nil {
		t.Fatal(err)
	}
	if err := checkCIDRRecord(raw, record); err != nil {
		t.Fatal(err)
	}
	write(record, "192.0.2.0/24\n")
	if checkCIDRRecord(raw, record) == nil {
		t.Fatal("accepted partial record")
	}
	for _, empty := range []string{"", "# no IPv4 data\n", "2001:db8::/32\n", "192.0.2.0/24\n# private text\n"} {
		write(raw, empty)
		if normalizeCIDRs(raw, record) == nil || checkCIDRRecord(raw, record) == nil {
			t.Fatal("accepted missing IPv4 data")
		}
	}
}

func TestRuleRecordValidation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "record.json")
	for _, tc := range []struct {
		input           string
		version         int
		requireNonEmpty bool
		valid           bool
	}{
		{`{"version":1,"rules":[{"domain":"example.org"}]}`, 3, true, false},
		{`{"version":2,"rules":[{"domain":"example.org"}]}`, 3, true, false},
		{`{"version":3,"rules":[{"domain":"example.org"}]}`, 3, true, true},
		{`{"version":3,"rules":[{"domain":"example.org"}]}`, 2, true, false},
		{`{"version":1,"rules":[{"domain":"example.org"}]}`, 2, true, false},
		{`{"version":2,"rules":[{"source_port":[41641]}]}`, 2, true, true},
		{`{"version":2,"rules":[]}`, 2, true, false},
		{`{"version":2,"rules":[]}`, 2, false, true},
		{`{"version":1,"rules":[]}`, 2, false, false},
		{`{"version":2,"rules":[{}]}`, 2, false, false},
		{`{"version":2,"rules":[{"domain":null}]}`, 2, true, false},
		{`{"version":2,"rules":[{"domain":"example.org","port":443}]}`, 2, true, false},
	} {
		if err := os.WriteFile(file, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkRuleRecord(file, tc.version, tc.requireNonEmpty); (err == nil) != tc.valid {
			t.Errorf("version=%v requireNonEmpty=%v %s: %v", tc.version, tc.requireNonEmpty, tc.input, err)
		}
	}
}
