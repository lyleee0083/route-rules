package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectDuplicateKeysBeforeNormalization(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.json")
	if err := os.WriteFile(input, []byte(`{"rules":[{"port":123,"port":443}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if writeCanonicalJSON(input, filepath.Join(dir, "output.json")) == nil {
		t.Fatal("accepted ambiguous upstream JSON")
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

func TestSourceMappingRequiresEveryRecord(t *testing.T) {
	var raw, records []fileDigest
	for k, v := range sourceMapping() {
		raw = append(raw, fileDigest{Path: k})
		for _, p := range v {
			records = append(records, fileDigest{Path: p})
		}
	}
	records = append(records, fileDigest{Path: "upstream/records/build/route-upstream-direct-source.json"}, fileDigest{Path: "upstream/records/build/route-upstream-proxy-source.json"})
	if validateSources(raw, append(records, fileDigest{Path: "upstream/records/obsolete.json"})) == nil {
		t.Fatal("unexpected record accepted")
	}
	if err := validateSources(raw, records); err != nil {
		t.Fatal(err)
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
