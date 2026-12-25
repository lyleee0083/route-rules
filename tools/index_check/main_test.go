package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
)

func TestMappingDifferences(t *testing.T) {
	m := policy.Map{Direct: []string{"active"}, Proxy: []string{"old"}, Fallback: []string{"FINAL"}}
	current := []entry{{Source: "new"}, {Source: "active"}, {Source: "active"}, {Source: "FINAL"}}
	unmapped, stale := mappingDifferences(current, m)
	if !slices.Equal(unmapped, []string{"new"}) || !slices.Equal(stale, []string{"old"}) {
		t.Fatalf("got %v, %v", unmapped, stale)
	}
	report := renderReport(nil, nil, nil, stale)
	if !strings.Contains(report, reportFingerprint("old")) || strings.Contains(report, "No semantic changes") {
		t.Fatal(report)
	}
}

func TestStaleMappingCannotEnterBaseline(t *testing.T) {
	root := t.TempDir()
	baseline := filepath.Join(root, "baseline.json")
	p := filepath.Join("..", "..", "upstream", "aether_sailor_policy_map.json")
	index := filepath.Join("..", "..", "upstream", "records", "aether_sailor", "index.json")
	entries, err := loadManifest(index)
	if err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(root, "current.json")
	removed := entries[0].Source
	remaining := slices.DeleteFunc(entries, func(e entry) bool { return e.Source == removed })
	if err := writeManifest(current, remaining); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(root, "current.ini")
	ini, err := os.ReadFile(filepath.Join("..", "..", "upstream", "data", "aether_sailor", "custom_clash_full.ini"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(ini), "\n")
	lines = slices.DeleteFunc(lines, func(line string) bool {
		key, declaration, _ := strings.Cut(line, "=")
		_, source, ok := strings.Cut(declaration, ",")
		return ok && strings.EqualFold(strings.TrimSpace(key), "ruleset") && normalizeSource(source) == removed
	})
	if err := os.WriteFile(raw, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(raw, baseline, p, "", current, true, false); err == nil || !strings.Contains(err.Error(), "1 stale") {
		t.Fatalf("expected stale mapping, got %v", err)
	}
	if _, err := os.Stat(baseline); !os.IsNotExist(err) {
		t.Fatal("unexpected baseline write")
	}
}

func TestIndexWhitespace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current.ini")
	if err := os.WriteFile(path, []byte("[custom]\n RULESET = test,[]GEOSITE,cn\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parseIndex(path)
	if err != nil || len(got) != 1 || got[0] != (entry{Target: "test", Source: "GEOSITE:cn"}) {
		t.Fatalf("%+v: %v", got, err)
	}
}

func TestReviewReplaysRawIndex(t *testing.T) {
	root := t.TempDir()
	raw := filepath.Join(root, "source.ini")
	record := filepath.Join(root, "index.json")
	baseline := filepath.Join(root, "baseline.json")
	write := func(source string) {
		t.Helper()
		if err := os.WriteFile(raw, []byte("[custom]\nruleset=test,"+source+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("[]GEOIP,cn,no-resolve")
	if err := run(raw, baseline, "", "", record, false, true); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"[]GEOIP,us", "[]GEOIP,cn,unknown", "[]GEOIP,cn,123"} {
		write(source)
		for _, init := range []bool{false, true} {
			if err := run(raw, baseline, "", "", record, init, false); err == nil || !strings.Contains(err.Error(), "differs from normalized snapshot") {
				t.Fatalf("stale record for %s: %v", source, err)
			}
		}
	}
	if _, err := os.Stat(baseline); !os.IsNotExist(err) {
		t.Fatal("unexpected baseline write")
	}
}

func TestSourceFormatChanges(t *testing.T) {
	for kind, file := range map[string]string{"clash-domain": "list.mrs", "clash-classic": "list.yaml"} {
		url := "https://example.org/" + file
		want := "URL:" + url
		if normalizeSource(kind+":"+url+",1800") != want {
			t.Fatal("lost canonical source", file)
		}
		for _, bad := range []string{want, url, "clash-domain:" + url, "clash-classic:" + url} {
			if bad != kind+":"+url && normalizeSource(bad) == want {
				t.Errorf("accepted %q", bad)
			}
		}
	}
	for _, normalized := range []string{"FINAL", "GEOSITE:cn", "GEOIP:cn"} {
		if normalizeSource(normalized) == normalized {
			t.Errorf("accepted raw %q", normalized)
		}
	}
}

func TestReportRedactsUntrustedValues(t *testing.T) {
	secret := "https://user:secret@example.org/list.yaml?token=private"
	report := renderReport([]entry{{Target: secret, Source: "URL:" + secret}}, nil, []string{"RAW:" + secret}, []string{secret})
	if strings.Contains(report, secret) || strings.Contains(report, "private") {
		t.Fatal("report contains upstream credentials")
	}
	if !strings.Contains(report, reportFingerprint("URL:"+secret)) || reportSource("GEOSITE:cn") != "GEOSITE:cn" {
		t.Fatal("report lacks stable identifiers")
	}
}
