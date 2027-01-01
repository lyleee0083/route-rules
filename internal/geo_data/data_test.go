package geodata

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
)

func field(tag byte, v string) string {
	return string(binary.AppendUvarint([]byte{tag}, uint64(len(v)))) + v
}
func entry(name string, items ...string) string {
	b := field(10, name)
	for _, item := range items {
		b += field(18, item)
	}
	return field(10, b)
}
func fixture(t *testing.T, site, ip string) string {
	t.Helper()
	dir := t.TempDir()
	r := release{Tag: "202612182203", SHA256: map[string]string{}}
	for name, v := range map[string]string{"geo_site.dat": site, "geo_ip.dat": ip} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		canonical := map[string]string{"geo_site.dat": "geosite.dat", "geo_ip.dat": "geoip.dat"}[name]
		r.SHA256[canonical] = fmt.Sprintf("%x", sha256.Sum256([]byte(v)))
	}
	b, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReleaseMetadata(t *testing.T) {
	dir := fixture(t, entry("GFW", "\x08\x02"+field(18, "example.com")), entry("CN", field(10, "\xc0\x00\x02\x01")+"\x10\x20"))
	p := policy.Map{Direct: []string{"GEOIP:cn"}, Proxy: []string{"GEOSITE:gfw"}}
	if _, err := Load(dir, p); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "release.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{`{"tag":"202612182203",`, `{"unknown":true,`} {
		if err := os.WriteFile(path, append([]byte(prefix), data[1:]...), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir, p); err == nil {
			t.Fatalf("accepted release with prefix %s", prefix)
		}
	}
}

func TestReleaseToRecords(t *testing.T) {
	match := "\x08\x02" + field(18, "Example.COM.")
	site := entry("GFW", match+field(26, field(10, "CN")+"\x10\x01"), "\x08\x03"+field(18, "other.org")+field(26, field(10, "cn")+"\x10\x00"))
	v4 := field(10, "\xc0\x00\x02\x03") + "\x10\x18"
	v6 := field(10, strings.Repeat("\x00", 16)) + "\x10\x40"
	ip := entry("CN", v4, v6)
	dir := fixture(t, site, ip)
	p := policy.Map{Direct: []string{"GEOIP:cn"}, Proxy: []string{"GEOSITE:gfw@cn"}}
	d, err := Load(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []Item{{"ip_cidr", "192.0.2.0/24"}, {"domain_suffix", "example.com"}} {
		s := d.Selections[i]
		if _, ok := s.Items[want]; !ok || s.Count != 1 {
			t.Fatalf("unexpected selection %+v", s)
		}
	}
	if !strings.Contains(string(d.records["geo_ip.jsonl"]), "::/64") || !strings.Contains(string(d.records["geo_site.jsonl"]), "other.org") {
		t.Fatal("source records lost excluded entries")
	}
	records := t.TempDir()
	if err := d.WriteRecords(records); err != nil {
		t.Fatal(err)
	}
	if err := d.CheckRecords(records); err != nil {
		t.Fatal(err)
	}
	for name := range d.records {
		file := filepath.Join(records, name)
		if err := os.WriteFile(file, []byte("stale"), 0600); err != nil {
			t.Fatal(err)
		}
		if d.CheckRecords(records) == nil {
			t.Fatal("accepted stale " + name)
		}
		if err := d.WriteRecords(records); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "geo_site.dat"), []byte(site+"x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, p); err == nil || !strings.Contains(err.Error(), "differs from release") {
		t.Fatalf("wrong digest check: %v", err)
	}
	for _, bad := range []string{entry("missing", match), entry("gfw", match), site + site, site + entry("other", "\x08\x09"+field(18, "bad")), site + entry("other", match+field(26, "\x0a\xff")), site + "\x0a\xff"} {
		if _, err := Load(fixture(t, bad, ip), p); err == nil {
			t.Fatal("accepted malformed or empty GeoSite selection")
		}
	}
	for _, bad := range []string{entry("cn", v6), entry("cn", v4, v6+"\x10\x01"), entry("cn", field(10, "bad")), entry("cn", field(10, "abcd")+"\x10\x21"), ip + ip} {
		if _, err := Load(fixture(t, site, bad), p); err == nil {
			t.Fatal("accepted malformed or unusable GeoIP data")
		}
	}
}

func TestBoundaries(t *testing.T) {
	for _, ref := range []string{"GEOSITE:gfw", "GEOSITE:gfw@", "GEOIP:cn@cn", "GEOSITE:"} {
		if _, err := selections(policy.Map{Direct: []string{"GEOSITE:gfw"}, Proxy: []string{ref}}); err == nil {
			t.Fatal("accepted " + ref)
		}
	}
	direct := Item{"domain_suffix", "example.org"}
	shared := Item{"domain_suffix", "separate.org"}
	child := Item{"domain", "sub.example.org"}
	a := &Selection{Source: "GEOSITE:parent", Action: "direct", Items: map[Item]struct{}{direct: {}, shared: {}}}
	b := &Selection{Source: "GEOSITE:child", Action: "proxy", Items: map[Item]struct{}{shared: {}, child: {}}}
	c := &Selection{Source: "GEOSITE:other", Action: "proxy", Items: map[Item]struct{}{shared: {}}}
	selected := []*Selection{a, b, c}
	for _, bad := range []map[string][]string{
		{"parent": {"child", "child"}}, {"parent": {"unknown"}}, {"unknown": {"parent"}}, {"parent": {"child"}, "child": {"parent"}}, {"other": {"child"}},
	} {
		if applyBoundaries(selected, bad) == nil {
			t.Fatal("accepted invalid exclusions")
		}
		for _, s := range selected {
			s.Items = s.Raw
		}
	}
	if err := applyBoundaries(selected, map[string][]string{"parent": {"child"}, "child": {"other"}}); err != nil {
		t.Fatal(err)
	}
	if a.Exclusions["child"] != 1 || a.Remaining["child"] != 1 || len(a.Items) != 1 || len(a.Raw) != 2 || len(b.Items) != 1 {
		t.Fatal("lost immutable boundary or residual coverage")
	}
}

func TestCoverage(t *testing.T) {
	i := BuildIndex(map[Item]struct{}{{"domain_suffix", "example.org"}: {}, {"ip_cidr", "192.0.2.0/24"}: {}, {"domain_regex", "^host[0-9]+$"}: {}, {"domain_keyword", "keyword"}: {}})
	for item, want := range map[Item]bool{
		{"domain", "notexample.org"}: false, {"domain_suffix", "a.example.org"}: true,
		{"domain_regex", `example\.org$`}: false, {"domain_regex", `^foo\.example\.org$`}: true,
		{"domain", "host23"}: true, {"domain", "somethingkeyword"}: true,
		{"ip_cidr", "192.0.2.128/25"}: true, {"ip_cidr", "192.0.2.0/23"}: false,
	} {
		if i.Covers(item) != want {
			t.Fatalf("incorrect coverage for %v", item)
		}
	}
}
