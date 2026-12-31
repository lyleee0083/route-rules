package adblock

import (
	"strings"
	"testing"
)

func TestParseSnapshotsImportsHostRulesAndAppliesExceptionsAndBadfilter(t *testing.T) {
	parsed, err := ParseSnapshots([]Snapshot{
		{Name: "dns", Data: []byte("! title\n||EXAMPLE.ORG^\n@@||safe.example.org^\n||192.0.2.9^\n@@||192.0.2.10^\n||disabled.example^\n||important.example^$important\n")},
		{Name: "filters", Data: []byte("||disabled.example^$badfilter\n@@||important.example^$important\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"domain_suffix\x00example.org\x00block\x00false":          true,
		"domain_suffix\x00safe.example.org\x00exception\x00false": true,
		"ip_cidr\x00192.0.2.9/32\x00block\x00false":               true,
		"ip_cidr\x00192.0.2.10/32\x00exception\x00false":          true,
		"domain_suffix\x00important.example\x00block\x00true":     true,
		"domain_suffix\x00important.example\x00exception\x00true": true,
	}
	got := make(map[string]bool)
	for _, source := range parsed {
		for _, record := range source.Records {
			got[recordKey(record)] = true
		}
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d: %#v", len(got), len(want), got)
	}
	for key := range want {
		if !got[key] {
			t.Errorf("missing record %q", key)
		}
	}
	if parsed["dns"].Report.Disabled != 1 {
		t.Fatalf("badfilter did not disable exactly one source rule: %#v", parsed["dns"].Report)
	}
}

func TestParseSnapshotsReportsUnsupportedClasses(t *testing.T) {
	parsed, err := ParseSnapshots([]Snapshot{{Name: "filters", Data: []byte(strings.Join([]string{
		"! title",
		"example.org##.ad",
		"||ads.example/path$script,third-party",
		"@@||allow.example^$generichide",
		"||glob*.example^",
		"||blocked.example^",
	}, "\n"))}})
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed["filters"].Records) != 1 || parsed["filters"].Records[0].Value != "blocked.example" {
		t.Fatalf("unexpected imported records: %#v", parsed["filters"].Records)
	}
	wantIgnored := map[string]int{
		"comment":                  1,
		"cosmetic_or_scriptlet":    1,
		"request_context_modifier": 1,
		"url_or_wildcard_pattern":  2,
		"wildcard_or_invalid_host": 0,
	}
	for name, count := range wantIgnored {
		if parsed["filters"].Report.Ignored[name] != count {
			t.Errorf("ignored %s count = %d, want %d", name, parsed["filters"].Report.Ignored[name], count)
		}
	}
}

func TestParseSnapshotsRejectsUnknownSyntax(t *testing.T) {
	if _, err := ParseSnapshots([]Snapshot{{Name: "filters", Data: []byte("bare unexpected text\n")}}); err == nil {
		t.Fatal("accepted an unrecognized line")
	}
}

func TestParseSnapshotsRequiresSomeSupportedRulesPerSource(t *testing.T) {
	if _, err := ParseSnapshots([]Snapshot{
		{Name: "dns", Data: []byte("||example.org^\n")},
		{Name: "filters", Data: []byte("example.org##.ad\n")},
	}); err == nil {
		t.Fatal("accepted a source without any supported rules")
	}
}

func TestJSONLIsCanonicalAndRejectsInvalidRecords(t *testing.T) {
	records := []Record{
		{Kind: "domain_suffix", Value: "example.org", Action: Block},
		{Kind: "domain_suffix", Value: "safe.example.org", Action: Exception},
	}
	data, err := EncodeJSONL(records)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeJSONL(data); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeJSONL([]byte("{\"kind\":\"ip_cidr\",\"value\":\"2001:db8::/32\",\"action\":\"block\",\"important\":false}\n")); err == nil {
		t.Fatal("accepted IPv6 in the upstream IPv4 record")
	}
}
