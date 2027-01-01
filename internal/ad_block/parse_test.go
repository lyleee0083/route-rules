package adblock

import (
	"strings"
	"testing"
)

type fixture struct {
	Name string
	Data []byte
}

func parseFixtures(fixtures []fixture) (map[string]Parsed, error) {
	inputs := make(map[string]rawSnapshot)
	for _, f := range fixtures {
		entries, report, err := parseSnapshot(f.Name, f.Data)
		if err != nil {
			return nil, err
		}
		inputs[f.Name] = rawSnapshot{entries, report}
	}
	return resolveSnapshots(inputs)
}

func TestParseSnapshotsImportsHostRulesAndAppliesExceptionsAndBadfilter(t *testing.T) {
	parsed, err := parseFixtures([]fixture{
		{Name: "dns", Data: []byte("! title\n||EXAMPLE.ORG^\n@@||safe.example.org^\n||192.0.2.9^\n@@||192.0.2.10^\n||disabled.example^\n||important.example^$important\n")},
		{Name: "filters", Data: []byte("||disabled.example^$badfilter\n||other.example^$badfilter\n@@||important.example^$important\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[Record]bool{
		{"domain_suffix", "example.org", Block, false}:          true,
		{"domain_suffix", "safe.example.org", Exception, false}: true,
		{"ip_cidr", "192.0.2.9/32", Block, false}:               true,
		{"ip_cidr", "192.0.2.10/32", Exception, false}:          true,
		{"domain_suffix", "important.example", Block, true}:     true,
		{"domain_suffix", "important.example", Exception, true}: true,
	}
	got := make(map[Record]bool)
	for _, source := range parsed {
		for _, record := range source.Records {
			got[record] = true
		}
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d: %#v", len(got), len(want), got)
	}
	for key := range want {
		if !got[key] {
			t.Errorf("missing record %#v", key)
		}
	}
	if parsed["dns"].Report.Disabled != 1 || parsed["filters"].Report.OrphanBadfilter != 1 {
		t.Fatalf("badfilter did not disable exactly one source rule: %#v", parsed["dns"].Report)
	}
}

func TestParseSnapshotsReportsUnsupportedClasses(t *testing.T) {
	parsed, err := parseFixtures([]fixture{{Name: "filters", Data: []byte(strings.Join([]string{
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
	if _, err := parseFixtures([]fixture{{Name: "filters", Data: []byte("bare unexpected text\n")}}); err == nil {
		t.Fatal("accepted an unrecognized line")
	}
}

func TestParseSnapshotsRequiresSomeSupportedRulesPerSource(t *testing.T) {
	if _, err := parseFixtures([]fixture{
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
	for _, invalid := range []string{
		string(data) + string(data),
		strings.ReplaceAll(string(data), "\n", "\r\n"),
		strings.TrimSuffix(string(data), "\n"),
		strings.Replace(string(data), "example.org", "z.example.org", 1),
		strings.Replace(string(data), "block", "block ", 1),
		strings.Replace(string(data), "safe.example.org", "safe\\u002eexample.org", 1),
		strings.Replace(string(data), `"important":false`, `"important":null`, 1),
		strings.Replace(string(data), `"important":false`, `"important":false,"important":false`, 1),
		string(data) + "\n",
	} {
		if _, err := DecodeJSONL([]byte(invalid)); err == nil {
			t.Error("accepted noncanonical JSONL")
		}
	}
	if _, err := DecodeJSONL([]byte("{\"kind\":\"ip_cidr\",\"value\":\"2001:db8::/32\",\"action\":\"block\",\"important\":false}\n")); err == nil {
		t.Fatal("accepted IPv6 in the upstream IPv4 record")
	}
}

func TestHostBoundaries(t *testing.T) {
	parsed, err := parseFixtures([]fixture{{Name: "dns", Data: []byte("||A_B.example.org^\n||a_b.example.org^\n||K.example.org^\n||example.org:8080^\n")}})
	if err != nil || len(parsed["dns"].Records) != 1 || parsed["dns"].Records[0].Value != "a_b.example.org" {
		t.Fatalf("unexpected host import: %v, %v", parsed, err)
	}
	if _, err := DecodeJSONL(nil); err == nil {
		t.Fatal("accepted an empty record")
	}
	for _, record := range []Record{{"domain_suffix", "192.0.2.1", Block, false}, {"ip_cidr", "192.0.2.0/24", Block, false}} {
		data, err := EncodeJSONL([]Record{record})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeJSONL(data); err == nil {
			t.Errorf("accepted %#v", record)
		}
	}
}
