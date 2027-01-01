package ruleset

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestReadSingleAndList(t *testing.T) {
	const single = `{"version":5,"rules":[{"domain_suffix":"example.org"},{"port":123},{"source_port":443},{"port_range":"1:99"}]}`
	const arrays = `{"version":5,"rules":[{"domain_suffix":["example.org"]},{"port":[123]},{"source_port":[443]},{"port_range":["1:99"]}]}`
	doc, err := Decode([]byte(single), 5)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(doc)
	if err != nil || string(b) != arrays {
		t.Fatalf("array encoding: %s, %v", b, err)
	}
	list, err := Decode(b, 5)
	if err != nil || !reflect.DeepEqual(doc, list) {
		t.Fatalf("array round trip: %v, %v", list, err)
	}
	for i, want := range [][2]string{{"domain_suffix", "example.org"}, {"port", "123"}, {"source_port", "443"}, {"port_range", "1:99"}} {
		kind, items, err := doc.Rules[i].Matcher()
		if err != nil || kind != want[0] || len(items) != 1 || items[0] != want[1] {
			t.Fatalf("matcher %d: %s %v %v", i, kind, items, err)
		}
	}
}

func TestRejectMalformedSource(t *testing.T) {
	for _, data := range []string{
		`{"version":5}`, `{"version":5,"rules":null}`, `{"version":5,"rules":[],"rules":[]}`,
		`{"version":5,"rules":[{"domain":null}]}`, `{"version":5,"rules":[{"port":[null]}]}`, `{"version":5,"rules":[{"domain":[""]}]}`,
		`{"version":5,"rules":[{"port":0}]}`, `{"version":5,"rules":[{"port":65536}]}`, `{"version":5,"rules":[{"port":"123"}]}`,
		`{"version":5,"rules":[{"domain":[],"port":53}]}`, `{"version":5,"rules":[{"domain":true}]}`, `{"version":5,"rules":[{"domain":"a","invert":true}]}`,
	} {
		if _, err := Decode([]byte(data), 5); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
	d, err := Decode([]byte(`{"version":5,"rules":[]}`), 5)
	if err != nil || len(d.Rules) != 0 {
		t.Fatalf("explicit empty set: %v", err)
	}
	for _, r := range []Rule{{}, {Domain: []string{"x"}, Port: []uint16{123}}} {
		if _, _, err := r.Matcher(); err == nil {
			t.Fatalf("accepted ambiguous rule: %+v", r)
		}
	}
}

func TestSourceAndCompiledVersions(t *testing.T) {
	for _, raw := range []string{`{}`, `{"version":4}`, `{"version":256}`, `{"version":5,"version":6}`, `{"version":"5"}`, `{"version":5}{}`} {
		if _, err := sourceVersion([]byte(raw), "version"); err == nil {
			t.Errorf("accepted probe %s", raw)
		}
	}
	next, err := sourceVersion([]byte(`{"version":6,"rules":[{"port":123}]}`), "version")
	if err != nil || next != 6 {
		t.Fatalf("next format: %d, %v", next, err)
	}
	set := NewSets()
	set.Add("port", "123")
	doc, err := set.Document(next)
	if err != nil {
		t.Fatal(err)
	}
	data, err := doc.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(data, next); err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{0, 1, 2, 4, 5, 6, 7, 256} {
		doc.Version = version
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(raw, next); (err == nil) != (version == next) {
			t.Errorf("source %d: %v", version, err)
		}
		if _, err := DecodeCompiled(raw, next); (err == nil) != (version >= 2 && version <= next) {
			t.Errorf("binary %d: %v", version, err)
		}
		if _, err := doc.Encode(); (err == nil) != (version >= 5 && version <= 255) {
			t.Errorf("encode %d: %v", version, err)
		}
	}
}
