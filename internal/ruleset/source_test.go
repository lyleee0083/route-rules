package ruleset

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestReadSingleAndList(t *testing.T) {
	const single = `{"version":2,"rules":[{"domain_suffix":"example.org"},{"port":123},{"source_port":443},{"port_range":"1:99"}]}`
	const arrays = `{"version":2,"rules":[{"domain_suffix":["example.org"]},{"port":[123]},{"source_port":[443]},{"port_range":["1:99"]}]}`
	doc, err := Decode([]byte(single))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(doc)
	if err != nil || string(b) != arrays {
		t.Fatalf("array encoding: %s, %v", b, err)
	}
	list, err := Decode(b)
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
		`{"version":2}`, `{"version":2,"rules":null}`, `{"rules":[],"rules":[]}`,
		`{"rules":[{"domain":null}]}`, `{"rules":[{"port":[null]}]}`, `{"rules":[{"domain":[""]}]}`,
		`{"rules":[{"port":0}]}`, `{"rules":[{"port":65536}]}`, `{"rules":[{"port":"123"}]}`,
		`{"rules":[{"domain":[],"port":53}]}`, `{"rules":[{"domain":true}]}`, `{"rules":[{"domain":"a","invert":true}]}`,
	} {
		if _, err := Decode([]byte(data)); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
	d, err := Decode([]byte(`{"version":2,"rules":[]}`))
	if err != nil || len(d.Rules) != 0 {
		t.Fatalf("explicit empty set: %v", err)
	}
	for _, r := range []Rule{{}, {Domain: []string{"x"}, Port: []uint16{123}}} {
		if _, _, err := r.Matcher(); err == nil {
			t.Fatalf("accepted ambiguous rule: %+v", r)
		}
	}
}
