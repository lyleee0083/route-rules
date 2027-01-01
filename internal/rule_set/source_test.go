package ruleset

import (
	"encoding/json/v2"
	"reflect"
	"testing"
)

func TestCanonicalJSONRoundTrip(t *testing.T) {
	const raw = `{"rules":[{"domain_suffix":["example.org"]},{"port":[123]},{"source_port":[443]},{"port_range":["1:99"]}]}`
	doc, err := Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(doc)
	if err != nil || string(b) != raw {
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
		`{"rules":[{"domain":null,"port":[123]}]}`,
		`{"rules":[{"source_port":null,"domain":["example.org"]}]}`,

		`{}`, `{"rules":null}`, `{"rules":[],"rules":[]}`, `{"version":5,"rules":[]}`,
		`{"rules":[{"domain":null}]}`, `{"rules":[{"port":[null]}]}`, `{"rules":[{"domain":[""]}]}`,
		`{"rules":[{"port":[0]}]}`, `{"rules":[{"port":[65536]}]}`, `{"rules":[{"port":["123"]}]}`,
		`{"rules":[{"domain":[],"port":[53]}]}`, `{"rules":[{"domain":true}]}`, `{"rules":[{"domain":["a"],"invert":true}]}`,
		`{"rules":[{"domain":"example.org"}]}`,
	} {
		if _, err := Decode([]byte(data)); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
	d, err := Decode([]byte(`{"rules":[]}`))
	if err != nil || len(d.Rules) != 0 {
		t.Fatalf("explicit empty set: %v", err)
	}
	for _, r := range []Rule{
		{}, {Domain: []string{"x"}, Port: []uint16{123}},
		{Domain: []string{""}}, {Port: []uint16{0}}, {Domain: []string{}, Port: []uint16{123}},
	} {
		if _, _, err := r.Matcher(); err == nil || r.Validate() == nil {
			t.Errorf("accepted invalid rule: %+v", r)
		}
	}
}

func TestMihomoTextCodecs(t *testing.T) {
	dom := NewSets()
	dom.Add("domain", "api.example.com")
	dom.Add("domain_suffix", "example.org")
	rawDom, n, err := EncodeDomainText(dom)
	if err != nil || n != 2 || string(rawDom) != "+.example.org\napi.example.com\n" {
		t.Fatalf("EncodeDomainText = %q, %d, %v", rawDom, n, err)
	}
	gotDom, err := DecodeDomainText(rawDom)
	if err != nil || !reflect.DeepEqual(gotDom, dom) {
		t.Fatalf("DecodeDomainText = %v, %v", gotDom, err)
	}

	ip := NewSets()
	ip.Add("ip_cidr", "192.0.2.0/24")
	ip.Add("ip_cidr", "198.51.100.1/32")
	rawIP, n, err := EncodeIPCIDRText(ip)
	if err != nil || n != 2 {
		t.Fatalf("EncodeIPCIDRText = %q, %d, %v", rawIP, n, err)
	}
	gotIP, err := DecodeIPCIDRText(rawIP, false)
	if err != nil || !reflect.DeepEqual(gotIP, ip) {
		t.Fatalf("DecodeIPCIDRText = %v, %v", gotIP, err)
	}

	clsDom := NewSets()
	clsDom.Add("domain_keyword", "track.")
	clsDom.Add("domain_regex", `^[a-z]([a-z0-9'-]{0,61}[a-z0-9])?$`)
	rawClsDom, n, err := EncodeClassicalDomainYAML(clsDom)
	if err != nil || n != 2 {
		t.Fatalf("EncodeClassicalDomainYAML = %q, %d, %v", rawClsDom, n, err)
	}
	wantClsDom := "payload:\n  - 'DOMAIN-KEYWORD,track.'\n  - 'DOMAIN-REGEX,^[a-z]([a-z0-9''-]{0,61}[a-z0-9])?$'\n"
	if string(rawClsDom) != wantClsDom {
		t.Fatalf("EncodeClassicalDomainYAML = %q, want %q", rawClsDom, wantClsDom)
	}
	gotClsDom, err := DecodeClassicalYAML(rawClsDom)
	if err != nil || !reflect.DeepEqual(gotClsDom, clsDom) {
		t.Fatalf("DecodeClassicalYAML(domain) = %v, %v", gotClsDom, err)
	}

	clsPort := NewSets()
	clsPort.Add("source_port", "41641")
	clsPort.Add("port", "123")
	clsPort.Add("port_range", "1:52")
	rawClsPort, n, err := EncodeClassicalPortYAML(clsPort)
	wantClsPort := "payload:\n  - 'SRC-PORT,41641'\n  - 'DST-PORT,123'\n  - 'DST-PORT,1-52'\n"
	if err != nil || n != 3 || string(rawClsPort) != wantClsPort {
		t.Fatalf("EncodeClassicalPortYAML = %q, %d, %v", rawClsPort, n, err)
	}
	gotClsPort, err := DecodeClassicalYAML(rawClsPort)
	if err != nil || !reflect.DeepEqual(gotClsPort, clsPort) {
		t.Fatalf("DecodeClassicalYAML(port) = %v, %v", gotClsPort, err)
	}

	rawLogic, err := EncodeClassicalLinesYAML([]string{"AND,((DOMAIN-SUFFIX,b.example),(DOMAIN-KEYWORD,k))", "AND,((DOMAIN-SUFFIX,a.example),(DOMAIN-KEYWORD,k))"})
	if err != nil {
		t.Fatal(err)
	}
	gotLogic, err := DecodeYAMLPayload(rawLogic)
	if err != nil || len(gotLogic) != 2 || gotLogic[0] != "AND,((DOMAIN-SUFFIX,a.example),(DOMAIN-KEYWORD,k))" {
		t.Fatalf("DecodeYAMLPayload(logic) = %v, %v", gotLogic, err)
	}

	for _, badYAML := range []string{
		"DST-PORT,123\n",
		"payload:\n",
		"rules:\n  - 'DST-PORT,123'\n",
		"payload:\n  - >-\n    DST-PORT,123\n",
		"payload:\n  - 'DST-PORT,123'\n  - 'DST-PORT,123'\n",
		"payload:\n  - 'DST-PORT,123' \n",
		"payload:\n  - 'DST-PORT,123'\r\n",
		"\xef\xbb\xbfpayload:\n  - 'DST-PORT,123'\n",
	} {
		if _, err := DecodeClassicalYAML([]byte(badYAML)); err == nil {
			t.Errorf("accepted malformed classical YAML %q", badYAML)
		}
	}

	for _, bad := range []string{`a, b`, `a ,b`, ` lead`, `trail `} {
		if requireCanonical("domain_regex", bad) == nil {
			t.Errorf("accepted unsafe regex %q", bad)
		}
	}
	for _, bad := range []string{`a\(b`, `a(b`, `a)b`} {
		if CheckMihomoLogicSafe(bad) == nil {
			t.Errorf("accepted logic-unsafe regex %q", bad)
		}
	}
}
