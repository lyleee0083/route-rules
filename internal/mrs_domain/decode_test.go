package mrsdomain

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
)

func TestDecodeDomainTrie(t *testing.T) {
	var data bytes.Buffer
	data.Write([]byte{'M', 'R', 'S', 1, 0})
	for _, value := range []uint64{1, 0} {
		if err := binary.Write(&data, binary.BigEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	data.WriteByte(1)
	// One leaf at node 1, two node terminators and one edge.
	for _, value := range []uint64{1, 2, 1, 6, 1} {
		if err := binary.Write(&data, binary.BigEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	data.WriteByte('a')
	got, err := decode(data.Bytes())
	if err != nil || !reflect.DeepEqual(got, []Matcher{{"domain", "a"}}) {
		t.Fatalf("decode = %v, %v", got, err)
	}
	for _, bad := range [][]byte{nil, data.Bytes()[:21], data.Bytes()[:data.Len()-1], append(append([]byte{}, data.Bytes()...), 0)} {
		if _, err := decode(bad); err == nil {
			t.Fatal("accepted malformed trie")
		}
	}
}

func TestRejectSubdomainOnlyTrie(t *testing.T) {
	var data bytes.Buffer
	data.Write([]byte{'M', 'R', 'S', 1, 0})
	for _, value := range []uint64{1, 0} {
		if err := binary.Write(&data, binary.BigEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	data.WriteByte(1)
	// A single terminal for the reversed +.a marker, without an apex terminal.
	for _, value := range []uint64{1, 8, 1, 106, 3} {
		if err := binary.Write(&data, binary.BigEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	data.WriteString("a.+")
	if _, err := decode(data.Bytes()); err == nil {
		t.Fatal("accepted a subdomain-only pattern as an apex-inclusive suffix")
	}
}
