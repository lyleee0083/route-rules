// Package geodata decodes the published Loyalsoldier DAT files into source
// records and independent policy selections from the same bytes.
package geodata

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// The released lists use only length-delimited fields and unsigned varints.
// Check both the field number and wire type before interpreting any bytes.
// Reject new semantics (including inverse IP matches) pending review.
type fields [4][][]byte

func decode(data []byte, allowed []uint64, repeated uint64) (fields, error) {
	var out fields
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 || !slices.Contains(allowed, tag) {
			return out, fmt.Errorf("invalid or unsupported protobuf tag %d", tag)
		}
		data = data[n:]
		id := tag >> 3
		if tag != repeated && len(out[id]) > 0 {
			return out, fmt.Errorf("duplicate field %d", id)
		}
		v, n := binary.Uvarint(data)
		if n <= 0 {
			return out, errors.New("invalid protobuf varint")
		}
		value := data[:n]
		data = data[n:]
		if tag&7 == 2 {
			if v > uint64(len(data)) {
				return out, errors.New("truncated protobuf field")
			}
			value, data = data[:v], data[v:]
		}
		out[id] = append(out[id], value)
	}
	return out, nil
}
func (f fields) number(id int) uint64 {
	if len(f[id]) == 0 {
		return 0
	}
	v, _ := binary.Uvarint(f[id][0])
	return v
}
func (f fields) text(id int) (string, error) {
	if len(f[id]) == 0 || !utf8.Valid(f[id][0]) {
		return "", fmt.Errorf("missing or invalid string field %d", id)
	}
	v := string(f[id][0])
	if v == "" || strings.TrimSpace(v) != v || strings.ContainsAny(v, "\x00\r\n") {
		return "", fmt.Errorf("invalid string field %d", id)
	}
	return v, nil
}

type Item struct{ Kind, Value string }

func domain(raw []byte) (Item, []string, error) {
	f, err := decode(raw, []uint64{8, 18, 26}, 26)
	if err != nil {
		return Item{}, nil, err
	}
	kinds := [...]string{"domain_keyword", "domain_regex", "domain_suffix", "domain"}
	typ := f.number(1)
	if typ >= uint64(len(kinds)) {
		return Item{}, nil, fmt.Errorf("unknown domain type %d", typ)
	}
	v, err := f.text(2)
	if err != nil {
		return Item{}, nil, err
	}
	if typ == 1 {
		if _, err := regexp.Compile(v); err != nil {
			return Item{}, nil, err
		}
	} else {
		v = strings.ToLower(v)
		if typ != 0 {
			v = strings.TrimSuffix(v, ".")
		}
		if v == "" {
			return Item{}, nil, errors.New("empty normalized domain")
		}
	}
	var attributes []string
	for _, b := range f[3] {
		a, err := decode(b, []uint64{10, 16}, 0)
		if err != nil {
			return Item{}, nil, err
		}
		key, err := a.text(1)
		if err != nil {
			return Item{}, nil, err
		}
		if a.number(2) > 1 {
			return Item{}, nil, errors.New("invalid attribute flag")
		}
		if len(a[2]) == 0 || a.number(2) == 1 {
			attributes = append(attributes, strings.ToLower(key))
		}
	}
	slices.Sort(attributes)
	return Item{kinds[typ], v}, slices.Compact(attributes), nil
}
func cidr(raw []byte) (netip.Prefix, error) {
	f, err := decode(raw, []uint64{10, 16}, 0)
	if err != nil {
		return netip.Prefix{}, err
	}
	if len(f[1]) == 0 {
		return netip.Prefix{}, errors.New("missing IP")
	}
	addr, ok := netip.AddrFromSlice(f[1][0])
	if !ok || f.number(2) > uint64(addr.BitLen()) {
		return netip.Prefix{}, errors.New("invalid address or prefix length")
	}
	return netip.PrefixFrom(addr, int(f.number(2))).Masked(), nil
}
