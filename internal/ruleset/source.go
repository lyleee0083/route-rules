// Package ruleset describes the sing-box source format used by the build.
package ruleset

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
)

const (
	GeneratedVersion = 2
	AdblockVersion   = 3
)

type Document struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

type Rule struct {
	Domain          values[string] `json:"domain,omitempty"`
	DomainSuffix    values[string] `json:"domain_suffix,omitempty"`
	DomainKeyword   values[string] `json:"domain_keyword,omitempty"`
	DomainRegex     values[string] `json:"domain_regex,omitempty"`
	IPCIDR          values[string] `json:"ip_cidr,omitempty"`
	SourcePort      values[uint16] `json:"source_port,omitempty"`
	SourcePortRange values[string] `json:"source_port_range,omitempty"`
	Port            values[uint16] `json:"port,omitempty"`
	PortRange       values[string] `json:"port_range,omitempty"`
}

// sing-box decompiles one-item lists as scalars. Keep arrays on output.
type values[T string | uint16] []T

func (v *values[T]) UnmarshalJSON(data []byte) error {
	var list []T
	if data[0] == '[' {
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
	} else {
		var item T
		if err := json.Unmarshal(data, &item); err != nil {
			return err
		}
		list = []T{item}
	}
	if len(list) == 0 {
		return errors.New("empty matcher list")
	}
	var zero T
	for _, item := range list {
		if item == zero {
			return errors.New("null, empty or zero matcher")
		}
	}
	*v = list
	return nil
}

func Decode(data []byte, wantVersion int) (Document, error) {
	var d Document
	if err := json.Unmarshal(data, &d, json.RejectUnknownMembers(true)); err != nil {
		return Document{}, err
	}
	if d.Version != wantVersion {
		return Document{}, fmt.Errorf("rule-set version %d, want %d", d.Version, wantVersion)
	}
	if d.Rules == nil {
		return Document{}, errors.New("missing or null rules array")
	}
	return d, nil
}

// Matcher rejects conjunctions instead of splitting them into independent rules.
func (r Rule) Matcher() (string, []string, error) {
	var kind string
	var items []string
	for _, field := range []struct {
		name  string
		items []string
	}{
		{"domain", r.Domain}, {"domain_suffix", r.DomainSuffix}, {"domain_keyword", r.DomainKeyword},
		{"domain_regex", r.DomainRegex}, {"ip_cidr", r.IPCIDR}, {"source_port", portStrings(r.SourcePort)},
		{"source_port_range", r.SourcePortRange}, {"port", portStrings(r.Port)}, {"port_range", r.PortRange},
	} {
		if len(field.items) == 0 {
			continue
		}
		if kind != "" {
			return "", nil, fmt.Errorf("expected exactly one matcher kind per rule, got %s and %s", kind, field.name)
		}
		kind, items = field.name, field.items
	}
	if kind == "" {
		return "", nil, errors.New("expected exactly one matcher kind per rule")
	}
	return kind, items, nil
}

func portStrings(ports []uint16) []string {
	result := make([]string, len(ports))
	for i, port := range ports {
		result[i] = strconv.Itoa(int(port))
	}
	return result
}
