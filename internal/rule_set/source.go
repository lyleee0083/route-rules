// Package ruleset defines the canonical, tool-independent matcher record format
// and Mihomo rule-provider encoders/decoders.
package ruleset

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/lyleee0083/route-rules/internal/path_check"
)

type Document struct {
	Rules []Rule `json:"rules"`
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

type values[T string | uint16] []T

func (v *values[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '[' {
		return errors.New("expected a matcher array")
	}
	return json.UnmarshalDecode(dec, (*[]T)(v))
}

func Decode(data []byte) (Document, error) {
	var d Document
	if err := json.Unmarshal(data, &d, json.RejectUnknownMembers(true)); err != nil {
		return Document{}, err
	}
	if err := d.Validate(); err != nil {
		return Document{}, err
	}
	return d, nil
}

func (d Document) Validate() error {
	if d.Rules == nil {
		return errors.New("missing or null rules array")
	}
	for i, rule := range d.Rules {
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

func (r Rule) Validate() error {
	_, _, err := r.Matcher()
	return err
}

func WriteDocument(path string, doc Document) error {
	data, err := doc.Encode()
	if err != nil {
		return err
	}
	return pathcheck.WriteFile(path, data)
}

func (doc Document) Encode() ([]byte, error) {
	if err := doc.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(doc, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// Matcher returns the single matcher kind and non-empty canonical values of r.
func (r Rule) Matcher() (string, []string, error) {
	var kind string
	var items []string
	for _, field := range []struct {
		name    string
		present bool
		items   []string
		zeros   bool
	}{
		{"domain", r.Domain != nil, r.Domain, slices.Contains(r.Domain, "")},
		{"domain_suffix", r.DomainSuffix != nil, r.DomainSuffix, slices.Contains(r.DomainSuffix, "")},
		{"domain_keyword", r.DomainKeyword != nil, r.DomainKeyword, slices.Contains(r.DomainKeyword, "")},
		{"domain_regex", r.DomainRegex != nil, r.DomainRegex, slices.Contains(r.DomainRegex, "")},
		{"ip_cidr", r.IPCIDR != nil, r.IPCIDR, slices.Contains(r.IPCIDR, "")},
		{"source_port", r.SourcePort != nil, portStrings(r.SourcePort), slices.Contains(r.SourcePort, 0)},
		{"source_port_range", r.SourcePortRange != nil, r.SourcePortRange, slices.Contains(r.SourcePortRange, "")},
		{"port", r.Port != nil, portStrings(r.Port), slices.Contains(r.Port, 0)},
		{"port_range", r.PortRange != nil, r.PortRange, slices.Contains(r.PortRange, "")},
	} {
		if !field.present {
			continue
		}
		if len(field.items) == 0 {
			return "", nil, fmt.Errorf("%s must not be empty", field.name)
		}
		if field.zeros {
			return "", nil, fmt.Errorf("%s contains empty or zero matcher", field.name)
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
