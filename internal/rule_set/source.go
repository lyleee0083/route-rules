// Package ruleset describes the sing-box source format used by the build.
package ruleset

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/path_check"
)

const minimumSourceVersion = 5

func ValidVersion(v int) bool { return v >= minimumSourceVersion && v <= 255 }

// CompilerVersion asks the verified compiler to emit its current source
// format. Only a version 1 probe triggers sing-box's upgrade command.
func CompilerVersion(compiler string) (int, error) {
	cmd := exec.Command(compiler, "rule-set", "upgrade", "stdin")
	cmd.Stdin = strings.NewReader(`{"version":1,"rules":[{"port":123}]}`)
	data, err := cmd.Output()
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			if msg := strings.TrimSpace(string(exitErr.Stderr)); msg != "" {
				return 0, fmt.Errorf("probe sing-box rule-set format: %w (%s)", err, msg)
			}
		}
		return 0, fmt.Errorf("probe sing-box rule-set format: %w", err)
	}
	return sourceVersion(data, "version")
}

func RecordedVersion(manifest string) (int, error) {
	data, err := os.ReadFile(manifest)
	if err != nil {
		return 0, err
	}
	return sourceVersion(data, "rule_set_version")
}

func sourceVersion(data []byte, key string) (int, error) {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(data, &fields); err != nil {
		return 0, err
	}
	var version int
	if err := json.Unmarshal(fields[key], &version); err != nil || !ValidVersion(version) {
		return 0, fmt.Errorf("invalid or obsolete %s", key)
	}
	return version, nil
}

type Document struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

type Rule struct {
	Type            string         `json:"type,omitempty"`
	Mode            string         `json:"mode,omitempty"`
	Rules           []Rule         `json:"rules,omitempty"`
	Invert          bool           `json:"invert,omitzero"`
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

func (v *values[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '[' {
		var item T
		if err := json.UnmarshalDecode(dec, &item); err != nil {
			return err
		}
		*v = []T{item}
		return nil
	}
	return json.UnmarshalDecode(dec, (*[]T)(v))
}

func Decode(data []byte, wantVersion int) (Document, error) {
	if !ValidVersion(wantVersion) {
		return Document{}, fmt.Errorf("invalid source rule-set version %d", wantVersion)
	}
	var d Document
	if err := json.Unmarshal(data, &d, json.RejectUnknownMembers(true)); err != nil {
		return Document{}, err
	}
	if d.Version != wantVersion {
		return Document{}, fmt.Errorf("rule-set version %d, want %d", d.Version, wantVersion)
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
	if r.Type == "logical" {
		if r.Mode != "and" && r.Mode != "or" {
			return fmt.Errorf("logical rule has invalid mode %q", r.Mode)
		}
		if len(r.Rules) == 0 {
			return errors.New("logical rule must contain at least one sub-rule")
		}
		if r.hasMatchers() {
			return errors.New("logical rule cannot also contain matcher fields")
		}
		for i, subrule := range r.Rules {
			if err := subrule.Validate(); err != nil {
				return fmt.Errorf("logical sub-rule %d: %w", i+1, err)
			}
		}
		return nil
	}
	if r.Type != "" || r.Mode != "" || r.Rules != nil || r.Invert {
		return errors.New("non-logical rule contains logical fields")
	}
	_, _, err := r.Matcher()
	return err
}

func (r Rule) hasMatchers() bool {
	return r.Domain != nil || r.DomainSuffix != nil || r.DomainKeyword != nil ||
		r.DomainRegex != nil || r.IPCIDR != nil || r.SourcePort != nil ||
		r.SourcePortRange != nil || r.Port != nil || r.PortRange != nil
}

func Logical(mode string, rules []Rule, invert bool) Rule {
	return Rule{Type: "logical", Mode: mode, Rules: rules, Invert: invert}
}

func WriteDocument(path string, doc Document) error {
	data, err := doc.Encode()
	if err != nil {
		return err
	}
	return pathcheck.WriteFile(path, data)
}

func (doc Document) Encode() ([]byte, error) {
	if !ValidVersion(doc.Version) {
		return nil, fmt.Errorf("invalid source rule-set version %d", doc.Version)
	}
	if err := doc.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(doc, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// Matcher rejects conjunctions instead of splitting them into independent rules.
func (r Rule) Matcher() (string, []string, error) {
	if r.Type == "logical" {
		return "", nil, errors.New("logical rule cannot be flattened into one matcher")
	}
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
