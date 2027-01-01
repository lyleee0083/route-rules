// Package ruleset describes the sing-box source format used by the build.
package ruleset

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/path_check"
)

const minimumSourceVersion = 5

func validSourceVersion(v int) bool { return v >= minimumSourceVersion && v <= 255 }

// CompilerVersion asks the verified compiler to emit its current source
// format. Only a version 1 probe triggers sing-box's upgrade command.
func CompilerVersion(compiler string) (int, error) {
	cmd := exec.Command(compiler, "rule-set", "upgrade", "stdin")
	cmd.Stdin = strings.NewReader(`{"version":1,"rules":[{"port":123}]}`)
	data, err := cmd.Output()
	if err != nil {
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
	if err := json.Unmarshal(fields[key], &version); err != nil || !validSourceVersion(version) {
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
	Invert          bool           `json:"invert,omitempty"`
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
	return decode(data, wantVersion, false)
}

// DecodeCompiled accepts the format selected by the official compiler for
// the matchers present in this file. Source inputs always require an exact match.
func DecodeCompiled(data []byte, sourceVersion int) (Document, error) {
	return decode(data, sourceVersion, true)
}

func decode(data []byte, wantVersion int, compiled bool) (Document, error) {
	if !validSourceVersion(wantVersion) {
		return Document{}, fmt.Errorf("invalid source rule-set version %d", wantVersion)
	}
	var d Document
	if err := json.Unmarshal(data, &d, json.RejectUnknownMembers(true)); err != nil {
		return Document{}, err
	}
	if compiled && (d.Version < 2 || d.Version > wantVersion) {
		return Document{}, fmt.Errorf("invalid compiled rule-set version %d for source %d", d.Version, wantVersion)
	}
	if !compiled && d.Version != wantVersion {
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
	return len(r.Domain) != 0 || len(r.DomainSuffix) != 0 || len(r.DomainKeyword) != 0 ||
		len(r.DomainRegex) != 0 || len(r.IPCIDR) != 0 || len(r.SourcePort) != 0 ||
		len(r.SourcePortRange) != 0 || len(r.Port) != 0 || len(r.PortRange) != 0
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
	if !validSourceVersion(doc.Version) {
		return nil, fmt.Errorf("invalid source rule-set version %d", doc.Version)
	}
	if err := doc.Validate(); err != nil {
		return nil, err
	}
	encoded, err := jsonv1.MarshalIndent(doc, "", "  ")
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
