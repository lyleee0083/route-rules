package geodata

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type Policy struct {
	DirectPortRanges []string            `json:"nonstandard_direct_port_ranges"`
	Exclusions       map[string][]string `json:"geosite_exclusions"`
	Direct           []string            `json:"direct"`
	Proxy            []string            `json:"proxy"`
	Downloads        map[string]string   `json:"downloads"`
}

func ReadPolicy(path string) (Policy, error) {
	var p Policy
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	err = jsonv2.Unmarshal(b, &p)
	return p, err
}

type Selection struct {
	BoundaryItems []string          `json:"-"`
	Remaining     map[string]int    `json:"covered_proxy_matchers,omitempty"`
	Raw           map[Item]struct{} `json:"-"`
	Exclusions    map[string]int    `json:"excluded_by_selector,omitempty"`
	Source        string            `json:"source"`
	Action        string            `json:"action"`
	Count         int               `json:"matcher_count"`
	SHA256        string            `json:"sha256"`
	Items         map[Item]struct{} `json:"-"`
}

type release struct {
	Tag    string            `json:"tag"`
	SHA256 map[string]string `json:"sha256"`
}
type Data struct {
	Release    release        `json:"release"`
	Categories map[string]int `json:"category_counts"`
	Selections []*Selection   `json:"mapped_categories"`
	records    map[string][]byte
}

var validSource = regexp.MustCompile(`^(GEOSITE:[a-z0-9!_.-]+(@[a-z0-9!_.-]+)?|GEOIP:[a-z0-9!_.-]+)$`)

func selections(p Policy) ([]*Selection, error) {
	seen := map[string]bool{}
	var result []*Selection
	for _, group := range []struct {
		action string
		refs   []string
	}{{"direct", p.Direct}, {"proxy", p.Proxy}} {
		for _, ref := range group.refs {
			if strings.HasPrefix(ref, "URL:") {
				continue
			}
			if !validSource.MatchString(ref) || seen[ref] {
				return nil, fmt.Errorf("invalid or duplicate Geo selector %q", ref)
			}
			seen[ref] = true
			result = append(result, &Selection{Source: ref, Action: group.action, Items: make(map[Item]struct{})})
		}
	}
	slices.SortFunc(result, func(a, b *Selection) int { return strings.Compare(a.Source, b.Source) })
	return result, nil
}

func Load(dir string, p Policy) (*Data, error) {
	selected, err := selections(p)
	if err != nil {
		return nil, err
	}
	d := &Data{Selections: selected, Categories: map[string]int{}, records: map[string][]byte{}}
	metadata, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(metadata, &d.Release); err != nil {
		return nil, err
	}
	if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(d.Release.Tag) || len(d.Release.SHA256) != 2 {
		return nil, errors.New("invalid Loyalsoldier release metadata")
	}
	for _, kind := range []string{"geosite", "geoip"} {
		name := kind + ".dat"
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != d.Release.SHA256[name] {
			return nil, fmt.Errorf("%s differs from release %s", name, d.Release.Tag)
		}
		if err := d.read(kind, data); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := applyBoundaries(selected, p.Exclusions); err != nil {
		return nil, err
	}
	for _, s := range d.Selections {
		canonical := make([]string, 0, len(s.Items))
		for item := range s.Items {
			canonical = append(canonical, item.Kind+":"+item.Value)
		}
		slices.Sort(canonical)
		b, err := json.Marshal(canonical)
		if err != nil {
			return nil, err
		}
		s.Count = len(canonical)
		s.SHA256 = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	d.records["geodata-content-snapshot.json"] = append(b, '\n')
	return d, nil
}

type row struct {
	Attributes []string `json:"attributes,omitempty"`
	Category   string   `json:"category"`
	CIDR       string   `json:"cidr,omitempty"`
	Type       string   `json:"type,omitempty"`
	Value      string   `json:"value,omitempty"`
}

func (d *Data) read(kind string, data []byte) error {
	entries, err := decode(data, []uint64{10}, 10)
	if err != nil {
		return err
	}
	wanted := map[string][]*Selection{}
	for _, s := range d.Selections {
		source, name, _ := strings.Cut(s.Source, ":")
		if source != strings.ToUpper(kind) {
			continue
		}
		category, _, _ := strings.Cut(name, "@")
		wanted[category] = append(wanted[category], s)
	}
	if len(wanted) == 0 {
		return errors.New("no mapped categories")
	}
	seen := map[string]bool{}
	var lines []string
	for _, entry := range entries[1] {
		f, err := decode(entry, []uint64{10, 18}, 18)
		if err != nil {
			return err
		}
		name, err := f.text(1)
		if err != nil {
			return err
		}
		name = strings.ToLower(name)
		if seen[name] {
			return fmt.Errorf("duplicate category %q", name)
		}
		seen[name] = true
		for i, raw := range f[2] {
			r := row{Category: name}
			var item Item
			eligible := true
			if kind == "geosite" {
				item, r.Attributes, err = domain(raw)
				if err != nil {
					return fmt.Errorf("%s domain %d: %w", name, i+1, err)
				}
				r.Type, r.Value = item.Kind, item.Value
			} else {
				prefix, err := cidr(raw)
				if err != nil {
					return fmt.Errorf("%s CIDR %d: %w", name, i+1, err)
				}
				r.CIDR = prefix.String()
				item = Item{"ip_cidr", r.CIDR}
				eligible = prefix.Addr().Is4()
			}
			b, err := json.Marshal(r)
			if err != nil {
				return err
			}
			lines = append(lines, string(b))
			if eligible {
				for _, s := range wanted[name] {
					_, attr, filtered := strings.Cut(s.Source, "@")
					if !filtered || slices.Contains(r.Attributes, attr) {
						s.Items[item] = struct{}{}
					}
				}
			}
		}
	}
	for category, group := range wanted {
		if !seen[category] {
			return fmt.Errorf("missing mapped category %q", category)
		}
		for _, s := range group {
			if len(s.Items) == 0 {
				return fmt.Errorf("%s has no usable matchers", s.Source)
			}
		}
	}
	slices.Sort(lines)
	d.records[kind+".jsonl"] = []byte(strings.Join(slices.Compact(lines), "\n") + "\n")
	d.Categories[kind] = len(seen)
	return nil
}

func (d *Data) WriteRecords(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for name, content := range d.records {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0644); err != nil {
			return err
		}
	}
	return nil
}

func (d *Data) CheckRecords(dir string) error {
	for name, want := range d.records {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if !bytes.Equal(b, want) {
			return fmt.Errorf("%s differs from decoded Loyalsoldier data and policy", name)
		}
	}
	return nil
}
