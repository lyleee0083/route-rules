package policy

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Map is the shared policy for index review, upstream import and data verification.
type Map struct {
	SchemaVersion         int                 `json:"schema_version"`
	Precedence            []string            `json:"precedence"`
	ActionPriority        []string            `json:"action_priority"`
	DestinationPortDirect []uint16            `json:"destination_port_direct"`
	Direct                []string            `json:"direct"`
	Proxy                 []string            `json:"proxy"`
	Fallback              []string            `json:"fallback"`
	DirectPortRanges      []string            `json:"nonstandard_direct_port_ranges"`
	Exclusions            map[string][]string `json:"geosite_exclusions"`
	Downloads             map[string]string   `json:"downloads"`
}

func Read(path string) (Map, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Map{}, err
	}
	var value Map
	if err := jsonv2.Unmarshal(data, &value, jsonv2.RejectUnknownMembers(true)); err != nil {
		return Map{}, err
	}
	if value.SchemaVersion != 1 || value.Direct == nil || value.Proxy == nil || value.Exclusions == nil {
		return Map{}, fmt.Errorf("%s: unsupported or incomplete policy map", path)
	}
	if err := validatePolicyPriority(value); err != nil {
		return Map{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := DirectPortExclusions(value.DirectPortRanges); err != nil {
		return Map{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := validateDownloadOrigins(value); err != nil {
		return Map{}, fmt.Errorf("%s: %w", path, err)
	}
	return value, nil
}

// DirectPortExclusions returns the complement as inclusive sing-box ranges.
func DirectPortExclusions(ranges []string) ([]string, error) {
	if len(ranges) == 0 {
		return nil, errors.New("nonstandard_direct_port_ranges must be a nonempty array")
	}
	var excluded []string
	next := 1
	for _, value := range ranges {
		low, high, ok := strings.Cut(value, "-")
		start, e1 := strconv.Atoi(low)
		end, e2 := strconv.Atoi(high)
		if !ok || e1 != nil || e2 != nil || start < next || end < start || end > 65535 {
			return nil, fmt.Errorf("invalid or overlapping direct port range %q", value)
		}
		if next < start {
			excluded = append(excluded, fmt.Sprintf("%d:%d", next, start-1))
		}
		next = end + 1
	}
	if next <= 65535 {
		excluded = append(excluded, fmt.Sprintf("%d:65535", next))
	}
	return excluded, nil
}

func validatePolicyPriority(mapping Map) error {
	precedence := append([]string{"global-ipv6-reject"}, Groups()...)
	precedence = append(precedence, "default-proxy")
	if !slices.Equal(mapping.Precedence, precedence) {
		return fmt.Errorf("policy precedence must be %v", precedence)
	}
	if !slices.Equal(mapping.ActionPriority, actions) {
		return errors.New("action_priority must be reject, direct, proxy")
	}
	if len(mapping.DestinationPortDirect) != 1 || mapping.DestinationPortDirect[0] != 123 {
		return errors.New("destination_port_direct must contain only 123")
	}
	return nil
}

// PayloadNames lists the canonical files staged by the sync workflow.
func PayloadNames() []string {
	return []string{
		"Custom_Direct_Domain.mrs",
		"Custom_Direct_Classical_IP.yaml",
		"Custom_Port_Direct.yaml",
		"Custom_Proxy_Classical_IP.yaml",
		"Custom_Proxy_Domain.mrs",
		"Steam_CDN_Classical.yaml",
	}
}

func validateDownloadOrigins(policy Map) error {
	if !slices.Equal(policy.Fallback, []string{"FINAL"}) {
		return errors.New("fallback must contain only FINAL")
	}
	const cdn = "URL:https://cdn.jsdelivr.net/gh/Aethersailor/Custom_OpenClash_Rules@main/rule/"
	const raw = "https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/"
	expected := make(map[string]string)
	for _, name := range PayloadNames() {
		expected[cdn+name] = raw + name
	}
	seen := make(map[string]bool)
	for _, sources := range [][]string{policy.Direct, policy.Proxy} {
		for _, source := range sources {
			if seen[source] || source == "FINAL" {
				return fmt.Errorf("duplicate or conflicting action for %q", source)
			}
			seen[source] = true
			if !strings.HasPrefix(source, "URL:") {
				if !strings.HasPrefix(source, "GEOSITE:") && !strings.HasPrefix(source, "GEOIP:") {
					return fmt.Errorf("unsupported policy source %q", source)
				}
				continue
			}
			origin, ok := expected[source]
			if !ok || policy.Downloads[source] != origin {
				return fmt.Errorf("missing or mismatched GitHub origin for %q", source)
			}
		}
	}
	for ref := range expected {
		if !seen[ref] {
			return fmt.Errorf("missing canonical source %q", ref)
		}
	}
	for ref := range policy.Downloads {
		if !seen[ref] || !strings.HasPrefix(ref, cdn) {
			return fmt.Errorf("unused download mapping for %q", ref)
		}
	}
	return nil
}
