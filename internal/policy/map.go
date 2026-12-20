package policy

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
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
	if value.SchemaVersion != 1 || value.Direct == nil || value.Proxy == nil || value.Exclusions == nil || len(value.DirectPortRanges) == 0 {
		return Map{}, fmt.Errorf("%s: unsupported or incomplete policy map", path)
	}
	if err := validatePolicyPriority(value); err != nil {
		return Map{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := validateDownloadOrigins(value); err != nil {
		return Map{}, fmt.Errorf("%s: %w", path, err)
	}
	return value, nil
}

func validatePolicyPriority(mapping Map) error {
	precedence := append([]string{"global-ipv6-reject"}, Groups()...)
	precedence = append(precedence, "default-proxy")
	if !slices.Equal(mapping.Precedence, precedence) {
		return fmt.Errorf("policy precedence must be %v", precedence)
	}
	if !slices.Equal(mapping.ActionPriority, []string{"reject", "direct", "proxy"}) {
		return errors.New("action_priority must be reject, direct, proxy")
	}
	if len(mapping.DestinationPortDirect) != 1 || mapping.DestinationPortDirect[0] != 123 {
		return errors.New("destination_port_direct must contain only 123")
	}
	return nil
}

func validateDownloadOrigins(policy Map) error {
	if !slices.Equal(policy.Fallback, []string{"FINAL"}) {
		return errors.New("fallback must contain only FINAL")
	}
	const cdn = "URL:https://cdn.jsdelivr.net/gh/"
	seen := make(map[string]bool)
	for _, sources := range [][]string{policy.Direct, policy.Proxy} {
		for _, source := range sources {
			if seen[source] || source == "FINAL" {
				return fmt.Errorf("duplicate or conflicting action for %q", source)
			}
			seen[source] = true
			if !strings.HasPrefix(source, "URL:") {
				continue
			}
			repo, file, ok := strings.Cut(strings.TrimPrefix(source, cdn), "@")
			if !strings.HasPrefix(source, cdn) || !ok || policy.Downloads[source] != "https://raw.githubusercontent.com/"+repo+"/"+file {
				return fmt.Errorf("missing or mismatched GitHub origin for %q", source)
			}
		}
	}
	for ref := range policy.Downloads {
		if !seen[ref] || !strings.HasPrefix(ref, cdn) {
			return fmt.Errorf("unused download mapping for %q", ref)
		}
	}
	return nil
}
