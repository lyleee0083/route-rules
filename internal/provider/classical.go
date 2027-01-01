// Package provider parses the classical rules in the fixed provider map.
package provider

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func addDomainMatcher(destination ruleset.Sets, kind, raw string) error {
	if kind != "domain_regex" && strings.Contains(raw, ",") {
		return fmt.Errorf("unexpected options in %s %q", kind, raw)
	}
	value, err := ruleset.Normalize(kind, raw)
	if err != nil {
		return err
	}
	destination.Add(kind, value)
	return nil
}

// AddClassicalYAML checks the source row count before expanding port lists.
func AddClassicalYAML(path string, destination ruleset.Sets) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !utf8.Valid(data) {
		return errors.New("invalid YAML encoding")
	}
	payload, rows, total := false, 0, -1
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		if lineNumber == 0 {
			raw = strings.TrimPrefix(raw, "\ufeff")
		}
		line := strings.TrimSpace(raw)
		if count, ok := strings.CutPrefix(line, "# TOTAL:"); ok {
			if payload || total != -1 {
				return fmt.Errorf("line %d: unexpected TOTAL header", lineNumber+1)
			}
			total, err = strconv.Atoi(strings.TrimSpace(count))
			if err != nil || total < 1 {
				return fmt.Errorf("line %d: invalid TOTAL header", lineNumber+1)
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !payload && line == "payload:" {
			payload = true
			continue
		}
		if !payload || !strings.HasPrefix(line, "- ") {
			return fmt.Errorf("line %d: unexpected YAML structure %q", lineNumber+1, line)
		}
		rows++
		line = strings.TrimSpace(line[2:])
		if strings.ContainsAny(line, "\"'") {
			return fmt.Errorf("line %d: expected a plain YAML matcher", lineNumber+1)
		}
		rawKind, rest, ok := strings.Cut(line, ",")
		if !ok {
			return fmt.Errorf("line %d: malformed matcher %q", lineNumber+1, line)
		}
		kind, value := strings.ToUpper(strings.TrimSpace(rawKind)), strings.TrimSpace(rest)
		switch kind {
		case "IP-CIDR6", "IP-CIDR":
			cidrValue, option, hasOption := strings.Cut(value, ",")
			if hasOption && strings.TrimSpace(option) != "no-resolve" {
				return fmt.Errorf("line %d: unsupported %s options %q", lineNumber+1, kind, option)
			}
			prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrValue))
			if err != nil || (kind == "IP-CIDR6") != prefix.Addr().Is6() {
				return fmt.Errorf("line %d: invalid %s %q", lineNumber+1, kind, value)
			}
			destination.Add("ip_cidr", prefix.Masked().String())
		case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX":
			if kind == "DOMAIN-SUFFIX" {
				value = strings.TrimPrefix(value, "+.")
			}
			if kind == "DOMAIN-REGEX" && strings.HasSuffix(value, ",no-resolve") {
				return fmt.Errorf("line %d: unsupported DOMAIN-REGEX option no-resolve", lineNumber+1)
			}
			matcher := strings.ReplaceAll(strings.ToLower(kind), "-", "_")
			if err := addDomainMatcher(destination, matcher, value); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		case "DST-PORT", "SRC-PORT":
			portType := "port"
			if kind == "SRC-PORT" {
				portType = "source_port"
			}
			if err := addPortValue(destination, portType, value); err != nil {
				return fmt.Errorf("line %d: %w", lineNumber+1, err)
			}
		default:
			return fmt.Errorf("line %d: unsupported Aethersailor rule %q", lineNumber+1, kind)
		}
	}
	if rows == 0 {
		return errors.New("missing or empty YAML payload")
	}
	if total != -1 && rows != total {
		return fmt.Errorf("YAML payload contains %d rules, expected %d", rows, total)
	}
	return nil
}

func addPortValue(destination ruleset.Sets, kind, value string) error {
	for part := range strings.SplitSeq(value, ",") {
		matcher := kind
		if strings.Contains(part, "-") {
			matcher += "_range"
		}
		normalized, err := ruleset.Normalize(matcher, part)
		if err != nil {
			return err
		}
		destination.Add(matcher, normalized)
	}
	return nil
}
