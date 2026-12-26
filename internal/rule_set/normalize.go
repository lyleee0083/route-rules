package ruleset

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Normalize returns the canonical value used for matching and deduplication.
func Normalize(typeName, raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("rule value must not be empty")
	}
	switch typeName {
	case "domain", "domain_suffix", "domain_keyword":
		value = strings.ToLower(value)
		if typeName != "domain_keyword" {
			value = strings.TrimSuffix(value, ".")
			if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
				return "", fmt.Errorf("invalid %s value %q", typeName, raw)
			}
		}
		if value == "" || strings.ContainsAny(value, "/:* @\t\r\n") {
			return "", fmt.Errorf("invalid %s value %q", typeName, raw)
		}
		return value, nil
	case "domain_regex":
		if _, err := regexp.Compile(value); err != nil {
			return "", fmt.Errorf("invalid domain_regex value %q: %w", raw, err)
		}
		return value, nil
	case "ip_cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("invalid ip_cidr value %q", raw)
		}
		if prefix.Addr().Is6() {
			return "", errors.New("IPv6 CIDR rule is disallowed; only the global ::/0 reject rule is generated")
		}
		return prefix.Masked().String(), nil
	case "port", "source_port":
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return "", fmt.Errorf("invalid port value %q (expected 1-65535)", raw)
		}
		return strconv.FormatUint(port, 10), nil
	case "port_range", "source_port_range":
		start, end, valid := ParsePortRange(strings.Replace(value, "-", ":", 1))
		if !valid {
			return "", fmt.Errorf("invalid %s value %q (expected ports 1-65535 with start <= end)", typeName, raw)
		}
		return fmt.Sprintf("%d:%d", start, end), nil
	default:
		return "", fmt.Errorf("unsupported matcher type %q", typeName)
	}
}

func ParsePortRange(value string) (int, int, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	start, startErr := strconv.ParseUint(parts[0], 10, 16)
	end, endErr := strconv.ParseUint(parts[1], 10, 16)
	return int(start), int(end), startErr == nil && endErr == nil && start >= 1 && end >= start
}
