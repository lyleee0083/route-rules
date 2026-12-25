// Package clangcidr validates and normalizes the IPv4-only Clang snapshots.
package clangcidr

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
)

// Normalize accepts only IPv4 prefixes and blank lines. Raw comments can
// contain private material even when they have no effect on the rules.
func Normalize(input io.Reader) ([]byte, error) {
	values := make(map[string]struct{})
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for line := 1; scanner.Scan(); line++ {
		value := strings.TrimSpace(scanner.Text())
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("line %d: expected an IPv4 CIDR", line)
		}
		values[prefix.Masked().String()] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read IPv4 CIDRs: %w", err)
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("no IPv4 CIDRs")
	}
	prefixes := make([]string, 0, len(values))
	for value := range values {
		prefixes = append(prefixes, value)
	}
	sort.Strings(prefixes)
	return []byte(strings.Join(prefixes, "\n") + "\n"), nil
}
