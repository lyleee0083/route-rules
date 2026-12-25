package clangcidr

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	got, err := Normalize(strings.NewReader("\n198.51.100.1/24\r\n192.0.2.0/24\n198.51.100.0/24\n"))
	if err != nil || string(got) != "192.0.2.0/24\n198.51.100.0/24\n" {
		t.Fatalf("Normalize = %q, %v", got, err)
	}
}

func TestNormalizeRejectsNonPrefixesWithoutDisclosure(t *testing.T) {
	for _, input := range []string{
		"",
		"2001:db8::/32\n",
		"192.0.2.0/24\n# synthetic-private-value\n",
		"192.0.2.0/24\nhttps://example.org/synthetic-private-value\n",
		"192.0.2.0/24\n" + strings.Repeat("x", 4*1024*1024+1),
	} {
		if _, err := Normalize(strings.NewReader(input)); err == nil || strings.Contains(err.Error(), "synthetic-private-value") {
			t.Fatal("expected a redacted validation error")
		}
	}
}
