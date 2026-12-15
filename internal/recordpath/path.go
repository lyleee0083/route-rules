package recordpath

import (
	"path/filepath"
	"strings"
)

// ForSource returns a lowercase, hyphenated JSON filename for a source file.
func ForSource(sourceName string) string {
	stem := strings.TrimSuffix(filepath.Base(sourceName), filepath.Ext(sourceName))
	stem = strings.ToLower(strings.ReplaceAll(stem, "_", "-"))
	return stem + ".json"
}
