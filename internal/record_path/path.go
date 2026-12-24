package recordpath

import (
	"path/filepath"
	"strings"
)

// ForSource returns the repository record name for a canonical upstream payload.
func ForSource(sourceName string) string {
	stem := strings.TrimSuffix(filepath.Base(sourceName), filepath.Ext(sourceName))
	return strings.ToLower(stem) + ".json"
}

// PayloadSnapshotName maps the canonical Aethersailor filename to its stored name.
// The caller must obtain sourceName from the validated fixed policy.
func PayloadSnapshotName(sourceName string) string {
	return strings.ToLower(sourceName)
}
