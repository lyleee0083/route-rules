// Package provenance validates the identity of pinned sources and build tools.
package provenance

import (
	"errors"
	"regexp"
)

var (
	mihomoAlpha = regexp.MustCompile(`^alpha-[a-f0-9]{7,40}$`)
	digest      = regexp.MustCompile(`^[a-f0-9]{64}$`)
	commitSHA   = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

func CheckSourceRevisions(revisions map[string]string) error {
	if len(revisions) != 2 || !commitSHA.MatchString(revisions["217_heidai"]) || !commitSHA.MatchString(revisions["aether_sailor"]) {
		return errors.New("expected full GitHub commits for 217_heidai and aether_sailor")
	}
	return nil
}

func MihomoAlpha(version string) bool { return mihomoAlpha.MatchString(version) }
func ValidDigest(value string) bool   { return digest.MatchString(value) }

func CheckTools(versions, digests map[string]string) error {
	if len(versions) != 1 || len(digests) != 1 {
		return errors.New("manifest must list only mihomo with its digest")
	}
	if !MihomoAlpha(versions["mihomo"]) {
		return errors.New("expected a commit-specific Mihomo Alpha version")
	}
	if !ValidDigest(digests["mihomo"]) {
		return errors.New("manifest is missing a valid mihomo SHA-256 digest")
	}
	return nil
}
