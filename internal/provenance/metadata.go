// Package provenance validates the identity of pinned sources and build tools.
package provenance

import (
	"errors"
	"fmt"
	"regexp"
)

var (
	singBoxBeta = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-beta\.[0-9]+$`)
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

func checkVersions(singBox, mihomo string) error {
	if !SingBoxBeta(singBox) || !MihomoAlpha(mihomo) {
		return errors.New("expected a numbered sing-box Beta and a commit-specific Mihomo Alpha")
	}
	return nil
}

func SingBoxBeta(version string) bool { return singBoxBeta.MatchString(version) }
func MihomoAlpha(version string) bool { return mihomoAlpha.MatchString(version) }
func ValidDigest(value string) bool   { return digest.MatchString(value) }

func CheckTools(versions, digests map[string]string) error {
	if len(versions) != 2 || len(digests) != 2 {
		return errors.New("manifest must list exactly sing-box and mihomo with their digests")
	}
	if err := checkVersions(versions["sing-box"], versions["mihomo"]); err != nil {
		return err
	}
	for _, name := range []string{"sing-box", "mihomo"} {
		if !ValidDigest(digests[name]) {
			return fmt.Errorf("manifest is missing a valid %s SHA-256 digest", name)
		}
	}
	return nil
}
