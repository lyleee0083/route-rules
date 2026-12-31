// Check retained upstream files for common credential formats before publication.
package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/lyleee0083/route-rules/internal/clang_cidr"
	"github.com/lyleee0083/route-rules/internal/path_check"
)

var patterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"private key", regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)},
	{"GitHub token", regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})`)},
	{"URL credentials", regexp.MustCompile(`(?i)https?://[^/[:space:]"'<>@]+@`)},
}

var sensitiveParameter = regexp.MustCompile(`(?i)(?:[?&]|\\u0026|\\u003f)(?:token|access_token|auth|authorization|password|passwd|secret|api_key|apikey|key|uuid|sig|signature|x-amz-credential|x-amz-signature|x-goog-signature)(?:=|\\u003d)([^&#[:space:]"']+)`)
var emptyFilterOperand = regexp.MustCompile(`^(?:\*|\$(?:~?third-party|document|subdocument|popup|image|script|xmlhttprequest|redirect=nooptext|stealth(?:=referrer|=useragent)?|all)(?:,third-party|,important|,xmlhttprequest|,stealth=referrer)*(?:,domain=[a-z0-9.-]+)?)$`)

// Reviewed whole-line SHA-256 values for six public URL patterns in
// adblockfilters.txt. A change to any literal operand requires review.
var reviewedFilters = map[string]bool{
	"f9ef6acabf406337e4dcd715129d6d1bb5f72de4fac49a2a7934da273a822592": true,
	"a918cd88adce3d09b7fe96faf464b16f4a361b818bfcb417e67ab52daced8ec4": true,
	"3f2cc9a209e2647403649f82582f893ea4dda396e1bc4aca2667bfa9995ee1b3": true,
	"01987f93c6dabd9f0e136d0b976bd2ede1e697e6e4a677b0e608428dffc72dce": true,
	"0c307fa908ef6beac6ed03fb48fdf17f21e9dbeae8230d21d7fded2e18bacf04": true,
	"9dbc3732c713124380a9f3f5314a4ccda79dbd37f5387606bbf18d731b51093d": true,
}

func main() {
	root := flag.String("root", "upstream", "Directory containing data and records")
	flag.Parse()
	if err := check(*root); err != nil {
		fmt.Fprintln(os.Stderr, "snapshot-privacy:", err)
		os.Exit(1)
	}
}

func check(root string) error {
	if err := pathcheck.CheckDirectory(root); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symbolic links are not allowed: %s", path)
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > 96<<20 {
			return fmt.Errorf("unsupported snapshot file: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if filepath.Base(filepath.Dir(path)) == "clang" {
			if _, err := clangcidr.Normalize(bytes.NewReader(data)); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
		for _, pattern := range patterns {
			if pattern.re.Match(data) {
				// Never print the matching material.
				return fmt.Errorf("%s contains a possible %s", path, pattern.name)
			}
		}
		isFilter := filepath.Base(filepath.Dir(path)) == "217_heidai" && filepath.Base(path) == "ad_block_filters.txt"
		if hasSensitiveParameter(data, isFilter) {
			return fmt.Errorf("%s contains a possible sensitive URL parameter", path)
		}
		return nil
	})
}

func hasSensitiveParameter(data []byte, isFilter bool) bool {
	if !isFilter {
		return sensitiveParameter.Match(data)
	}
	for line := range bytes.Lines(data) {
		line = bytes.TrimSuffix(line, []byte("\n"))
		for _, match := range sensitiveParameter.FindAllSubmatch(line, -1) {
			if emptyFilterOperand.Match(match[1]) && !bytes.HasPrefix(line, []byte("!")) && !bytes.Contains(line, []byte("://")) {
				continue
			}
			if !reviewedFilters[fmt.Sprintf("%x", sha256.Sum256(line))] {
				return true
			}
		}
	}
	return false
}
