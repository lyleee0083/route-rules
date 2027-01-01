// Verify and unpack the selected Linux AMD64 Mihomo Alpha release into a fresh file.
package main

import (
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/provenance"
)

func main() {
	archive := flag.String("archive", "", "Downloaded Mihomo gzip archive")
	digest := flag.String("sha256", "", "SHA-256 from the matching release asset")
	version := flag.String("version", "", "Recorded Mihomo Alpha version")
	output := flag.String("output", "", "New executable path")
	flag.Parse()
	if err := unpack(*archive, *digest, *version, *output); err != nil {
		fmt.Fprintln(os.Stderr, "release-check:", err)
		os.Exit(1)
	}
}

func unpack(path, digest, version, output string) error {
	if !provenance.MihomoAlpha(version) {
		return errors.New("unsupported Mihomo Alpha version")
	}
	f, err := pathcheck.OpenArchive(path, digest)
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer z.Close()
	// Read through EOF to validate the gzip trailer before publishing any bytes.
	const limit = 256 << 20
	data, err := io.ReadAll(io.LimitReader(z, limit+1))
	if err != nil || len(data) == 0 || len(data) > limit {
		return errors.New("invalid or oversized release payload")
	}
	// Mihomo is a single gzip stream. Ignore any embedded filename.
	if err := pathcheck.EnsureDirectory(filepath.Dir(output)); err != nil {
		return err
	}
	out, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	if err == nil {
		err = out.Chmod(0700)
	}
	if err = errors.Join(err, out.Close()); err != nil {
		os.Remove(output)
	}
	return err
}
