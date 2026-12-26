// Verify and unpack the selected Linux AMD64 build tool into a fresh file.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/lyleee0083/route-rules/internal/path_check"
)

func main() {
	archive := flag.String("archive", "", "Downloaded tool archive")
	digest := flag.String("sha256", "", "SHA-256 from the matching release asset")
	version := flag.String("version", "", "Recorded Beta or Alpha version")
	output := flag.String("output", "", "New executable path")
	flag.Parse()
	if err := unpack(*archive, *digest, *version, *output); err != nil {
		fmt.Fprintln(os.Stderr, "release-check:", err)
		os.Exit(1)
	}
}

func unpack(path, digest, version, output string) error {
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
	switch {
	case regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-beta\.[0-9]+$`).MatchString(version):
		data, err = compiler(data, "sing-box-"+version+"-linux-amd64")
		if err != nil {
			return err
		}
	case regexp.MustCompile(`^alpha-[0-9a-f]{7,40}$`).MatchString(version):
		// Mihomo is a single gzip stream. Ignore any embedded filename.
	default:
		return errors.New("unsupported tool version")
	}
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

// Only the compiler is needed. Check the complete layout before writing it.
func compiler(data []byte, root string) ([]byte, error) {
	input := bytes.NewReader(data)
	r := tar.NewReader(input)
	seen := map[string]bool{}
	var executable []byte
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if seen[h.Name] {
			return nil, errors.New("duplicate release entry")
		}
		seen[h.Name] = true
		switch h.Name {
		case root + "/":
			if h.Typeflag != tar.TypeDir {
				return nil, errors.New("invalid release directory")
			}
		case root + "/sing-box", root + "/LICENSE", root + "/libcronet.so":
			if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > 128<<20 {
				return nil, errors.New("invalid release file")
			}
			if h.Name == root+"/sing-box" {
				executable, err = io.ReadAll(io.LimitReader(r, (128<<20)+1))
				if err != nil || len(executable) > 128<<20 || int64(len(executable)) != h.Size {
					return nil, errors.New("invalid compiler payload")
				}
			}
		default:
			return nil, errors.New("unexpected release entry")
		}
	}
	if len(executable) == 0 || len(bytes.Trim(data[len(data)-input.Len():], "\x00")) != 0 {
		return nil, errors.New("missing compiler or unexpected trailing data")
	}
	return executable, nil
}
