package pathcheck

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// OpenArchive returns the same bounded file that was verified, rewound for
// decoding. The caller supplies the digest from the producer and closes it.
func OpenArchive(path, digest string) (*os.File, error) {
	const limit = 512 << 20
	if err := CheckDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, errors.New("expected a bounded regular archive")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil || n != info.Size() || fmt.Sprintf("%x", h.Sum(nil)) != digest {
		f.Close()
		return nil, errors.New("archive does not match the producer SHA-256")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
