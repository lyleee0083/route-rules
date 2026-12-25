// Package mrsdomain reads the domain trie in a Mihomo MRS snapshot.
package mrsdomain

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

const (
	maxSize  = 32 << 20
	maxNodes = 1_000_000
)

type Matcher struct {
	Kind  string
	Value string
}

// Read decodes exact and suffix domain matchers without running a converter.
// The size and depth limits also bound work on untrusted snapshots.
func Read(path string) ([]Matcher, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	compressed, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(compressed) > maxSize {
		return nil, fmt.Errorf("%s: cannot read bounded MRS input: %v", path, err)
	}
	decoder, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderMaxMemory(64<<20), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	data, err := io.ReadAll(io.LimitReader(decoder, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, fmt.Errorf("%s: cannot decode bounded MRS input: %v", path, err)
	}
	matchers, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return matchers, nil
}

func decode(data []byte) ([]Matcher, error) {
	if len(data) < 22 || !bytes.Equal(data[:5], []byte{'M', 'R', 'S', 1, 0}) ||
		binary.BigEndian.Uint64(data[5:13]) == 0 || binary.BigEndian.Uint64(data[13:21]) != 0 || data[21] != 1 {
		return nil, errors.New("unsupported MRS domain header")
	}
	r := bytes.NewReader(data[22:])
	readLength := func() (int, error) {
		var n uint64
		if err := binary.Read(r, binary.BigEndian, &n); err != nil || n == 0 || n > maxSize {
			return 0, errors.New("invalid MRS section length")
		}
		return int(n), nil
	}
	readWords := func(limit int) ([]uint64, error) {
		n, err := readLength()
		if err != nil || n > limit || n > r.Len()/8 {
			return nil, errors.New("invalid MRS bitmap length")
		}
		words := make([]uint64, n)
		return words, binary.Read(r, binary.BigEndian, words)
	}
	leaves, err := readWords((maxNodes + 63) / 64)
	if err != nil {
		return nil, err
	}
	bits, err := readWords((2*maxNodes + 63) / 64)
	if err != nil {
		return nil, err
	}
	n, err := readLength()
	if err != nil || n > maxNodes || n != r.Len() {
		return nil, errors.New("invalid MRS label length or trailing data")
	}
	labels := make([]byte, n)
	if _, err := io.ReadFull(r, labels); err != nil {
		return nil, err
	}
	bit := func(words []uint64, i int) bool {
		return i >= 0 && i/64 < len(words) && words[i/64]&(uint64(1)<<uint(i%64)) != 0
	}
	type node struct {
		parent int32
		label  byte
		depth  uint16
	}
	nodes := []node{{parent: -1}}
	bitIndex, labelIndex, keyBytes := 0, 0, 0
	keys := make(map[string]bool)
	for i := 0; i < len(nodes); i++ {
		if i >= len(leaves)*64 || bitIndex >= len(bits)*64 {
			return nil, errors.New("truncated MRS trie")
		}
		if bit(leaves, i) {
			keyBytes += int(nodes[i].depth)
			if keyBytes > maxSize {
				return nil, errors.New("MRS domain patterns exceed the size limit")
			}
			path := make([]byte, int(nodes[i].depth))
			for j, pos := i, len(path)-1; j != 0; j, pos = int(nodes[j].parent), pos-1 {
				path[pos] = nodes[j].label
			}
			if !utf8.Valid(path) {
				return nil, errors.New("invalid MRS domain encoding")
			}
			runes := []rune(string(path))
			for a, b := 0, len(runes)-1; a < b; a, b = a+1, b-1 {
				runes[a], runes[b] = runes[b], runes[a]
			}
			key := strings.ToLower(string(runes))
			if strings.HasPrefix(key, "+.") {
				key = key[1:]
			}
			if key == "" || strings.ContainsAny(key, "+*/: @\t\r\n") {
				return nil, errors.New("unsupported MRS domain pattern")
			}
			keys[key] = true
		}
		var previous byte
		first := true
		for !bit(bits, bitIndex) {
			if bitIndex >= len(bits)*64 || labelIndex >= len(labels) || len(nodes) >= maxNodes || nodes[i].depth >= 1024 {
				return nil, errors.New("invalid MRS trie edges")
			}
			label := labels[labelIndex]
			if !first && label <= previous {
				return nil, errors.New("unordered MRS trie edges")
			}
			previous, first = label, false
			nodes = append(nodes, node{int32(i), label, nodes[i].depth + 1})
			labelIndex++
			bitIndex++
		}
		bitIndex++
	}
	if labelIndex != len(labels) || len(keys) == 0 {
		return nil, errors.New("incomplete MRS trie")
	}
	for i := bitIndex; i < len(bits)*64; i++ {
		if bit(bits, i) {
			return nil, errors.New("extra MRS trie nodes")
		}
	}
	for i := len(nodes); i < len(leaves)*64; i++ {
		if bit(leaves, i) {
			return nil, errors.New("extra MRS trie leaves")
		}
	}
	result := make([]Matcher, 0, len(keys))
	for key := range keys {
		if strings.HasPrefix(key, ".") {
			domain := strings.TrimPrefix(key, ".")
			// A leading dot alone excludes the apex. The current record format
			// represents suffixes including the apex, so reject that conversion.
			if !keys[domain] {
				return nil, errors.New("unsupported subdomain-only MRS pattern")
			}
			result = append(result, Matcher{"domain_suffix", domain})
		} else if !keys["."+key] {
			result = append(result, Matcher{"domain", key})
		}
	}
	return result, nil
}
