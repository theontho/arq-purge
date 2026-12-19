package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

const (
	maxBlob   = 512 << 20
	maxRecord = 64 << 20
)

func decompress(raw []byte, kind uint32, limit int) ([]byte, error) {
	limit = min(limit, maxBlob)
	switch kind {
	case 0:
		if len(raw) > limit {
			return nil, errors.New("oversize blob")
		}
		return raw, nil
	case 1:
		return decompressGzip(raw, limit)
	case 2:
		return decompressLZ4(raw, limit)
	default:
		return nil, errors.New("invalid compression")
	}
}

func decompressGzip(raw []byte, limit int) ([]byte, error) {
	input := bytes.NewBuffer(raw)
	var output bytes.Buffer
	var stream gzip.Reader
	for {
		if err := stream.Reset(input); err != nil {
			return nil, err
		}
		// Read through the checksum of one member, then skip only padding.
		// Trimming the original input could remove zeros from the trailer.
		stream.Multistream(false)
		_, err := output.ReadFrom(io.LimitReader(&stream, int64(limit-output.Len())+1))
		closeErr := stream.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if output.Len() > limit {
			return nil, errors.New("oversize blob")
		}
		for input.Len() > 0 && input.Bytes()[0] == 0 {
			input.Next(1)
		}
		if input.Len() == 0 {
			return output.Bytes(), nil
		}
	}
}

type physical struct {
	path           string
	offset, length uint64
}

type store struct {
	root     *os.Root
	plan     string
	keys     *keyset
	idType   int
	unpacked map[string]bool
	claims   map[physical]location
	sizes    map[physical]uint64
}

func isPack(name string) bool {
	return name == "treepacks" || name == "blobpacks" || name == "largeblobpacks"
}

// Check the full descriptor before consulting either the data or tree cache.
// Standalone objects always use the whole file, ignoring wire offset and length.
func (s *store) claim(l location) (physical, error) {
	parts := strings.Split(l.path, "/")
	if len(parts) < 4 || parts[0] != "" || parts[1] != s.plan ||
		(l.packed && !isPack(parts[2])) || (!l.packed && !s.unpacked[parts[2]]) {
		return physical{}, errors.New("invalid storage path or namespace")
	}
	for _, p := range parts[1:] {
		if !component(p) {
			return physical{}, errors.New("unsafe storage component")
		}
	}
	if !l.packed {
		l.offset = 0
		l.length = 0
	}
	key := physical{l.path, l.offset, l.length}
	if previous, ok := s.claims[key]; ok && previous != l {
		return physical{}, errors.New("conflicting blob descriptors")
	}
	s.claims[key] = l
	return key, nil
}

func (s *store) validateRanges() error {
	packs := make(map[string][]physical)
	for k := range s.claims {
		if k.length > 0 {
			packs[k.path] = append(packs[k.path], k)
		}
	}
	for _, ranges := range packs {
		slices.SortFunc(ranges, func(a, b physical) int { return int(a.offset) - int(b.offset) })
		for i := 1; i < len(ranges); i++ {
			if ranges[i-1].offset+ranges[i-1].length > ranges[i].offset {
				return errors.New("overlapping pack ranges")
			}
		}
	}
	return nil
}

func (s *store) plaintext(key physical) ([]byte, error) {
	loc := s.claims[key]
	raw, err := readFile(s.root, key.path[1:], key.offset, key.length, loc.packed, maxLocation)
	if err != nil {
		return nil, err
	}
	raw, err = s.keys.decrypt(raw)
	if err != nil {
		return nil, err
	}
	plain, err := decompress(raw, loc.compression, maxBlob)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if s.idType == 1 {
		h = sha1.New() // Legacy identifier, never used for authentication.
	}
	if s.keys != nil {
		h.Write(s.keys.salt)
	}
	h.Write(plain)
	if hex.EncodeToString(h.Sum(nil)) != loc.id {
		return nil, fmt.Errorf("blob identifier mismatch in %s", key.path)
	}
	return plain, nil
}

func (s *store) size(l location) (uint64, error) {
	k, err := s.claim(l)
	if err != nil {
		return 0, err
	}
	if size, ok := s.sizes[k]; ok {
		return size, nil
	}
	data, err := s.plaintext(k)
	if err != nil {
		return 0, err
	}
	size := uint64(len(data))
	s.sizes[k] = size
	return size, nil
}

func (s *store) checkData(n node) error {
	var total uint64
	for _, l := range n.data {
		size, err := s.size(l)
		if err != nil {
			return err
		}
		total += size
	}
	if n.tree == nil && !n.sparse && !n.deleted && n.mode&0170000 != 0120000 && total != n.size {
		return errors.New("regular file size mismatch")
	}
	if n.acl != nil {
		if _, err := s.size(*n.acl); err != nil {
			return err
		}
	}
	for _, l := range n.xattrs {
		if _, err := s.size(l); err != nil {
			return err
		}
	}
	return nil
}
