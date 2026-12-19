package main

import (
	"encoding/binary"
	"errors"
)

// Arq prepends the big-endian output size to a raw LZ4 block. Match
// offsets within the block itself are little-endian.
func decompressLZ4(raw []byte, limit int) ([]byte, error) {
	if len(raw) < 5 {
		return nil, errors.New("truncated LZ4 block")
	}
	size := int(binary.BigEndian.Uint32(raw))
	if size < 0 || size > limit {
		return nil, errors.New("oversize LZ4 block")
	}
	src := raw[4:]
	if size == 0 {
		if len(src) != 1 || src[0] != 0 {
			return nil, errors.New("invalid empty LZ4 block")
		}
		return nil, nil
	}
	// A raw LZ4 block cannot expand by more than 255 times.
	if size/255 > len(src) {
		return nil, errors.New("oversize LZ4 block")
	}
	// Both nibbles use the same variable-length extension when saturated.
	length := func(n byte) (int, bool) {
		total := int(n)
		if n == 15 {
			for {
				if len(src) == 0 || total > size {
					return 0, false
				}
				extra := src[0]
				src = src[1:]
				total += int(extra)
				if extra != 255 {
					break
				}
			}
		}
		return total, true
	}
	dst := make([]byte, size)
	written := 0
	for {
		token := src[0]
		src = src[1:]
		literals, ok := length(token >> 4)
		if !ok || literals > len(src) || literals > size-written {
			return nil, errors.New("invalid LZ4 literal length")
		}
		written += copy(dst[written:], src[:literals])
		src = src[literals:]
		if len(src) == 0 {
			// A final sequence has no offset, so its low nibble is ignored.
			if written != size {
				return nil, errors.New("LZ4 length mismatch")
			}
			return dst, nil
		}
		// The LZ4 block format requires the last match to start at least 12
		// bytes before the output end and leave at least five final literals.
		if len(src) < 2 || size-written < 12 {
			return nil, errors.New("invalid LZ4 match position")
		}
		offset := int(binary.LittleEndian.Uint16(src))
		src = src[2:]
		if offset == 0 || offset > written {
			return nil, errors.New("invalid LZ4 offset")
		}
		match, ok := length(token & 15)
		match += 4
		if !ok || match > size-written-5 || len(src) == 0 {
			return nil, errors.New("invalid LZ4 match length")
		}
		// Matches may overlap. Each copy extends the available source prefix.
		start, end := written-offset, written+match
		for written < end {
			written += copy(dst[written:end], dst[start:written])
		}
	}
}
