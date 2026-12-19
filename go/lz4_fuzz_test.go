package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/pierrec/lz4/v4"
)

func TestDecompressLZ4ImpossibleExpansion(t *testing.T) {
	raw := binary.BigEndian.AppendUint32(nil, maxBlob)
	raw = append(raw, 0) // The claim is within the limit but a single token cannot produce it.
	if got, err := decompressLZ4(raw, maxBlob); got != nil || err == nil || err.Error() != "oversize LZ4 block" {
		t.Fatalf("impossible expansion: got %d bytes, err %v; want oversize LZ4 block", len(got), err)
	}
}

func TestDecompressLZ4FinalMatch(t *testing.T) {
	// Python accepts this block even though the last match leaves no final literals.
	raw := lz4TestBlock(t, "00000020ee6162636465666768696a6b6c6d6e080000")
	if _, err := decompressLZ4(raw, 32); err == nil {
		t.Fatal("accepted match ending at the output end")
	}
}

// lz4ExtendedLengthBlock starts with three literals, then copies 274 bytes
// at offset three: offset == written and the match ends mid-period. Both
// the match and the 270 final literals use a length extension of [255, 0].
func lz4ExtendedLengthBlock() []byte {
	raw := binary.BigEndian.AppendUint32(nil, 3+274+270)
	raw = append(raw, 0x3f, 'a', 'b', 'c', 3, 0, 255, 0, 0xf0, 255, 0)
	return append(raw, bytes.Repeat([]byte("xyz"), 90)...)
}

func TestDecompressLZ4ExtendedLengths(t *testing.T) {
	want := append(bytes.Repeat([]byte("abc"), 92), 'a')
	want = append(want, bytes.Repeat([]byte("xyz"), 90)...)
	if got, err := decompressLZ4(lz4ExtendedLengthBlock(), len(want)); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("extended lengths: got %q, err %v; want %q", got, err, want)
	}
}

func FuzzDecompressLZ4(f *testing.F) {
	f.Add([]byte{})
	f.Add(lz4ExtendedLengthBlock())
	for _, seed := range []string{
		"0000000000",                   // canonical empty block
		"0000000001",                   // invalid empty token
		"000000021061",                 // size mismatch
		"0000000d136101005f6162636465", // minimal match, ignored final low nibble
		"0000000d136100005f6162636465", // zero offset
		"00000014f0ff",                 // truncated literal extension
		"000000191f610100ff",           // truncated match extension
		"00000020ee6162636465666768696a6b6c6d6e080000", // match leaves no final literals
		"0000ffff00", // impossible expansion within limit
	} {
		f.Add(lz4TestBlock(f, seed))
	}
	const limit = 1 << 16 // Bound allocation per fuzz iteration.
	f.Fuzz(func(t *testing.T, raw []byte) {
		original := bytes.Clone(raw)
		got, err := decompressLZ4(raw, limit)
		if !bytes.Equal(raw, original) {
			t.Fatal("input mutated")
		}
		if err != nil {
			if got != nil {
				t.Fatal("non-nil output with error")
			}
			return
		}
		if len(raw) < 5 || len(got) > limit || uint64(len(got)) != uint64(binary.BigEndian.Uint32(raw)) {
			t.Fatalf("accepted invalid output length %d", len(got))
		}
	})
}

func FuzzDecompressLZ4RoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("abcde"))
	f.Add(bytes.Repeat([]byte("abc"), 100))
	f.Fuzz(func(t *testing.T, plain []byte) {
		if len(plain) > 1<<16 {
			t.Skip("plaintext exceeds fuzz size limit")
		}
		// CompressBlockBound allows the reference compressor to emit even
		// incompressible data as a literal-only block.
		raw := make([]byte, 4+lz4.CompressBlockBound(len(plain)))
		binary.BigEndian.PutUint32(raw, uint32(len(plain)))
		var compressor lz4.Compressor
		n, err := compressor.CompressBlock(plain, raw[4:])
		if err != nil || n == 0 {
			t.Fatalf("reference compression failed: size %d, err %v", n, err)
		}
		got, err := decompressLZ4(raw[:4+n], len(plain))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round trip for %d bytes: got %d bytes, err %v", len(plain), len(got), err)
		}
	})
}

func lz4TestBlock(t testing.TB, h string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
