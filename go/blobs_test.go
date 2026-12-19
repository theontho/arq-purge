package main

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"testing"
)

func TestLZ4Limits(t *testing.T) {
	if data, err := decompress(make([]byte, 5), 2, 0); err != nil || len(data) != 0 {
		t.Fatal("canonical empty block rejected")
	}
	for _, bad := range [][]byte{{}, {0, 0, 0, 0, 1}, {0, 0, 0, 0, 0, 0}, {0, 0, 0, 6, 0}, {0, 0, 0, 2, 0x10, 'a'}} {
		if _, err := decompress(bad, 2, 5); err == nil {
			t.Errorf("accepted invalid block %x", bad)
		}
	}
}

func TestARQOAuthentication(t *testing.T) {
	keys := &keyset{mac: make([]byte, 32), encryption: make([]byte, 32)}
	for _, raw := range [][]byte{[]byte("plaintext"), []byte("ARQO"), append([]byte("ARQO"), make([]byte, 128)...)} {
		original := bytes.Clone(raw)
		if _, err := keys.decrypt(raw); err == nil || !bytes.Equal(raw, original) {
			t.Error("invalid ARQO was accepted or decrypted")
		}
	}
}

func TestPhysicalClaims(t *testing.T) {
	s := store{plan: "plan", claims: make(map[physical]location), unpacked: map[string]bool{"standardobjects": true}}
	for _, path := range []string{"../other", "/wrong/treepacks/file", "/plan/standardobjects/file", "/plan/treepacks/../file", "/plan/treepacks//file"} {
		if _, err := s.claim(location{packed: true, path: path}); err == nil {
			t.Errorf("accepted %q", path)
		}
	}
	l := location{path: "/plan/treepacks/file", packed: true, length: 10}
	if _, err := s.claim(l); err != nil {
		t.Fatal(err)
	}
	l.id = "other"
	if _, err := s.claim(l); err == nil {
		t.Error("accepted conflicting claim")
	}
	l.offset = 9
	if _, err := s.claim(l); err != nil {
		t.Fatal(err)
	}
	if err := s.validateRanges(); err == nil {
		t.Error("accepted overlapping ranges")
	}
}

func TestLZ4Sequences(t *testing.T) {
	// The smallest independent match sequence has one literal, seven
	// matched bytes and five final literals. Ignore the final low nibble.
	block := []byte{0, 0, 0, 13, 0x13, 'a', 1, 0, 0x5f, 'a', 'b', 'c', 'd', 'e'}
	if got, err := decompress(block, 2, 13); err != nil || string(got) != "aaaaaaaaabcde" {
		t.Fatalf("boundary block: %q, %v", got, err)
	}
	block[6] = 0
	if _, err := decompress(block, 2, 13); err == nil {
		t.Error("accepted zero offset")
	}

	// Exercise both extended-length fields and an overlapping match.
	literals := bytes.Repeat([]byte("abc"), 90)
	raw := binary.BigEndian.AppendUint32(nil, 270+276+5)
	raw = append(raw, 0xff, 255, 0)
	raw = append(raw, literals...)
	raw = append(raw, 3, 0, 255, 2, 0x50, '1', '2', '3', '4', '5')
	want := append(bytes.Repeat([]byte("abc"), 182), "12345"...)
	if got, err := decompress(raw, 2, len(want)); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("extended block: %q, %v", got, err)
	}
}

func TestGzipMembers(t *testing.T) {
	var buf bytes.Buffer
	stream := gzip.NewWriter(&buf)
	if _, err := stream.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	member := buf.Bytes()
	padded := append(bytes.Clone(member), 0, 0, 0)
	for _, sep := range [][]byte{nil, {0, 0}} {
		raw := bytes.Join([][]byte{member, padded}, sep)
		if got, err := decompress(raw, 1, 6); err != nil || string(got) != "abcabc" {
			t.Fatalf("gzip members: %q, %v", got, err)
		}
		if _, err := decompress(raw, 1, 5); err == nil {
			t.Fatal("gzip limit not enforced across members")
		}
	}
	corrupt := bytes.Clone(member)
	corrupt[len(corrupt)-8] ^= 1
	for _, bad := range [][]byte{nil, {0}, append(padded, 1), member[:len(member)-1], corrupt} {
		if _, err := decompress(bad, 1, 6); err == nil {
			t.Errorf("accepted invalid gzip: %x", bad)
		}
	}
}
