package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDecodeTreeStrict(t *testing.T) {
	// One v4 file named x, with all optional fields absent. The fixed-size
	// portions are 129 bytes in v1, five reparse bytes and 38 v4 bytes.
	header := binary.BigEndian.AppendUint32(nil, 4)
	header = binary.BigEndian.AppendUint64(header, 1)
	entry := binary.BigEndian.AppendUint64([]byte{1}, 1)
	entry = append(entry, 'x')
	entry = append(entry, make([]byte, 129+5+38)...)
	raw := append(header, entry...)
	tr, err := decodeTree(raw)
	if err != nil || len(tr.children) != 1 || tr.children[0].name != "x" {
		t.Fatalf("valid tree: %+v, %v", tr, err)
	}
	for i := range raw {
		if _, err := decodeTree(raw[:i]); err == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
	for _, test := range []struct {
		name  string
		at    int
		value byte
	}{
		{"version", 3, 5}, {"count", 4, 1}, {"presence", 12, 2}, {"oversize string", 13, 0xff}, {"invalid utf8", 21, 0xff}, {"slash", 21, '/'}, {"dot", 21, '.'},
		{"isTree", 22, 2}, {"reparse boolean", 22 + 129 + 4, 2}, {"sparse boolean", 22 + 129 + 5 + 21, 2}, {"holes", len(raw) - 1, 1},
	} {
		b := bytes.Clone(raw)
		b[test.at] = test.value
		if _, err := decodeTree(b); err == nil {
			t.Errorf("accepted invalid %s", test.name)
		}
	}
	if _, err := decodeTree(append(raw, 0)); err == nil {
		t.Error("accepted trailing byte")
	}
	duplicate := append(raw, entry...)
	duplicate[11] = 2
	if _, err := decodeTree(duplicate); err == nil {
		t.Error("accepted duplicate name")
	}
}

func TestLocationBounds(t *testing.T) {
	// v2: present empty identifier, two flags, absent path, offset, length,
	// stretch flag and compression.
	for _, index := range []int{9, 10, 11, 12, 20, 28, 32} {
		raw := make([]byte, 33)
		raw[0] = 1
		raw[index] = 3
		r := reader{raw: raw}
		r.location(2)
		if r.finish() == nil {
			t.Errorf("accepted malformed location at %d", index)
		}
	}
}
