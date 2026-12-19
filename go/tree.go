package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const maxLocation = 1_000_000_000

type location struct {
	id, path               string
	packed, large, stretch bool
	offset, length         uint64
	compression            uint32
}

type node struct {
	tree            *location
	data, xattrs    []location
	acl             *location
	size, files     uint64
	deleted, sparse bool
	mode            uint32
}

type child struct {
	name string
	node node
}

type tree struct {
	version  uint32
	children []child
}

// The first wire error sticks. Subsequent reads return zero values, so no
// length or count from a failed read can drive a slice or allocation.
type reader struct {
	raw []byte
	err error
}

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *reader) take(n uint64) []byte {
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.raw)) {
		r.fail(io.ErrUnexpectedEOF)
		return nil
	}
	b := r.raw[:n]
	r.raw = r.raw[n:]
	return b
}

func (r *reader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *reader) boolean() bool {
	b := r.take(1)
	if b == nil {
		return false
	}
	if b[0] > 1 {
		r.fail(errors.New("invalid boolean"))
	}
	return b[0] == 1
}

func (r *reader) count() uint64 {
	n := r.u64()
	if n > 1_000_000 || n > uint64(len(r.raw)) {
		r.fail(errors.New("invalid array count"))
		return 0
	}
	return n
}

func (r *reader) data() []byte { return r.take(r.u64()) }

func (r *reader) text(required bool) string {
	if !r.boolean() {
		if required {
			r.fail(errors.New("missing required string"))
		}
		return ""
	}
	b := r.data()
	if !utf8.Valid(b) {
		r.fail(errors.New("invalid UTF-8"))
	}
	return string(b)
}

func (r *reader) finish() error {
	if len(r.raw) != 0 {
		r.fail(errors.New("trailing bytes"))
	}
	return r.err
}

func (r *reader) location(version uint32) location {
	l := location{id: r.text(true), packed: r.boolean()}
	if version >= 2 {
		l.large = r.boolean()
	}
	l.path = r.text(false)
	l.offset = r.u64()
	l.length = r.u64()
	l.stretch = r.boolean()
	l.compression = r.u32()
	if l.offset > maxLocation || l.length > maxLocation || l.compression > 2 {
		r.fail(errors.New("invalid blob location"))
	}
	return l
}

func (r *reader) locations(version uint32) []location {
	var out []location
	for range r.count() {
		l := r.location(version)
		if r.err != nil {
			break
		}
		out = append(out, l)
	}
	return out
}

func (r *reader) node(version uint32) node {
	var n node
	if r.boolean() {
		l := r.location(version)
		n.tree = &l
	}
	r.u32() // computer OS
	n.data = r.locations(version)
	if r.boolean() {
		l := r.location(version)
		n.acl = &l
	}
	n.xattrs = r.locations(version)
	n.size = r.u64()
	n.files = r.u64()
	r.take(6 * 8) // modification, change, creation times
	r.text(false)
	r.text(false) // user, group
	n.deleted = r.boolean()
	r.take(4 + 8) // device, inode
	n.mode = r.u32()
	r.take(6 * 4) // links, uid, gid, rdev, flags, Windows attrs
	if version >= 2 {
		r.u32()     // reparse tag
		r.boolean() // directory flag
	}
	if version == 4 {
		r.take(2*8 + 4) // added time and document ID
		r.boolean()     // has document ID
		n.sparse = r.boolean()
		r.u64()                // sparse logical size
		r.take(r.count() * 16) // pairs of sparse hole offsets and lengths
	}
	return n
}

func decodeTree(raw []byte) (tree, error) {
	if len(raw) > maxBlob {
		return tree{}, errors.New("oversize tree")
	}
	r := reader{raw: raw}
	t := tree{version: r.u32()}
	if t.version < 1 || t.version > 4 {
		return tree{}, fmt.Errorf("invalid tree version %d", t.version)
	}
	seen := make(map[string]bool)
	for range r.count() {
		name := r.text(true)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || seen[name] {
			r.fail(errors.New("invalid or duplicate child name"))
			break
		}
		seen[name] = true
		n := r.node(t.version)
		if r.err != nil {
			break
		}
		t.children = append(t.children, child{name, n})
	}
	if err := r.finish(); err != nil {
		return tree{}, fmt.Errorf("tree v%d: %w", t.version, err)
	}
	return t, nil
}
