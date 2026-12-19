package main

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

type timestamp struct {
	value float64
	wire  jsontext.Value
}

func parseDate(raw jsontext.Value) (timestamp, error) {
	if raw.Kind() != jsontext.KindNumber {
		return timestamp{}, errors.New("invalid snapshot date")
	}
	text := string(raw)
	v, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return timestamp{}, err
	}
	if strings.ContainsAny(text, ".eE") {
		// Match Python's repr of floating point dates, including integral floats.
		if a := math.Abs(v); a >= 1e16 || (a != 0 && a < 1e-4) {
			text = strconv.FormatFloat(v, 'e', -1, 64)
		} else {
			text = strconv.FormatFloat(v, 'f', -1, 64)
			if !strings.Contains(text, ".") {
				text += ".0"
			}
		}
	} else if text == "-0" {
		text = "0"
	}
	return timestamp{v, jsontext.Value(text)}, nil
}

type removal struct {
	path, rule   string
	dir, deleted bool
	size, files  uint64
}

type reportKey struct {
	folder, path string
	dir, deleted bool
}

// Field order and escaping intentionally match json.dumps(sort_keys=True).
type reportLine struct {
	AllowedBy   *string        `json:"allowed_by"`
	Bypassed    []string       `json:"bypassed_protected_paths"`
	Deleted     bool           `json:"deleted_tombstone"`
	First       jsontext.Value `json:"first_snapshot"`
	Folder      string         `json:"folder_uuid"`
	Dir         bool           `json:"is_dir"`
	Kind        string         `json:"kind"`
	Last        jsontext.Value `json:"last_snapshot"`
	Files       uint64         `json:"max_contained_files"`
	Size        uint64         `json:"max_item_size"`
	Path        string         `json:"path"`
	Rule        string         `json:"rule"`
	Snapshots   int            `json:"snapshots"`
	first, last float64
}

type report struct {
	index map[reportKey]*reportLine
	lines []*reportLine
}

func (r *report) note(folder string, date timestamp, m removal) {
	k := reportKey{folder, m.path, m.dir, m.deleted}
	line := r.index[k]
	if line == nil {
		kind := "live_"
		if m.deleted {
			kind = "deleted_"
		}
		if m.dir {
			kind += "dir"
		} else {
			kind += "file"
		}
		line = &reportLine{
			Folder: folder, Path: m.path, Kind: kind, Dir: m.dir, Deleted: m.deleted, Rule: m.rule,
			First: date.wire, Last: date.wire, first: date.value, last: date.value,
		}
		r.index[k] = line
		r.lines = append(r.lines, line)
	}
	line.Size = max(line.Size, m.size)
	line.Files = max(line.Files, m.files)
	line.Snapshots++
	if date.value < line.first {
		line.first = date.value
		line.First = date.wire
	}
	if date.value > line.last {
		line.last = date.value
		line.Last = date.wire
	}
}

func asciiLine(data []byte) string {
	var out strings.Builder
	for _, c := range string(data) {
		switch {
		case c < 127:
			out.WriteByte(byte(c))
		case c <= 0xffff:
			fmt.Fprintf(&out, "\\u%04x", c)
		default:
			high, low := utf16.EncodeRune(c)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", high, low)
		}
	}
	out.WriteByte('\n')
	return out.String()
}

func (r *report) write(w io.Writer) error {
	slices.SortStableFunc(r.lines, func(a, b *reportLine) int {
		if a.Size != b.Size {
			return cmp.Compare(b.Size, a.Size)
		}
		return strings.Compare(a.Path, b.Path)
	})
	for _, line := range r.lines {
		data, err := json.Marshal(line, jsontext.SpaceAfterComma(true), jsontext.SpaceAfterColon(true))
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, asciiLine(data)); err != nil {
			return err
		}
	}
	return nil
}
