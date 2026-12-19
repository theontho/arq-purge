package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

func uv(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("uv", append([]string{"run"}, args...)...)
	cmd.Dir = ".."
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("uv run %v: %v\n%s", args, err, output)
	}
}

func TestDifferentialRemovalRoots(t *testing.T) {
	t.Setenv("GO_SYNTH_PASS", "synthetic-🌳")
	for version := 1; version <= 4; version++ {
		for _, encrypted := range []bool{false, true} {
			t.Run(fmt.Sprintf("v%d/encrypted=%t", version, encrypted), func(t *testing.T) {
				dir, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				root := filepath.Join(dir, "set")
				rulesFile := filepath.Join(dir, "rules.txt")
				text := "# Directories only\r\nwt-*/\r\nnode_modules/\n/Users/demo/project/**/Café/\n**/*.tmp\n"
				if err = os.WriteFile(rulesFile, []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
				// The Python CLI only generates v3/4. Its writer also supports v1/2.
				generate := []string{"arq-purge", "generate-synthetic"}
				if version < 3 {
					generate = []string{"python", "tests/go_synthetic.py"}
				}
				generate = append(generate, "--tree-version", strconv.Itoa(version), "--output-root", root)
				args := []string{
					"--source-root", root, "--plan-uuid", "11111111-2222-3333-4444-555555555555",
					"--rules-file", rulesFile, "--exclude", ".cache/", "--exclude", "*.pkg",
					"--exclude", "src/*/.venv*/",
				}
				if encrypted {
					generate = append(generate, "--password-env", "GO_SYNTH_PASS")
					args = append(args, "--password-env", "GO_SYNTH_PASS")
				} else if version >= 3 {
					generate = append(generate, "--unencrypted")
				}
				if version%2 == 0 {
					args = append(args, "--case-insensitive", "--exclude", "OTHER/CAFÉ/")
				}
				uv(t, generate...)
				reportFile := filepath.Join(dir, "python.jsonl")
				oracle := []string{"arq-purge", "rewrite", "--dry-run", "--no-default-protect", "--removed-report", reportFile}
				uv(t, append(oracle, args...)...)
				want, err := os.ReadFile(reportFile)
				if err != nil {
					t.Fatal(err)
				}
				if len(want) == 0 {
					t.Fatal("empty Python oracle report")
				}
				var got bytes.Buffer
				if err = run(args, &got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.Bytes(), want) {
					t.Fatalf("Go:\n%sPython:\n%s", got.Bytes(), want)
				}
				if version < 3 {
					for _, field := range []string{
						`"path": "/Users/demo/project/Cafe\u0301"`,
						`"path": "/Users/second/wt-build"`,
						`"first_snapshot": 1700000000.25`,
						`"last_snapshot": 1e+16`,
					} {
						if !bytes.Contains(got.Bytes(), []byte(field)) {
							t.Errorf("missing fixture coverage for %s", field)
						}
					}
				}
				if version == 4 && encrypted {
					t.Setenv("GO_SYNTH_PASS", "wrong")
					got.Reset()
					if err = run(args, &got); err == nil || got.Len() != 0 {
						t.Fatal("wrong password did not fail closed")
					}
				}
			})
		}
	}
}

func TestDifferentialMalformedLZ4(t *testing.T) {
	// Use exactly the same bytes with both Arq readers. Only the expected
	// format exception counts as a rejection on the Python side.
	args := []string{"python", "-c", `
import sys
from arq_purge.errors import ArqFormatError
from arq_purge.format import lz4_decompress_arq
for block in sys.argv[1:]:
    try:
        lz4_decompress_arq(bytes.fromhex(block))
    except ArqFormatError:
        continue
    raise AssertionError(f"Python accepted malformed LZ4: {block}")
`}
	for _, block := range [][]byte{
		{0, 0, 0, 5, 0x10, 'a', 1, 0},                                    // final match, no literals
		{0, 0, 0, 12, 0x12, 'a', 1, 0, 0x50, 'a', 'b', 'c', 'd', 'e'},    // match starts too late
		{0, 0, 0, 13, 0x14, 'a', 1, 0, 0x40, 'a', 'b', 'c', 'd'},         // only four final literals
		{0, 0, 0, 13, 0x13, 'a', 2, 0, 0x50, 'a', 'b', 'c', 'd', 'e'},    // offset beyond prefix
		{0, 0, 0, 13, 0x13, 'a', 1, 0, 0x50, 'a', 'b', 'c', 'd', 'e', 0}, // trailing input
		{0, 0, 0, 2, 0x10, 'a'},                                          // output too short
		{0, 0, 0, 1, 0x20, 'a', 'b'},                                     // output too long
		{0, 0, 0, 20, 0xf0, 0xff},                                        // truncated literal length
		{0, 0, 0, 25, 0x1f, 'a', 1, 0, 0xff},                             // truncated match length
	} {
		if _, err := decompress(block, 2, maxBlob); err == nil {
			t.Errorf("Go accepted malformed LZ4: %x", block)
		}
		args = append(args, fmt.Sprintf("%x", block))
	}
	uv(t, args...)
}
