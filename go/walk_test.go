package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadOnlyInput(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err = os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if _, err = inputPath(alias); err == nil {
		t.Error("accepted symlink")
	}
	t.Setenv("ARQ_PURGE_MANAGED_ROOTS", dir)
	if _, err = inputPath(dir); err == nil {
		t.Error("accepted managed root")
	}
}

func TestTamperedUnpackedBlob(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "set")
	uv(t, "python", "tests/go_synthetic.py", "--tree-version", "2", "--output-root", root)
	const plan = "11111111-2222-3333-4444-555555555555"
	files, err := filepath.Glob(filepath.Join(root, plan, "standardobjects", "*", "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one unpacked object: %v %v", files, err)
	}
	if err = os.WriteFile(files[0], []byte("bad gzip"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = run([]string{"--source-root", root, "--plan-uuid", plan, "--exclude", "wt-*/"}, &out)
	if err == nil || out.Len() != 0 {
		t.Fatalf("failed to reject corrupt retained blob: %v", err)
	}
}

func TestAmbiguousRemoval(t *testing.T) {
	var rs rules
	if err := rs.add("Café"); err != nil {
		t.Fatal(err)
	}
	w := walker{rules: rs}
	_, err := w.children(tree{children: []child{{name: "Café"}, {name: "Cafe\u0301"}}}, logicalPath{}, false)
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected collision error, got %v", err)
	}
}
