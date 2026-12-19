package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"strings"
)

type logicalPath struct {
	raw       string
	parts     []string // normalized solely for matching
	depth     int
	ambiguous bool
}

// A physical tree can appear at different paths. Depth preserves the folder
// boundary; ambiguity can vary across snapshots even at the same raw path.
type treeKey struct {
	object             physical
	path               string
	depth              int
	ambiguous, removed bool
}

type subtree struct {
	version     uint32
	size, files uint64
	here        []removal
	below       []*subtree
}

func (t *subtree) replay(r *report, folder string, date timestamp) {
	for _, m := range t.here {
		r.note(folder, date, m)
	}
	for _, sub := range t.below {
		sub.replay(r, folder, date)
	}
}

type walker struct {
	store  *store
	rules  rules
	cache  map[treeKey]*subtree
	active map[physical]bool
}

func (w *walker) visit(n node, p logicalPath, removed bool) (*subtree, error) {
	if !removed {
		if err := w.store.checkData(n); err != nil {
			return nil, err
		}
	}
	if n.tree == nil {
		return nil, nil
	}
	if p.depth > 256 {
		return nil, errors.New("exceeded tree depth limit")
	}
	k, err := w.store.claim(*n.tree)
	if err != nil {
		return nil, err
	}
	if w.active[k] {
		return nil, errors.New("cyclic source tree")
	}
	key := treeKey{k, p.raw, p.depth, p.ambiguous, removed}
	sub := w.cache[key]
	if sub == nil {
		w.active[k] = true
		defer delete(w.active, k)
		raw, err := w.store.plaintext(k)
		if err != nil {
			return nil, err
		}
		t, err := decodeTree(raw)
		if err != nil {
			return nil, err
		}
		sub, err = w.children(t, p, removed)
		if err != nil {
			return nil, err
		}
		w.cache[key] = sub
	}
	if !removed && (sub.size != n.size || sub.files != n.files) {
		return nil, errors.New("directory aggregate mismatch")
	}
	return sub, nil
}

func (w *walker) children(t tree, p logicalPath, removed bool) (*subtree, error) {
	keys := make([]string, len(t.children))
	counts := make(map[string]int, len(t.children))
	for i, c := range t.children {
		keys[i] = w.rules.key(c.name)
		counts[keys[i]]++
	}
	sub := &subtree{version: t.version}
	for i, c := range t.children {
		n := c.node
		dir := n.tree != nil
		childPath := logicalPath{p.raw + "/" + c.name, append(p.parts, keys[i]), p.depth + 1, p.ambiguous || counts[keys[i]] > 1}
		rule := ""
		if !removed {
			rule = w.rules.match(childPath.parts, dir)
		}
		if childPath.ambiguous && (removed || rule != "") {
			return nil, errors.New("ambiguous sibling name in removal")
		}
		// Audit all removed trees too, but never read removed file payloads or
		// report descendants as independent roots.
		below, err := w.visit(n, childPath, removed || rule != "")
		if err != nil {
			return nil, err
		}
		if removed {
			continue
		}
		files := n.files
		if !dir {
			files = 1
		}
		if !n.deleted {
			if math.MaxUint64-sub.size < n.size || math.MaxUint64-sub.files < files {
				return nil, errors.New("directory totals overflow")
			}
			sub.size += n.size
			sub.files += files
		}
		if rule != "" {
			sub.here = append(sub.here, removal{childPath.raw, rule, dir, n.deleted, n.size, files})
		} else if below != nil && (len(below.here) > 0 || len(below.below) > 0) {
			sub.below = append(sub.below, below)
		}
	}
	return sub, nil
}

func (w *walker) snapshot(path, folder string, out *report) error {
	doc, err := w.store.record(path, folder)
	if err != nil {
		return err
	}
	date, err := parseDate(doc.Date)
	if err != nil {
		return err
	}
	parts, err := w.rules.base(doc.Local)
	if err != nil {
		return err
	}
	root := doc.Root
	n := node{tree: root.Tree, data: root.Data, acl: root.ACL, xattrs: root.Xattrs, size: root.Size, files: root.Files}
	sub, err := w.visit(n, logicalPath{raw: strings.TrimSuffix(doc.Local, "/"), parts: parts}, false)
	if err != nil {
		return err
	}
	if doc.TreeVersion != nil && *doc.TreeVersion != sub.version {
		return errors.New("root tree version mismatch")
	}
	sub.replay(out, folder, date)
	return nil
}

func (w *walker) folder(folder string, out *report) error {
	base := w.store.plan + "/backupfolders/" + folder
	raw, err := w.store.document(base+"/backupfolder.json", false)
	if err != nil {
		return err
	}
	var meta struct {
		Local string  `json:"localPath"`
		Name  *string `json:"name"`
	}
	if err = json.Unmarshal(raw, &meta); err != nil {
		return err
	}
	if meta.Name == nil {
		return errors.New("missing folder name")
	}
	if _, err = w.rules.base(meta.Local); err != nil {
		return err
	}
	files, err := entries(w.store.root, base)
	if err != nil {
		return err
	}
	records := false
	for _, file := range files {
		if file.Name() == "backuprecords" && file.IsDir() {
			records = true
		} else if file.Name() != "backupfolder.json" {
			return errors.New("unexpected backup folder entry")
		}
	}
	if !records {
		return nil
	}
	base += "/backuprecords"
	buckets, err := entries(w.store.root, base)
	if err != nil {
		return err
	}
	for _, bucket := range buckets {
		if !bucket.IsDir() {
			return errors.New("expected backup record bucket")
		}
		dir := base + "/" + bucket.Name()
		snapshots, err := entries(w.store.root, dir)
		if err != nil {
			return err
		}
		for _, snapshot := range snapshots {
			if snapshot.IsDir() || !strings.HasSuffix(snapshot.Name(), ".backuprecord") {
				return errors.New("invalid record path")
			}
			path := dir + "/" + snapshot.Name()
			if err = w.snapshot(path, folder, out); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	return nil
}

func (s *store) walk(rs rules) (*report, error) {
	base := s.plan + "/backupfolders"
	info, err := s.root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("expected backupfolders directory")
	}
	folders, err := entries(s.root, base)
	if err != nil {
		return nil, err
	}
	out := &report{index: make(map[reportKey]*reportLine)}
	for _, folder := range folders {
		if !folder.IsDir() {
			return nil, errors.New("expected folder directory")
		}
		w := walker{s, rs, make(map[treeKey]*subtree), make(map[physical]bool)}
		if err = w.folder(folder.Name(), out); err != nil {
			return nil, err
		}
	}
	return out, s.validateRanges()
}
