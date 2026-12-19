package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"unicode/utf8"
)

func component(s string) bool {
	return s != "" && s != "." && s != ".." && s != ".DS_Store" && s != "@eaDir" &&
		!strings.ContainsAny(s, "/\\\x00") && utf8.ValidString(s)
}

// Only storage components enter os.Root. Logical names from the snapshot
// are never interpreted as paths on the host.
func readFile(root *os.Root, name string, offset, length uint64, packed bool, limit uint64) ([]byte, error) {
	for i, c := range name {
		if c == '/' {
			info, err := root.Lstat(name[:i])
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				return nil, errors.New("unsafe storage directory")
			}
		}
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", name)
	}
	if !packed {
		offset = 0
		length = uint64(info.Size())
	}
	if length > limit || offset+length > uint64(info.Size()) {
		return nil, errors.New("object outside file bounds")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw := make([]byte, length)
	if _, err = f.ReadAt(raw, int64(offset)); err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("source changed during read")
	}
	return raw, nil
}

func entries(root *os.Root, name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(root.FS(), name)
	if err != nil {
		return nil, err
	}
	out := entries[:0]
	for _, e := range entries {
		if e.Name() == ".DS_Store" || e.Name() == "@eaDir" {
			continue
		}
		if !component(e.Name()) || (!e.IsDir() && !e.Type().IsRegular()) {
			return nil, fmt.Errorf("invalid entry in %s", name)
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *store) document(name string, record bool) ([]byte, error) {
	raw, err := readFile(s.root, name, 0, 0, false, maxRecord+(1<<20))
	if err != nil {
		return nil, err
	}
	raw, err = s.keys.decrypt(raw)
	if err != nil {
		return nil, err
	}
	if record {
		return decompress(raw, 2, maxRecord)
	}
	return raw, nil
}

func openStore(root *os.Root, plan string, password *string) (*store, error) {
	s := &store{
		root: root, plan: plan,
		unpacked: map[string]bool{"standardobjects": true, "standardiaobjects": true},
		claims:   make(map[physical]location), sizes: make(map[physical]uint64),
	}
	raw, err := s.document(plan+"/backupconfig.json", false)
	if err != nil {
		return nil, err
	}
	var config struct {
		Backup    *string  `json:"backupName"`
		Computer  *string  `json:"computerName"`
		Encrypted *bool    `json:"isEncrypted"`
		IDType    int      `json:"blobIdentifierType"`
		Extra     []string `json:"additionalUnpackedBlobDirs"`
	}
	if err = json.Unmarshal(raw, &config); err != nil {
		return nil, err
	}
	if config.Backup == nil || config.Computer == nil || config.Encrypted == nil || (config.IDType != 1 && config.IDType != 2) {
		return nil, errors.New("invalid backup configuration")
	}
	s.idType = config.IDType
	for _, ns := range config.Extra {
		lower := strings.ToLower(ns)
		switch lower {
		case "backupfolders", "keyset_history", "temp", "encryptedkeyset.dat", "backupconfig.json",
			"backupplan.json", "backupfolders.json", ".ds_store", "@eadir":
			return nil, errors.New("reserved unpacked namespace")
		}
		if !component(ns) || isPack(lower) {
			return nil, errors.New("invalid unpacked namespace")
		}
		s.unpacked[ns] = true
	}
	if *config.Encrypted {
		if password == nil {
			return nil, errors.New("encrypted backup requires --password-env or --password-stdin")
		}
		data, err := s.document(plan+"/encryptedkeyset.dat", false)
		if err != nil {
			return nil, err
		}
		s.keys, err = decryptKeyset(data, *password)
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (l *location) UnmarshalJSON(data []byte) error {
	var v struct {
		ID          string  `json:"blobIdentifier"`
		Path        string  `json:"relativePath"`
		Packed      *bool   `json:"isPacked"`
		Large       bool    `json:"isLargePack"`
		Stretch     *bool   `json:"stretchEncryptionKey"`
		Compression *uint32 `json:"compressionType"`
		Offset      *uint64 `json:"offset"`
		Length      *uint64 `json:"length"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	if v.ID == "" || v.Path == "" || v.Packed == nil || v.Stretch == nil ||
		v.Compression == nil || *v.Compression > 2 ||
		v.Offset == nil || *v.Offset > maxLocation || v.Length == nil || *v.Length > maxLocation {
		return errors.New("invalid record blob location")
	}
	*l = location{
		id: v.ID, path: v.Path, packed: *v.Packed, large: v.Large, stretch: *v.Stretch,
		compression: *v.Compression, offset: *v.Offset, length: *v.Length,
	}
	return nil
}

type record struct {
	Version     int            `json:"version"`
	Copied      jsontext.Value `json:"copiedFromCommit"`
	Plan        string         `json:"backupPlanUUID"`
	Folder      string         `json:"backupFolderUUID"`
	Path        *string        `json:"relativePath"`
	Local       string         `json:"localPath"`
	Complete    *bool          `json:"isComplete"`
	Date        jsontext.Value `json:"creationDate"`
	TreeVersion *uint32        `json:"nodeTreeVersion"`
	Root        struct {
		IsTree bool       `json:"isTree"`
		Tree   *location  `json:"treeBlobLoc"`
		Data   []location `json:"dataBlobLocs"`
		ACL    *location  `json:"aclBlobLoc"`
		Xattrs []location `json:"xattrsBlobLocs"`
		Size   uint64     `json:"itemSize"`
		Files  uint64     `json:"containedFilesCount"`
	} `json:"node"`
}

func (s *store) record(path, folder string) (record, error) {
	raw, err := s.document(path, true)
	if err != nil {
		return record{}, err
	}
	var doc record
	if err = json.Unmarshal(raw, &doc); err != nil {
		return record{}, err
	}
	if doc.Plan != s.plan || doc.Folder != folder || (doc.Path != nil && *doc.Path != "/"+path) {
		return record{}, errors.New("record identity mismatch")
	}
	copied := doc.Copied != nil && string(doc.Copied) != "false" && string(doc.Copied) != "0"
	if (doc.Version != 100 && doc.Version != 101) || copied || doc.Complete == nil ||
		!doc.Root.IsTree || doc.Root.Tree == nil {
		return record{}, errors.New("invalid or unsupported native backup record")
	}
	return doc, nil
}
