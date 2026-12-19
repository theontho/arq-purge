package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type rule struct {
	raw                          string
	parts                        []string
	globs                        map[string]*regexp.Regexp
	anchored, dirOnly, recursive bool
}

type rules struct {
	patterns    []rule
	insensitive bool
}

func (rs rules) key(s string) string {
	s = norm.NFC.String(s)
	if rs.insensitive {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "ı", "i"), "İ", "i")
		s = cases.Fold().String(s)
	}
	return s
}

func validText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsAny(s, "\ufeff\u2028\u2029") && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (rs *rules) add(s string) error {
	if !validText(s) || s == "" || strings.TrimSpace(s) != s ||
		strings.ContainsAny(s, "[\\") || strings.HasPrefix(s, "!") || (rs.insensitive && strings.Contains(s, "?")) {
		return fmt.Errorf("invalid exclusion: %q", s)
	}
	r := rule{raw: s, anchored: strings.HasPrefix(s, "/"), dirOnly: strings.HasSuffix(s, "/")}
	body := strings.TrimSuffix(strings.TrimPrefix(s, "/"), "/")
	for _, part := range strings.Split(body, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid rule component in %q", s)
		}
		if part == "**" {
			r.recursive = true
		}
		part = rs.key(part)
		if part != "**" && strings.ContainsAny(part, "*?") {
			// Match whole Unicode code points, including newlines, as fnmatchcase does.
			pattern := strings.NewReplacer(`\*`, `.*`, `\?`, `.`).Replace(regexp.QuoteMeta(part))
			re, err := regexp.Compile(`(?s)^` + pattern + `$`)
			if err != nil {
				return err
			}
			if r.globs == nil {
				r.globs = make(map[string]*regexp.Regexp)
			}
			r.globs[part] = re
		}
		r.parts = append(r.parts, part)
	}
	if r.recursive && !r.anchored && r.parts[0] != "**" {
		r.parts = append([]string{"**"}, r.parts...)
	}
	rs.patterns = append(rs.patterns, r)
	return nil
}

func (rs *rules) load(name string) error {
	name, err := inputPath(name)
	if err != nil {
		return err
	}
	info, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return errors.New("expected regular rules file up to 4 MiB")
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if !validText(line) {
			return errors.New("invalid rule text")
		}
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if err := rs.add(line); err != nil {
			return err
		}
	}
	return nil
}

func (r rule) matchesPart(pattern, name string) bool {
	if re := r.globs[pattern]; re != nil {
		return re.MatchString(name)
	}
	return name == pattern
}

func (r rule) matches(parts []string) bool {
	if !r.recursive {
		start := len(parts) - len(r.parts)
		if start < 0 || (r.anchored && start != 0) {
			return false
		}
		for i, p := range r.parts {
			if !r.matchesPart(p, parts[start+i]) {
				return false
			}
		}
		return true
	}
	// dp[j] matches the first j pattern components. ** can either consume
	// another component or match zero components at the current position.
	dp := make([]bool, len(r.parts)+1)
	dp[0] = true
	for i, p := range r.parts {
		dp[i+1] = dp[i] && p == "**"
	}
	for _, name := range parts {
		previous := dp[0]
		dp[0] = false
		for i, p := range r.parts {
			old := dp[i+1]
			if p == "**" {
				dp[i+1] = old || dp[i]
			} else {
				dp[i+1] = previous && r.matchesPart(p, name)
			}
			previous = old
		}
	}
	return dp[len(r.parts)]
}

func (rs rules) match(parts []string, dir bool) string {
	for _, r := range rs.patterns {
		if (!r.dirOnly || dir) && r.matches(parts) {
			return r.raw
		}
	}
	return ""
}

func (rs rules) base(local string) ([]string, error) {
	if !strings.HasPrefix(local, "/") || strings.ContainsAny(local, "\\\x00") {
		return nil, errors.New("invalid folder path")
	}
	var parts []string
	if local != "/" {
		for part := range strings.SplitSeq(local[1:], "/") {
			if part == "" || part == "." || part == ".." {
				return nil, errors.New("invalid folder component")
			}
			parts = append(parts, rs.key(part))
			if rs.match(parts, true) != "" {
				return nil, errors.New("rule matches folder root or ancestor")
			}
		}
	} else if rs.match(nil, true) != "" {
		return nil, errors.New("rule matches folder root")
	}
	return parts, nil
}
