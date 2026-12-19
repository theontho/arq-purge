package main

import "testing"

func TestRules(t *testing.T) {
	var rs rules
	for _, pattern := range []string{"", "!keep", "[a]", "a//", "../x", "/", "a\\b", "a\n", "\ufeffx"} {
		if rs.add(pattern) == nil {
			t.Errorf("accepted %q", pattern)
		}
	}
	for _, pattern := range []string{"wt-*/", "/a/**/b?/", "d/e", "Café/", "*.txt"} {
		if err := rs.add(pattern); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		parts []string
		dir   bool
		want  string
	}{
		{[]string{"wt-file"}, false, ""}, {[]string{"wt-dir"}, true, "wt-*/"},
		{[]string{"a", "b日"}, true, "/a/**/b?/"}, {[]string{"a", "sub", "b1"}, true, "/a/**/b?/"},
		{[]string{"x", "a", "b1"}, true, ""}, {[]string{"x", "d", "e"}, false, "d/e"},
		{[]string{rs.key("Cafe\u0301")}, true, "Café/"}, {[]string{"wt-doc.txt"}, true, "wt-*/"},
	} {
		if got := rs.match(test.parts, test.dir); got != test.want {
			t.Errorf("%v: got %q, want %q", test.parts, got, test.want)
		}
	}
	rs = rules{insensitive: true}
	if err := rs.add("?"); err == nil {
		t.Fatal("case-insensitive ? accepted")
	}
	if rs.key("İıStraße") != "iistrasse" {
		t.Error("incorrect Unicode case folding")
	}
}
