package urllist

import (
	"fmt"
	"server_torii/internal/uriform"
	"testing"
)

func TestListMatch(t *testing.T) {
	list := &List{}
	for _, entry := range []string{"/admin", "/a.html", "/search?q=1", `regex:^/private/.*$`, `regex:\.php$`} {
		if err := list.Add(entry); err != nil {
			t.Fatalf("Add(%q): %v", entry, err)
		}
	}
	if list.Len() != 5 {
		t.Fatalf("Len = %d, want 5", list.Len())
	}
	for url, want := range map[string]bool{
		"/admin":          true,
		"/admin/":         false,
		"/admin/settings": false,
		"/a.html":         true,
		// Without the regex prefix a dot is a dot.
		"/aXhtml":         false,
		"/search?q=1":     true,
		"/private/file":   true,
		"/x/private/file": false,
		"/index.php":      true,
		"/index.php5":     false,
		"":                false,
	} {
		if got := list.Match(url); got != want {
			t.Errorf("Match(%q) = %v, want %v", url, got, want)
		}
	}
}

func listOf(t *testing.T, entries ...string) *List {
	t.Helper()
	list := &List{}
	for _, entry := range entries {
		if err := list.Add(entry); err != nil {
			t.Fatalf("Add(%q): %v", entry, err)
		}
	}
	return list
}

// Applies is for lists that act against a request: one form of the URI is enough.
func TestListApplies(t *testing.T) {
	list := listOf(t, "/admin", "/a%20b", "/search?q=%61", "/x//y", "/empty?", "/#/login", "/%zz", `regex:^/private/.*$`, `regex:[?&]debug=`)
	for target, want := range map[string]bool{
		"/admin":          true,
		"//admin":         true,
		"/%61dmin":        true,
		"/b/%2e%2e/admin": true,
		"/admin#top":      true,
		"/admin/":         false,
		"/admin?x":        false,
		// An entry is compared as it is written and as nginx reads it, never the one with the other.
		"/a%20b":           true,
		"/%61%20b":         true,
		"/a%2520b":         false, // the path "/a%20b"
		"/search?q=%61":    true,
		"/sear%63h?q=%61":  true,
		"/search?q=a":      false, // the query is compared as it was typed
		"/search":          false,
		"/x//y":            true,
		"/x/y":             true, // the same path when slashes are merged
		"/x%2f/y":          true,
		"/empty":           true,
		"/empty?":          true,
		"/#/login":         true,
		"/":                false, // an entry with a fragment is not the front page
		"/#/other":         false,
		"/%zz":             true,
		"/private/a":       true,
		"//private/a":      true,
		"/%70rivate/%0a":   true,
		"/public?/private": false,
		"/view?debug=1":    true,
		"/v%69ew?debug=1":  true,
		"/view?d%65bug=1":  false,
		"/public/a%20c":    false,
	} {
		if got := list.Applies(uriform.Of(target)); got != want {
			t.Errorf("Applies(%q) = %v, want %v", target, got, want)
		}
	}
}

// LetsOff is for lists that let a request off: an exact entry has to be typed as it is written,
// apart from the escapes, and a regular expression has to match the path of every form.
func TestListLetsOff(t *testing.T) {
	list := listOf(t, "/health", "/a%20b", "/search?q=1", "/%zz", "/x/../y", "/图/a", "/图/100%25", `regex:^/static/`, `regex:\.(css|js)$`, `regex:^/文/`, `regex:^/%E7%AB%A0/`, `regex:^/page/[^.]*$`, `regex:^/feed\?format=`)
	for target, want := range map[string]bool{
		"/health":                true,
		"/%68ealth":              true,
		"//health":               false,
		"/health?x":              false,
		"/health#x":              false,
		"/a%20b":                 true,
		"/a%20%62":               true,
		"/a%2520b":               false, // the path "/a%20b"
		"/%E5%9B%BE/a":           true,
		"/%E5%9B%BE%2Fa":         false,
		"/%E5%9B%BE/100%25":      true,
		"/%E5%9B%BE/100%2525":    false,
		"/x/../y":                true,
		"/y":                     false, // an entry with ".." is only what it says
		"/search?q=1":            true,
		"/search?q=%31":          false,
		"/static/a":              true,
		"/static/a?b=/../c":      true,
		"/static/a%20b":          true,
		"/static//a":             true,
		"/static/b/../a":         true,
		"/static/../account":     false,
		"/static/%2e%2e/account": false,
		"/static//../account":    false, // /static/account when slashes are kept
		"/account/../static/a":   false, // typed as something else
		"/account#/static/":      false,
		"/a.css":                 true,
		"/a.css?v=1":             true,
		"/account?x=.css":        false,
		"/account?.js":           false,
		"/account#.css":          false,
		"/account/a%2ecss":       true, // the file a.css
		"/%E6%96%87/a":           true,
		"/%e6%96%87/%61":         true,
		"/%E6%96%87/../account":  false,
		"/%E7%AB%A0/a":           true,
		"/%e7%ab%a0/a":           true,
		"/%E7%AB%A0/../account":  false,
		"/%25E7%25AB%25A0/a":     false, // the path "/%E7%AB%A0/a"
		"/page/a":                true,
		"/page/a.php":            false,
		"/page/a%2ephp":          false,
		"/feed?format=css":       false,
		// One expression has to match every form; two that match one each do not add up.
		"/static/../%E6%96%87/a": false,
		// nginx refuses these, and nothing lets them off.
		"/%zz":                   false,
		"/static/%zz":            false,
		"/static/../../static/a": false,
	} {
		if got := list.LetsOff(uriform.Of(target)); got != want {
			t.Errorf("LetsOff(%q) = %v, want %v", target, got, want)
		}
	}
}

// A rule that refers to a list has to know how the paths are written in it.
func TestListEscapes(t *testing.T) {
	for entry, want := range map[string]uriform.Escapes{
		"/a b":         uriform.NoEscapes,
		"/a%20b":       uriform.NeededEscapes,
		"/c%2B":        uriform.ReservedEscapes,
		"regex:^/文/":   uriform.NoEscapes,
		"regex:^/%E6":  uriform.NeededEscapes,
		"regex:^/c%2b": uriform.ReservedEscapes,
	} {
		if got := listOf(t, "/x", entry, "regex:^/y").Escapes(); got != want {
			t.Errorf("Escapes with %q = %v, want %v", entry, got, want)
		}
	}
}

// The spellings an exact entry is compared as do not count as entries.
func TestListLen(t *testing.T) {
	if got := listOf(t, "/a%20b", "/a b", "/a%20b", "/x//y", "/x/y", "regex:a").Len(); got != 5 {
		t.Errorf("Len = %d, want 5", got)
	}
}

func TestListNeedQuery(t *testing.T) {
	never := []string{`regex:^/search\?q=`, `regex:[?]x$`, `regex:(a\?|\?b)c`, `regex:(\?x){1,2}`, `regex:(?i)\?X`, `regex:\?+`}
	can := []string{`regex:^/search`, `regex:^/search(\?q=.*)?$`, `regex:a\?|b`, `regex:[?&]x`, `regex:(\?x)*`, `regex:^/a.b$`, "/search?q=1", "regex:"}
	got := listOf(t, append(append([]string{}, can...), never...)...).NeedQuery()
	if fmt.Sprint(got) != fmt.Sprint(never) {
		t.Errorf("NeedQuery = %q, want %q", got, never)
	}
}

func TestListAddRejects(t *testing.T) {
	for _, entry := range []string{"regex:(", "^/api/.*$", "^/api", "/api/.*$"} {
		if err := (&List{}).Add(entry); err == nil {
			t.Errorf("Add(%q) accepted", entry)
		}
	}
}

func TestListNilAndEmpty(t *testing.T) {
	var none *List
	if none.Len() != 0 || none.Escapes() != uriform.NoEscapes || none.Match("/") || none.Applies(uriform.Of("/")) || none.LetsOff(uriform.Of("/")) || none.NeedQuery() != nil {
		t.Error("a nil list is not empty")
	}
	if empty := (&List{}); empty.Match("/") || empty.Applies(uriform.Of("/")) || empty.LetsOff(uriform.Of("/")) {
		t.Error("an empty list matched")
	}
}
