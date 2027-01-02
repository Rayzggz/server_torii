package uriform

import (
	"strings"
	"testing"
)

// refused stands for a target nginx answers with 400.
const refused = "refused"

// The expected paths are the ones nginx 1.30.7 reports in $uri.
func TestNormalizedPath(t *testing.T) {
	for _, tt := range []struct {
		target, merged string
		unmerged       string // "" when it is the same as merged
	}{
		// Nothing to do.
		{"/", "/", ""},
		{"/a/b.html", "/a/b.html", ""},
		{"/a/", "/a/", ""},
		{"/A/b", "/A/b", ""},
		{"/.well-known/acme", "/.well-known/acme", ""},
		{"/..a/.b./c..", "/..a/.b./c..", ""},
		{"/...", "/...", ""},
		// The query and the fragment are not part of the path, and a "?" in a fragment begins no query.
		{"/a?b=/../c", "/a", ""},
		{"/a#/../b", "/a", ""},
		{"/a#b?c", "/a", ""},
		{"/a?b#c", "/a", ""},
		{"/a?", "/a", ""},
		{"/a/..?x", "/", ""},
		{"/a/.#x", "/a/", ""},
		// A target without a path, as in "GET http://example.com?x HTTP/1.1".
		{"?x=1", "/", ""},
		{"", "/", ""},
		// Escapes are decoded once.
		{"/%61dmin", "/admin", ""},
		{"/%41", "/A", ""},
		{"/%e6%96%87/a", "/文/a", ""},
		{"/%E6%96%87/a", "/文/a", ""},
		{"/a%20b", "/a b", ""},
		{"/a+b", "/a+b", ""},
		{"/a%2Bb", "/a+b", ""},
		{"/a%5cb", `/a\b`, ""},
		{"/a%0ab", "/a\nb", ""},
		{"/%2561", "/%61", ""},
		{"/%252e%252e/a", "/%2e%2e/a", ""},
		// An escaped "%", "#" or "?" is the character and begins nothing.
		{"/a%25", "/a%", ""},
		{"/a%23b", "/a#b", ""},
		{"/a%3fb", "/a?b", ""},
		{"/a%3Fb?c", "/a?b", ""},
		{"/a/%3f/../b", "/a/b", ""},
		// An escaped slash or dot counts like a typed one.
		{"/a%2Fb", "/a/b", ""},
		{"/a%2f%2e%2E%2fb", "/b", ""},
		{"/a/.%2e/b", "/b", ""},
		{"/a/%2e./b", "/b", ""},
		{"/a/%2e/b", "/a/b", ""},
		// Dot segments.
		{"/./a", "/a", ""},
		{"/a/.", "/a/", ""},
		{"/a/./", "/a/", ""},
		{"/a/./././b", "/a/b", ""},
		{"/a/..", "/", ""},
		{"/a/../", "/", ""},
		{"/a/b/../c", "/a/c", ""},
		{"/a/b/../../c/", "/c/", ""},
		{"/a/b/..", "/a/", ""},
		{"/a./b", "/a./b", ""},
		{"/a../b", "/a../b", ""},
		// Repeated slashes, and what ".." takes along when they are kept.
		{"//", "/", "//"},
		{"//a", "/a", "//a"},
		{"/a//b///", "/a/b/", "/a//b///"},
		{"/a/%2fb", "/a/b", "/a//b"},
		{"/a%2f/b", "/a/b", "/a//b"},
		{"/a/.//b", "/a/b", "/a//b"},
		{"/a/..//b", "/b", "//b"},
		{"/a//..", "/", "/a/"},
		{"/a//../b", "/b", "/a/b"},
		{"/%70rivate//../x", "/x", "/private/x"},
		{"/a/b///../c", "/a/c", "/a/b//c"},
		// Above the root.
		{"/..", refused, refused},
		{"/../a", refused, refused},
		{"/a/../..", refused, refused},
		{"/%2e%2e/a", refused, refused},
		{"/./../a", refused, refused},
		{"//..", refused, "/"},
		{"/a/..//..", refused, "/"},
		// Not an escape.
		{"/%", refused, refused},
		{"/a%4", refused, refused},
		{"/%zz", refused, refused},
		{"/%4g", refused, refused},
		{"/%g4", refused, refused},
		{"/%?41", refused, refused},
		{"/%4#1", refused, refused},
		{"/%%41", refused, refused},
		{"/a%00b", refused, refused},
		{"/a/%zz/../b", refused, refused},
		// A bad escape in the query is no matter of nginx.
		{"/a?%zz", "/a", ""},
		// Not a target nginx accepts.
		{"a", refused, refused},
		{"*", refused, refused},
		{"%2fa", refused, refused},
	} {
		if tt.unmerged == "" {
			tt.unmerged = tt.merged
		}
		forms := Of(tt.target)
		if got := pathOf(forms, Merged); got != tt.merged {
			t.Errorf("%q with merge_slashes on: %q, want %q", tt.target, got, tt.merged)
		}
		if got := pathOf(forms, Unmerged); got != tt.unmerged {
			t.Errorf("%q with merge_slashes off: %q, want %q", tt.target, got, tt.unmerged)
		}
		if want := tt.merged == refused && tt.unmerged == refused; forms.Refused() != want {
			t.Errorf("%q: Refused = %v, want %v", tt.target, forms.Refused(), want)
		}
		if forms.Target() != tt.target {
			t.Errorf("%q: Target = %q", tt.target, forms.Target())
		}
	}
}

func pathOf(forms Forms, kind Kind) string {
	path := refused
	forms.Any(func(form Form) bool {
		if form.Kind&kind != 0 {
			path = form.Path
			return true
		}
		return false
	})
	return path
}

func collect(forms Forms) []Form {
	var all []Form
	forms.Any(func(form Form) bool {
		all = append(all, form)
		return false
	})
	return all
}

// Equal forms are kept once, so an ordinary request is judged once.
func TestForms(t *testing.T) {
	const every = Raw | Merged | Unmerged
	for target, want := range map[string][]Form{
		"/":                 {{every, "/", "/"}},
		"/a/b?c=%61&d=/../": {{every, "/a/b?c=%61&d=/../", "/a/b"}},
		"/.well-known/x":    {{every, "/.well-known/x", "/.well-known/x"}},
		"/a%20b?c=%61":      {{Raw, "/a%20b?c=%61", "/a%20b"}, {Merged | Unmerged, "/a b?c=%61", "/a b"}},
		"/a#b":              {{Raw, "/a#b", "/a"}, {Merged | Unmerged, "/a", "/a"}},
		"/a?b#c":            {{Raw, "/a?b#c", "/a"}, {Merged | Unmerged, "/a?b", "/a"}},
		"/a?":               {{Raw, "/a?", "/a"}, {Merged | Unmerged, "/a", "/a"}},
		"/a??":              {{every, "/a??", "/a"}},
		"?x":                {{Raw, "?x", ""}, {Merged | Unmerged, "/?x", "/"}},
		"//a":               {{Raw | Unmerged, "//a", "//a"}, {Merged, "/a", "/a"}},
		"/%61//../b":        {{Raw, "/%61//../b", "/%61//../b"}, {Merged, "/b", "/b"}, {Unmerged, "/a/b", "/a/b"}},
		"//..":              {{Raw, "//..", "//.."}, {Unmerged, "/", "/"}},
		"/%zz?x":            {{Raw, "/%zz?x", "/%zz"}},
	} {
		got := collect(Of(target))
		if len(got) != len(want) {
			t.Errorf("%q: forms = %+v, want %+v", target, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%q: form %d = %+v, want %+v", target, i, got[i], want[i])
			}
		}
	}
}

func TestAnyAndAll(t *testing.T) {
	under := func(prefix string) func(Form) bool {
		return func(form Form) bool { return strings.HasPrefix(form.Path, prefix) }
	}
	for _, tt := range []struct {
		target, prefix string
		any, all       bool
	}{
		{"/a/x", "/a/", true, true},
		{"/a/x", "/b/", false, false},
		{"/a/../b/x", "/a/", true, false},
		{"/a/../b/x", "/b/", true, false},
		{"/a/%78", "/a/", true, true},
		// nginx refuses it: it can be acted against and not be let off.
		{"/a/%zz", "/a/", true, false},
		{"/a/../../a/", "/a/", true, false},
	} {
		forms := Of(tt.target)
		if got := forms.Any(under(tt.prefix)); got != tt.any {
			t.Errorf("%q under %s: Any = %v", tt.target, tt.prefix, got)
		}
		if got := forms.All(under(tt.prefix)); got != tt.all {
			t.Errorf("%q under %s: All = %v", tt.target, tt.prefix, got)
		}
	}
}

// Any bytes at all: no panic, and what nginx would work with is a clean path.
func FuzzOf(f *testing.F) {
	for _, seed := range []string{"/", "//..", "/a/%2e%2e/%", "/%2f%2e%2E//..?#", "?", "#", "/\xff%ff", "/./.."} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, target string) {
		for _, form := range collect(Of(target)) {
			if form.Kind&(Merged|Unmerged) == 0 {
				continue
			}
			if !strings.HasPrefix(form.Path, "/") {
				t.Errorf("%q: %+v does not start with a slash", target, form)
			}
			for _, segment := range strings.Split(form.Path, "/") {
				if segment == "." || segment == ".." {
					t.Errorf("%q: %+v holds a dot segment", target, form)
				}
			}
			if form.Kind&Merged != 0 && strings.Contains(form.Path, "//") {
				t.Errorf("%q: %+v holds repeated slashes", target, form)
			}
			if !strings.HasPrefix(form.URI, form.Path) {
				t.Errorf("%q: %+v: the URI does not start with the path", target, form)
			}
		}
	})
}

func BenchmarkOf(b *testing.B) {
	for name, target := range map[string]string{
		"ordinary": "/threads/how-to-use-curl.123/page-2?order=date&q=%E6%96%87",
		"escaped":  "/threads/%E6%96%87.123/page-2?order=date",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if Of(target).Refused() {
					b.Fatal("refused")
				}
			}
		})
	}
}
