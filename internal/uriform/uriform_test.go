package uriform

import (
	"regexp"
	"slices"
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
			path = form.Plain.Path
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

// Forms that are the same path are kept once, so an ordinary request is judged once.
func TestForms(t *testing.T) {
	const every = Raw | Merged | Unmerged
	type form struct {
		kind      Kind
		uri, path string
	}
	for target, want := range map[string][]form{
		"/":                 {{every, "/", "/"}},
		"/a/b?c=%61&d=/../": {{every, "/a/b?c=%61&d=/../", "/a/b"}},
		"/.well-known/x":    {{every, "/.well-known/x", "/.well-known/x"}},
		"/a?":               {{every, "/a", "/a"}},
		"/a??":              {{every, "/a??", "/a"}},
		// Escapes that are only another way to write the path.
		"/a%20b?c=%61":   {{every, "/a b?c=%61", "/a b"}},
		"/%E6%96%87/%61": {{every, "/文/a", "/文/a"}},
		"/a%2eb%2Bc":     {{every, "/a.b+c", "/a.b+c"}},
		// Escapes that hide something.
		"/%61%2fb":  {{Raw, "/a%2fb", "/a%2fb"}, {Merged | Unmerged, "/a/b", "/a/b"}},
		"/%61%5Cb":  {{Raw, "/a%5Cb", "/a%5Cb"}, {Merged | Unmerged, `/a\b`, `/a\b`}},
		"/%61%3Bb":  {{Raw, "/a%3Bb", "/a%3Bb"}, {Merged | Unmerged, "/a;b", "/a;b"}},
		"/%61%3Fb":  {{Raw, "/a%3Fb", "/a%3Fb"}, {Merged | Unmerged, "/a?b", "/a?b"}},
		"/%61%23b":  {{Raw, "/a%23b", "/a%23b"}, {Merged | Unmerged, "/a#b", "/a#b"}},
		"/%61%2561": {{Raw, "/a%2561", "/a%2561"}, {Merged | Unmerged, "/a%61", "/a%61"}},
		"/%61%0a":   {{Raw, "/a%0a", "/a%0a"}, {Merged | Unmerged, "/a\n", "/a\n"}},
		"/a/%2e%2E": {{Raw, "/a/..", "/a/.."}, {Merged | Unmerged, "/", "/"}},
		// With a fragment the typed target is not the URI that is served.
		"/a#b":       {{Raw, "/a#b", "/a"}, {Merged | Unmerged, "/a", "/a"}},
		"/%61?b#c":   {{Raw, "/a?b#c", "/a"}, {Merged | Unmerged, "/a?b", "/a"}},
		"?x":         {{Raw, "?x", ""}, {Merged | Unmerged, "/?x", "/"}},
		"//a":        {{Raw | Unmerged, "//a", "//a"}, {Merged, "/a", "/a"}},
		"//%61":      {{Raw | Unmerged, "//a", "//a"}, {Merged, "/a", "/a"}},
		"/%61//../b": {{Raw, "/a//../b", "/a//../b"}, {Merged, "/b", "/b"}, {Unmerged, "/a/b", "/a/b"}},
		"//..":       {{Raw, "//..", "//.."}, {Unmerged, "/", "/"}},
		"/%zz%61?x":  {{Raw, "/%zza?x", "/%zza"}},
	} {
		forms := Of(target)
		got := collect(forms)
		if len(got) != len(want) {
			t.Errorf("%q: forms = %+v, want %+v", target, got, want)
			continue
		}
		for i := range want {
			if g := (form{got[i].Kind, got[i].Plain.URI, got[i].Plain.Path}); g != want[i] {
				t.Errorf("%q: form %d = %+v, want %+v", target, i, g, want[i])
			}
		}
		path, _ := Split(target)
		if typed := got[0].Typed; typed != (Spelling{URI: target, Path: path}) {
			t.Errorf("%q: typed as %+v", target, typed)
		}
		if forms.Target() != target || forms.Plain() != want[0].uri {
			t.Errorf("%q: Target = %q, Plain = %q", target, forms.Target(), forms.Plain())
		}
	}
}

// The ways a path is written in a URL: as a browser sends it, as a browser shows it, and as the
// functions write it that escape more, each with capital and with small letters in the escapes.
func TestEscapedSpellings(t *testing.T) {
	for target, want := range map[string]struct{ needed, more []string }{
		"/a/b.html~x_y-z":    {},
		"/%61?b=文":           {},
		"/%E6%96%87?x=%61":   {needed: []string{"/%E6%96%87?x=%61", "/%e6%96%87?x=%61"}},
		"/\xe6\x96\x87":      {needed: []string{"/%E6%96%87", "/%e6%96%87"}},
		"/%E6%96%87/a%20b":   {needed: []string{"/%E6%96%87/a%20b", "/%e6%96%87/a%20b", "/文/a%20b"}},
		"/a%20(b)":           {needed: []string{"/a%20(b)"}, more: []string{"/a%20%28b%29"}},
		"/c++":               {more: []string{"/c%2B%2B", "/c%2b%2b"}},
		"/c+(x)":             {more: []string{"/c%2B(x)", "/c%2b(x)", "/c%2B%28x%29", "/c%2b%28x%29"}},
		"/a\"<>`{}^b":        {needed: []string{"/a%22%3C%3E%60%7B%7D%5Eb", "/a%22%3c%3e%60%7b%7d%5eb"}},
		"/%E6%96%87%2fa":     {needed: []string{"/%E6%96%87%2fa", "/%e6%96%87%2fa"}}, // an escape that was left as it is stays one
		"/%E6%96%87%2f%2561": {needed: []string{"/%E6%96%87%2f%2561", "/%e6%96%87%2f%2561"}},
	} {
		form := collect(Of(target))[0]
		for escapes, want := range map[Escapes][]string{NeededEscapes: want.needed, ReservedEscapes: slices.Concat(want.needed, want.more)} {
			var got []string
			for _, spelling := range form.escaped(escapes) {
				got = append(got, spelling.URI)
				if path, _ := Split(spelling.URI); path != spelling.Path {
					t.Errorf("%q: %+v", target, spelling)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%q, %d: escaped = %q, want %q", target, escapes, got, want)
			}
		}
	}
	// A "%" that is a character of the path is escaped.
	if got := collect(Of("/a%2561"))[1].escaped(NeededEscapes)[0].Path; got != "/a%2561" {
		t.Errorf("escaped a percent sign as %q", got)
	}
}

func TestEscapesIn(t *testing.T) {
	for text, want := range map[string]Escapes{
		"": NoEscapes, "/文/a b": NoEscapes,
		"%": NeededEscapes, "/%E6%96%87/": NeededEscapes, "/a%20b": NeededEscapes, "%2": NeededEscapes,
		"%zz": NeededEscapes, "%[0-9A-F]{2}": NeededEscapes, "%2e%2e%2f": NeededEscapes, "%25": NeededEscapes,
		"/c%2B": ReservedEscapes, "%%2b": ReservedEscapes, "/%E6%96%87%28": ReservedEscapes, "%40me": ReservedEscapes,
	} {
		if got := EscapesIn(text); got != want {
			t.Errorf("EscapesIn(%q) = %d, want %d", text, got, want)
		}
	}
}

func TestAsk(t *testing.T) {
	for _, tt := range []struct {
		target, condition string
		surely, possibly  bool
	}{
		{"/a", "^/a$", true, true},
		{"/a", "^/b$", false, false},
		{"/%E6%96%87", "^/文$", true, true},
		{"/%e6%96%87", "^/%E6%96%87$", true, true},
		// An expression that does not speak of escapes is not tried on the escaped spellings.
		{"/%E6%96%87", "^/[^文]", false, true},
		{"/文", "^/[^文]", false, false},
		// What the client typed does not count for it.
		{"/x%2ephp", `^/[^.]*$`, false, true},
		{"/x%2ephp", `^/[^.%]*%2e[^.]*$`, false, true},
		// Characters nobody has to escape are escaped only for an expression that does it, too.
		{"/c++", `%`, false, false},
		{"/c++", `^/c%2B`, true, true},
	} {
		re := regexp.MustCompile(tt.condition)
		form := collect(Of(tt.target))[0]
		surely, possibly := form.Ask(EscapesIn(tt.condition), func(s Spelling) bool { return re.MatchString(s.Path) })
		if surely != tt.surely || possibly != tt.possibly {
			t.Errorf("%q, %s: surely %v, possibly %v, want %v, %v", tt.target, tt.condition, surely, possibly, tt.surely, tt.possibly)
		}
	}
}

func TestAnyAndAll(t *testing.T) {
	under := func(prefix string) func(Form) bool {
		return func(form Form) bool { return strings.HasPrefix(form.Plain.Path, prefix) }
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
		{"/%61/x", "/a/", true, true},
		{"/%61%2fx", "/a/", true, false},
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
			// Every escaped spelling is the same path: nginx gets back what was escaped.
			for _, spelling := range form.escaped(ReservedEscapes) {
				if strings.Contains(form.Plain.Path, "\x00") {
					break // nginx refuses it when it is escaped
				}
				plain, _ := normalize(form.Plain.Path, false)
				if form.Kind != Raw {
					plain = form.Plain.Path
				}
				if got, _ := normalize(spelling.Path, false); got != plain {
					t.Errorf("%q: %q escapes %q and is read as %q", target, spelling.Path, form.Plain.Path, got)
				}
			}
			if form.Kind&(Merged|Unmerged) == 0 {
				continue
			}
			if !strings.HasPrefix(form.Plain.Path, "/") {
				t.Errorf("%q: %+v does not start with a slash", target, form)
			}
			for _, segment := range strings.Split(form.Plain.Path, "/") {
				if segment == "." || segment == ".." {
					t.Errorf("%q: %+v holds a dot segment", target, form)
				}
			}
			if form.Kind&Merged != 0 && strings.Contains(form.Plain.Path, "//") {
				t.Errorf("%q: %+v holds repeated slashes", target, form)
			}
			if !strings.HasPrefix(form.Plain.URI, form.Plain.Path) {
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
