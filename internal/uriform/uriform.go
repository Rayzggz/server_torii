// Package uriform works out which paths a request target stands for.
//
// The connector reports the target of a request exactly as the client typed it. nginx chooses
// the location and the file by another string, the path it gets by decoding the escapes,
// resolving "." and ".." and, with merge_slashes on, joining repeated slashes: /%61dmin/,
// //admin/ and /x/../admin/ are all /admin/ to nginx. A rule about a path that only saw the
// typed string could be walked around in both directions, by spelling a blocked path in
// another way and by leading an allowed one somewhere else with "..".
//
// Torii cannot know whether merge_slashes is on, so a request has up to three forms: the one
// that was typed and one for either setting. An ordinary request has one.
//
// Escapes alone do not make another form. /caf%C3%A9 and /café are one path to everything that
// serves it, and a client has no choice but to escape it. Whoever writes a list or a rule can
// write it either way, see Form. It is another form when an escape hides something that leads
// elsewhere, such as a slash or a dot segment.
package uriform

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Kind says what a form stands for. It is a set: forms that are equal are kept once.
type Kind uint8

const (
	// Raw is the request target as the client typed it.
	Raw Kind = 1 << iota
	// Merged is what nginx works with when merge_slashes is on, its default.
	Merged
	// Unmerged is what nginx works with when merge_slashes is off.
	Unmerged
)

// Spelling is one way to write a form.
type Spelling struct {
	// URI is the path with the query, which is always as it was typed.
	URI string
	// Path is the path alone.
	Path string
}

// Form is one reading of a request target: a path, and the ways to write it.
type Form struct {
	Kind Kind
	// Typed is the whole target as the client typed it, a fragment included. Only the form with
	// the kind Raw has it.
	Typed Spelling
	// Plain is the path with its characters as they are. For a path nginx works with it is the
	// normalized path, followed in the URI by "?" and the query when the query is not empty. For
	// a form that is Raw alone it is what was typed, with every escape decoded except those that
	// hide something, see hides.
	Plain Spelling
	// written has the ways Plain is written in a URL. It is nil when they all are Plain itself.
	written *written
}

// written is filled when a condition asks for it, and once: a client can send a long path that
// has to be escaped throughout, and there can be many conditions.
type written struct {
	once      [ReservedEscapes + 1]sync.Once
	spellings [ReservedEscapes + 1][]Spelling
}

// Escapes says how the author of a condition wrote the path in it.
type Escapes uint8

const (
	// NoEscapes means that there is no "%" in it: the characters are written as they are.
	NoEscapes Escapes = iota
	// NeededEscapes means that there is one. The path may be written the way clients send it.
	NeededEscapes
	// ReservedEscapes means that a character is escaped that clients send either way, such as
	// "+". It is a case of its own because a condition on "%" alone is not meant for the path
	// /c++/, which no client has to escape.
	ReservedEscapes
)

// EscapesIn returns how a path is written in text, a literal or a regular expression.
func EscapesIn(text string) Escapes {
	escapes := NoEscapes
	for i := 0; i < len(text); i++ {
		if text[i] != '%' {
			continue
		}
		escapes = NeededEscapes
		if i+2 < len(text) {
			high, low := unhex(text[i+1]), unhex(text[i+2])
			if high <= 0xf && low <= 0xf && browserKeeps(high<<4|low) && !isUnreserved(high<<4|low) {
				return ReservedEscapes
			}
		}
	}
	return escapes
}

// Ask reports whether a condition holds for the form. The author of the condition may have
// written the path with its characters as they are or escaped, which escapes says.
//
// surely is the answer for a condition that lets a request off. It comes from the spellings that
// follow from the path alone, whatever the client typed, and from the escaped ones only when the
// author wrote escapes: a client must not get past "[^.]*" by typing "%2e" for the dot.
//
// possibly is the answer for a condition that acts against a request. It counts what the client
// typed as well, so a condition about the escapes themselves, such as "%2e%2e", works too. It is
// true whenever surely is.
func (f Form) Ask(escapes Escapes, match func(Spelling) bool) (surely, possibly bool) {
	if match(f.Plain) || slices.ContainsFunc(f.escaped(escapes), match) {
		return true, true
	}
	return false, f.Kind&Raw != 0 && f.Typed != f.Plain && match(f.Typed)
}

// Forms is every form of one request target.
type Forms struct {
	raw   Form
	other []Form // the normalized forms that are not the path that was typed
	// refused is set for a target nginx answers with 400 whatever merge_slashes says.
	refused bool
}

// Of returns the forms of a request target.
func Of(target string) Forms {
	path, query := Split(target)
	typed := Spelling{URI: target, Path: path}
	forms := Forms{raw: Form{Kind: Raw, Typed: typed, Plain: typed}}
	if isNormal(path) && isWithQuery(target, path, query) {
		forms.raw.Kind |= Merged | Unmerged
		forms.raw.prepare()
		return forms
	}
	if plain := decodePlain(path); plain != path {
		forms.raw.Plain = Spelling{URI: plain + target[len(path):], Path: plain}
	}
	forms.refused = true
	for _, kind := range []Kind{Merged, Unmerged} {
		if normalized, ok := normalize(path, kind == Merged); ok {
			forms.refused = false
			forms.add(kind, Spelling{URI: withQuery(normalized, query), Path: normalized})
		}
	}
	forms.raw.prepare()
	for i := range forms.other {
		forms.other[i].prepare()
	}
	return forms
}

// add adds the form of a kind, or its kind to the form that is the same path.
func (f *Forms) add(kind Kind, plain Spelling) {
	// With a fragment the typed target is not the URI that is served, though the path is the same.
	if plain.Path == f.raw.Plain.Path && !strings.Contains(f.raw.Typed.URI, "#") {
		f.raw.Kind |= kind
		f.raw.Plain = plain
		return
	}
	for i := range f.other {
		if f.other[i].Plain == plain {
			f.other[i].Kind |= kind
			return
		}
	}
	f.other = append(f.other, Form{Kind: kind, Plain: plain})
}

// Target returns the request target the forms were made of.
func (f Forms) Target() string {
	return f.raw.Typed.URI
}

// Plain returns the target with the escapes decoded that hide nothing. Two targets that differ
// in nothing else have the same forms.
func (f Forms) Plain() string {
	return f.raw.Plain.URI
}

// Any reports whether match holds for one of the forms. It is the question of an entry that
// acts against a request or only records it: the client must not get past it by the spelling.
func (f Forms) Any(match func(Form) bool) bool {
	if match(f.raw) {
		return true
	}
	for _, form := range f.other {
		if match(form) {
			return true
		}
	}
	return false
}

// All reports whether match holds for every form. It is the question of an entry that lets a
// request off: whatever nginx, or an application that is given the typed target, makes of it,
// it must be something the entry means. It is false for a target nginx refuses, whose path is
// not known.
func (f Forms) All(match func(Form) bool) bool {
	return !f.refused && !f.Any(func(form Form) bool { return !match(form) })
}

// Refused reports whether nginx answers the target with 400: it holds an escape that is not
// one, or a ".." that leads above the root.
func (f Forms) Refused() bool {
	return f.refused
}

// CompileRegexp compiles a regular expression that is matched with forms. A dot in it matches a
// line break too: an escaped one, %0A, is part of a normalized path, and "^/private/.*$" has to
// match /private/%0A like any other path there.
func CompileRegexp(pattern string) (*regexp.Regexp, error) {
	// Compiled as it is first, so that an error quotes what its author wrote.
	if _, err := regexp.Compile(pattern); err != nil {
		return nil, err
	}
	return regexp.Compile("(?s)" + pattern)
}

// Split cuts a request target into its path and its query like nginx does: at the first "#",
// which starts a fragment, and then at the first "?".
func Split(target string) (path, query string) {
	target, _, _ = strings.Cut(target, "#")
	path, query, _ = strings.Cut(target, "?")
	return path, query
}

func withQuery(path, query string) string {
	if query == "" {
		return path
	}
	return path + "?" + query
}

// isWithQuery reports whether target, which was split into path and query, is withQuery of the
// two: it has no fragment, and no "?" with nothing after it.
func isWithQuery(target, path, query string) bool {
	if query == "" {
		return len(target) == len(path)
	}
	return len(target) == len(path)+len("?")+len(query)
}

// isNormal reports whether normalize returns the path as it is for either setting. It may be
// false for such a path too, such as one with a file name that starts with a dot.
func isNormal(path string) bool {
	return strings.HasPrefix(path, "/") &&
		!strings.Contains(path, "%") && !strings.Contains(path, "//") && !strings.Contains(path, "/.")
}

// normalize returns the path nginx works with, as its ngx_http_parse_complex_uri makes it from
// the path of a request target:
//
//   - Escapes are decoded once. A decoded slash or dot counts like a typed one, so %2e%2e%2f
//     leads up; %25, %23 and %3F are the characters themselves and begin nothing.
//   - "." is dropped and ".." takes the segment before it along, which can be an empty one when
//     slashes are not merged.
//   - Repeated slashes become one if mergeSlashes is set.
//   - The case of letters and a slash at the end are kept. An empty path, as in the target
//     "http://example.com?x", is "/".
//
// ok is false for a path nginx refuses: an escape without two hexadecimal digits, %00, a ".."
// above the root, or no slash at the start.
//
// nginx on Windows also takes a backslash for a slash and drops dots and spaces at the end of
// the path; that is not done here.
func normalize(path string, mergeSlashes bool) (normalized string, ok bool) {
	if path == "" {
		return "/", true
	}
	if path[0] != '/' {
		return "", false
	}
	out := append(make([]byte, 0, len(path)), '/')
	segment := 1 // where the last segment of out starts, after its slash
	for i := 1; i < len(path); i++ {
		c := path[i]
		if c == '%' {
			if i+2 >= len(path) {
				return "", false
			}
			high, low := unhex(path[i+1]), unhex(path[i+2])
			if high > 0xf || low > 0xf || high|low == 0 {
				return "", false
			}
			c = high<<4 | low
			i += 2
		}
		if c != '/' {
			out = append(out, c)
			continue
		}
		resolved, ok := resolveDots(out, segment)
		if !ok {
			return "", false
		}
		// What is left after "." or ".." ends with a slash already and gets no other. After an
		// empty segment this slash follows a slash, and is only kept when they are not merged.
		if len(resolved) == len(out) && (len(out) > segment || !mergeSlashes) {
			resolved = append(resolved, '/')
		}
		out, segment = resolved, len(resolved)
	}
	out, ok = resolveDots(out, segment)
	return string(out), ok
}

// resolveDots returns out without its last segment, which starts at segment, if that is ".",
// and without the segment before it as well if it is "..". ok is false when there is none.
func resolveDots(out []byte, segment int) (resolved []byte, ok bool) {
	switch string(out[segment:]) {
	case ".":
		return out[:segment], true
	case "..":
		parent := bytes.LastIndexByte(out[:segment-1], '/')
		return out[:parent+1], parent >= 0
	}
	return out, true
}

// hides reports whether an escape of c can be more than another way to write c. A program that
// reads the path may take a slash, a backslash or a semicolon for a separator when it is typed
// and not when it is escaped, or the other way round; "%", "?" and "#" begin something when they
// are not escaped; and some programs drop control characters.
func hides(c byte) bool {
	return c < 0x20 || c == 0x7f || strings.IndexByte(`/\;%?#`, c) >= 0
}

// decodePlain decodes the escapes of a path that hide nothing. It leaves the others as they are,
// and what is not an escape. If that is the path nginx works with, nothing but the spelling was
// special about the typed one.
func decodePlain(path string) string {
	if !strings.Contains(path, "%") {
		return path
	}
	out := make([]byte, 0, len(path))
	for i := 0; i < len(path); i++ {
		if path[i] == '%' && i+2 < len(path) {
			high, low := unhex(path[i+1]), unhex(path[i+2])
			if high <= 0xf && low <= 0xf && !hides(high<<4|low) {
				out = append(out, high<<4|low)
				i += 2
				continue
			}
		}
		out = append(out, path[i])
	}
	return string(out)
}

// prepare makes room for the escaped spellings if the path has any.
func (f *Form) prepare() {
	for i := 0; i < len(f.Plain.Path); i++ {
		if !isUnreserved(f.Plain.Path[i]) {
			f.written = new(written)
			return
		}
	}
}

// escaped returns Plain as it is written in a URL by an author who writes such escapes. Programs
// do not agree on the characters that have to be escaped, so there can be more than one way, and
// none when every character can stay.
func (f Form) escaped(escapes Escapes) []Spelling {
	if f.written == nil || escapes == NoEscapes {
		return nil
	}
	f.written.once[escapes].Do(func() {
		keepers := []func(byte) bool{browserKeeps, browserShows}
		if escapes == ReservedEscapes {
			keepers = append(keepers, componentKeeps, isUnreserved)
		}
		f.written.spellings[escapes] = f.escapeWith(keepers)
	})
	return f.written.spellings[escapes]
}

// escapeWith returns the different ways to write Plain when one of the functions says which
// characters stay as they are.
func (f Form) escapeWith(keepers []func(byte) bool) []Spelling {
	path, suffix := f.Plain.Path, f.Plain.URI[len(f.Plain.Path):]
	var spellings []Spelling
	for _, keeps := range keepers {
		for _, digits := range []string{"0123456789ABCDEF", "0123456789abcdef"} {
			// In a form that is Raw alone, a "%" begins an escape that was left as it is.
			escaped := escapePath(path, digits, f.Kind == Raw, keeps)
			spelling := Spelling{URI: escaped + suffix, Path: escaped}
			if escaped != path && !slices.Contains(spellings, spelling) {
				spellings = append(spellings, spelling)
			}
		}
	}
	return spellings
}

// browserKeeps reports whether a browser sends c in a path as it is.
func browserKeeps(c byte) bool {
	return c > 0x20 && c < 0x7f && strings.IndexByte("\"#<>?`{}^%\\", c) < 0
}

// browserShows reports whether a browser shows c in its address bar as it is: /café/a%20b.
func browserShows(c byte) bool {
	return c >= 0x80 || browserKeeps(c)
}

// componentKeeps reports whether encodeURIComponent in JavaScript keeps c, or c is a slash.
func componentKeeps(c byte) bool {
	return isUnreserved(c) || strings.IndexByte("!'()*", c) >= 0
}

// isUnreserved reports whether c is a slash or one of the characters that never have to be
// escaped. Functions such as rawurlencode in PHP escape every other one.
func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("/-._~", c) >= 0
}

func escapePath(path, digits string, keepPercent bool, keeps func(byte) bool) string {
	var out strings.Builder
	for i := 0; i < len(path); i++ {
		if c := path[i]; keeps(c) || c == '%' && keepPercent {
			out.WriteByte(c)
		} else {
			out.WriteByte('%')
			out.WriteByte(digits[c>>4])
			out.WriteByte(digits[c&0xf])
		}
	}
	return out.String()
}

// unhex returns the value of a hexadecimal digit, or a value above 0xf for any other byte.
func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10
	}
	return 0xff
}
