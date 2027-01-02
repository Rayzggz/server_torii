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
package uriform

import (
	"bytes"
	"regexp"
	"strings"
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

// Form is one reading of a request target.
type Form struct {
	Kind Kind
	// URI is the path with the query. The Raw form is the whole target, a fragment included;
	// the others are the normalized path, followed by "?" and the query as it was typed when
	// the query is not empty.
	URI string
	// Path is the path alone. In the Raw form nothing in it is decoded or resolved.
	Path string
}

// Forms is every form of one request target.
type Forms struct {
	raw   Form
	other []Form // the normalized forms that differ from raw
	// refused is set for a target nginx answers with 400 whatever merge_slashes says.
	refused bool
}

// Of returns the forms of a request target.
func Of(target string) Forms {
	path, query := Split(target)
	forms := Forms{raw: Form{Kind: Raw, URI: target, Path: path}}
	if isNormal(path) && isWithQuery(target, path, query) {
		forms.raw.Kind |= Merged | Unmerged
		return forms
	}
	forms.refused = true
	for _, kind := range []Kind{Merged, Unmerged} {
		if normalized, ok := normalize(path, kind == Merged); ok {
			forms.refused = false
			forms.add(Form{Kind: kind, URI: withQuery(normalized, query), Path: normalized})
		}
	}
	return forms
}

// add adds a form, or its kind to the form that is equal to it.
func (f *Forms) add(form Form) {
	if form.URI == f.raw.URI && form.Path == f.raw.Path {
		f.raw.Kind |= form.Kind
		return
	}
	for i := range f.other {
		if form.URI == f.other[i].URI && form.Path == f.other[i].Path {
			f.other[i].Kind |= form.Kind
			return
		}
	}
	f.other = append(f.other, form)
}

// Target returns the request target the forms were made of.
func (f Forms) Target() string {
	return f.raw.URI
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
