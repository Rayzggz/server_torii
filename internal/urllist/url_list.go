// Package urllist is a set of URLs: exact ones and regular expressions.
package urllist

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"server_torii/internal/uriform"
	"slices"
	"strings"
)

// RegexPrefix marks a list entry as a regular expression. Any other entry is matched exactly.
const RegexPrefix = "regex:"

// List is a set of URLs. The zero List is empty and ready to use; a nil List matches nothing.
type List struct {
	// exact holds the exact entries as they are written and as nginx would normalize them, each
	// with the kinds of form it stands for.
	exact map[string]uriform.Kind
	// written is the number of different exact entries.
	written  int
	patterns []*regexp.Regexp
}

// Len returns the number of entries.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return l.written + len(l.patterns)
}

// Add adds one entry: a URL to match exactly, or "regex:" followed by a regular expression.
//
// An entry that begins with "^" or ends with "$" is refused. Earlier versions guessed from such
// characters that an entry was a regular expression; matched exactly it would never match, and
// the rule it stood for would be gone without notice.
func (l *List) Add(entry string) error {
	if pattern, ok := strings.CutPrefix(entry, RegexPrefix); ok {
		re, err := uriform.CompileRegexp(pattern)
		if err != nil {
			return fmt.Errorf("invalid regular expression: %w", err)
		}
		l.patterns = append(l.patterns, re)
		return nil
	}
	if strings.HasPrefix(entry, "^") || strings.HasSuffix(entry, "$") {
		return fmt.Errorf("%q looks like a regular expression; write it as %q", entry, RegexPrefix+entry)
	}
	if l.exact == nil {
		l.exact = make(map[string]uriform.Kind)
	}
	if l.exact[entry]&uriform.Raw == 0 {
		l.written++
	}
	// An entry with a fragment, such as the "/#/login" a browser shows for a page an application
	// draws by itself, is only what it says: without the fragment it would be the front page.
	if strings.Contains(entry, "#") {
		l.exact[entry] |= uriform.Raw
		return nil
	}
	uriform.Of(entry).Any(func(form uriform.Form) bool {
		l.exact[form.URI] |= form.Kind
		return false // go on to the next form
	})
	return nil
}

// Match reports whether s is one of the exact entries as written or matches one of the regular
// expressions. It is for a custom rule, which tests the value of a field, one form at a time.
func (l *List) Match(s string) bool {
	if l == nil {
		return false
	}
	return l.exact[s]&uriform.Raw != 0 || l.matchesPattern(s)
}

// Applies reports whether a list that acts against requests applies to the request with the
// given forms: one of them is an exact entry or matches a regular expression. Both see the
// query. An exact entry is compared as nginx would read it as well, so "/a%20b" also applies
// to a client that types "/%61%20b".
func (l *List) Applies(forms uriform.Forms) bool {
	if l == nil {
		return false
	}
	return forms.Any(func(form uriform.Form) bool {
		return l.exact[form.URI]&form.Kind != 0 || l.matchesPattern(form.URI)
	})
}

// LetsOff reports whether a list that lets requests off applies to the request with the given
// forms: the client typed an exact entry, or one regular expression matches the path of every
// form. The query is left out for the expressions, because "\.css$" is meant for files and a
// client can end the query of any request in ".css".
func (l *List) LetsOff(forms uriform.Forms) bool {
	if l == nil || forms.Refused() {
		return false
	}
	if l.exact[forms.Target()]&uriform.Raw != 0 {
		return true
	}
	return slices.ContainsFunc(l.patterns, func(re *regexp.Regexp) bool {
		return forms.All(func(form uriform.Form) bool { return re.MatchString(form.Path) })
	})
}

func (l *List) matchesPattern(s string) bool {
	for _, re := range l.patterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// NeedQuery returns the entries LetsOff can never apply: regular expressions that only match
// text with a "?" in it, while the path a client typed has none.
func (l *List) NeedQuery() []string {
	if l == nil {
		return nil
	}
	var entries []string
	for _, re := range l.patterns {
		if parsed, err := syntax.Parse(re.String(), syntax.Perl); err == nil && needs(parsed, '?') {
			entries = append(entries, RegexPrefix+strings.TrimPrefix(re.String(), "(?s)"))
		}
	}
	return entries
}

// needs reports whether every text the expression matches has r in it. It may miss that in an
// unusual expression and is never wrong when it says so.
func needs(re *syntax.Regexp, r rune) bool {
	in := func(sub *syntax.Regexp) bool { return needs(sub, r) }
	switch re.Op {
	case syntax.OpLiteral:
		return slices.Contains(re.Rune, r)
	case syntax.OpCapture, syntax.OpPlus:
		return in(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min > 0 && in(re.Sub[0])
	case syntax.OpConcat:
		return slices.ContainsFunc(re.Sub, in)
	case syntax.OpAlternate:
		return !slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return !in(sub) })
	}
	return false
}
