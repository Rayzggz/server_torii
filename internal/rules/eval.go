package rules

import (
	"net/netip"
	"net/url"
	"server_torii/internal/integrity"
	"server_torii/internal/uriform"
	"strings"
)

type kind int

const (
	kindString kind = iota
	kindIP
	kindInt
	kindBool
)

func (k kind) String() string {
	switch k {
	case kindIP:
		return "IP"
	case kindInt:
		return "integer"
	case kindBool:
		return "boolean"
	default:
		return "string"
	}
}

type value struct {
	s  string
	ip netip.Addr
	n  int64
	b  bool
}

// valueNode produces a typed value: a field, a function call or a constant. ofPath reports
// whether it depends on the path of the request, which can be written in more than one way.
type valueNode interface {
	kind() kind
	value(ctx *Context) value
	ofPath() bool
}

// boolNode is a condition.
type boolNode interface {
	test(ctx *Context) answer
}

// answer says whether a condition holds. The path of a request can be written in more than one
// way, and a condition on it may hold for one way and not for another: surely is the answer that
// counts when a request is let off, possibly the one that counts against it. See uriform.Form.
// For every other condition they are the same.
type answer struct{ surely, possibly bool }

type fieldNode struct {
	k    kind
	get  func(ctx *Context) value
	path bool
}

func (n fieldNode) kind() kind               { return n.k }
func (n fieldNode) value(ctx *Context) value { return n.get(ctx) }
func (n fieldNode) ofPath() bool             { return n.path }

func stringField(get func(ctx *Context) string) fieldNode {
	return fieldNode{k: kindString, get: func(ctx *Context) value { return value{s: get(ctx)} }}
}

// pathField is a string field that is read from ctx.spelling.
func pathField(get func(ctx *Context) string) fieldNode {
	field := stringField(get)
	field.path = true
	return field
}

var fields = map[string]fieldNode{
	"ip.src":                          {k: kindIP, get: func(ctx *Context) value { return value{ip: ctx.clientIP()} }},
	"ip.src.country":                  stringField((*Context).countryCode),
	"ip.geoip.country":                stringField((*Context).countryCode),
	"http.host":                       stringField(func(ctx *Context) string { return ctx.req.Host }),
	"http.request.uri":                pathField(func(ctx *Context) string { return ctx.spelling.URI }),
	"http.request.uri.path":           pathField(func(ctx *Context) string { return ctx.spelling.Path }),
	"http.request.uri.query":          stringField((*Context).uriQuery),
	"http.request.uri.path.extension": pathField((*Context).uriExtension),
	"http.request.method":             stringField(func(ctx *Context) string { return strings.ToUpper(ctx.req.Method) }),
	"http.user_agent":                 stringField(func(ctx *Context) string { return ctx.req.UserAgent }),
	"http.referer":                    stringField(func(ctx *Context) string { return ctx.header("Referer") }),
	"http.cookie":                     stringField(func(ctx *Context) string { return strings.Join(ctx.req.Headers.Values("Cookie"), "; ") }),
	"http.x_forwarded_for":            stringField(func(ctx *Context) string { return ctx.header("X-Forwarded-For") }),
	// What the connector says about the connection of the client; empty when it does not.
	"http.request.version":      stringField(func(ctx *Context) string { return integrity.ReportedProtocol(ctx.req.Headers) }),
	"http.request.scheme":       stringField(func(ctx *Context) string { return integrity.ReportedScheme(ctx.req.Headers) }),
	"http.request.header_order": stringField(func(ctx *Context) string { return integrity.ReportedHeaderOrder(ctx.req.Headers) }),
	"http.connection.requests":  {k: kindInt, get: func(ctx *Context) value { return value{n: ctx.connectionRequests()} }},
	"tls.version":               stringField(func(ctx *Context) string { return ctx.clientHello().Version }),
	"tls.ciphers":               stringField(func(ctx *Context) string { return ctx.clientHello().Ciphers }),
	"tls.extensions":            stringField(func(ctx *Context) string { return ctx.clientHello().Extensions }),
	"tls.groups":                stringField(func(ctx *Context) string { return ctx.clientHello().Groups }),
	"tls.alpn":                  stringField(func(ctx *Context) string { return ctx.clientHello().ALPN }),
	"torii.browser_evidence":    {k: kindBool, get: func(ctx *Context) value { return value{b: ctx.browserEvidence()} }},
	// What the AI crawler the User-Agent names fetches pages for: "training", "search" or "user".
	// It reads the User-Agent only; verify_bot checks the address of a crawler.
	"torii.ai_bot": stringField((*Context).aiBotCategory),
	// The crawler itself, as its operator writes it, such as "GPTBot", and who runs it, such as "openai".
	"torii.ai_bot.name":     stringField((*Context).aiBotName),
	"torii.ai_bot.operator": stringField((*Context).aiBotOperator),
	// The first rule of package scanner the request matches, such as "secrets.env"; "" for a
	// request that matches none. It does not depend on the scanner section of the site.
	"torii.scanner": stringField((*Context).scannerRule),
}

// integrityFieldPrefix starts the fields that say whether the request breaks a rule of package
// integrity: torii.browser_integrity.no_fetch_metadata and so on, one for every rule. They do
// not depend on the browser_integrity section of the site, which applies the same rules.
const integrityFieldPrefix = "torii.browser_integrity."

func init() {
	for _, rule := range integrity.Rules {
		fields[integrityFieldPrefix+rule] = fieldNode{k: kindBool, get: func(ctx *Context) value {
			return value{b: ctx.breaksIntegrity(rule)}
		}}
	}
}

// mapFields are indexed with a string key, e.g. http.request.headers["accept-language"].
var mapFields = map[string]func(ctx *Context, key string) string{
	"http.request.headers":  (*Context).header,
	"http.request.cookies":  (*Context).cookie,
	"http.request.uri.args": (*Context).uriArg,
}

type constNode struct {
	k kind
	v value
}

func (n constNode) kind() kind           { return n.k }
func (n constNode) value(*Context) value { return n.v }
func (n constNode) ofPath() bool         { return false }

// stringFunc is lower(), upper() or url_decode().
type stringFunc struct {
	arg valueNode
	fn  func(string) string
}

func (n stringFunc) kind() kind   { return kindString }
func (n stringFunc) ofPath() bool { return n.arg.ofPath() }
func (n stringFunc) value(ctx *Context) value {
	return value{s: n.fn(n.arg.value(ctx).s)}
}

func urlDecode(s string) string {
	if decoded, err := url.QueryUnescape(s); err == nil {
		return decoded
	}
	return s
}

type lenFunc struct{ arg valueNode }

func (n lenFunc) kind() kind   { return kindInt }
func (n lenFunc) ofPath() bool { return n.arg.ofPath() }
func (n lenFunc) value(ctx *Context) value {
	return value{n: int64(len(n.arg.value(ctx).s))}
}

// affixFunc is starts_with() or ends_with().
type affixFunc struct {
	arg   valueNode
	affix string
	fn    func(s, affix string) bool
}

func (n affixFunc) kind() kind   { return kindBool }
func (n affixFunc) ofPath() bool { return n.arg.ofPath() }
func (n affixFunc) value(ctx *Context) value {
	return value{b: n.fn(n.arg.value(ctx).s, n.affix)}
}

// compareNode applies a predicate compiled from an operator and its literal. escapes says how a
// path is written in the literal.
type compareNode struct {
	lhs     valueNode
	pred    func(value) bool
	escapes uriform.Escapes
}

func (n compareNode) test(ctx *Context) answer {
	if !n.lhs.ofPath() {
		holds := n.pred(n.lhs.value(ctx))
		return answer{holds, holds}
	}
	surely, possibly := ctx.form.Ask(n.escapes, func(s uriform.Spelling) bool {
		ctx.spelling = s
		return n.pred(n.lhs.value(ctx))
	})
	return answer{surely, possibly}
}

// isTrue is the predicate of a boolean field or function that stands alone as a condition.
func isTrue(v value) bool { return v.b }

// not turns an answer around: "not x" surely holds when x cannot possibly hold, and possibly
// when x does not surely hold.
func (a answer) not() answer { return answer{!a.possibly, !a.surely} }

func (a answer) and(b answer) answer { return answer{a.surely && b.surely, a.possibly && b.possibly} }

func (a answer) or(b answer) answer { return answer{a.surely || b.surely, a.possibly || b.possibly} }

type notNode struct{ x boolNode }

func (n notNode) test(ctx *Context) answer { return n.x.test(ctx).not() }

type andNode struct{ l, r boolNode }

func (n andNode) test(ctx *Context) answer {
	l := n.l.test(ctx)
	if !l.possibly {
		return l // the other condition is not looked at
	}
	return l.and(n.r.test(ctx))
}

type orNode struct{ l, r boolNode }

func (n orNode) test(ctx *Context) answer {
	l := n.l.test(ctx)
	if l.surely {
		return l
	}
	return l.or(n.r.test(ctx))
}

type xorNode struct{ l, r boolNode }

func (n xorNode) test(ctx *Context) answer {
	l, r := n.l.test(ctx), n.r.test(ctx)
	return l.and(r.not()).or(l.not().and(r))
}

// Program is a compiled rule expression. It is immutable and safe for concurrent use.
type Program struct {
	src  string
	root boolNode
}

// Eval reports whether the request in ctx possibly matches the expression in any form of its
// URI, which is what a rule against the request asks. The whole expression is judged for one
// form at a time, so "not" and "in $list" keep their meaning: an expression for everything that
// is not below /public/ matches a request if one of the paths it stands for is outside /public/.
func (p *Program) Eval(ctx *Context) bool {
	return ctx.forms.Any(func(form uriform.Form) bool { return p.evalForm(ctx, form).possibly })
}

// EvalAll reports whether the request in ctx surely matches the expression in every form of its
// URI, which is what a rule that lets the request off asks. A request nginx refuses for its URI
// matches nothing here, not even "true".
func (p *Program) EvalAll(ctx *Context) bool {
	return ctx.forms.All(func(form uriform.Form) bool { return p.evalForm(ctx, form).surely })
}

func (p *Program) evalForm(ctx *Context, form uriform.Form) answer {
	ctx.form = form
	return p.root.test(ctx)
}

func (p *Program) String() string {
	return p.src
}
