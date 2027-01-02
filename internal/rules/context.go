package rules

import (
	"net/netip"
	"net/url"
	"path"
	"server_torii/internal/aibot"
	"server_torii/internal/integrity"
	"server_torii/internal/request"
	"server_torii/internal/scanner"
	"server_torii/internal/uriform"
	"strconv"
	"strings"
)

// BrowserEvidence reports whether an IP has recently behaved like a browser on a site.
type BrowserEvidence = request.BrowserEvidence

// Context holds one request plus lazily computed fields, so each field is parsed at most once
// no matter how many rules read it.
type Context struct {
	req      *request.UserRequest
	evidence BrowserEvidence

	ipDone bool
	ip     netip.Addr

	// forms are the forms of the request URI. Program sets form to each of them in turn before it
	// evaluates an expression, and compareNode sets spelling to the ways to write that form. The
	// fields about the path are read from spelling; every other field is the same for all of them.
	forms    uriform.Forms
	form     uriform.Form
	spelling uriform.Spelling

	queryDone bool
	query     string
	args      url.Values

	cookiesDone bool
	cookies     map[string]string

	evidenceDone bool
	hasEvidence  bool

	integrity *integrity.Request
	scanner   *scanner.Request

	helloDone bool
	hello     integrity.ClientHello

	aiBotDone bool
	aiBot     *aibot.Bot
}

// NewContext builds an evaluation context; evidence may be nil.
func NewContext(req *request.UserRequest, evidence BrowserEvidence) *Context {
	return &Context{req: req, evidence: evidence, forms: req.URIForms()}
}

func (c *Context) header(name string) string {
	return c.req.Headers.Get(name)
}

func (c *Context) clientIP() netip.Addr {
	if !c.ipDone {
		c.ipDone = true
		c.ip = c.req.ClientAddr()
	}
	return c.ip
}

func (c *Context) parseQuery() {
	if c.queryDone {
		return
	}
	c.queryDone = true
	_, c.query = uriform.Split(c.req.Uri)
	// ParseQuery keeps every pair it could parse, which is what a rule wants for malformed input.
	c.args, _ = url.ParseQuery(c.query)
}

func (c *Context) uriQuery() string {
	c.parseQuery()
	return c.query
}

func (c *Context) uriArg(name string) string {
	c.parseQuery()
	return c.args.Get(name)
}

func (c *Context) uriExtension() string {
	ext := path.Ext(c.spelling.Path)
	return strings.ToLower(strings.TrimPrefix(ext, "."))
}

func (c *Context) cookie(name string) string {
	if !c.cookiesDone {
		c.cookiesDone = true
		c.cookies = make(map[string]string)
		for _, line := range c.req.Headers.Values("Cookie") {
			for _, part := range strings.Split(line, ";") {
				key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
				if key == "" {
					continue
				}
				if _, exists := c.cookies[key]; !exists {
					c.cookies[key] = value
				}
			}
		}
	}
	return c.cookies[name]
}

func (c *Context) countryCode() string {
	return c.req.Country
}

// breaksIntegrity reports whether the request breaks a rule of package integrity.
func (c *Context) breaksIntegrity(rule string) bool {
	if c.integrity == nil {
		c.integrity = integrity.New(c.req.UserAgent, c.req.Headers)
	}
	_, broken := c.integrity.Breaks(rule)
	return broken
}

// scannerRule returns the ID of the first rule of package scanner the request matches, or "".
func (c *Context) scannerRule() string {
	if c.scanner == nil {
		c.scanner = scanner.New(c.req.Uri, c.req.UserAgent, c.req.Headers)
	}
	return c.scanner.First()
}

func (c *Context) browserEvidence() bool {
	if !c.evidenceDone {
		c.evidenceDone = true
		c.hasEvidence = c.req.HasBrowserEvidence(c.evidence)
	}
	return c.hasEvidence
}

// connectionRequests returns the number of the request among those of its connection, 1 for
// the first, as the connector reported it. It is 0 when the connector did not.
func (c *Context) connectionRequests() int64 {
	n, err := strconv.ParseInt(c.header("Torii-Connection-Requests"), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// clientHello returns the TLS ClientHello the connector reported for the request.
func (c *Context) clientHello() integrity.ClientHello {
	if !c.helloDone {
		c.helloDone = true
		c.hello = integrity.ReportedClientHello(c.req.Headers)
	}
	return c.hello
}

// aiBotNamed returns the AI crawler the User-Agent names, or nil.
func (c *Context) aiBotNamed() *aibot.Bot {
	if !c.aiBotDone {
		c.aiBotDone = true
		c.aiBot = aibot.Identify(c.req.UserAgent)
	}
	return c.aiBot
}

// aiBotName returns the product token of the AI crawler the User-Agent names, as its operator
// writes it, or "" when it names none.
func (c *Context) aiBotName() string {
	if bot := c.aiBotNamed(); bot != nil {
		return bot.Token
	}
	return ""
}

// aiBotOperator returns who runs the AI crawler the User-Agent names, or "" when it names none.
func (c *Context) aiBotOperator() string {
	if bot := c.aiBotNamed(); bot != nil {
		return bot.Operator
	}
	return ""
}

// aiBotCategory returns what the AI crawler the User-Agent names fetches pages for, or "" when
// it names none.
func (c *Context) aiBotCategory() string {
	if bot := c.aiBotNamed(); bot != nil {
		return string(bot.Category)
	}
	return ""
}
