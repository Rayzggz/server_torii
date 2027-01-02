package rules

import (
	"fmt"
	"net/http"
	"net/netip"
	"server_torii/internal/action"
	"server_torii/internal/integrity"
	"server_torii/internal/request"
	"server_torii/internal/uriform"
	"slices"
	"strings"
	"testing"
)

type stubResolver struct{ country string }

func (r stubResolver) Country(netip.Addr) (string, error) { return r.country, nil }

type stubEvidence struct{ ip string }

func (e stubEvidence) HasBrowserEvidence(_, ip string) bool { return ip == e.ip }

// testRequest is a request from 8.8.8.8, which the country database places in the US.
func testRequest() *request.UserRequest {
	req := testRequestWithoutCountry()
	req.ResolveCountry(stubResolver{country: "us"})
	return req
}

func testRequestWithoutCountry() *request.UserRequest {
	headers := http.Header{}
	headers.Set("Referer", "https://evil.example/page")
	headers.Set("Accept-Language", "zh-CN,zh;q=0.9")
	headers.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	headers.Add("Cookie", "session=abc; theme=dark")
	headers.Set("Torii-Scheme", "https")
	headers.Set("Torii-Proto", "HTTP/2.0")
	headers.Set("Torii-Connection-Requests", "3")
	headers.Set("Torii-Header-Order", "Host,User-Agent,Accept")
	headers.Set("Torii-TLS", "0303|0a0a,1301,c02b|0000,0017,002b|0a0a,0304,0303|001d,0017|00|0403,0804|h2,http/1.1")
	return &request.UserRequest{
		RemoteIP:  "8.8.8.8",
		Uri:       "/wp-admin/Setup.PHP?step=2&lang=en%20US",
		UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1)",
		Host:      "www.example.com",
		Method:    "post",
		Headers:   headers,
	}
}

func TestEval(t *testing.T) {
	cases := []struct {
		expr string
		want bool
	}{
		{`http.host eq "www.example.com"`, true},
		{`http.host == "example.com"`, false},
		{`http.host ne "example.com"`, true},
		{`http.request.uri eq "/wp-admin/Setup.PHP?step=2&lang=en%20US"`, true},
		{`http.request.uri.path eq "/wp-admin/Setup.PHP"`, true},
		{`http.request.uri.query eq "step=2&lang=en%20US"`, true},
		{`http.request.uri.path.extension eq "php"`, true},
		{`http.request.uri.args["step"] eq "2"`, true},
		{`http.request.uri.args["lang"] eq "en US"`, true},
		{`http.request.uri.args["missing"] eq ""`, true},
		{`http.request.method eq "POST"`, true},
		{`http.user_agent contains "Googlebot"`, true},
		{`http.user_agent contains "googlebot"`, false},
		{`http.referer wildcard "https://EVIL.example/*"`, true},
		{`http.referer strict wildcard "https://EVIL.example/*"`, false},
		{`http.referer strict wildcard "https://evil.example/*"`, true},
		{`http.request.uri.path wildcard "/wp-*"`, true},
		{`http.request.uri.path wildcard "/wp-"`, false},
		{`http.request.uri.path matches "^/wp-(admin|login)"`, true},
		{`http.request.uri.path ~ "^/api/"`, false},
		{`http.request.headers["accept-language"] contains "zh"`, true},
		{`http.request.headers["X-Missing"] eq ""`, true},
		{`http.request.cookies["session"] eq "abc"`, true},
		{`http.request.cookies["theme"] in {"dark" "light"}`, true},
		{`http.cookie contains "theme=dark"`, true},
		{`http.x_forwarded_for contains "203.0.113.9"`, true},
		{`ip.src eq 8.8.8.8`, true},
		{`ip.src ne 8.8.4.4`, true},
		{`ip.src in {10.0.0.0/8 8.8.8.0/24}`, true},
		{`ip.src in {10.0.0.0/8, 192.168.0.0/16}`, false},
		{`ip.src in {2001:db8::/32 8.8.8.8}`, true},
		{`ip.src.country eq "US"`, true},
		{`ip.geoip.country in {"CN" "RU"}`, false},
		{`http.request.version eq "HTTP/2.0"`, true},
		{`http.request.scheme eq "https"`, true},
		{`starts_with(http.request.header_order, "Host,User-Agent")`, true},
		{`http.connection.requests eq 3`, true},
		{`http.connection.requests gt 3`, false},
		{`tls.version eq "0304"`, true},
		{`tls.ciphers contains "c02b"`, true},
		{`tls.ciphers contains "c02c"`, false},
		{`tls.extensions eq "0000,0017,002b"`, true},
		{`tls.groups eq "001d,0017"`, true},
		{`tls.alpn contains "h2"`, true},
		{`torii.browser_evidence`, true},
		{`not torii.browser_evidence`, false},
		{`lower(http.request.uri.path) eq "/wp-admin/setup.php"`, true},
		{`upper(http.host) eq "WWW.EXAMPLE.COM"`, true},
		{`url_decode(http.request.uri.query) contains "en US"`, true},
		{`starts_with(http.request.uri.path, "/wp-")`, true},
		{`ends_with(lower(http.request.uri.path), ".php")`, true},
		{`len(http.host) eq 15`, true},
		{`len(http.host) gt 20`, false},
		{`len(http.request.headers["x-missing"]) le 0`, true},
		{`true`, true},
		{`false or true`, true},
		// precedence: not > and > xor > or
		{`true or false and false`, true},
		{`(true or false) and false`, false},
		{`true xor true or true`, true},
		{`true xor true and false`, true},
		{`not true and false`, false},
		{`! (http.host eq "a") && http.host != "b"`, true},
		{`http.host eq "www.example.com" ^^ ip.src eq 8.8.8.8`, false},
		{`http.request.uri.path wildcard "/wp-*" and not ip.src in {10.0.0.0/8}`, true},
	}
	for _, tc := range cases {
		prog, err := Compile(tc.expr, nil)
		if err != nil {
			t.Errorf("Compile(%q, nil) error: %v", tc.expr, err)
			continue
		}
		if got := prog.Eval(NewContext(testRequest(), stubEvidence{ip: "8.8.8.8"})); got != tc.want {
			t.Errorf("Eval(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

func TestEvalMissingData(t *testing.T) {
	req := &request.UserRequest{RemoteIP: "not-an-ip", Uri: "/"}
	cases := []struct {
		expr string
		want bool
	}{
		{`ip.src eq 1.2.3.4`, false},
		{`ip.src ne 1.2.3.4`, true},
		{`ip.src in {0.0.0.0/0}`, false},
		{`ip.src.country eq ""`, true},
		{`http.referer eq ""`, true},
		{`http.request.cookies["a"] eq ""`, true},
		{`torii.browser_evidence`, false},
		{`http.request.uri.path.extension eq ""`, true},
		{`http.request.version eq ""`, true},
		{`http.request.scheme eq ""`, true},
		{`http.request.header_order eq ""`, true},
		{`http.connection.requests eq 0`, true},
		{`tls.version eq ""`, true},
		{`tls.alpn eq ""`, true},
		{`torii.ai_bot eq ""`, true},
		{`torii.ai_bot.name eq ""`, true},
		{`torii.ai_bot.operator eq ""`, true},
	}
	for _, tc := range cases {
		prog, err := Compile(tc.expr, nil)
		if err != nil {
			t.Fatalf("Compile(%q, nil) error: %v", tc.expr, err)
		}
		if got := prog.Eval(NewContext(req, nil)); got != tc.want {
			t.Errorf("Eval(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

func TestIPv4MappedAddress(t *testing.T) {
	prog, err := Compile(`ip.src in {192.0.2.0/24}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := &request.UserRequest{RemoteIP: "::ffff:192.0.2.1"}
	if !prog.Eval(NewContext(req, nil)) {
		t.Error("IPv4-mapped address should match its IPv4 prefix")
	}
}

func TestCompileErrors(t *testing.T) {
	cases := []struct {
		expr    string
		wantErr string
	}{
		{``, "empty"},
		{`http.host`, "col 10: expected a comparison operator"},
		{`http.hots eq "a"`, `col 1: unknown field "http.hots"`},
		{`http.host eq a`, "expected a string literal"},
		{`http.host eq "a`, "unterminated string"},
		{`http.host eq "a\n"`, "invalid escape"},
		{`http.host lt "a"`, `operator "lt" cannot be used with string values`},
		{`ip.src contains "1"`, `operator "contains" cannot be used with IP values`},
		{`ip.src eq "1.2.3.4"`, "expected an IP address or CIDR"},
		{`ip.src in {1.2.3.4/33}`, "expected an IP address or CIDR"},
		{`http.host in {}`, "set must not be empty"},
		{`http.host in {"a" 1}`, "expected a string literal"},
		{`http.host matches "("`, "invalid regular expression"},
		{`(http.host eq "a"`, `expected ")"`},
		{`http.host eq "a" http.host eq "b"`, "unexpected"},
		{`http.host eq "a" and`, "expected a field or function"},
		{`foo(http.host) eq "a"`, `unknown function "foo"`},
		{`len(ip.src) eq 1`, "expects a string argument"},
		{`starts_with(http.host "a")`, `expected ","`},
		{`http.request.headers eq "a"`, `expected "["`},
		{`torii.browser_evidence eq "a"`, "cannot be used with boolean values"},
		{`torii.ai_bot`, "expected a comparison operator"},
		{`torii.ai_bot.name`, "expected a comparison operator"},
		{`torii.ai_bot.operator`, "expected a comparison operator"},
		{`torii.ai_bot.token eq "GPTBot"`, `unknown field "torii.ai_bot.token"`},
		{`len(http.host) gt x`, "expected an integer"},
		{`http.host eq "a" @`, "unexpected character"},
	}
	for _, tc := range cases {
		_, err := Compile(tc.expr, nil)
		if err == nil {
			t.Errorf("Compile(%q, nil) succeeded, want error containing %q", tc.expr, tc.wantErr)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("Compile(%q, nil) error = %q, want it to contain %q", tc.expr, err, tc.wantErr)
		}
	}
}

func TestWildcardEscapes(t *testing.T) {
	cases := []struct {
		pattern, input string
		want           bool
	}{
		{`/a\*b`, "/a*b", true},
		{`/a\*b`, "/axb", false},
		{`*.php`, "/x/y.PHP", true},
		{`/a.b`, "/axb", false},
		{`*`, "", true},
	}
	for _, tc := range cases {
		re, err := compileWildcard(tc.pattern, false)
		if err != nil {
			t.Fatalf("compileWildcard(%q) error: %v", tc.pattern, err)
		}
		if got := re.MatchString(tc.input); got != tc.want {
			t.Errorf("wildcard %q on %q = %v, want %v", tc.pattern, tc.input, got, tc.want)
		}
	}
}

// Every rule of the browser integrity check is a field, whatever the site's own check applies.
func TestBrowserIntegrityFields(t *testing.T) {
	headers := http.Header{}
	headers.Set("Accept", "*/*")
	headers.Set("Accept-Language", "en")
	headers.Set("Torii-Scheme", "https")
	req := &request.UserRequest{
		RemoteIP:  "8.8.8.8",
		Uri:       "/",
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
		Headers:   headers,
	}
	for expr, want := range map[string]bool{
		`torii.browser_integrity.no_fetch_metadata`:                                      true,
		`torii.browser_integrity.no_client_hints`:                                        true,
		`torii.browser_integrity.no_user_agent`:                                          false,
		`torii.browser_integrity.missing_headers`:                                        false,
		`torii.browser_integrity.tls`:                                                    false,
		`not torii.browser_integrity.no_fetch_metadata`:                                  false,
		`torii.browser_integrity.no_fetch_metadata and ip.src in {8.8.8.0/24}`:           true,
		`torii.browser_integrity.tls or torii.browser_integrity.fetch_metadata_mismatch`: false,
	} {
		prog, err := Compile(expr, nil)
		if err != nil {
			t.Fatalf("%s: %v", expr, err)
		}
		if got := prog.Eval(NewContext(req, nil)); got != want {
			t.Errorf("%s = %v, want %v", expr, got, want)
		}
	}
	// One field for every rule, and none for a rule that does not exist.
	for _, rule := range integrity.Rules {
		if _, err := Compile("torii.browser_integrity."+rule, nil); err != nil {
			t.Errorf("%s: %v", rule, err)
		}
	}
	if _, err := Compile("torii.browser_integrity.no_such_rule", nil); err == nil {
		t.Error("a rule that does not exist is accepted as a field")
	}
}

// torii.ai_bot says what the AI crawler a User-Agent names fetches pages for. It reads the
// User-Agent only: a client that merely claims to be a training crawler is taken for one too.
// 216.73.216.10 is in a network Anthropic publishes for its crawlers.
func TestAIBotField(t *testing.T) {
	const (
		claudeBot  = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
		claudeUser = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)"
		chrome     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
		// The rule of the example configuration.
		training = `torii.ai_bot eq "training"`
	)
	tests := []struct {
		name, ua, ip string
		category     string
	}{
		{"training crawler from its operator", claudeBot, "216.73.216.10", "training"},
		{"training crawler from elsewhere", claudeBot, "192.0.2.1", "training"},
		{"user fetcher", claudeUser, "216.73.216.10", "user"},
		{"browser", chrome, "216.73.216.10", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := NewContext(&request.UserRequest{RemoteIP: tt.ip, Uri: "/", UserAgent: tt.ua}, nil)
			for expr, want := range map[string]bool{
				`torii.ai_bot eq "` + tt.category + `"`: true,
				training:                                tt.category == "training",
			} {
				prog, err := Compile(expr, nil)
				if err != nil {
					t.Fatalf("%s: %v", expr, err)
				}
				if got := prog.Eval(ctx); got != want {
					t.Errorf("%s = %v, want %v", expr, got, want)
				}
			}
		})
	}
}

// torii.ai_bot.name and torii.ai_bot.operator say which AI crawler the User-Agent names and who
// runs it, beside what torii.ai_bot says it fetches pages for.
func TestAIBotNameAndOperatorFields(t *testing.T) {
	const (
		gptBot      = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot"
		chatGPTUser = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot"
		claudeAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/154.0.0.0 Safari/537.36"
		metaAgent   = "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
		chrome      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
		googlebot   = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
		// Part of the rule of the example configuration.
		openAIUser = `torii.ai_bot.operator eq "openai" and torii.ai_bot eq "user"`
	)
	tests := []struct {
		name, ua, expr string
		want           bool
	}{
		{"name", gptBot, `torii.ai_bot.name eq "GPTBot"`, true},
		{"name in another case", gptBot, `torii.ai_bot.name eq "gptbot"`, false},
		{"name of a User-Agent in another case", "GPTBOT/1.4", `torii.ai_bot.name eq "GPTBot"`, true},
		{"name in lower case as Meta writes it", metaAgent, `torii.ai_bot.name eq "meta-externalagent"`, true},
		{"another name", chatGPTUser, `torii.ai_bot.name eq "GPTBot"`, false},
		{"name in a set", claudeAgent, `torii.ai_bot.name in {"Claude-User" "Claude-Agent"}`, true},
		{"operator", gptBot, `torii.ai_bot.operator eq "openai"`, true},
		{"operator of Meta", metaAgent, `torii.ai_bot.operator eq "meta"`, true},
		{"another operator", claudeAgent, `torii.ai_bot.operator eq "openai"`, false},
		{"operator in another case", gptBot, `torii.ai_bot.operator eq "OpenAI"`, false},
		{"operator and kind", chatGPTUser, openAIUser, true},
		{"operator and another kind", gptBot, openAIUser, false},
		{"another operator and kind", claudeAgent, openAIUser, false},
		{"kind but one crawler", gptBot, `torii.ai_bot eq "training" and torii.ai_bot.name ne "GPTBot"`, false},
		{"no name for a browser", chrome, `torii.ai_bot.name eq ""`, true},
		{"no operator for a browser", chrome, `torii.ai_bot.operator eq ""`, true},
		{"no name for a search engine", googlebot, `torii.ai_bot.name eq ""`, true},
		{"no operator for a search engine", googlebot, `torii.ai_bot.operator eq ""`, true},
		{"no name without a User-Agent", "", `torii.ai_bot.name eq "" and torii.ai_bot.operator eq ""`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prog, err := Compile(tt.expr, nil)
			if err != nil {
				t.Fatalf("%s: %v", tt.expr, err)
			}
			req := &request.UserRequest{RemoteIP: "192.0.2.1", Uri: "/", UserAgent: tt.ua}
			if got := prog.Eval(NewContext(req, nil)); got != tt.want {
				t.Errorf("%s = %v, want %v", tt.expr, got, tt.want)
			}
		})
	}
}

// torii.scanner is the first rule of package scanner the request matches. It needs no setting
// of the site.
func TestScannerField(t *testing.T) {
	headers := http.Header{}
	headers.Set("X-Api-Version", "${jndi:ldap://203.0.113.9/a}")
	for _, tt := range []struct {
		name string
		req  request.UserRequest
		expr string
		want bool
	}{
		{"rule", request.UserRequest{Uri: "/api/.env"}, `torii.scanner eq "secrets.env"`, true},
		{"another rule", request.UserRequest{Uri: "/.git/config"}, `torii.scanner eq "secrets.env"`, false},
		{"group", request.UserRequest{Uri: "/.git/config"}, `torii.scanner wildcard "secrets.*"`, true},
		{"set", request.UserRequest{Uri: "/", UserAgent: "sqlmap/1.7"}, `torii.scanner in {"tools.attack" "tools.survey"}`, true},
		{"header", request.UserRequest{Uri: "/", Headers: headers}, `torii.scanner eq "exploits.log4shell"`, true},
		{"first of several", request.UserRequest{Uri: "/.env", UserAgent: "sqlmap/1.7"}, `torii.scanner eq "secrets.env"`, true},
		{"any", request.UserRequest{Uri: "/.env"}, `torii.scanner ne ""`, true},
		{"none", request.UserRequest{Uri: "/", UserAgent: "curl/8.5.0"}, `torii.scanner ne ""`, false},
		{"none is empty", request.UserRequest{Uri: "/"}, `torii.scanner eq ""`, true},
		{"read twice", request.UserRequest{Uri: "/x.php"}, `torii.scanner ne "" and torii.scanner eq "stack.php"`, true},
	} {
		prog, err := Compile(tt.expr, nil)
		if err != nil {
			t.Fatalf("%s: %v", tt.expr, err)
		}
		if got := prog.Eval(NewContext(&tt.req, nil)); got != tt.want {
			t.Errorf("%s: %s = %v, want %v", tt.name, tt.expr, got, tt.want)
		}
	}
	if _, err := Compile(`torii.scanner.secrets eq "x"`, nil); err == nil {
		t.Error("a field that does not exist is accepted")
	}
}

// The fields about the path are read from every form of the URI; the rest of a request is the
// same in all of them. Eval is the question of a rule against the request, EvalAll the one of
// a rule that lets it off.
func TestEvalForms(t *testing.T) {
	lists := stubLists{"open": {"/open", "/a b", "/a%20b"}}
	for _, tt := range []struct {
		uri, expr string
		any, all  bool
	}{
		{"/admin/x", `starts_with(http.request.uri.path, "/admin/")`, true, true},
		// The same path with another escape is the same path.
		{"/%61dmin/x", `starts_with(http.request.uri.path, "/admin/")`, true, true},
		{"//admin/x", `starts_with(http.request.uri.path, "/admin/")`, true, false},
		{"/admin/../x", `starts_with(http.request.uri.path, "/admin/")`, true, false},
		{"/x", `starts_with(http.request.uri.path, "/admin/")`, false, false},
		// "not" belongs to the expression: it is not "no form matches".
		{"//admin/x", `not starts_with(http.request.uri.path, "/admin/")`, true, false},
		{"/%61dmin/x", `not starts_with(http.request.uri.path, "/admin/")`, false, false},
		{"/%61dmin", `http.request.uri.path ne "/admin"`, false, false},
		{"//admin", `http.request.uri.path ne "/admin"`, true, false},
		{"/b/%78", `not starts_with(http.request.uri.path, "/admin/")`, true, true},
		// Two conditions have to hold for the same form.
		{"/admin/../x", `starts_with(http.request.uri.path, "/admin/") and http.request.uri.path eq "/x"`, false, false},
		{"/admin/../x", `starts_with(http.request.uri.path, "/admin/") or http.request.uri.path eq "/x"`, true, true},
		{"/%61dmin", `http.request.uri.path in {"/admin" "/%61dmin"}`, true, true},
		{"/%6fpen", `http.request.uri.path in $open`, true, true},
		{"/%6fpen", `not http.request.uri.path in $open`, false, false},
		{"/./open", `http.request.uri.path in $open`, true, false},
		{"/./open", `not http.request.uri.path in $open`, true, false},
		{"/a%20b", `http.request.uri.path in $open`, true, true},
		{"/a%20%62", `http.request.uri.path in $open`, true, true},
		// A path is written with its characters or with escapes, in upper or lower case, and
		// everything about it says the same.
		{"/%E6%96%87/a", `starts_with(http.request.uri.path, "/文/")`, true, true},
		{"/%E6%96%87/a", `starts_with(http.request.uri.path, "/%e6%96%87/")`, true, true},
		{"/%e6%96%87/%61", `http.request.uri.path eq "/%E6%96%87/a"`, true, true},
		{"/%E6%96%87/a", `http.request.uri.path ne "/文/a"`, false, false},
		{"/%E6%96%87/a", `http.request.uri.path ne "/%e6%96%87/a"`, false, false},
		{"/%E6%96%87/a", `http.request.uri.path matches "^/%E[4-9]%[89AB][0-9A-F]"`, true, true},
		{"/%E6%96%87?q=%E6", `http.request.uri eq "/文?q=%E6"`, true, true},
		{"/c%2B%2B/a", `http.request.uri.path in {"/c%2B%2B/a"}`, true, true},
		{"/c++/a", `http.request.uri.path in {"/c%2B%2B/a"}`, true, true},
		{"/%E6%96%87/../a", `starts_with(http.request.uri.path, "/文/")`, true, false},
		{"/%E6%96%87/x/..%2F../a", `starts_with(http.request.uri.path, "/文/")`, true, false},
		// What only the client chose counts against a request and never for it.
		{"/a%2ephp", `http.request.uri.path matches "^/[^.]*$"`, true, false},
		{"/a%2ephp", `not http.request.uri.path contains "%2e"`, true, false},
		// A condition on the escapes is not about characters that nobody has to escape.
		{"/c++/@me", `http.request.uri.path contains "%"`, false, false},
		{"/c++/@me", `http.request.uri.path matches "%[0-9A-F]{2}"`, false, false},
		{"/c%2B%2B", `http.request.uri.path contains "%"`, true, false},
		{"/%E6%96%87/a%20b", `http.request.uri.path eq "/文/a%20b"`, true, true}, // as a browser shows it
		{"/a%2ephp", `http.request.uri.path contains "%2e"`, true, false},
		{"/%E6%96%87", `http.request.uri.path matches "^/[^文]"`, true, false},
		// The same in every place of an expression.
		{"/a%2ephp", `not (not http.request.uri.path contains "%2e")`, true, false},
		{"/a%2ephp", `http.request.uri.path contains "%2e" and http.user_agent eq "agent"`, true, false},
		{"/a%2ephp", `http.request.uri.path contains "%2e" or http.user_agent eq "agent"`, true, true},
		{"/a%2ephp", `http.user_agent eq "agent" xor http.request.uri.path contains "%2e"`, true, false},
		{"/a%2ephp", `http.user_agent eq "other" xor http.request.uri.path contains "%2e"`, true, false},
		{"/a", `http.user_agent eq "agent" xor http.request.uri.path eq "/a"`, false, false},
		{"/a", `http.user_agent eq "agent" xor http.request.uri.path eq "/b"`, true, true},
		// Functions see the form, too.
		{"/%41dmin", `lower(http.request.uri.path) eq "/admin"`, true, true},
		{"/%61%62", `len(http.request.uri.path) eq 3`, true, true},
		{"/%61%62", `len(http.request.uri.path) gt 3`, true, false}, // as it was typed
		{"/%2561dmin", `url_decode(http.request.uri.path) eq "/admin"`, true, false},
		{"/%E6%96%87", `url_decode(http.request.uri.path) eq "/文"`, true, true},
		{"/x.p%68p", `http.request.uri.path.extension eq "php"`, true, true},
		{"/x.p%68p", `http.request.uri.path.extension ne "php"`, false, false},
		{"/x.css#.PHP", `http.request.uri.path.extension eq "css"`, true, true},
		// http.request.uri has the query as it was typed, and the fragment in the typed form only.
		{"/v%69ew?a=%31#x", `http.request.uri eq "/view?a=%31"`, true, false},
		{"/v%69ew?a=%31#x", `http.request.uri eq "/v%69ew?a=%31#x"`, true, false},
		{"/view?", `http.request.uri eq "/view"`, true, true},
		{"/x#.css", `ends_with(http.request.uri, ".css")`, true, false},
		// What the request says elsewhere does not depend on the form.
		{"/%61?a=%31&b=/../", `http.request.uri.query eq "a=%31&b=/../"`, true, true},
		{"/%61?a=%31#?a=2", `http.request.uri.args["a"] eq "1"`, true, true},
		{"/%61//../b", `http.user_agent eq "agent" and ip.src eq 192.0.2.1`, true, true},
		// merge_slashes: /private/x when it is off and /x when it is on.
		{"/%70rivate//../x", `http.request.uri.path eq "/private/x"`, true, false},
		{"/%70rivate//../x", `http.request.uri.path eq "/x"`, true, false},
		{"/%70rivate//../x", `http.request.uri.path in {"/x" "/private/x" "/private//../x"}`, true, true},
		// An escaped line break is part of the path and matched by a dot.
		{"/%70rivate/%0a", `http.request.uri.path matches "^/private/.*$"`, true, true},
		{"/%70rivate/%0a", `http.request.uri.path wildcard "/private/*"`, true, true},
		// nginx refuses the target: a rule against it may match, none lets it off.
		{"/open/%zz", `starts_with(http.request.uri.path, "/open/")`, true, false},
		{"/open/../..", `true`, true, false},
	} {
		prog, err := Compile(tt.expr, lists)
		if err != nil {
			t.Fatalf("%s: %v", tt.expr, err)
		}
		ctx := NewContext(&request.UserRequest{RemoteIP: "192.0.2.1", Uri: tt.uri, UserAgent: "agent"}, nil)
		// Asked twice each: evaluating one form leaves nothing behind for the next question.
		for range 2 {
			if got := prog.Eval(ctx); got != tt.any {
				t.Errorf("%s: Eval(%s) = %v, want %v", tt.uri, tt.expr, got, tt.any)
			}
			if got := prog.EvalAll(ctx); got != tt.all {
				t.Errorf("%s: EvalAll(%s) = %v, want %v", tt.uri, tt.expr, got, tt.all)
			}
		}
	}
}

type stubLists map[string][]string

func (l stubLists) IPMatcher(name string) (func(netip.Addr) bool, error) {
	return nil, fmt.Errorf("no IP list named %q", name)
}

func (l stubLists) StringMatcher(name string) (func(string) bool, uriform.Escapes, error) {
	escapes := uriform.EscapesIn(strings.Join(l[name], "\n"))
	return func(s string) bool { return slices.Contains(l[name], s) }, escapes, nil
}

// The action of a rule says which of the two questions it asks.
func TestRuleMatchesByAction(t *testing.T) {
	prog, err := Compile(`starts_with(http.request.uri.path, "/a/")`, nil)
	if err != nil {
		t.Fatal(err)
	}
	for act, want := range map[action.Action]bool{
		action.ActionBlock:     true,
		action.ActionChallenge: true,
		action.ActionLog:       true,
		action.ActionAllow:     false,
		action.ActionSkip:      false,
		action.ActionContinue:  false,
	} {
		rule := &Rule{ID: "r", Action: act, Program: prog}
		for uri, want := range map[string]bool{"/a/x": true, "/b/x": false, "/a/../b/x": want, "/b/../a/x": want, "//a/x": want, "/%61/x": true} {
			if got := rule.Matches(NewContext(&request.UserRequest{RemoteIP: "192.0.2.1", Uri: uri}, nil)); got != want {
				t.Errorf("%s %s: Matches = %v, want %v", act, uri, got, want)
			}
		}
	}
}
