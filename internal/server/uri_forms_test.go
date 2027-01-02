package server

import (
	"server_torii/internal/action"
	"server_torii/internal/config"
	"server_torii/internal/rules"
	"strings"
	"testing"
)

// uriCase is a request target as a client can type it, and what Torii has to answer.
type uriCase struct {
	uri, want string
}

// askV1 sends every target to the check endpoint the way the connector does, for a client no
// list names.
func askV1(t *testing.T, s *Server, features string, cases []uriCase) {
	t.Helper()
	for _, tt := range cases {
		rec := v1Get(s, v1CheckPath, map[string]string{
			headerSite: "shop", headerClientIP: "203.0.113.5", headerURI: tt.uri, headerHost: "shop.example", headerFeatures: features,
		})
		if got := rec.Header().Get(headerDecision); got != tt.want {
			t.Errorf("%s: decision %q, reason %q, want %q", tt.uri, got, rec.Header().Get(headerReason), tt.want)
		}
	}
}

// An allow list that exempts part of a site must not exempt the rest of it. The list after it
// blocks every request, so "pass" means that the allow list let the request off.
func TestV1URLAllowListIsNotWalkedAround(t *testing.T) {
	for name, tt := range map[string]struct {
		entries []string
		cases   []uriCase
	}{
		"directory": {[]string{`regex:^/api/v[0-9]+/`}, []uriCase{
			{"/api/v1/users", "pass"},
			{"/api/v1/", "pass"},
			{"/api/v1/users?next=/account/", "pass"},
			{"/api/v1/users?", "pass"},
			{"/api/v1/a%20b", "pass"},
			{"/api/v1/%E6%96%87/a", "pass"},
			{"/api/v1/../v2/users", "pass"},
			{"/api/v1/../../account/data.txt", "block"},
			{"/api/v1/%2e%2e/%2e%2e/account/data.txt", "block"},
			{"/api/v1/%2E%2E%2F..%2faccount/data.txt", "block"},
			{"/api/v1/..//../account/data.txt", "block"},
			{"/account/data.txt", "block"},
			{"/account/data.txt?/api/v1/", "block"},
			// nginx refuses these two; whatever asks for them is not let off.
			{"/api/v1/%zz", "block"},
			{"/api/v1/../../../account/data.txt", "block"},
		}},
		"extension": {[]string{`regex:\.(css|js|png)$`}, []uriCase{
			{"/static/site.css", "pass"},
			{"/static/site.css?v=42", "pass"},
			{"/static/%E6%96%87.css", "pass"},
			{"/account/data.txt", "block"},
			{"/account/data.txt#.css", "block"},
			{"/account/data.txt?x=.css", "block"},
			{"/account/data.txt?.js", "block"},
			{"/account/data.txt%3F.css", "pass"}, // a file of that name, not /account/data.txt
			{"/account/data.txt/%2e%2e/data.txt#.css", "block"},
		}},
		"exact": {[]string{"/health", "/search?q=1", "/a%20b"}, []uriCase{
			{"/health", "pass"},
			{"/health?x=1", "block"},
			{"/%68ealth", "pass"}, // the same path
			{"//health", "block"},
			{"/search?q=1", "pass"},
			{"/search?q=2", "block"},
			{"/a%20b", "pass"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newV1Server(t)
			s.configs.Get().Site("shop").Lists = config.NewListSet(
				config.MustNewList("url_allow", config.ListURL, action.ActionAllow, tt.entries...),
				config.MustNewList("the_rest", config.ListURL, action.ActionBlock, "regex:"),
			)
			askV1(t, s, "", tt.cases)
		})
	}
}

// A block or challenge list applies however the client spells the URL.
func TestV1URLBlockListIsNotWalkedAround(t *testing.T) {
	cases := []uriCase{
		{"/private/report.txt", "listed"},
		{"/private/report.txt?x=1", "listed"},
		{"//private/report.txt", "listed"},
		{"/%70rivate/report.txt", "listed"},
		{"/%70rivate%2freport.txt", "listed"},
		{"/./private/report.txt", "listed"},
		{"/x/../private/report.txt", "listed"},
		{"/%70rivate/index.php/%0a", "listed"},
		{"/private", "pass"},
		{"/public/?/private/", "pass"},
		{"/public/private/", "pass"},
		// Exact entries: the query belongs to them, the spelling does not.
		{"/admin", "listed"},
		{"/%61dmin", "listed"},
		{"//admin", "listed"},
		{"/admin#top", "listed"},
		{"/admin/", "pass"},
		{"/admin?x=1", "pass"},
		{"/a%20b", "listed"},
		{"/a%20%62", "listed"},
		{"/search?q=%61", "listed"},
		{"/s%65arch?q=%61", "listed"},
		{"/search?q=a", "pass"},
		// A regular expression sees the query.
		{"/view?debug=1", "listed"},
		{"/v%69ew?debug=1", "listed"},
		{"/view", "pass"},
		{"/", "pass"},
	}
	for _, act := range []action.Action{action.ActionBlock, action.ActionChallenge} {
		t.Run(string(act), func(t *testing.T) {
			s := newV1Server(t)
			s.configs.Get().Site("shop").Lists = config.NewListSet(config.MustNewList("listed", config.ListURL, act,
				`regex:^/private/.*$`, "/admin", "/a%20b", "/search?q=%61", `regex:[?&]debug=`))
			want := make([]uriCase, len(cases))
			for i, c := range cases {
				if want[i] = c; c.want == "listed" {
					want[i].want = string(act)
				}
			}
			askV1(t, s, "", want)
		})
	}
}

// Rules that act against a request apply when any form of the URI matches; rules that let it
// off need every form. The expressions are the ones of the example configuration.
func TestV1CustomRulesAreNotWalkedAround(t *testing.T) {
	// The rule after it blocks every request the rule under test does not let off.
	rest := customRule(t, "rest", action.ActionBlock, `true`)
	apiCases := []uriCase{
		{"/api/users", "pass"},
		{"/api/users?q=/../", "pass"},
		{"/api/%E6%96%87", "pass"},
		{"/api/../admin", "block"},
		{"/api/%2e%2e/admin", "block"},
		{"/admin#/api/", "block"},
		{"/%61pi/users", "pass"}, // the same path
		{"//api/users", "block"}, // the typed form does not match
		{"/api/%zz", "block"},
	}
	for name, tt := range map[string]struct {
		rules []*rules.Rule
		cases []uriCase
	}{
		"challenge": {[]*rules.Rule{customRule(t, "r", action.ActionChallenge, `starts_with(http.request.uri.path, "/admin") and not http.referer wildcard "https://example.com/*"`)}, []uriCase{
			{"/admin/", "challenge"},
			{"//admin/", "challenge"},
			{"/%61dmin/", "challenge"},
			{"/%61dmin", "challenge"},
			{"/x/%2e%2e/admin/", "challenge"},
			{"/blog/admin/", "pass"},
			{"/?next=/admin/", "pass"},
		}},
		"block": {[]*rules.Rule{customRule(t, "r", action.ActionBlock, `http.request.uri.path wildcard "/wp-*" and not ip.src in {10.0.0.0/8 192.168.0.0/16}`)}, []uriCase{
			{"/wp-login.php", "block"},
			{"//wp-login.php", "block"},
			{"/./wp-login.php", "block"},
			{"/%77p-login.php", "block"},
			{"/x/../wp-login.php", "block"},
			{"/news/wp-login", "pass"},
		}},
		"block by regular expression, extension and URI": {[]*rules.Rule{
			customRule(t, "m", action.ActionBlock, `http.request.uri.path matches "^/private/.*$"`),
			customRule(t, "e", action.ActionBlock, `http.request.uri.path.extension eq "sql"`),
			customRule(t, "u", action.ActionBlock, `http.request.uri eq "/view?debug=1"`),
		}, []uriCase{
			{"/%70rivate/index.php/%0a", "block"},
			{"/dump.s%71l", "block"},
			{"/dump.%53QL?x", "block"},
			{"/v%69ew?debug=1#x", "block"},
			{"/view?debug=%31", "pass"},
		}},
		// "not" is part of the expression, which is judged as a whole for each form.
		"block all but one directory": {[]*rules.Rule{customRule(t, "r", action.ActionBlock, `not starts_with(http.request.uri.path, "/public/")`)}, []uriCase{
			{"/public/a", "pass"},
			{"/public/a%20b", "pass"},
			{"/public/../private/a", "block"},
			{"/public/%2e%2e/private/a", "block"},
			{"/private/a", "block"},
		}},
		"allow":    {[]*rules.Rule{customRule(t, "r", action.ActionAllow, `starts_with(http.request.uri.path, "/api/")`), rest}, apiCases},
		"continue": {[]*rules.Rule{customRule(t, "r", action.ActionContinue, `starts_with(http.request.uri.path, "/api/")`), rest}, apiCases},
		"skip":     {[]*rules.Rule{customRule(t, "r", action.ActionSkip, `starts_with(http.request.uri.path, "/api/")`, "CustomRules"), rest}, apiCases},
		"allow all but one directory": {[]*rules.Rule{customRule(t, "r", action.ActionAllow, `not starts_with(http.request.uri.path, "/admin/")`), rest}, []uriCase{
			{"/", "pass"},
			{"/news/a%20b", "pass"},
			{"/admin/", "block"},
			{"//admin/", "block"},
			{"/%61dmin/", "block"},
			{"/admin/../news/", "block"}, // the typed form is in the directory
		}},
		// A rule that lets a request off for its query says so with the field for it.
		"allow by query": {[]*rules.Rule{customRule(t, "r", action.ActionAllow, `http.request.uri.path eq "/feed" and http.request.uri.query eq "format=.css"`), rest}, []uriCase{
			{"/feed?format=.css", "pass"},
			{"/feed#?format=.css", "block"},
			{"/other?format=.css", "block"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newV1Server(t)
			s.configs.Get().Site("shop").CustomRules = &rules.CustomRules{Enabled: true, Rules: tt.rules}
			askV1(t, s, "", tt.cases)
		})
	}
}

// nginx does not say whether merge_slashes is on, and the path it serves depends on it: a rule
// against a path applies if either answer is that path, a rule for it only if both are.
func TestV1MergeSlashesOnAndOff(t *testing.T) {
	// /%70rivate//../x is /private/x when nginx keeps the slashes apart and /x when it joins them.
	const ambiguous = "/%70rivate//../x"
	for name, tt := range map[string]struct {
		rule *rules.Rule
		want string
	}{
		"block the path of one":     {customRule(t, "r", action.ActionBlock, `starts_with(http.request.uri.path, "/private/")`), "block"},
		"block the path of another": {customRule(t, "r", action.ActionBlock, `http.request.uri.path eq "/x"`), "block"},
		"block neither":             {customRule(t, "r", action.ActionBlock, `http.request.uri.path eq "/y"`), "pass"},
		"allow the path of one":     {customRule(t, "r", action.ActionAllow, `http.request.uri.path in {"/private//../x" "/private/x"}`), "block"},
		"allow the path of another": {customRule(t, "r", action.ActionAllow, `http.request.uri.path in {"/private//../x" "/x"}`), "block"},
		"allow every path":          {customRule(t, "r", action.ActionAllow, `http.request.uri.path in {"/private//../x" "/private/x" "/x"}`), "pass"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newV1Server(t)
			list := []*rules.Rule{tt.rule}
			if tt.rule.Action == action.ActionAllow {
				list = append(list, customRule(t, "rest", action.ActionBlock, `true`))
			}
			s.configs.Get().Site("shop").CustomRules = &rules.CustomRules{Enabled: true, Rules: list}
			askV1(t, s, "", []uriCase{{ambiguous, tt.want}})
		})
	}
}

// A list a rule names is judged for each form as part of the expression, so it follows the
// action of the rule and not the one of the list.
func TestV1RulesJudgeListsPerForm(t *testing.T) {
	lists := config.NewListSet(
		config.MustNewList("open", config.ListURL, action.ActionNone, `regex:^/open/`, "/health"),
		config.MustNewList("closed", config.ListURL, action.ActionNone, `regex:^/closed/`, "/admin"),
	)
	rule := func(id string, act action.Action, expr string) *rules.Rule {
		prog, err := rules.Compile(expr, lists)
		if err != nil {
			t.Fatal(err)
		}
		return &rules.Rule{ID: id, Action: act, Program: prog}
	}
	s := newV1Server(t)
	shop := s.configs.Get().Site("shop")
	shop.Lists = lists
	shop.CustomRules = &rules.CustomRules{Enabled: true, Rules: []*rules.Rule{
		rule("closed", action.ActionChallenge, `http.request.uri.path in $closed`),
		rule("open", action.ActionAllow, `http.request.uri.path in $open`),
		rule("rest", action.ActionBlock, `not http.request.uri.path in $open`),
	}}
	askV1(t, s, "", []uriCase{
		{"/open/a", "pass"},
		{"/open/a%20b", "pass"},
		{"/health", "pass"},
		{"/health?x=1", "pass"},
		{"/open/../a", "block"},
		{"/%68ealth", "pass"},
		{"//health", "block"},
		{"/closed/a", "challenge"},
		{"/%63losed/a", "challenge"},
		{"/open/../closed/a", "challenge"},
		{"//admin?x", "challenge"},
	})
}

// A path with characters that a URL has to escape, such as Chinese ones, can be written either way
// in a list or a rule. What a client sends is always escaped, by every client in its own way.
func TestV1EscapedPathsAreWrittenEitherWay(t *testing.T) {
	inside := []string{"/%E6%96%87/a", "/%e6%96%87/a", "/\xe6\x96\x87/a", "/%E6%96%87/a%20b", "/%E6%96%87/%61?x=1", "/%E6%96%87/100%25", "/%E6%96%87/a%2Fb"}
	outside := []string{"/", "/a", "/%E6%96%87x/a", "/%E6%96%87/../account", "/%E6%96%87/%2e%2e/account", "/%E6%96%87%2F..%2Faccount", "/%25E6%2596%2587/a", "/account#/%E6%96%87/", "/account?/%E6%96%87/"}
	// A path that only leads there is not let off, and not taken for one outside either.
	around := []string{"/account/../%E6%96%87/a"}

	rest := config.MustNewList("the_rest", config.ListURL, action.ActionBlock, "regex:")
	restRule := customRule(t, "rest", action.ActionBlock, `true`)
	setUps := map[string]func(rs *config.RuleSet, written string){
		"allow list": func(rs *config.RuleSet, written string) {
			rs.Lists = config.NewListSet(config.MustNewList("open", config.ListURL, action.ActionAllow, "regex:^/"+written+"/"), rest)
		},
		"allow list in a rule": func(rs *config.RuleSet, written string) {
			rs.Lists = config.NewListSet(config.MustNewList("open", config.ListURL, action.ActionNone, "regex:^/"+written+"/"))
			prog, err := rules.Compile(`http.request.uri.path in $open`, rs.Lists)
			if err != nil {
				t.Fatal(err)
			}
			rs.CustomRules = &rules.CustomRules{Enabled: true, Rules: []*rules.Rule{{ID: "r", Action: action.ActionAllow, Program: prog}, restRule}}
		},
	}
	for name, r := range map[string]struct {
		act  action.Action
		expr string
	}{
		"allow starts_with": {action.ActionAllow, `starts_with(http.request.uri.path, "/%s/")`},
		"allow wildcard":    {action.ActionAllow, `http.request.uri.path wildcard "/%s/*"`},
		"allow matches":     {action.ActionAllow, `http.request.uri matches "^/%s/"`},
		"skip contains":     {action.ActionSkip, `http.request.uri.path contains "%s/" and starts_with(http.request.uri, "/%s/")`},
		"continue not not":  {action.ActionContinue, `not (not starts_with(http.request.uri.path, "/%s/"))`},
		"block not":         {action.ActionBlock, `not starts_with(http.request.uri.path, "/%s/")`},
		"block xor":         {action.ActionBlock, `starts_with(http.request.uri.path, "/%s/") xor true`},
	} {
		setUps[name] = func(rs *config.RuleSet, written string) {
			list := []*rules.Rule{customRule(t, "r", r.act, strings.ReplaceAll(r.expr, "%s", written), "CustomRules")}
			if r.act != action.ActionBlock {
				list = append(list, restRule)
			}
			rs.CustomRules = &rules.CustomRules{Enabled: true, Rules: list}
		}
	}
	for name, setUp := range setUps {
		for _, written := range []string{"文", "%E6%96%87", "%e6%96%87", "(%E6%96%87|文)"} {
			if strings.HasPrefix(written, "(") && !strings.Contains(name, "list") && name != "allow matches" {
				continue
			}
			t.Run(name+" "+written, func(t *testing.T) {
				s := newV1Server(t)
				setUp(s.configs.Get().Site("shop"), written)
				var cases []uriCase
				for _, uri := range inside {
					cases = append(cases, uriCase{uri, "pass"})
				}
				for _, uri := range append(outside, around...) {
					cases = append(cases, uriCase{uri, "block"})
				}
				askV1(t, s, "", cases)
			})
		}
	}
}

// The same for exact entries.
func TestV1ExactEntriesAreWrittenEitherWay(t *testing.T) {
	for _, entry := range []string{"/文/a b", "/%E6%96%87/a%20b", "/%e6%96%87/%61 b"} {
		t.Run(entry, func(t *testing.T) {
			s := newV1Server(t)
			s.configs.Get().Site("shop").Lists = config.NewListSet(
				config.MustNewList("open", config.ListURL, action.ActionAllow, entry),
				config.MustNewList("the_rest", config.ListURL, action.ActionBlock, "regex:"),
			)
			askV1(t, s, "", []uriCase{
				{"/%E6%96%87/a%20b", "pass"},
				{"/%e6%96%87/a%20b", "pass"},
				{"/%E6%96%87/a%20b?x=1", "block"},
				{"/%E6%96%87/a%20b#x", "block"},
				{"//%E6%96%87/a%20b", "block"},
				{"/x/../%E6%96%87/a%20b", "block"},
				{"/%E6%96%87%2fa%20b", "block"},
				{"/%E6%96%87/a%2520b", "block"},
			})
		})
	}
}

// The way a client escapes a path must not get it past an expression that leaves something out:
// "[^.]" is not meant for "%2e".
func TestV1EscapesDoNotGetPastAnExclusion(t *testing.T) {
	rest := customRule(t, "rest", action.ActionBlock, `true`)
	for name, rule := range map[string]*rules.Rule{
		"class":    customRule(t, "r", action.ActionAllow, `http.request.uri.path matches "^/[^.]*$"`),
		"contains": customRule(t, "r", action.ActionAllow, `not http.request.uri.path contains "."`),
		"escapes":  customRule(t, "r", action.ActionAllow, `http.request.uri.path matches "^/(%E6%96%87/)?[^.]*$"`),
	} {
		t.Run(name, func(t *testing.T) {
			s := newV1Server(t)
			s.configs.Get().Site("shop").CustomRules = &rules.CustomRules{Enabled: true, Rules: []*rules.Rule{rule, rest}}
			askV1(t, s, "", []uriCase{
				{"/a", "pass"}, {"/%E6%96%87/a", "pass"},
				{"/a.php", "block"}, {"/a%2ephp", "block"}, {"/%E6%96%87/a%2Ephp", "block"},
			})
		})
	}
	// An expression about the escapes themselves still sees what the client typed.
	s := newV1Server(t)
	s.configs.Get().Site("shop").CustomRules = &rules.CustomRules{Enabled: true, Rules: []*rules.Rule{
		customRule(t, "r", action.ActionBlock, `http.request.uri.path contains "%2e%2e" or http.request.uri.path matches "(?i)%0[ad]"`),
	}}
	askV1(t, s, "", []uriCase{{"/a/%2e%2e/b", "block"}, {"/a%0Ab", "block"}, {"/a/../b", "pass"}, {"/%E6%96%87", "pass"}})
}
