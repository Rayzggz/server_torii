package server

import (
	"server_torii/internal/action"
	"server_torii/internal/config"
	"server_torii/internal/rules"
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
			{"/%68ealth", "block"},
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
		{"/%61pi/users", "block"}, // the typed form does not match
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
		"allow the path of one":     {customRule(t, "r", action.ActionAllow, `starts_with(http.request.uri.path, "/%70rivate") or http.request.uri.path eq "/private/x"`), "block"},
		"allow the path of another": {customRule(t, "r", action.ActionAllow, `starts_with(http.request.uri.path, "/%70rivate") or http.request.uri.path eq "/x"`), "block"},
		"allow every path":          {customRule(t, "r", action.ActionAllow, `starts_with(http.request.uri.path, "/%70rivate") or http.request.uri.path in {"/x" "/private/x"}`), "pass"},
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
		{"/%68ealth", "block"},
		{"/closed/a", "challenge"},
		{"/%63losed/a", "challenge"},
		{"/open/../closed/a", "challenge"},
		{"//admin?x", "challenge"},
	})
}
