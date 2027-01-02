package server

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"server_torii/internal/action"
	"server_torii/internal/check"
	"server_torii/internal/config"
	"server_torii/internal/feature"
	"server_torii/internal/request"
	"server_torii/internal/state"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestValidateInternalRedirectPath(t *testing.T) {
	tests := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{raw: "/", want: "/"},
		{raw: "/return", want: "/return"},
		{raw: "/a/b?x=1&y=2#top", want: "/a/b?x=1&y=2#top"},
		{raw: "/caf%C3%A9", want: "/café"},
		{raw: "", wantErr: true},
		{raw: "return", wantErr: true},
		{raw: "../etc", wantErr: true},
		{raw: "?x=1", wantErr: true},
		{raw: "https://evil.example/", wantErr: true},
		{raw: "javascript:alert(1)", wantErr: true},
		{raw: "//evil.example/", wantErr: true},
		{raw: "///evil.example/", wantErr: true},
		{raw: "/%2Fevil.example/", wantErr: true},
		// Browsers read a backslash as a slash, so these become scheme-relative.
		{raw: `/\evil.example/`, wantErr: true},
		{raw: "/%5Cevil.example/", wantErr: true},
		{raw: `\\evil.example/`, wantErr: true},
		{raw: "/\nLocation: x", wantErr: true},
		{raw: "%zz", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, err := validateInternalRedirectPath(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("validateInternalRedirectPath(%q) = %q, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateInternalRedirectPath(%q) error: %v", tt.raw, err)
			}
			if got != tt.want {
				t.Fatalf("validateInternalRedirectPath(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

type externalFixture struct {
	ruleSet *config.RuleSet
	cfg     *config.MainConfig
	reqData request.UserRequest
}

func newExternalFixture(t *testing.T) *externalFixture {
	t.Helper()
	dir := t.TempDir()
	writePage(t, dir, "error.html", "{{.ErrorCode}}|{{.ErrorTitle}}|{{.ErrorMessage}}|{{.EdgeTag}}|{{.ConnectIP}}")
	f := &externalFixture{
		ruleSet: &config.RuleSet{Challenge: &config.ChallengeRule{Mode: config.ChallengeExternal,
			Enabled:        true,
			RedirectURL:    "https://mitigation.invalid/verify",
			CookieKey:      "cookie-key-0123456789",
			ExternalSecret: "external-secret-0123456789",
			ClearanceTTL:   600 * time.Second,
		}},
		cfg: &config.MainConfig{WebPath: "/torii", ErrorPage: dir, NodeName: "node-a"},
		reqData: request.UserRequest{
			RemoteIP:       "203.0.113.10",
			Host:           "example.com",
			UserAgent:      "Mozilla/5.0 test-agent",
			FeatureControl: feature.Challenge.ControlMask(),
		},
	}
	f.reqData.ToriiSessionID = string(check.GenSessionID(f.reqData, *f.ruleSet))
	return f
}

func writePage(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// migrate calls the callback endpoint the mitigation provider redirects back to.
func (f *externalFixture) migrate(t *testing.T, reqData request.UserRequest, q url.Values) *httptest.ResponseRecorder {
	t.Helper()
	target := "/torii/external_migration?" + q.Encode()
	reqData.Uri = target
	rec := httptest.NewRecorder()
	NewServer(f.cfg, nil, &state.Runtime{}, nil).servePublic(rec, httptest.NewRequest(http.MethodGet, target, nil), reqData, f.ruleSet, pagesFor(f.cfg))
	return rec
}

func (f *externalFixture) signedQuery(originalURI string, ts int64) url.Values {
	stamp := strconv.FormatInt(ts, 10)
	return url.Values{
		"original_uri": {originalURI},
		"timestamp":    {stamp},
		"hmac":         {check.CalculateExternalMigrationHMAC(f.reqData.ToriiSessionID, stamp, originalURI, f.ruleSet.Challenge.ExternalSecret)},
	}
}

func clearanceFrom(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__torii_clearance" {
			return c.Value
		}
	}
	return ""
}

func TestExternalMigrationCallbackGrantsClearance(t *testing.T) {
	f := newExternalFixture(t)
	const originalURI = "/return/path?x=1&y=2"

	rec := f.migrate(t, f.reqData, f.signedQuery(originalURI, time.Now().Unix()))

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302, body=%s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != originalURI {
		t.Fatalf("Location = %q, want %q", loc, originalURI)
	}
	clearance := clearanceFrom(t, rec)
	if clearance == "" {
		t.Fatal("no clearance cookie set")
	}

	// The issued clearance must pass the ExternalMigration check on the next request.
	next := f.reqData
	next.ToriiClearance = clearance
	decision := action.NewDecision()
	check.Challenge(next, f.ruleSet, decision, &state.Runtime{})
	if decision.State != action.Continue {
		t.Fatalf("clearance rejected: state=%v code=%q", decision.State, decision.Verdict)
	}
}

func TestExternalMigrationCallbackRejections(t *testing.T) {
	f := newExternalFixture(t)
	now := time.Now().Unix()

	tests := []struct {
		name    string
		reqData func() request.UserRequest
		query   func() url.Values
		wantMsg string
	}{
		{
			name:    "missing original_uri",
			query:   func() url.Values { q := f.signedQuery("/r", now); q.Del("original_uri"); return q },
			wantMsg: "Invalid Original URI",
		},
		{
			name:    "absolute original_uri",
			query:   func() url.Values { return f.signedQuery("https://evil.example/", now) },
			wantMsg: "Invalid Original URI",
		},
		{
			name:    "backslash original_uri",
			query:   func() url.Values { return f.signedQuery(`/\evil.example/`, now) },
			wantMsg: "Invalid Original URI",
		},
		{
			name:    "missing timestamp",
			query:   func() url.Values { q := f.signedQuery("/r", now); q.Del("timestamp"); return q },
			wantMsg: "Missing required parameters",
		},
		{
			name:    "missing hmac",
			query:   func() url.Values { q := f.signedQuery("/r", now); q.Del("hmac"); return q },
			wantMsg: "Missing required parameters",
		},
		{
			name:    "non-numeric timestamp",
			query:   func() url.Values { q := f.signedQuery("/r", now); q.Set("timestamp", "soon"); return q },
			wantMsg: "Invalid timestamp format",
		},
		{
			name:    "expired link",
			query:   func() url.Values { return f.signedQuery("/r", now-31) },
			wantMsg: "Migration link has expired",
		},
		{
			name:    "missing session",
			reqData: func() request.UserRequest { r := f.reqData; r.ToriiSessionID = ""; return r },
			query:   func() url.Values { return f.signedQuery("/r", now) },
			wantMsg: "Invalid session",
		},
		{
			name:    "session from another host",
			reqData: func() request.UserRequest { r := f.reqData; r.Host = "other.example.com"; return r },
			query:   func() url.Values { return f.signedQuery("/r", now) },
			wantMsg: "Invalid session",
		},
		{
			name:    "tampered hmac",
			query:   func() url.Values { q := f.signedQuery("/r", now); q.Set("hmac", strings.Repeat("0", 128)); return q },
			wantMsg: "Invalid migration signature",
		},
		{
			name: "redirect target swapped after signing",
			query: func() url.Values {
				q := f.signedQuery("/r", now)
				q.Set("original_uri", "/admin")
				return q
			},
			wantMsg: "Invalid migration signature",
		},
		{
			name: "timestamp changed after signing",
			query: func() url.Values {
				q := f.signedQuery("/r", now)
				q.Set("timestamp", strconv.FormatInt(now-1, 10))
				return q
			},
			wantMsg: "Invalid migration signature",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reqData := f.reqData
			if tt.reqData != nil {
				reqData = tt.reqData()
			}
			rec := f.migrate(t, reqData, tt.query())
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if clearanceFrom(t, rec) != "" {
				t.Fatal("clearance cookie set on a rejected migration")
			}
			want := "400|Migration Error|" + tt.wantMsg + "|node-a|" + reqData.RemoteIP
			if body := rec.Body.String(); body != want {
				t.Fatalf("body = %q, want %q", body, want)
			}
		})
	}
}

func TestExternalMigrationErrorPageMissingTemplate(t *testing.T) {
	f := newExternalFixture(t)
	f.cfg.ErrorPage = t.TempDir()

	rec := f.migrate(t, f.reqData, url.Values{})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}

func TestExternalVerdictRedirectsToProvider(t *testing.T) {
	f := newExternalFixture(t)
	reqData := f.reqData
	reqData.ToriiSessionID = ""
	reqData.Uri = "/protected"

	rec := serveVerdictPage(action.VerdictChallenge, reqData, f.ruleSet, f.cfg, pagesFor(f.cfg))

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	var session string
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__torii_session_id" {
			session = c.Value
		}
	}
	if session == "" {
		t.Fatal("no external session cookie set")
	}
	withSession := reqData
	withSession.ToriiSessionID = session
	if !check.VerifySessionIDCookie(withSession, *f.ruleSet) {
		t.Fatalf("issued session %q does not verify", session)
	}

	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("Location is not a URL: %v", err)
	}
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != f.ruleSet.Challenge.RedirectURL {
		t.Fatalf("redirect base = %q, want %q", got, f.ruleSet.Challenge.RedirectURL)
	}
	q := loc.Query()
	if q.Get("domain") != "example.com" || q.Get("session_id") != session || q.Get("original_uri") != "/protected" {
		t.Fatalf("redirect query = %v", q)
	}
	stamp, _, _ := strings.Cut(session, ":")
	wantHMAC := check.CalculateRedirectHMAC("example.com", stamp, "/protected", f.ruleSet.Challenge.ExternalSecret)
	if q.Get("hmac") != wantHMAC {
		t.Fatalf("hmac = %q, want %q", q.Get("hmac"), wantHMAC)
	}
}

// The whole round trip: challenge page → provider → signed callback → clearance.
func TestExternalMigrationRoundTrip(t *testing.T) {
	f := newExternalFixture(t)
	reqData := f.reqData
	reqData.ToriiSessionID = ""
	reqData.Uri = "/protected"

	rec := serveVerdictPage(action.VerdictChallenge, reqData, f.ruleSet, f.cfg, pagesFor(f.cfg))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	provider := loc.Query()

	// The provider verifies Torii's signature, then signs its own callback.
	stamp, _, _ := strings.Cut(provider.Get("session_id"), ":")
	key := f.ruleSet.Challenge.ExternalSecret
	if provider.Get("hmac") != check.CalculateRedirectHMAC(provider.Get("domain"), stamp, provider.Get("original_uri"), key) {
		t.Fatal("provider could not verify the redirect signature")
	}
	f.reqData.ToriiSessionID = provider.Get("session_id")
	cb := f.migrate(t, f.reqData, f.signedQuery(provider.Get("original_uri"), time.Now().Unix()))
	if cb.Code != http.StatusFound || cb.Header().Get("Location") != "/protected" {
		t.Fatalf("callback = %d %q, want 302 /protected", cb.Code, cb.Header().Get("Location"))
	}

	next := f.reqData
	next.ToriiClearance = clearanceFrom(t, cb)
	decision := action.NewDecision()
	check.Challenge(next, f.ruleSet, decision, &state.Runtime{})
	if decision.State != action.Continue {
		t.Fatalf("clearance rejected after round trip: %v %q", decision.State, decision.Verdict)
	}
}

func TestCheckerPageExternalEscapesRedirectQuery(t *testing.T) {
	tests := []struct {
		name        string
		redirectURL string
		uri         string
		wantQuery   url.Values
	}{
		{
			name:        "original URI with its own query",
			redirectURL: "https://mitigation.invalid/verify",
			uri:         "/search?q=a b&page=2#frag",
		},
		{
			name:        "original URI that injects provider parameters",
			redirectURL: "https://mitigation.invalid/verify",
			uri:         "/x?domain=evil.example&hmac=0",
		},
		{
			name:        "redirect URL that already has a query",
			redirectURL: "https://mitigation.invalid/verify?tenant=42",
			uri:         "/a?b=1",
			wantQuery:   url.Values{"tenant": {"42"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newExternalFixture(t)
			f.ruleSet.Challenge.RedirectURL = tt.redirectURL
			reqData := f.reqData
			reqData.Uri = tt.uri

			rec := serveVerdictPage(action.VerdictChallenge, reqData, f.ruleSet, f.cfg, pagesFor(f.cfg))

			loc, err := url.Parse(rec.Header().Get("Location"))
			if err != nil {
				t.Fatalf("Location is not a URL: %v", err)
			}
			if loc.Fragment != "" {
				t.Fatalf("fragment leaked into the provider URL: %q", loc.Fragment)
			}
			q := loc.Query()
			for _, key := range []string{"domain", "session_id", "original_uri", "hmac"} {
				if len(q[key]) != 1 {
					t.Fatalf("%s appears %d times in %q", key, len(q[key]), loc.RawQuery)
				}
			}
			if q.Get("original_uri") != tt.uri || q.Get("domain") != "example.com" {
				t.Fatalf("provider sees original_uri=%q domain=%q", q.Get("original_uri"), q.Get("domain"))
			}
			for k, v := range tt.wantQuery {
				if q.Get(k) != v[0] {
					t.Fatalf("%s = %q, want %q", k, q.Get(k), v[0])
				}
			}
			// The provider must be able to verify the signature from the decoded values.
			stamp, _, _ := strings.Cut(q.Get("session_id"), ":")
			want := check.CalculateRedirectHMAC(q.Get("domain"), stamp, q.Get("original_uri"), f.ruleSet.Challenge.ExternalSecret)
			if q.Get("hmac") != want {
				t.Fatal("provider cannot verify the redirect signature")
			}
		})
	}
}

// A site answers only the endpoints of the kind of challenge it uses. The CAPTCHA submission
// endpoint is left out: it answers a GET like a path that does not exist.
func TestPublicEndpointsFollowTheChallengeMode(t *testing.T) {
	external := newExternalFixture(t)
	writePage(t, external.cfg.ErrorPage, "403.html", "forbidden")
	captcha := testAltchaServerRuleSet()

	for name, tt := range map[string]struct {
		ruleSet *config.RuleSet
		path    string
		served  bool
	}{
		"ALTCHA challenge on a CAPTCHA site":    {captcha, "/torii/captcha/challenge", true},
		"external callback on a CAPTCHA site":   {captcha, "/torii/external_migration", false},
		"external callback on an external site": {external.ruleSet, "/torii/external_migration", true},
		"ALTCHA challenge on an external site":  {external.ruleSet, "/torii/captcha/challenge", false},
		"health check on any site":              {captcha, "/torii/health_check", true},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveTorii(tt.path, external.reqData, tt.ruleSet, external.cfg, &state.Runtime{})
			forbidden := rec.Code == http.StatusForbidden && rec.Body.String() == "forbidden"
			if forbidden == tt.served {
				t.Fatalf("got %d %q, want served = %v", rec.Code, rec.Body.String(), tt.served)
			}
		})
	}
}

// newExternalSite serves the site "shop", which hands every client to the external provider. The
// requests get the HTTP server Torii runs with, so the headers it adds are there as well.
func newExternalSite(t *testing.T, edit func(*config.RuleSet)) (f *externalFixture, addr string) {
	t.Helper()
	f = newExternalFixture(t)
	writePage(t, f.cfg.ErrorPage, "403.html", "403|{{.ConnectIP}}")
	rs := config.NewRuleSet()
	rs.ID = "shop"
	rs.Challenge = f.ruleSet.Challenge
	if edit != nil {
		edit(rs)
	}
	f.ruleSet = rs
	configs := config.NewManager()
	configs.Set(&config.SiteConfigSnapshot{SiteRules: map[string]*config.RuleSet{"shop": rs}, Pages: pagesFor(f.cfg)})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer("", NewServer(f.cfg, configs, &state.Runtime{}, nil), slog.New(slog.DiscardHandler))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f, ln.Addr().String()
}

// checkRaw sends one check and returns the response with the length of its header on the wire:
// what nginx has to fit into its buffer.
func checkRaw(t *testing.T, addr, host, uri string, closing bool) (*http.Response, int) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET " + v1CheckPath + " HTTP/1.1\r\nHost: torii\r\nTorii-Site: shop\r\nTorii-Client-IP: 203.0.113.10\r\n" +
		"Torii-Host: " + host + "\r\nTorii-URI: " + uri + "\r\n"
	if closing {
		req += "Connection: close\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	resp, err := http.ReadResponse(bufio.NewReader(io.TeeReader(conn, &raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	header, _, ok := strings.Cut(raw.String(), "\r\n\r\n")
	if !ok {
		t.Fatalf("no end of the header in %q", raw.String())
	}
	return resp, len(header) + len("\r\n\r\n")
}

// sentURI returns the URI the redirect names, after making sure that the provider can verify the
// signature over the values it is given.
func sentURI(t *testing.T, f *externalFixture, resp *http.Response) string {
	t.Helper()
	if got := resp.Header.Get(headerDecision); resp.StatusCode != http.StatusFound || got != "challenge" {
		t.Fatalf("got %d decision %q, want a redirect", resp.StatusCode, got)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("Location is not a URL: %v", err)
	}
	q := loc.Query()
	stamp, _, _ := strings.Cut(q.Get("session_id"), ":")
	want := check.CalculateRedirectHMAC(q.Get("domain"), stamp, q.Get("original_uri"), f.ruleSet.Challenge.ExternalSecret)
	if q.Get("hmac") != want {
		t.Fatalf("the signature does not cover the URI that is sent, %q", q.Get("original_uri"))
	}
	return q.Get("original_uri")
}

// The header of a redirect that does not fit into the buffer of nginx is a 502 there, and the
// visitor whose long URI or host caused it is let through with "torii_on_error pass".
func TestExternalRedirectFitsTheBufferOfNginx(t *testing.T) {
	const nginxBuffer = 4096 // proxy_buffer_size, when it is not set
	for name, edit := range map[string]func(*config.RuleSet){
		"every client challenged": nil,
		// The reason is a header too, and the ID of a custom rule may be of any length.
		"long reason": func(rs *config.RuleSet) {
			rs.Lists = config.NewListSet(config.MustNewList(strings.Repeat("l", 32), config.ListIP, action.ActionChallenge, "203.0.113.10"))
		},
		"long redirect_url": func(rs *config.RuleSet) {
			rs.Challenge.RedirectURL += "?tenant=" + strings.Repeat("t", 1000)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, addr := newExternalSite(t, edit)
			// The characters that grow the most when they are escaped.
			for _, host := range []string{"example.com", strings.Repeat(`"`, 253)} {
				for _, size := range []int{1, 500, 900, 1000, 1100, 2000, 2500, 2900, 3000, 3100, 3200, 3300, 3400, 4000, 8000} {
					for _, unit := range []string{"a", `"`} {
						fill := strings.Repeat(unit, size)
						for uri, allowed := range map[string][]string{
							"/list?q=" + fill:     {"/list?q=" + fill, "/list"},
							"/" + fill:            {"/" + fill, "/"},
							"/" + fill + "?page=": {"/" + fill + "?page=", "/" + fill, "/"},
							"/?q=" + fill:         {"/?q=" + fill, "/"},
							// What nginx sends for a request line that names a host and no path.
							"?q=" + fill: {"?q=" + fill, "/"},
						} {
							resp, length := checkRaw(t, addr, host, uri, size%1000 == 0)
							if length > nginxBuffer {
								t.Fatalf("host of %d, URI of %d bytes: a header of %d bytes", len(host), len(uri), length)
							}
							if got := sentURI(t, f, resp); !slices.Contains(allowed, got) {
								t.Fatalf("sent URI %.40q… of %d bytes for %.40q… of %d", got, len(got), uri, len(uri))
							}
						}
					}
				}
			}
		})
	}
}

// The query goes only when it has to: the longest URI that is sent whole leaves no more room in
// the buffer than what is kept free on purpose, and the next longer one is sent without its query.
func TestExternalRedirectDropsTheQueryAtTheLimit(t *testing.T) {
	f, addr := newExternalSite(t, nil)
	whole := func(n int) (bool, int) {
		uri := "/list?q=" + strings.Repeat("a", n)
		resp, length := checkRaw(t, addr, "example.com", uri, false)
		got := sentURI(t, f, resp)
		if got != uri && got != "/list" {
			t.Fatalf("sent URI %.40q…", got)
		}
		return got == uri, length
	}
	longest := sort.Search(5000, func(n int) bool { ok, _ := whole(n); return !ok }) - 1
	ok, length := whole(longest)
	if !ok || length > maxResponseHeader || length < maxResponseHeader-addedResponseHeader {
		t.Fatalf("longest query sent whole: %d bytes (%v), a header of %d", longest, ok, length)
	}
	if ok, _ := whole(longest + 1); ok {
		t.Fatalf("a query of %d bytes is sent whole", longest+1)
	}
}

// What the provider is sent for an ordinary request is part of its protocol.
func TestExternalRedirectOfAnOrdinaryRequest(t *testing.T) {
	_, addr := newExternalSite(t, nil)
	resp, _ := checkRaw(t, addr, "example.com", "/a/b?x=1&y=%20#top", false)
	_, session, _ := strings.Cut(resp.Header.Get("Set-Cookie"), "__torii_session_id=")
	session, _, _ = strings.Cut(session, ";")
	stamp, _, _ := strings.Cut(session, ":")
	want := "https://mitigation.invalid/verify?domain=example.com&session_id=" + url.QueryEscape(session) +
		"&original_uri=%2Fa%2Fb%3Fx%3D1%26y%3D%2520%23top&hmac=" +
		check.CalculateRedirectHMAC("example.com", stamp, "/a/b?x=1&y=%20#top", "external-secret-0123456789")
	if got := resp.Header.Get("Location"); session == "" || got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
}

// A host longer than any name in the DNS belongs to no site. It would have to be sent to the
// provider, so the request is refused instead, with a decision.
func TestExternalRedirectRefusesAnImpossibleHost(t *testing.T) {
	f, addr := newExternalSite(t, nil)
	for _, size := range []int{254, 2000, 8000} {
		resp, length := checkRaw(t, addr, strings.Repeat("h", size), "/", false)
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDecision) != "block" || resp.Header.Get(headerReason) != "Challenge" {
			t.Fatalf("host of %d bytes: got %d decision %q reason %q", size, resp.StatusCode, resp.Header.Get(headerDecision), resp.Header.Get(headerReason))
		}
		if resp.Header.Get("Location") != "" || resp.Header.Get("Set-Cookie") != "" || length > 4096 {
			t.Fatalf("host of %d bytes: a header of %d bytes, %v", size, length, resp.Header)
		}
	}
	resp, _ := checkRaw(t, addr, strings.Repeat("h", 253), "/", false)
	if got := sentURI(t, f, resp); got != "/" {
		t.Fatalf("the longest host: sent URI %q", got)
	}
}
