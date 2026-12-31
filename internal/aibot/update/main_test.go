package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func networks(t *testing.T, l list) []string {
	t.Helper()
	var s []string
	for _, n := range l.networks {
		s = append(s, n.String())
	}
	return s
}

func TestParseJSON(t *testing.T) {
	l, err := parse([]byte(`{"creationTime": "2026-01-02T03:04:05", "prefixes": [
		{"ipv6Prefix": "2001:db8::/48"}, {"ipv4Prefix": "198.51.100.9/24"},
		{"ip_prefix": "192.0.2.7"}, {"ipv4Prefix": "198.51.100.0/24"}]}`), listJSON, "")
	if err != nil {
		t.Fatal(err)
	}
	// In order, without duplicates, as package aibot reads them.
	want := "# https://example.com/list.json, created 2026-01-02T03:04:05\n" +
		"# Written by `go generate ./internal/aibot`: do not edit.\n" +
		"192.0.2.7/32\n198.51.100.0/24\n2001:db8::/48\n"
	if got := string(l.render("https://example.com/list.json")); got != want {
		t.Fatalf("render =\n%s\nwant\n%s", got, want)
	}

	for doc, wantErr := range map[string]string{
		`{"prefixes": [{"ipv4Prefix": "0.0.0.0/0"}]}`:          "wider than /12",
		`{"prefixes": [{"ipv6Prefix": "2001::/16"}]}`:          "wider than /32",
		`{"prefixes": [{"ipv4Prefix": "192.0.2.300"}]}`:        "invalid network",
		`{"prefixes": [{"ipv6Prefix": "::ffff:192.0.2.1"}]}`:   "IPv4-mapped",
		`{"prefixes": [{"region": "us-east-1"}]}`:              "want one of",
		`{"prefixes": [{"ip_prefix": "192.0.2.1", "x": "y"}]}`: "want one of",
		`{"prefixes": []}`: "no networks",
		`[]`:               "cannot unmarshal",
	} {
		if _, err := parse([]byte(doc), listJSON, ""); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%s: error = %v, want one containing %q", doc, err, wantErr)
		}
	}
}

// Only the code block of a page is read: Amazon's pages also hold, in a script, the address of
// whoever fetched them.
func TestParsePage(t *testing.T) {
	page := `<html><script>var digitalData = {user: {ipAddress: "203.0.113.50"}};</script>
<div class="list"><pre class="json"><code class="language-json">{
  &quot;creationTime&quot;: &quot;2026-09-08T05:24:10+00:00&quot;,
  &quot;prefixes&quot;: [{&quot;ipv4Prefix&quot;: &quot;192.0.2.1&quot;}]
}</code></pre></div></html>`
	l, err := parse([]byte(page), listInPage, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := networks(t, l); !slices.Equal(got, []string{"192.0.2.1/32"}) || l.created != "2026-09-08T05:24:10+00:00" {
		t.Fatalf("networks = %v, created %q", got, l.created)
	}

	twice := page + `<pre><code>{"prefixes": [{"ipv4Prefix": "198.51.100.1"}]}</code></pre>`
	if _, err := parse([]byte(twice), listInPage, ""); err == nil || !strings.Contains(err.Error(), "found 2") {
		t.Fatalf("two code blocks: error = %v", err)
	}
}

const sail = `schema        = "draft-kelley-webbotauth-sail-00"
modified      = 2026-11-14T02:20:00Z
expires_after = 3600  # seconds

[[prefix_sets]]
name          = "agentic-browser-use"
# exclusive=true: all traffic from these ranges is documented here.
exclusive     = true
ipv4_prefixes = [
  "192.0.2.1",
  "198.51.100.0/24", # a comment
]
ipv6_prefixes = ["2001:db8::/48"]

[[prefix_sets]]
name          = "other"
ipv4_prefixes = ["203.0.113.0/24"]
ipv6_prefixes = []

[[services]]
name        = "Claude-Agent"
exhaustive  = true
prefix_sets = ["agentic-browser-use"]

[[services]]
name        = "Other-Agent"
prefix_sets = ["other", "agentic-browser-use"]
`

// A service has the networks of the prefix sets it names, and no others.
func TestParseSAIL(t *testing.T) {
	l, err := parse([]byte(sail), listSAIL, "Claude-Agent")
	if err != nil {
		t.Fatal(err)
	}
	if got := networks(t, l); !slices.Equal(got, []string{"192.0.2.1/32", "198.51.100.0/24", "2001:db8::/48"}) || l.created != "2026-11-14T02:20:00Z" {
		t.Fatalf("networks = %v, created %q", got, l.created)
	}
	l, err = parse([]byte(sail), listSAIL, "Other-Agent")
	if err != nil {
		t.Fatal(err)
	}
	if got := networks(t, l); !slices.Equal(got, []string{"192.0.2.1/32", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/48"}) {
		t.Fatalf("networks = %v", got)
	}

	for name, tt := range map[string]struct{ doc, service, wantErr string }{
		"unknown service":    {sail, "Missing", `want one table named "Missing", found 0`},
		"unknown prefix set": {strings.Replace(sail, `["other", `, `["missing", `, 1), "Other-Agent", `named "missing"`},
		"another schema":     {strings.Replace(sail, "-sail-00", "-sail-01", 1), "Claude-Agent", "schema"},
		"unterminated array": {strings.TrimSuffix(sail, "]\n"), "Other-Agent", "unterminated array"},
		"a standard table":   {sail + "[services.extra]\n", "Claude-Agent", "want key = value"},
		"not strings":        {strings.Replace(sail, `["203.0.113.0/24"]`, `[1, 2]`, 1), "Other-Agent", "want strings"},
	} {
		if _, err := parse([]byte(tt.doc), listSAIL, tt.service); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tt.wantErr)
		}
	}
}

func TestParseNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":        "192.0.2.1/32",
		"192.0.2.77/28":    "192.0.2.64/28",
		"2001:db8::1":      "2001:db8::1/128",
		"10.0.0.0/12":      "10.0.0.0/12",
		"2001:db8::/32":    "2001:db8::/32",
		"2001:db8::5/64":   "2001:db8::/64",
		"fe80::1%eth0":     "",
		"192.0.2.0/24 ":    "",
		"192.0.2.0/24\x00": "",
	} {
		got, err := parseNetwork(in)
		if want == "" {
			if err == nil {
				t.Errorf("parseNetwork(%q) = %v, want an error", in, got)
			}
			continue
		}
		if err != nil || got != netip.MustParsePrefix(want) {
			t.Errorf("parseNetwork(%q) = %v, %v, want %s", in, got, err, want)
		}
	}
}
