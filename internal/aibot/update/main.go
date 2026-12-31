// Command update downloads the address lists that the operators of AI crawlers publish and
// writes each to ranges/<name>.txt, one network per line, in order. go generate runs it in
// internal/aibot:
//
//	go generate ./internal/aibot
//
// A list that cannot be downloaded or read keeps its old file, and the command fails.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type format int

const (
	// listJSON is the format most operators publish their lists in, after Google's:
	// {"creationTime": "...", "prefixes": [{"ipv4Prefix": "192.0.2.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]}
	listJSON format = iota
	// listInPage is that JSON in the one <pre><code> block of a web page.
	listInPage
	// listSAIL is the format of draft-kelley-webbotauth-sail-00, in which a service names the
	// sets of networks it uses.
	listSAIL
)

type source struct {
	// name is the file in ranges/, without .txt, that package aibot knows the list by.
	name   string
	url    string
	format format
	// service is the service whose networks a SAIL file lists.
	service string
}

var sources = []source{
	{"openai-gptbot", "https://openai.com/gptbot.json", listJSON, ""},
	{"openai-searchbot", "https://openai.com/searchbot.json", listJSON, ""},
	{"openai-chatgpt-user", "https://openai.com/chatgpt-user.json", listJSON, ""},
	// One list for ClaudeBot, Claude-SearchBot and Claude-User.
	{"anthropic-bots", "https://claude.com/crawling/bots.json", listJSON, ""},
	{"anthropic-claude-agent", "https://claude.com/.well-known/sail", listSAIL, "Claude-Agent"},
	{"perplexity-perplexitybot", "https://www.perplexity.ai/perplexitybot.json", listJSON, ""},
	{"perplexity-user", "https://www.perplexity.ai/perplexity-user.json", listJSON, ""},
	{"google-agents", "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json", listJSON, ""},
	// Not user-triggered-fetchers.json: that one is for fetches by the customers of Google Cloud.
	{"google-fetchers", "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json", listJSON, ""},
	{"amazon-amazonbot", "https://developer.amazon.com/amazonbot/ip-addresses/", listInPage, ""},
	{"amazon-searchbot", "https://developer.amazon.com/amazonbot/searchbot-ip-addresses/", listInPage, ""},
	{"amazon-user", "https://developer.amazon.com/amazonbot/live-ip-addresses/", listInPage, ""},
	{"commoncrawl-ccbot", "https://index.commoncrawl.org/ccbot.json", listJSON, ""},
	{"mistral-index", "https://mistral.ai/mistralai-index-ips.json", listJSON, ""},
	{"mistral-user", "https://mistral.ai/mistralai-user-ips.json", listJSON, ""},
	{"kimi-kimibot", "https://www.kimi.ai/policies/kimibot.json", listJSON, ""},
	{"kimi-searchbot", "https://www.kimi.ai/policies/kimi-searchbot.json", listJSON, ""},
	{"kimi-user", "https://www.kimi.ai/policies/kimi-user.json", listJSON, ""},
	{"duckduckgo-duckassistbot", "https://duckduckgo.com/duckassistbot.json", listJSON, ""},
}

func main() {
	if _, err := os.Stat("ranges"); err != nil {
		fmt.Fprintln(os.Stderr, "run this in internal/aibot, with `go generate ./internal/aibot`:", err)
		os.Exit(2)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	failed := false
	for _, src := range sources {
		if err := update(client, src); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", src.name, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

func update(client *http.Client, src source) error {
	body, err := download(client, src.url)
	if err != nil {
		return err
	}
	l, err := parse(body, src.format, src.service)
	if err != nil {
		return fmt.Errorf("%s: %w", src.url, err)
	}
	return os.WriteFile(filepath.Join("ranges", src.name+".txt"), l.render(src.url), 0o644)
}

func download(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// list is one address list as its operator publishes it.
type list struct {
	// created is when the operator says it made the list, as it writes it; "" when it does not say.
	created  string
	networks []netip.Prefix
}

func parse(body []byte, f format, service string) (list, error) {
	var (
		l   list
		err error
	)
	switch f {
	case listJSON:
		l, err = parseJSON(body)
	case listInPage:
		if body, err = codeBlock(body); err == nil {
			l, err = parseJSON(body)
		}
	case listSAIL:
		l, err = parseSAIL(body, service)
	default:
		err = fmt.Errorf("unknown format %d", f)
	}
	if err != nil {
		return list{}, err
	}
	if len(l.networks) == 0 {
		return list{}, fmt.Errorf("the list has no networks")
	}
	slices.SortFunc(l.networks, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	l.networks = slices.Compact(l.networks)
	return l, nil
}

func parseJSON(body []byte) (list, error) {
	var doc struct {
		CreationTime string              `json:"creationTime"`
		Prefixes     []map[string]string `json:"prefixes"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return list{}, err
	}
	l := list{created: doc.CreationTime}
	for i, entry := range doc.Prefixes {
		var network string
		// Amazon's list of Amzn-SearchBot writes "ip_prefix" where the others write ipv4Prefix or ipv6Prefix.
		for _, key := range []string{"ipv4Prefix", "ipv6Prefix", "ip_prefix"} {
			if s, ok := entry[key]; ok {
				network = s
			}
		}
		if len(entry) != 1 || network == "" {
			return list{}, fmt.Errorf("prefix #%d: want one of ipv4Prefix, ipv6Prefix and ip_prefix, got %v", i+1, entry)
		}
		prefix, err := parseNetwork(network)
		if err != nil {
			return list{}, fmt.Errorf("prefix #%d: %w", i+1, err)
		}
		l.networks = append(l.networks, prefix)
	}
	return l, nil
}

// Networks wider than these are refused: a crawler does not fetch from all of them, and a list
// that has one is more likely broken than right. Every client in it would be taken for the crawler.
const minBits4, minBits6 = 12, 32

// parseNetwork reads a network in CIDR notation, or one address.
func parseNetwork(s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil || addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid network %q", s)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	prefix = prefix.Masked()
	if prefix.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("IPv4-mapped network %q", s)
	}
	minBits := minBits6
	if prefix.Addr().Is4() {
		minBits = minBits4
	}
	if prefix.Bits() < minBits {
		return netip.Prefix{}, fmt.Errorf("network %s is wider than /%d", prefix, minBits)
	}
	return prefix, nil
}

// codeBlockPattern finds the <pre><code> blocks of a web page.
var codeBlockPattern = regexp.MustCompile(`(?s)<pre[^>]*>\s*<code[^>]*>(.*?)</code>\s*</pre>`)

// codeBlock returns the text of the one <pre><code> block of a web page. Nothing else on the page
// is looked at: the scripts of Amazon's pages also hold the address of whoever fetched them.
func codeBlock(page []byte) ([]byte, error) {
	blocks := codeBlockPattern.FindAllSubmatch(page, -1)
	if len(blocks) != 1 {
		return nil, fmt.Errorf("want one <pre><code> block in the page, found %d", len(blocks))
	}
	return []byte(html.UnescapeString(string(blocks[0][1]))), nil
}

// sailSchema is the version of draft-kelley-webbotauth-sail that parseSAIL reads.
const sailSchema = "draft-kelley-webbotauth-sail-00"

// parseSAIL reads the networks of one service from a SAIL file: the networks of the prefix sets
// that the service names.
//
//	[[prefix_sets]]
//	name          = "agentic-browser-use"
//	ipv4_prefixes = ["192.0.2.1", "198.51.100.0/24"]
//	ipv6_prefixes = []
//
//	[[services]]
//	name        = "Claude-Agent"
//	prefix_sets = ["agentic-browser-use"]
func parseSAIL(body []byte, service string) (list, error) {
	tables, err := parseTOML(string(body))
	if err != nil {
		return list{}, err
	}
	root := tables[""][0]
	if root.strings["schema"] != sailSchema {
		return list{}, fmt.Errorf("schema %q, want %q", root.strings["schema"], sailSchema)
	}
	services, err := named(tables["services"], service)
	if err != nil {
		return list{}, err
	}
	l := list{created: root.raw["modified"]}
	for _, name := range services.arrays["prefix_sets"] {
		set, err := named(tables["prefix_sets"], name)
		if err != nil {
			return list{}, err
		}
		for _, network := range append(slices.Clone(set.arrays["ipv4_prefixes"]), set.arrays["ipv6_prefixes"]...) {
			prefix, err := parseNetwork(network)
			if err != nil {
				return list{}, fmt.Errorf("prefix set %q: %w", name, err)
			}
			l.networks = append(l.networks, prefix)
		}
	}
	return l, nil
}

// named returns the one table whose name key is name.
func named(tables []tomlTable, name string) (tomlTable, error) {
	var found []tomlTable
	for _, t := range tables {
		if t.strings["name"] == name {
			found = append(found, t)
		}
	}
	if len(found) != 1 {
		return tomlTable{}, fmt.Errorf("want one table named %q, found %d", name, len(found))
	}
	return found[0], nil
}

// tomlTable is one table of a TOML document: its keys with a string value, with an array of
// strings, and with any other value, which is kept as written.
type tomlTable struct {
	strings map[string]string
	arrays  map[string][]string
	raw     map[string]string
}

// parseTOML reads the part of TOML that SAIL files use: arrays of tables ([[name]]), comments,
// and keys whose value is a string, an array of strings or something else, kept as written.
// It returns the tables by name; the keys before the first table are the table "".
func parseTOML(doc string) (map[string][]tomlTable, error) {
	newTable := func() tomlTable {
		return tomlTable{strings: map[string]string{}, arrays: map[string][]string{}, raw: map[string]string{}}
	}
	tables := map[string][]tomlTable{"": {newTable()}}
	current := &tables[""][0]
	lines := strings.Split(doc, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(stripComment(lines[i]))
		if line == "" {
			continue
		}
		if name, ok := strings.CutPrefix(line, "[["); ok {
			name, ok = strings.CutSuffix(name, "]]")
			if !ok || strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("line %d: invalid table header %q", i+1, line)
			}
			name = strings.TrimSpace(name)
			tables[name] = append(tables[name], newTable())
			current = &tables[name][len(tables[name])-1]
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: want key = value, got %q", i+1, line)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		// An array goes on until its closing bracket, which may be lines further down.
		if strings.HasPrefix(value, "[") {
			for !strings.HasSuffix(value, "]") {
				i++
				if i == len(lines) {
					return nil, fmt.Errorf("key %q: unterminated array", key)
				}
				value += " " + strings.TrimSpace(stripComment(lines[i]))
			}
			items, err := stringArray(value)
			if err != nil {
				return nil, fmt.Errorf("key %q: %w", key, err)
			}
			current.arrays[key] = items
			continue
		}
		if s, ok := quoted(value); ok {
			current.strings[key] = s
			continue
		}
		current.raw[key] = value
	}
	return tables, nil
}

// stripComment removes a comment from a line: from a # that is not in a string to the end.
func stripComment(line string) string {
	inString := false
	for i, c := range line {
		switch {
		case c == '"':
			inString = !inString
		case c == '#' && !inString:
			return line[:i]
		}
	}
	return line
}

// stringArray reads ["a", "b",] as its strings.
func stringArray(value string) ([]string, error) {
	inner := strings.TrimSpace(value[1 : len(value)-1])
	var items []string
	for item := range strings.SplitSeq(inner, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		s, ok := quoted(item)
		if !ok {
			return nil, fmt.Errorf("want strings, got %s", item)
		}
		items = append(items, s)
	}
	return items, nil
}

// quoted returns the text of a basic TOML string without escapes, which is all SAIL files use.
func quoted(value string) (string, bool) {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return "", false
	}
	s := value[1 : len(value)-1]
	if strings.ContainsAny(s, `"\`) {
		return "", false
	}
	return s, true
}

// render writes the list as package aibot reads it: comments, then one network per line.
func (l list) render(url string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s", url)
	if l.created != "" {
		fmt.Fprintf(&b, ", created %s", l.created)
	}
	b.WriteString("\n# Written by `go generate ./internal/aibot`: do not edit.\n")
	for _, network := range l.networks {
		b.WriteString(network.String())
		b.WriteByte('\n')
	}
	return b.Bytes()
}
