package aibot

import (
	"bufio"
	"bytes"
	"net/netip"
	"server_torii/internal/iptrie"
	"slices"
	"strings"
	"testing"
)

// The User-Agents are the ones the operators document; where they do not give one in full, it
// is built the way they write the others.
func TestIdentify(t *testing.T) {
	tests := []struct {
		name, ua string
		want     string // the token of the crawler; "" for none
		category Category
	}{
		{"GPTBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot", "GPTBot", Training},
		{"ClaudeBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "ClaudeBot", Training},
		{"meta-externalagent", "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)", "meta-externalagent", Training},
		{"Amazonbot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36", "Amazonbot", Training},
		{"CCBot", "CCBot/2.0 (https://commoncrawl.org/faq/)", "CCBot", Training},
		{"MistralAI-Training", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-Training/1.0; +https://docs.mistral.ai/robots)", "MistralAI-Training", Training},
		{"KimiBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; KimiBot/1.0; +https://www.kimi.com/policies/kimi-crawlers", "KimiBot", Training},
		{"AI2Bot", "Mozilla/5.0 (compatible) AI2Bot (+https://www.allenai.org/crawler)", "AI2Bot", Training},

		{"OAI-SearchBot", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.4; +https://openai.com/searchbot", "OAI-SearchBot", Search},
		{"OAI-SearchBot for robots.txt", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.4; robots.txt; +https://openai.com/searchbot", "OAI-SearchBot", Search},
		// The contact address names ClaudeBot, which is not a product there.
		{"Claude-SearchBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +claudebot@anthropic.com)", "Claude-SearchBot", Search},
		{"PerplexityBot", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", "PerplexityBot", Search},
		{"meta-webindexer", "meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)", "meta-webindexer", Search},
		// The link to Amazonbot's page does not make it Amazonbot.
		{"Amzn-SearchBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amzn-SearchBot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36", "Amzn-SearchBot", Search},
		{"MistralAI-Index", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-Index/1.0; +https://docs.mistral.ai/robots)", "MistralAI-Index", Search},
		{"Kimi-SearchBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Kimi-SearchBot/1.0; +https://www.kimi.com/policies/kimi-crawlers", "Kimi-SearchBot", Search},
		{"DuckAssistBot", "DuckAssistBot/1.2; (+http://duckduckgo.com/duckassistbot.html)", "DuckAssistBot", Search},

		{"ChatGPT-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot", "ChatGPT-User", User},
		{"Claude-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)", "Claude-User", User},
		{"Claude-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/154.0.0.0 Safari/537.36", "Claude-Agent", User},
		{"Perplexity-User", "Mozilla/5.0 (compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)", "Perplexity-User", User},
		{"Google-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent) Chrome/140.0.0.0 Safari/537.36", "Google-Agent", User},
		{"Google-GeminiNotebook", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36 (compatible; Google-GeminiNotebook; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-gemininotebook)", "Google-GeminiNotebook", User},
		{"meta-externalfetcher", "meta-externalfetcher/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)", "meta-externalfetcher", User},
		{"Amzn-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amzn-User/0.1) Chrome/119.0.6045.214 Safari/537.36", "Amzn-User", User},
		{"MistralAI-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)", "MistralAI-User", User},
		{"Kimi-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Kimi-User/1.0; +https://www.kimi.com/policies/kimi-crawlers", "Kimi-User", User},

		{"upper case", "MOZILLA/5.0 (COMPATIBLE; GPTBOT/1.4)", "GPTBot", Training},
		// A training crawler is taken for one whatever else its User-Agent names.
		{"two crawlers", "Mozilla/5.0 (compatible; ChatGPT-User/1.0; GPTBot/1.4)", "GPTBot", Training},

		{"Chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36", "", ""},
		{"Googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "", ""},
		{"no User-Agent", "", "", ""},
		{"a longer word", "Mozilla/5.0 (compatible; NotGPTBot/1.0)", "", ""},
		{"a longer token", "Mozilla/5.0 (compatible; GPTBot-Proxy/1.0)", "", ""},
		{"in a URL", "Mozilla/5.0 (compatible; Crawler/1.0; +https://example.com/about/gptbot)", "", ""},
	}
	identified := map[string]bool{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bot := Identify(tt.ua)
			switch {
			case bot == nil && tt.want != "":
				t.Fatalf("Identify = nil, want %s", tt.want)
			case bot == nil:
				return
			case bot.Token != tt.want || bot.Category != tt.category:
				t.Fatalf("Identify = %s (%s), want %q (%s)", bot.Token, bot.Category, tt.want, tt.category)
			}
			identified[bot.Token] = true
		})
	}
	for _, b := range bots {
		if !identified[b.Token] {
			t.Errorf("%s: no User-Agent of it is tested", b.Token)
		}
	}
}

// Every list a crawler is verified against ships, and every list that ships verifies one.
func TestListsShipped(t *testing.T) {
	used := map[string]bool{}
	for _, b := range bots {
		for _, list := range b.lists {
			used[list] = true
			if ranges[list].Len() == 0 {
				t.Errorf("%s: ranges/%s.txt is missing or empty", b.Token, list)
			}
		}
	}
	for list := range ranges {
		if !used[list] {
			t.Errorf("ranges/%s.txt is no crawler's", list)
		}
	}
}

func TestVerify(t *testing.T) {
	outside := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1"), {}}
	for _, b := range bots {
		t.Run(b.Token, func(t *testing.T) {
			for _, addr := range outside {
				if b.Verify(addr) {
					t.Errorf("verified from %v", addr)
				}
			}
			if len(b.lists) == 0 {
				// No address verifies a crawler without a list, not even another crawler's.
				if addr := addresses(t, "anthropic-bots")[0]; b.Verify(addr) {
					t.Errorf("verified from %v", addr)
				}
				return
			}
			for _, list := range b.lists {
				for _, addr := range addresses(t, list) {
					if !b.Verify(addr) {
						t.Errorf("not verified from %v, in ranges/%s.txt", addr, list)
					}
					if addr.Is4() && !b.Verify(netip.AddrFrom16(addr.As16())) {
						t.Errorf("not verified from %v as an IPv4-mapped address", addr)
					}
				}
			}
		})
	}
}

// A crawler is verified against its own lists only: an address OpenAI publishes for ChatGPT-User
// does not verify GPTBot.
func TestVerifyOwnListOnly(t *testing.T) {
	gptbot := Identify("GPTBot/1.4")
	for _, addr := range addresses(t, "openai-chatgpt-user") {
		if !ranges["openai-gptbot"].Contains(addr) && gptbot.Verify(addr) {
			t.Fatalf("GPTBot verified from %v, an address of ChatGPT-User", addr)
		}
	}
}

// No crawler is verified from an address of Google's website translation proxy. The proxy fetches
// a page with the User-Agent of the visitor who asked for the translation, to which it only adds
// ",gzip(gfe)", so anyone can send the name of a crawler from there. 66.249.84.194 is
// google-proxy-66-249-84-194.google.com; the request below came from it.
func TestVerifyNotFromTranslationProxy(t *testing.T) {
	proxy := netip.MustParseAddr("66.249.84.194")
	const ua = "Mozilla/5.0 (compatible; Google-GeminiNotebook),gzip(gfe)"
	// The name is still known: verify_bot.block and custom rules go by it.
	if b := Identify(ua); b == nil || b.Token != "Google-GeminiNotebook" {
		t.Errorf("Identify(%q) = %v, want Google-GeminiNotebook", ua, b)
	}
	for _, b := range bots {
		if b.Verify(proxy) {
			t.Errorf("%s verified from %v", b.Token, proxy)
		}
	}
}

// addresses returns the first address of every network in ranges/<list>.txt.
func addresses(t *testing.T, list string) []netip.Addr {
	t.Helper()
	data, err := rangeFiles.ReadFile("ranges/" + list + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	var addrs []netip.Addr
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, ok := iptrie.ParsePrefix(line)
		if !ok {
			t.Fatalf("ranges/%s.txt: invalid network %q", list, line)
		}
		addrs = append(addrs, prefix.Addr())
	}
	if len(addrs) == 0 {
		t.Fatalf("ranges/%s.txt has no networks", list)
	}
	return addrs
}

func TestNamed(t *testing.T) {
	for i := range bots {
		b := &bots[i]
		t.Run(b.Token, func(t *testing.T) {
			for _, token := range []string{b.Token, strings.ToLower(b.Token), strings.ToUpper(b.Token)} {
				if got := Named(token); got != b {
					t.Errorf("Named(%q) = %v, want %s", token, got, b.Token)
				}
			}
		})
	}
	for _, token := range []string{"", "NotABot", "GPTBot/1.4", " GPTBot", "GPT", "ai_training", "Googlebot"} {
		if got := Named(token); got != nil {
			t.Errorf("Named(%q) = %s, want nil", token, got.Token)
		}
	}
}

// Tokens has the token of every crawler once, in the order of bots.
func TestTokens(t *testing.T) {
	tokens := Tokens()
	if len(tokens) != len(bots) {
		t.Fatalf("%d tokens for %d crawlers", len(tokens), len(bots))
	}
	seen := map[string]bool{}
	for i, token := range tokens {
		if token != bots[i].Token {
			t.Errorf("Tokens()[%d] = %q, want %q", i, token, bots[i].Token)
		}
		if lower := strings.ToLower(token); seen[lower] {
			t.Errorf("%s is the token of two crawlers", token)
		} else {
			seen[lower] = true
		}
	}
}

// Operators has whoever runs a crawler once, in the order of bots.
func TestOperators(t *testing.T) {
	want := []string{"openai", "anthropic", "meta", "amazon", "commoncrawl", "mistral", "kimi", "ai2", "perplexity", "duckduckgo", "google"}
	operators := Operators()
	if !slices.Equal(operators, want) {
		t.Fatalf("Operators() = %v, want %v", operators, want)
	}
	for _, b := range bots {
		if b.Operator == "" || !slices.Contains(operators, b.Operator) {
			t.Errorf("%s: operator %q is not in Operators()", b.Token, b.Operator)
		}
		// Configuration names are looked up in lower case, and one name has one meaning.
		if b.Operator != strings.ToLower(b.Operator) {
			t.Errorf("%s: operator %q is not in lower case", b.Token, b.Operator)
		}
		if other := Named(b.Operator); other != nil {
			t.Errorf("%s: operator %q is also the token of %s", b.Token, b.Operator, other.Token)
		}
	}
}

func TestRuns(t *testing.T) {
	for _, b := range bots {
		if !Runs(b.Operator, b.Category) {
			t.Errorf("Runs(%q, %q) = false, and it runs %s", b.Operator, b.Category, b.Token)
		}
	}
	for _, tt := range []struct {
		operator string
		category Category
	}{
		{"perplexity", Training},
		{"duckduckgo", User},
		{"duckduckgo", Training},
		{"commoncrawl", Search},
		{"ai2", User},
		{"google", Training},
		{"google", Search},
		{"nobody", User},
		{"", Training},
		{"openai", ""},
		{"openai", "bogus"},
		{"openai", "ai_search"},
	} {
		if Runs(tt.operator, tt.category) {
			t.Errorf("Runs(%q, %q) = true", tt.operator, tt.category)
		}
	}
}
