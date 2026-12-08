// Package aibot recognizes the AI crawlers that their operators document, by the product token
// of their User-Agent, and checks a client that claims to be one against the addresses the
// operator publishes for it.
//
// Most of these crawlers fetch from Azure, Google Cloud or AWS, whose reverse DNS names the cloud
// or nothing at all, never the operator. So they are verified by their published addresses rather
// than by DNS as package check verifies search engines. The lists are in ranges/; refresh them
// with `go generate ./internal/aibot` and commit what changed.
package aibot

//go:generate go run ./update

import (
	"bufio"
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"server_torii/internal/iptrie"
	"strings"
)

// Category is what an AI crawler fetches pages for, as its operator documents it.
type Category string

const (
	// Training crawlers collect pages to train AI models.
	Training Category = "training"
	// Search crawlers index pages for the search an AI answers from.
	Search Category = "search"
	// User fetchers fetch a page a user of an AI asked about, or browse the site for the user.
	User Category = "user"
)

// Bot is one AI crawler.
type Bot struct {
	// Token is the product token of the crawler's User-Agent, as its operator writes it.
	Token    string
	Category Category

	lower string
	// lists are the files in ranges/ with the addresses its operator publishes for the crawler.
	// Without any, the crawler cannot be verified.
	lists []string
}

func bot(token string, category Category, lists ...string) Bot {
	return Bot{Token: token, Category: category, lower: strings.ToLower(token), lists: lists}
}

// bots are the AI crawlers, in the order they are looked for: training crawlers first, so a
// User-Agent that names one of them is taken for it, whatever else it names.
var bots = []Bot{
	bot("GPTBot", Training, "openai-gptbot"),
	bot("ClaudeBot", Training, "anthropic-bots"),
	bot("meta-externalagent", Training),
	bot("Amazonbot", Training, "amazon-amazonbot"),
	bot("CCBot", Training, "commoncrawl-ccbot"),
	bot("MistralAI-Training", Training),
	bot("KimiBot", Training, "kimi-kimibot"),
	bot("AI2Bot", Training),

	bot("OAI-SearchBot", Search, "openai-searchbot"),
	bot("Claude-SearchBot", Search, "anthropic-bots"),
	bot("PerplexityBot", Search, "perplexity-perplexitybot"),
	bot("meta-webindexer", Search),
	bot("Amzn-SearchBot", Search, "amazon-searchbot"),
	bot("MistralAI-Index", Search, "mistral-index"),
	bot("Kimi-SearchBot", Search, "kimi-searchbot"),
	bot("DuckAssistBot", Search, "duckduckgo-duckassistbot"),

	bot("ChatGPT-User", User, "openai-chatgpt-user"),
	bot("Claude-User", User, "anthropic-bots"),
	// A browser that Claude drives: the User-Agent of Chrome with this token added.
	bot("Claude-Agent", User, "anthropic-claude-agent"),
	bot("Perplexity-User", User, "perplexity-user"),
	bot("Google-Agent", User, "google-agents"),
	bot("Google-GeminiNotebook", User, "google-fetchers"),
	bot("meta-externalfetcher", User),
	bot("Amzn-User", User, "amazon-user"),
	bot("MistralAI-User", User, "mistral-user"),
	bot("Kimi-User", User, "kimi-user"),
}

// Identify returns the AI crawler the User-Agent names, or nil when it names none.
func Identify(userAgent string) *Bot {
	ua := strings.ToLower(userAgent)
	for i := range bots {
		if namesProduct(ua, bots[i].lower) {
			return &bots[i]
		}
	}
	return nil
}

// namesProduct reports whether the lower-case User-Agent ua has token as a product of its own,
// not as part of another word, a URL or an e-mail address: the link to Amazonbot's page in the
// User-Agent of another Amazon crawler does not make it Amazonbot.
func namesProduct(ua, token string) bool {
	for from := 0; ; {
		i := strings.Index(ua[from:], token)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(token)
		if (start == 0 || strings.IndexByte(" \t(;,", ua[start-1]) >= 0) &&
			(end == len(ua) || strings.IndexByte(" \t/;),", ua[end]) >= 0) {
			return true
		}
		from = start + 1
	}
}

// Verify reports whether addr is one of the addresses the operator publishes for the crawler.
// It is false for every address of a crawler whose operator publishes none.
func (b *Bot) Verify(addr netip.Addr) bool {
	for _, list := range b.lists {
		if ranges[list].Contains(addr) {
			return true
		}
	}
	return false
}

//go:embed ranges/*.txt
var rangeFiles embed.FS

// ranges are the lists in ranges/, by file name without .txt.
var ranges = loadRanges(rangeFiles)

// loadRanges reads the lists: one network or address per line, and comments that start with #.
// The lists are part of the program, so one that cannot be read is a broken build: it panics.
func loadRanges(files fs.FS) map[string]*iptrie.Trie {
	names, err := fs.Glob(files, "ranges/*.txt")
	if err != nil {
		panic(err)
	}
	lists := make(map[string]*iptrie.Trie, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(files, name)
		if err != nil {
			panic(err)
		}
		trie := &iptrie.Trie{}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for n := 1; scanner.Scan(); n++ {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			prefix, ok := iptrie.ParsePrefix(line)
			if !ok {
				panic(fmt.Sprintf("aibot: %s:%d: invalid network %q", name, n, line))
			}
			trie.Insert(prefix)
		}
		if err := scanner.Err(); err != nil {
			panic(fmt.Sprintf("aibot: %s: %v", name, err))
		}
		lists[strings.TrimSuffix(path.Base(name), ".txt")] = trie
	}
	return lists
}
