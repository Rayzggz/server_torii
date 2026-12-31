package config

import (
	"maps"
	"server_torii/internal/aibot"
	"slices"
	"strings"
	"testing"
)

func TestVerifyBotBlock(t *testing.T) {
	tests := []struct {
		name, input string
		want        []string // the names in Block, sorted
		err         string   // part of the error; "" when the section loads
	}{
		{"left out", "enabled: true", nil, ""},
		{"empty", "block: []", nil, ""},
		{"null", "block:", nil, ""},
		{"kinds", "block: [ai_training, ai_search, ai_user]", []string{"ai_search", "ai_training", "ai_user"}, ""},
		{"single crawlers", "block: [gptbot, claude-user]", []string{"claude-user", "gptbot"}, ""},
		{"normalized", "block: [' GPTBot ', AI_Training, ClaudeBot]", []string{"ai_training", "claudebot", "gptbot"}, ""},
		{"other kind in bots", "bots: [google, ai_search]\nblock: [ai_training]", []string{"ai_training"}, ""},
		{"crawler of a kind in bots", "bots: [ai_training]\nblock: [GPTBot]", []string{"gptbot"}, ""},

		{"operators", "block: [openai, anthropic]", []string{"anthropic", "openai"}, ""},
		{"kinds of an operator", "block: [openai/ai_search, google/ai_user]", []string{"google/ai_user", "openai/ai_search"}, ""},
		{"operators normalized", "block: [' OpenAI ', ' Anthropic/AI_User ']", []string{"anthropic/ai_user", "openai"}, ""},
		{"every form", "block: [ai_training, openai, perplexity/ai_search, Claude-User]", []string{"ai_training", "claude-user", "openai", "perplexity/ai_search"}, ""},
		{"kind of an operator, kind in bots", "bots: [ai_search]\nblock: [perplexity/ai_search]", []string{"perplexity/ai_search"}, ""},
		{"operator, kind in bots", "bots: [ai_search]\nblock: [openai]", []string{"openai"}, ""},
		{"kind of google, google in bots", "bots: [google]\nblock: [google/ai_user]", []string{"google/ai_user"}, ""},

		{"unknown", "block: [NotABot]", nil, `verify_bot.block: unknown AI crawler "NotABot"`},
		{"empty name", "block: ['']", nil, `verify_bot.block: unknown AI crawler ""`},
		{"kind the operator has no crawler of", "block: [perplexity/ai_training]", nil, `verify_bot.block: unknown AI crawler "perplexity/ai_training"`},
		{"unknown kind of an operator", "block: [openai/ai_bogus]", nil, `verify_bot.block: unknown AI crawler "openai/ai_bogus"`},
		{"kind of an unknown operator", "block: [nobody/ai_user]", nil, `verify_bot.block: unknown AI crawler "nobody/ai_user"`},
		{"operator without a kind", "block: [openai/]", nil, `verify_bot.block: unknown AI crawler "openai/"`},
		{"kind without an operator", "block: [/ai_user]", nil, `verify_bot.block: unknown AI crawler "/ai_user"`},
		{"crawler of an operator", "block: [openai/gptbot]", nil, `verify_bot.block: unknown AI crawler "openai/gptbot"`},
		{"kind without ai_", "block: [openai/search]", nil, `verify_bot.block: unknown AI crawler "openai/search"`},
		{"space inside", "block: [openai / ai_search]", nil, `verify_bot.block: unknown AI crawler "openai / ai_search"`},
		{"three parts", "block: [openai/ai_search/ai_user]", nil, `verify_bot.block: unknown AI crawler "openai/ai_search/ai_user"`},
		// Search engines are verified, not refused; google is also the operator of AI crawlers.
		{"search engine google", "block: [google]", nil, `verify_bot.block: unknown AI crawler "google"`},
		{"search engine bing", "block: [bing]", nil, `verify_bot.block: unknown AI crawler "bing"`},
		{"search engine baidu", "block: [baidu]", nil, `verify_bot.block: unknown AI crawler "baidu"`},
		{"search engine yandex", "block: [yandex]", nil, `verify_bot.block: unknown AI crawler "yandex"`},
		{"search engine sogou", "block: [sogou]", nil, `verify_bot.block: unknown AI crawler "sogou"`},
		{"search engine apple", "block: [apple]", nil, `verify_bot.block: unknown AI crawler "apple"`},
		{"search engine, normalized", "block: [' Google ']", nil, `verify_bot.block: unknown AI crawler " Google "`},
		{"kind twice", "block: [ai_user, ai_user]", nil, "verify_bot.block: ai_user is listed twice"},
		{"crawler twice", "block: [GPTBot, ' gptbot ']", nil, "verify_bot.block: gptbot is listed twice"},
		{"operator twice", "block: [openai, OpenAI]", nil, "verify_bot.block: openai is listed twice"},
		{"kind of an operator twice", "block: [openai/ai_user, ' OpenAI/AI_User ']", nil, "verify_bot.block: openai/ai_user is listed twice"},
		{"kind in bots and block", "bots: [ai_training]\nblock: [AI_Training]", nil, "verify_bot: ai_training is in both bots and block"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, err := LoadRules(siteDirectory(t, "verify_bot:\n  "+strings.ReplaceAll(tt.input, "\n", "\n  ")))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Sorted(maps.Keys(rules.VerifyBotRule.Block)); !slices.Equal(got, tt.want) {
				t.Fatalf("Block = %v, want %v", got, tt.want)
			}
			if len(tt.want) == 0 {
				for _, token := range aibot.Tokens() {
					if rules.VerifyBotRule.Blocks(aibot.Named(token)) {
						t.Errorf("%s is blocked", token)
					}
				}
			}
		})
	}
}

// Every AI crawler can be refused by its name as its operator writes it, by its kind, and by its
// operator, with the kind or, but for google, alone.
func TestVerifyBotBlockEveryCrawler(t *testing.T) {
	for _, token := range aibot.Tokens() {
		t.Run(token, func(t *testing.T) {
			bot := aibot.Named(token)
			kind := "ai_" + string(bot.Category)
			names := []string{token, kind, bot.Operator + "/" + kind}
			if bot.Operator != "google" {
				names = append(names, bot.Operator)
			}
			for _, name := range names {
				rule := &VerifyBotRule{}
				if err := mapVerifyBotRule(&verifyBotRuleWrapper{Block: []string{name}}, rule); err != nil {
					t.Fatal(err)
				}
				if !rule.Blocks(bot) {
					t.Errorf("block: [%s] does not block it", name)
				}
			}
		})
	}
}

func TestVerifyBotRuleBlocks(t *testing.T) {
	training := &VerifyBotRule{Block: map[string]bool{"ai_training": true}}
	gptBot := &VerifyBotRule{Block: map[string]bool{"gptbot": true}}
	tests := []struct {
		name string
		rule *VerifyBotRule
		bot  string
		want bool
	}{
		{"kind", training, "ClaudeBot", true},
		{"other kind", training, "Claude-SearchBot", false},
		{"crawler", gptBot, "GPTBot", true},
		{"other crawler of the kind", gptBot, "ClaudeBot", false},
		{"other crawler of the operator", gptBot, "ChatGPT-User", false},
		{"no block", &VerifyBotRule{}, "GPTBot", false},
		{"in bots only", &VerifyBotRule{Bots: AllBots()}, "GPTBot", false},
		{"no rule", nil, "GPTBot", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.rule.Blocks(aibot.Named(tt.bot)); got != tt.want {
				t.Fatalf("Blocks(%s) = %t, want %t", tt.bot, got, tt.want)
			}
		})
	}
}

// What each form of an entry refuses, of all the AI crawlers.
func TestVerifyBotBlockEntries(t *testing.T) {
	tests := []struct {
		block string
		want  []string // every crawler blocked, in the order of aibot.Tokens
	}{
		{"[ai_training]", []string{"GPTBot", "ClaudeBot", "meta-externalagent", "Amazonbot", "CCBot", "MistralAI-Training", "KimiBot", "AI2Bot"}},
		{"[openai]", []string{"GPTBot", "OAI-SearchBot", "ChatGPT-User"}},
		{"[openai/ai_search]", []string{"OAI-SearchBot"}},
		{"[anthropic/ai_user]", []string{"Claude-User", "Claude-Agent"}},
		{"[google/ai_user]", []string{"Google-Agent", "Google-GeminiNotebook"}},
		{"[Claude-User]", []string{"Claude-User"}},
		{"[perplexity/ai_search, openai/ai_user, CCBot]", []string{"CCBot", "PerplexityBot", "ChatGPT-User"}},
		{"[openai, GPTBot, openai/ai_user]", []string{"GPTBot", "OAI-SearchBot", "ChatGPT-User"}},
	}
	for _, tt := range tests {
		t.Run(tt.block, func(t *testing.T) {
			rules, err := LoadRules(siteDirectory(t, "verify_bot:\n  block: "+tt.block))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, token := range aibot.Tokens() {
				if rules.VerifyBotRule.Blocks(aibot.Named(token)) {
					got = append(got, token)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("blocked = %v, want %v", got, tt.want)
			}
		})
	}
}

// verify_bot.bots takes the crawlers Torii can verify, by name, and refuses any other.
func TestLoadRules_VerifyBotCrawlers(t *testing.T) {
	tests := []struct {
		name, bots string
		verifies   []string // the crawlers the loaded rule verifies
		err        string   // part of the error; "" means the file loads
	}{
		{"every crawler", "[google, bing, baidu, yandex, sogou, apple, petal, naver]", []string{"google", "bing", "baidu", "yandex", "sogou", "apple", "petal", "naver"}, ""},
		{"normalized", "[' Petal ', NAVER]", []string{"petal", "naver"}, ""},
		{"none", "[]", nil, ""},
		{"unknown crawler", "[google, duckduckgo]", nil, `verify_bot.bots: unknown crawler "duckduckgo"`},
		{"listed twice", "[naver, ' Naver ']", nil, "verify_bot.bots: naver is listed twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, err := LoadRules(siteDirectory(t, "verify_bot: {enabled: true, bots: "+tt.bots+"}"))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("error = %v, want one containing %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadRules: %v", err)
			}
			for _, bot := range Bots {
				if got := rules.VerifyBotRule.Verifies(bot); got != slices.Contains(tt.verifies, bot) {
					t.Errorf("Verifies(%q) = %v", bot, got)
				}
			}
		})
	}
}
