package config

import (
	"slices"
	"strings"
	"testing"
)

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
