package check

import (
	"log/slog"
	"server_torii/internal/action"
	"server_torii/internal/config"
	"server_torii/internal/feature"
	"server_torii/internal/request"
	"server_torii/internal/state"
	"slices"
	"testing"
	"time"
)

type recordingMarker struct{ neutral, verified []string }

func (m *recordingMarker) MarkVerified(_, ip string, _ time.Duration) {
	m.verified = append(m.verified, ip)
}
func (m *recordingMarker) MarkNeutral(_, ip string, _ time.Duration) {
	m.neutral = append(m.neutral, ip)
}

func allBotsRuleSet() *config.RuleSet {
	return &config.RuleSet{VerifyBotRule: &config.VerifyBotRule{
		Enabled: true,
		Bots:    config.AllBots(),
	}}
}

func TestVerifyBotSkipsWithoutDNS(t *testing.T) {
	tests := []struct {
		name    string
		feature uint16
		ua      string
		ruleSet *config.RuleSet
	}{
		{"ordinary browser", feature.VerifyBot.ControlMask(), "Mozilla/5.0 (Windows NT 10.0) Chrome/120", allBotsRuleSet()},
		{"empty user agent", feature.VerifyBot.ControlMask(), "", allBotsRuleSet()},
		{"googlebot verification off", feature.VerifyBot.ControlMask(), "Mozilla/5.0 (compatible; Googlebot/2.1)", &config.RuleSet{VerifyBotRule: &config.VerifyBotRule{Bots: map[string]bool{"bing": true}}}},
		{"bingbot verification off", feature.VerifyBot.ControlMask(), "Mozilla/5.0 (compatible; bingbot/2.0)", &config.RuleSet{VerifyBotRule: &config.VerifyBotRule{Bots: map[string]bool{"google": true}}}},
		{"yeti without the Yeti/ token", feature.VerifyBot.ControlMask(), "Mozilla/5.0 (compatible; YetiCrawler/2.0)", allBotsRuleSet()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := &recordingMarker{}
			reqData := request.UserRequest{RemoteIP: "127.0.0.1", UserAgent: tt.ua, FeatureControl: tt.feature}
			decision := action.NewDecision()
			VerifyBot(reqData, tt.ruleSet, decision, &state.Runtime{TrafficMarker: marker, Crawlers: NewCrawlerVerifier(slog.New(slog.DiscardHandler))})
			if decision.State != action.Continue {
				t.Fatalf("state = %v, want Continue", decision.State)
			}
			if len(marker.neutral) != 0 {
				t.Fatalf("unverified client marked neutral: %v", marker.neutral)
			}
		})
	}
}

// Loopback never reverse-resolves to a crawler domain, so a crawler user agent from it is spoofed.
func TestVerifyBotBlocksSpoofedCrawlers(t *testing.T) {
	for _, ua := range []string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (compatible; Baiduspider/2.0)",
		"Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
		"Sogou web spider/4.0",
		"Mozilla/5.0 (Macintosh) Applebot/0.1",
		"Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)",
		"Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)",
	} {
		t.Run(ua, func(t *testing.T) {
			marker := &recordingMarker{}
			reqData := request.UserRequest{RemoteIP: "127.0.0.1", UserAgent: ua, FeatureControl: feature.VerifyBot.ControlMask()}
			decision := action.NewDecision()
			VerifyBot(reqData, allBotsRuleSet(), decision, &state.Runtime{TrafficMarker: marker, Crawlers: NewCrawlerVerifier(slog.New(slog.DiscardHandler))})
			if decision.State != action.Done || decision.Verdict != action.VerdictBlock {
				t.Fatalf("decision = (%v, %q), want (Done, 403)", decision.State, decision.Verdict)
			}
			if len(marker.neutral) != 0 {
				t.Fatalf("spoofed crawler marked neutral: %v", marker.neutral)
			}
		})
	}
}

// Googlebot is confirmed by the hosts Google names for its common crawlers, not by every host of
// Google: a google-proxy-* host sends the User-Agent of whoever uses it.
func TestVerifyBotGooglebot(t *testing.T) {
	const googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	tests := []struct {
		name, ip, ua string
		pass         bool
	}{
		{"crawl-*.googlebot.com", "66.249.66.1", googlebot, true},
		{"geo-crawl-*.geo.googlebot.com", "35.247.243.240", googlebot, true},
		// Forward DNS agrees with these two, but Googlebot does not crawl from them.
		{"google-proxy-*.google.com", "66.249.84.194", googlebot + ",gzip(gfe)", false},
		{"rate-limited-proxy-*.google.com", "66.249.90.77", googlebot, false},
		{"spoofed domain suffix", "203.0.113.9", googlebot, false},
		{"copied name", "203.0.113.7", googlebot, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := &recordingMarker{}
			reqData := request.UserRequest{RemoteIP: tt.ip, UserAgent: tt.ua, FeatureControl: feature.VerifyBot.ControlMask()}
			decision := action.NewDecision()
			VerifyBot(reqData, allBotsRuleSet(), decision, &state.Runtime{TrafficMarker: marker, Crawlers: newBotVerifier(googleResolver())})

			want, wantNeutral := action.VerdictBlock, []string(nil)
			if tt.pass {
				want, wantNeutral = action.VerdictAllow, []string{tt.ip}
			}
			if decision.State != action.Done || decision.Verdict != want {
				t.Fatalf("decision = (%v, %v), want (Done, %v)", decision.State, decision.Verdict, want)
			}
			if !slices.Equal(marker.neutral, wantNeutral) {
				t.Fatalf("marked neutral: %v, want %v", marker.neutral, wantNeutral)
			}
		})
	}
}

// petalNaverResolver answers as the DNS of Petal Search and Naver does: the PTR record of a
// crawler address is under the operator's domain and resolves back to the address.
func petalNaverResolver() *fakeResolver {
	return &fakeResolver{
		ptr: map[string][]string{
			"114.119.128.10":  {"petalbot-114-119-128-10.petalsearch.com."},
			"125.209.235.169": {"crawl.125-209-235-169.web.naver.com."},
			// A rentable Huawei Cloud server in PetalBot's address range.
			"114.119.130.1": {"ecs-114-119-130-1.compute.hwclouds-dns.com."},
			// Clients that control their reverse DNS and the forward DNS of the names they chose.
			"203.0.113.1": {"petalbot-203-0-113-1.petalsearch.com.attacker.example."},
			"203.0.113.2": {"crawl.203-0-113-2.web.naver.com.attacker.example."},
			// Clients whose reverse DNS copies a crawler's name, which resolves to the crawler.
			"203.0.113.3": {"petalbot-114-119-128-10.petalsearch.com."},
			"203.0.113.4": {"crawl.125-209-235-169.web.naver.com."},
		},
		forward: map[string][]string{
			"petalbot-114-119-128-10.petalsearch.com.":               {"114.119.128.10"},
			"crawl.125-209-235-169.web.naver.com.":                   {"125.209.235.169"},
			"ecs-114-119-130-1.compute.hwclouds-dns.com.":            {"114.119.130.1"},
			"petalbot-203-0-113-1.petalsearch.com.attacker.example.": {"203.0.113.1"},
			"crawl.203-0-113-2.web.naver.com.attacker.example.":      {"203.0.113.2"},
		},
	}
}

func TestVerifyBotPetalBotAndYeti(t *testing.T) {
	const (
		petalBot = "Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)"
		yeti     = "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)"
	)
	tests := []struct {
		name, ip, ua string
		pass         bool
	}{
		// Every user agent the two operators document, from their crawlers.
		{"PetalBot", "114.119.128.10", petalBot, true},
		{"mobile PetalBot", "114.119.128.10", "Mozilla/5.0 (Linux; Android 7.0;) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)", true},
		{"Yeti", "125.209.235.169", yeti, true},
		{"Yeti with a Chrome user agent", "125.209.235.169", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Yeti/1.1; +https://naver.me/spd) Chrome/131.0.0.0 Safari/537.36", true},
		// Forward DNS agrees, but the host is not under the crawler's domain.
		{"PetalBot from a Huawei Cloud server", "114.119.130.1", petalBot, false},
		{"Yeti from a PetalBot address", "114.119.128.10", yeti, false},
		// The crawler's domain followed by one the client controls.
		{"PetalBot with a spoofed domain suffix", "203.0.113.1", petalBot, false},
		{"Yeti with a spoofed domain suffix", "203.0.113.2", yeti, false},
		// A crawler's own name, which does not resolve to the client.
		{"PetalBot with a copied name", "203.0.113.3", petalBot, false},
		{"Yeti with a copied name", "203.0.113.4", yeti, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := &recordingMarker{}
			reqData := request.UserRequest{RemoteIP: tt.ip, UserAgent: tt.ua, FeatureControl: feature.VerifyBot.ControlMask()}
			decision := action.NewDecision()
			VerifyBot(reqData, allBotsRuleSet(), decision, &state.Runtime{TrafficMarker: marker, Crawlers: newBotVerifier(petalNaverResolver())})

			want, wantNeutral := action.VerdictBlock, []string(nil)
			if tt.pass {
				want, wantNeutral = action.VerdictAllow, []string{tt.ip}
			}
			if decision.State != action.Done || decision.Verdict != want {
				t.Fatalf("decision = (%v, %v), want (Done, %v)", decision.State, decision.Verdict, want)
			}
			if !slices.Equal(marker.neutral, wantNeutral) {
				t.Fatalf("marked neutral: %v, want %v", marker.neutral, wantNeutral)
			}
		})
	}
}

func TestHostInDomain(t *testing.T) {
	tests := []struct {
		host, domain string
		want         bool
	}{
		{"crawl-66-249-66-1.googlebot.com.", "googlebot.com", true},
		{"crawl-66-249-66-1.googlebot.com", "googlebot.com", true},
		{"CRAWL-66-249-66-1.GOOGLEBOT.COM.", "googlebot.com", true},
		{"googlebot.com", "googlebot.com", true},
		{"geo-crawl-35-247-243-240.geo.googlebot.com.", "googlebot.com", true},
		{"msnbot-157-55-39-1.search.msn.com.", "search.msn.com", true},
		{"17-58-98-1.applebot.apple.com.", "apple.com", true},
		// A host of the same company outside the crawler domain.
		{"google-proxy-66-249-84-194.google.com.", "googlebot.com", false},
		// Attacker-controlled reverse DNS that only contains the crawler domain.
		{"crawl.googlebot.com.attacker.example.", "googlebot.com", false},
		{"googlebot.com.attacker.example", "googlebot.com", false},
		{"evilgooglebot.com.", "googlebot.com", false},
		{"fakegoogle.com.", "google.com", false},
		{"apple.com.lk.", "apple.com", false},
		{"search.msn.com.evil.example.", "search.msn.com", false},
		{"msn.com.", "search.msn.com", false},
		{"", "googlebot.com", false},
		{".", "googlebot.com", false},
	}
	for _, tt := range tests {
		if got := hostInDomain(tt.host, tt.domain); got != tt.want {
			t.Errorf("hostInDomain(%q, %q) = %v, want %v", tt.host, tt.domain, got, tt.want)
		}
	}
}

// Without a verifier a crawler claim is neither believed nor punished.
func TestVerifyBotWithoutAVerifierDoesNothing(t *testing.T) {
	decision := action.NewDecision()
	reqData := request.UserRequest{RemoteIP: "203.0.113.5", Addr: request.ParseAddr("203.0.113.5"), UserAgent: "Googlebot/2.1"}
	VerifyBot(reqData, allBotsRuleSet(), decision, &state.Runtime{})
	if decision.State == action.Done || decision.Verdict != action.VerdictAllow {
		t.Fatalf("decision = (%v, %v), want the request to continue", decision.State, decision.Verdict)
	}
}

// An AI crawler of a kind the site verifies is let through from an address its operator publishes
// for it. Any other claim is left to the checks that follow rather than blocked: the lists ship
// with Torii and age, and some crawlers have none. 216.73.216.10 is in a network Anthropic
// publishes for ClaudeBot, Claude-SearchBot and Claude-User. 66.249.84.194 is Google's website
// translation proxy, which sends the User-Agent of its visitor: Google publishes the address among
// those of Google-GeminiNotebook, and it must not confirm the name.
func TestVerifyBotAICrawlers(t *testing.T) {
	const (
		anthropic       = "216.73.216.10"
		claudeBot       = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
		claudeSearchBot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +claudebot@anthropic.com)"
		claudeUser      = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)"
		metaWebIndexer  = "meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
		geminiNotebook  = "Mozilla/5.0 (compatible; Google-GeminiNotebook),gzip(gfe)"
	)
	searchOnly := &config.RuleSet{VerifyBotRule: &config.VerifyBotRule{Enabled: true, Bots: map[string]bool{"ai_search": true}}}
	tests := []struct {
		name, ua, ip string
		ruleSet      *config.RuleSet
		verified     bool
	}{
		{"training crawler", claudeBot, anthropic, allBotsRuleSet(), true},
		{"search crawler", claudeSearchBot, anthropic, allBotsRuleSet(), true},
		{"fetch for a user", claudeUser, anthropic, allBotsRuleSet(), true},
		{"address not published", claudeSearchBot, "192.0.2.1", allBotsRuleSet(), false},
		{"kind not verified", claudeBot, anthropic, searchOnly, false},
		{"operator publishes no addresses", metaWebIndexer, anthropic, allBotsRuleSet(), false},
		{"name sent through a proxy of the operator", geminiNotebook, "66.249.84.194", allBotsRuleSet(), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := &recordingMarker{}
			reqData := request.UserRequest{RemoteIP: tt.ip, UserAgent: tt.ua, FeatureControl: feature.VerifyBot.ControlMask()}
			decision := action.NewDecision()
			VerifyBot(reqData, tt.ruleSet, decision, &state.Runtime{TrafficMarker: marker})
			wantState, wantMarked := action.Continue, 0
			if tt.verified {
				wantState, wantMarked = action.Done, 1
			}
			if decision.State != wantState || decision.Verdict != action.VerdictAllow {
				t.Fatalf("decision = (%v, %v), want (%v, allow)", decision.State, decision.Verdict, wantState)
			}
			if len(marker.neutral) != wantMarked {
				t.Fatalf("marked neutral: %v", marker.neutral)
			}
		})
	}
}

// A crawler in verify_bot.block is blocked by its User-Agent alone, even at an address its operator
// publishes for it; the other crawlers are verified as before. 20.171.206.10 is in a network OpenAI
// publishes for GPTBot, 216.73.216.10 in one Anthropic publishes for ClaudeBot and Claude-SearchBot.
func TestVerifyBotBlocksAICrawlers(t *testing.T) {
	const (
		openAI          = "20.171.206.10"
		anthropic       = "216.73.216.10"
		elsewhere       = "192.0.2.1"
		gptBot          = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot"
		claudeBot       = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
		claudeSearchBot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +claudebot@anthropic.com)"
		chatGPTUser     = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot"
		metaAgent       = "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
		geminiNotebook  = "Mozilla/5.0 (compatible; Google-GeminiNotebook)"
		chrome          = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
	)
	set := func(names ...string) map[string]bool {
		m := map[string]bool{}
		for _, name := range names {
			m[name] = true
		}
		return m
	}
	const (
		passed   = "left to the checks that follow"
		verified = "let through"
		blocked  = "blocked"
	)
	tests := []struct {
		name, ua, ip string
		bots, block  map[string]bool
		want         string
		note         string
	}{
		{"kind, published address", claudeBot, anthropic, set("ai_search"), set("ai_training"), blocked, "ClaudeBot: blocked by verify_bot.block"},
		{"kind, other address", claudeBot, elsewhere, set("ai_search"), set("ai_training"), blocked, "ClaudeBot: blocked by verify_bot.block"},
		{"kind, no published addresses", metaAgent, elsewhere, nil, set("ai_training"), blocked, "meta-externalagent: blocked by verify_bot.block"},
		{"kind, client address unknown", claudeBot, "", nil, set("ai_training"), blocked, "ClaudeBot: blocked by verify_bot.block"},
		{"other kind", claudeSearchBot, anthropic, set("ai_search"), set("ai_training"), verified, ""},

		{"crawler of a kind in bots", gptBot, openAI, set("ai_training"), set("gptbot"), blocked, "GPTBot: blocked by verify_bot.block"},
		{"rest of the kind in bots", claudeBot, anthropic, set("ai_training"), set("gptbot"), verified, ""},
		{"rest of the kind in bots, other address", claudeBot, elsewhere, set("ai_training"), set("gptbot"), passed, ""},
		{"crawler of a kind not in bots", gptBot, openAI, nil, set("gptbot"), blocked, "GPTBot: blocked by verify_bot.block"},
		{"rest of the kind not in bots", claudeBot, anthropic, nil, set("gptbot"), passed, ""},

		{"operator", gptBot, openAI, set("ai_training"), set("openai"), blocked, "GPTBot: blocked by verify_bot.block"},
		{"operator, user fetcher", chatGPTUser, elsewhere, nil, set("openai"), blocked, "ChatGPT-User: blocked by verify_bot.block"},
		{"other operator", claudeBot, anthropic, set("ai_training"), set("openai"), verified, ""},
		{"kind of an operator", claudeSearchBot, anthropic, set("ai_search"), set("anthropic/ai_search"), blocked, "Claude-SearchBot: blocked by verify_bot.block"},
		{"kind of google, crawler without a list", geminiNotebook, elsewhere, set("google"), set("google/ai_user"), blocked, "Google-GeminiNotebook: blocked by verify_bot.block"},
		{"other kind of the operator", claudeBot, anthropic, set("ai_training"), set("anthropic/ai_search"), verified, ""},
		{"kind of another operator", claudeSearchBot, anthropic, set("ai_search"), set("openai/ai_search"), verified, ""},
		{"kind of another operator, kind not in bots", claudeSearchBot, anthropic, nil, set("openai/ai_search"), passed, ""},

		{"empty block, kind in bots", gptBot, openAI, set("ai_training"), set(), verified, ""},
		{"empty block, other address", gptBot, elsewhere, set("ai_training"), set(), passed, ""},
		{"empty block, kind not in bots", gptBot, openAI, set("ai_search"), set(), passed, ""},

		{"browser", chrome, elsewhere, nil, set("ai_training", "ai_search", "ai_user"), passed, ""},
		{"browser at a published address", chrome, openAI, nil, set("ai_training", "ai_search", "ai_user"), passed, ""},
		{"no User-Agent", "", elsewhere, nil, set("ai_training", "ai_search", "ai_user"), passed, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := &recordingMarker{}
			ruleSet := &config.RuleSet{VerifyBotRule: &config.VerifyBotRule{Enabled: true, Bots: tt.bots, Block: tt.block}}
			reqData := request.UserRequest{RemoteIP: tt.ip, UserAgent: tt.ua, FeatureControl: feature.VerifyBot.ControlMask()}
			decision := action.NewDecision()
			VerifyBot(reqData, ruleSet, decision, &state.Runtime{TrafficMarker: marker})
			wantState, wantVerdict, wantMarked := action.Continue, action.VerdictAllow, 0
			switch tt.want {
			case verified:
				wantState, wantMarked = action.Done, 1
			case blocked:
				wantState, wantVerdict = action.Done, action.VerdictBlock
			}
			if decision.State != wantState || decision.Verdict != wantVerdict {
				t.Fatalf("decision = (%v, %v), want %s", decision.State, decision.Verdict, tt.want)
			}
			if decision.Note != tt.note {
				t.Errorf("note = %q, want %q", decision.Note, tt.note)
			}
			if len(marker.neutral) != wantMarked {
				t.Errorf("marked neutral: %v", marker.neutral)
			}
		})
	}
}

// A crawler in verify_bot.block can read /robots.txt, and nothing else. The request is only left to
// the checks that follow: it is not let through as a verified crawler, whatever its address and
// whether or not its kind is in bots. The addresses are those of TestVerifyBotBlocksAICrawlers.
func TestVerifyBotRobotsTxt(t *testing.T) {
	const (
		openAI    = "20.171.206.10"
		elsewhere = "192.0.2.1"
		gptBot    = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot"
	)
	training := map[string]bool{"ai_training": true}
	search := map[string]bool{"ai_search": true}
	single := map[string]bool{"gptbot": true}
	tests := []struct {
		name, uri, ip string
		bots, block   map[string]bool
		blocked       bool
	}{
		{"other address", "/robots.txt", elsewhere, search, training, false},
		{"published address, kind not in bots", "/robots.txt", openAI, search, training, false},
		{"query", "/robots.txt?x=1", openAI, search, training, false},
		{"empty query", "/robots.txt?", elsewhere, search, training, false},
		{"blocked by operator", "/robots.txt", openAI, nil, map[string]bool{"openai": true}, false},
		{"blocked by operator and kind", "/robots.txt", openAI, nil, map[string]bool{"openai/ai_training": true}, false},
		{"published address, kind in bots", "/robots.txt", openAI, training, single, false},
		{"published address, kind in bots, query", "/robots.txt?x=1", openAI, training, single, false},

		{"trailing slash", "/robots.txt/", openAI, search, training, true},
		{"upper case", "/ROBOTS.TXT", openAI, search, training, true},
		{"in a directory", "/a/robots.txt", openAI, search, training, true},
		{"longer name", "/robots.txtx", openAI, search, training, true},
		{"in the query", "/?/robots.txt", openAI, search, training, true},
		{"double slash", "//robots.txt", openAI, search, training, true},
		{"path parameter", "/robots.txt;/admin", openAI, search, training, true},
		{"dot segments", "/robots.txt/../admin", openAI, search, training, true},
		{"encoded slash", "/robots.txt%2f..%2fadmin", openAI, search, training, true},
		{"encoded question mark", "/robots.txt%3f", openAI, search, training, true},
		{"encoded dot", "/robots%2etxt", openAI, search, training, true},
		{"fragment", "/robots.txt#/admin", openAI, search, training, true},
		{"no leading slash", "robots.txt", openAI, search, training, true},
		{"absolute URL", "https://example.com/robots.txt", openAI, search, training, true},
		{"no path", "", openAI, search, training, true},
		{"other path, kind in bots", "/", openAI, training, single, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := &recordingMarker{}
			ruleSet := &config.RuleSet{VerifyBotRule: &config.VerifyBotRule{Enabled: true, Bots: tt.bots, Block: tt.block}}
			reqData := request.UserRequest{RemoteIP: tt.ip, Uri: tt.uri, UserAgent: gptBot, FeatureControl: feature.VerifyBot.ControlMask()}
			decision := action.NewDecision()
			VerifyBot(reqData, ruleSet, decision, &state.Runtime{TrafficMarker: marker})
			wantState, wantVerdict, wantNote := action.Continue, action.VerdictAllow, ""
			if tt.blocked {
				wantState, wantVerdict, wantNote = action.Done, action.VerdictBlock, "GPTBot: blocked by verify_bot.block"
			}
			if decision.State != wantState || decision.Verdict != wantVerdict || decision.Note != wantNote {
				t.Fatalf("decision = (%v, %v, %q), want (%v, %v, %q)", decision.State, decision.Verdict, decision.Note, wantState, wantVerdict, wantNote)
			}
			if len(marker.neutral) != 0 {
				t.Errorf("marked neutral: %v", marker.neutral)
			}
		})
	}
}
