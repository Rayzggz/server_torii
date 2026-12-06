package check

import (
	"log/slog"
	"server_torii/internal/action"
	"server_torii/internal/config"
	"server_torii/internal/feature"
	"server_torii/internal/request"
	"server_torii/internal/state"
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

func TestHostInDomain(t *testing.T) {
	tests := []struct {
		host, domain string
		want         bool
	}{
		{"crawl-66-249-66-1.googlebot.com.", "googlebot.com", true},
		{"crawl-66-249-66-1.googlebot.com", "googlebot.com", true},
		{"CRAWL-66-249-66-1.GOOGLEBOT.COM.", "googlebot.com", true},
		{"googlebot.com", "googlebot.com", true},
		{"rate-limited-proxy-66-249-90-1.google.com.", "google.com", true},
		{"msnbot-157-55-39-1.search.msn.com.", "search.msn.com", true},
		{"17-58-98-1.applebot.apple.com.", "apple.com", true},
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
// with Torii and age, and some operators publish none. 216.73.216.10 is in a network Anthropic
// publishes for ClaudeBot, Claude-SearchBot and Claude-User.
func TestVerifyBotAICrawlers(t *testing.T) {
	const (
		anthropic       = "216.73.216.10"
		claudeBot       = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
		claudeSearchBot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +claudebot@anthropic.com)"
		claudeUser      = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)"
		metaWebIndexer  = "meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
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
