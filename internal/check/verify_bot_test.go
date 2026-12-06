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
