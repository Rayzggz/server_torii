package check

import (
	"server_torii/internal/action"
	"server_torii/internal/aibot"
	"server_torii/internal/config"
	"server_torii/internal/request"
	"server_torii/internal/state"
	"strings"
	"time"
)

// verifiedBotMarkTTL keeps verified crawlers out of traffic analysis.
const verifiedBotMarkTTL = time.Hour

func VerifyBot(reqData request.UserRequest, ruleSet *config.RuleSet, decision *action.Decision, rt *state.Runtime) {
	ua := strings.ToLower(reqData.UserAgent)

	var bot string
	var exptractRDNS []string
	switch {
	case strings.Contains(ua, "googlebot") && ruleSet.VerifyBotRule.Verifies("google"):
		// Googlebot crawls from crawl-*.googlebot.com and geo-crawl-*.geo.googlebot.com.
		// Not googleusercontent.com: every Google Cloud VM reverse-resolves there.
		// Not google.com: google-proxy-*.google.com are fetchers that users trigger, among them the
		// website translation proxy, which sends the User-Agent of its visitor, and
		// rate-limited-proxy-*.google.com are crawlers such as AdsBot, which do not name Googlebot.
		bot, exptractRDNS = "google", []string{"googlebot.com"}
	case strings.Contains(ua, "bingbot") && ruleSet.VerifyBotRule.Verifies("bing"):
		bot, exptractRDNS = "bing", []string{"search.msn.com"}
	case strings.Contains(ua, "baiduspider") && ruleSet.VerifyBotRule.Verifies("baidu"):
		bot, exptractRDNS = "baidu", []string{"baidu.com", "baidu.jp"}
	case strings.Contains(ua, "yandex.com/bots") && ruleSet.VerifyBotRule.Verifies("yandex"):
		bot, exptractRDNS = "yandex", []string{"yandex.com", "yandex.ru", "yandex.net"}
	case strings.Contains(ua, "sogou web spider") && ruleSet.VerifyBotRule.Verifies("sogou"):
		bot, exptractRDNS = "sogou", []string{"sogou.com"}
	case strings.Contains(ua, "applebot") && ruleSet.VerifyBotRule.Verifies("apple"):
		bot, exptractRDNS = "apple", []string{"apple.com"}
	case strings.Contains(ua, "petalbot") && ruleSet.VerifyBotRule.Verifies("petal"):
		bot, exptractRDNS = "petal", []string{"petalsearch.com"}
	case strings.Contains(ua, "yeti/") && ruleSet.VerifyBotRule.Verifies("naver"):
		// Yeti/<version>, not the bare word: other user agents that contain "yeti" would be blocked.
		bot, exptractRDNS = "naver", []string{"naver.com"}
	default:
		verifyAIBot(reqData, ruleSet, decision, rt)
		return
	}

	ip := reqData.ClientAddr()
	if !ip.IsValid() {
		decision.Note = bot + ": the client address is not an IP address"
		decision.SetVerdict(action.Done, action.VerdictBlock)
		return
	}

	// Without a verifier the claim can be neither confirmed nor refuted: the check does nothing.
	if rt == nil || rt.Crawlers == nil {
		return
	}
	verified, err := rt.Crawlers.Verify(ip, bot, exptractRDNS)
	if verified {
		rt.MarkNeutral(reqData.Site, reqData.ClientKey(), verifiedBotMarkTTL)
		decision.Set(action.Done)
		return
	}
	decision.Note = bot + ": not confirmed by DNS"
	if err != nil {
		decision.Note = bot + ": " + err.Error()
	}
	decision.SetVerdict(action.Done, action.VerdictBlock)
}

// verifyAIBot lets a client through when its User-Agent names an AI crawler of a kind the site
// verifies, ai_training, ai_search or ai_user, and the client is at an address the operator
// publishes for that crawler. A claim the addresses do not confirm is left to the checks that
// follow rather than blocked: the lists ship with Torii, so a crawler that moved is not at a
// listed address until Torii is updated, and some crawlers have no list of their own.
//
// A crawler in verify_bot.block is blocked first, by its User-Agent alone: a client that only
// claims to be a refused crawler loses nothing it should have. It can still read /robots.txt,
// where the site tells it to stay away: a crawler that cannot read the file keeps coming.
func verifyAIBot(reqData request.UserRequest, ruleSet *config.RuleSet, decision *action.Decision, rt *state.Runtime) {
	bot := aibot.Identify(reqData.UserAgent)
	if bot == nil {
		return
	}
	if ruleSet.VerifyBotRule.Blocks(bot) {
		if path, _, _ := strings.Cut(reqData.Uri, "?"); path == "/robots.txt" {
			return
		}
		decision.Note = bot.Token + ": blocked by verify_bot.block"
		decision.SetVerdict(action.Done, action.VerdictBlock)
		return
	}
	if !ruleSet.VerifyBotRule.Verifies("ai_" + string(bot.Category)) {
		return
	}
	if bot.Verify(reqData.ClientAddr()) {
		rt.MarkNeutral(reqData.Site, reqData.ClientKey(), verifiedBotMarkTTL)
		decision.Set(action.Done)
	}
}

// hostInDomain reports whether host is domain or one of its subdomains.
// A substring match would accept attacker-controlled names such as "googlebot.com.example.net".
func hostInDomain(host, domain string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}
