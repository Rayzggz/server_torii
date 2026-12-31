package config

import (
	"server_torii/internal/action"
	"server_torii/internal/aibot"
	"server_torii/internal/ratelimit"
	"strings"
	"time"
)

// ChallengeMode is how a site makes a client prove itself.
type ChallengeMode string

const (
	// ChallengeHCaptcha and ChallengeAltcha show a CAPTCHA page.
	ChallengeHCaptcha ChallengeMode = "hcaptcha"
	ChallengeAltcha   ChallengeMode = "altcha"
	// ChallengeExternal sends the client to an external provider, which sends it back cleared.
	ChallengeExternal ChallengeMode = "external"
)

// ChallengeRule is the one challenge of a site. Every rule that asks for a client to be
// challenged, and the Challenge check itself when it is enabled for all traffic, uses it.
type ChallengeRule struct {
	// Enabled challenges every client; without it only the clients a rule singles out.
	Enabled bool
	Mode    ChallengeMode
	// CookieKey signs the session and clearance cookies. It is not configured per site: it is
	// derived from the global secret, so every site and every node of a cluster signs alike.
	CookieKey string
	// ExternalSecret is the key the site shares with its external provider. It signs only
	// what the two exchange, so the provider cannot issue cookies.
	ExternalSecret string
	// ClearanceTTL is how long a cleared client stays cleared.
	ClearanceTTL time.Duration
	// SessionTTL is how long a client has to answer a CAPTCHA. The external mode does not use
	// it: its sessions are bounded by the lifetime of the link that brings the client back.
	SessionTTL       time.Duration
	HCaptchaSecret   string
	AltchaHMACSecret string
	AltchaCost       int
	// RedirectURL is where the external mode sends the client.
	RedirectURL string
	// FailureLimit bounds how often a client may be challenged without clearing; beyond it the
	// client is blocked for FailureBlockDuration.
	FailureLimit         ratelimit.Rates
	FailureBlockDuration time.Duration
}

// ShowsCaptcha reports whether the challenge is a CAPTCHA page, as opposed to a redirect.
func (r *ChallengeRule) ShowsCaptcha() bool {
	return r != nil && r.Mode != ChallengeExternal
}

// Bots are the crawlers whose claims can be verified, by the name the configuration uses: search
// engines, then AI crawlers by what they fetch pages for.
var Bots = []string{"google", "bing", "baidu", "yandex", "sogou", "apple", "petal", "naver", "ai_search", "ai_user", "ai_training"}

// VerifyBotRule lists the crawlers a site verifies. A client that claims to be a search engine
// is let through when DNS confirms the claim, and blocked when it does not. A client that claims
// to be an AI crawler is let through when it is at an address the operator publishes for that
// crawler, and otherwise left to the checks that follow.
//
// Block lists the AI crawlers the site refuses: a client whose User-Agent names one is blocked,
// whatever its address.
type VerifyBotRule struct {
	Enabled bool
	Bots    map[string]bool
	// Block has the AI crawlers that are refused, in lower case: ai_training, ai_search and
	// ai_user for every crawler of that kind, an operator such as openai for every crawler it
	// runs, the two as in openai/ai_search for its crawlers of that kind, and the product token
	// of one crawler.
	Block map[string]bool
}

// AIBotKinds are the names the configuration has for the AI crawlers of one kind.
var AIBotKinds = []string{"ai_training", "ai_search", "ai_user"}

// Verifies reports whether the site verifies the crawler.
func (r *VerifyBotRule) Verifies(bot string) bool {
	return r != nil && r.Bots[bot]
}

// Blocks reports whether the site refuses the AI crawler.
func (r *VerifyBotRule) Blocks(bot *aibot.Bot) bool {
	if r == nil || len(r.Block) == 0 {
		return false
	}
	kind := "ai_" + string(bot.Category)
	return r.Block[kind] || r.Block[bot.Operator] || r.Block[bot.Operator+"/"+kind] || r.Block[strings.ToLower(bot.Token)]
}

// AllBots returns a set with every crawler, for rules built in code.
func AllBots() map[string]bool {
	all := make(map[string]bool, len(Bots))
	for _, bot := range Bots {
		all[bot] = true
	}
	return all
}

// BrowserIntegrityRule applies rules of package integrity to every request: a client whose
// request cannot have come from the browser its User-Agent names gets Action.
type BrowserIntegrityRule struct {
	Enabled bool
	// Action is observe, challenge or block.
	Action action.Action
	// Rules has the rules of package integrity that are switched on.
	Rules map[string]bool
}

// Applies reports whether the rule is switched on.
func (r *BrowserIntegrityRule) Applies(rule string) bool {
	return r != nil && r.Rules[rule]
}

// ScannerRule gives rules of package scanner an action: a request that matches one of them
// gets the action of that rule.
type ScannerRule struct {
	Enabled bool
	// Actions has the action of every rule of package scanner that has one, by the ID of the
	// rule: observe, challenge or block. A rule left to continue is not in it.
	Actions map[string]action.Action
	// HitLimit is how often the requests of one client may match rules with the action
	// challenge or block before those actions are carried out: until then a match is only
	// counted and written to the events. Without a limit the first match is acted on.
	HitLimit ratelimit.Rates
	// BlockDuration is how long a client stays blocked once a rule blocks one of its requests.
	// Zero blocks only the requests that match.
	BlockDuration time.Duration
}

// SameURIKey is what the same-URI limit takes two requests to be for the same URI by.
type SameURIKey string

const (
	// SameURIKeyFull is the URI as the client sent it, query string included. A client gets
	// past the limit by adding a query string that changes with every request.
	SameURIKeyFull SameURIKey = "full"
	// SameURIKeyPath is the cleaned path, without the query string.
	SameURIKeyPath SameURIKey = "path"
	// SameURIKeyCanonical is the path with its IDs and tokens masked, as the traffic analyzer
	// groups URIs: /post/1 and /post/2 count together.
	SameURIKeyCanonical SameURIKey = "canonical"
)

// Of returns the part of the URI the mode counts requests by.
func (k SameURIKey) Of(uri string) string {
	switch k {
	case SameURIKeyPath:
		return action.CleanPath(uri)
	case SameURIKeyCanonical:
		return action.CanonicalizeURI(uri)
	}
	return uri
}

// HTTPFloodRule limits how fast one client may send requests. Each list is checked in the
// order it is configured in.
type HTTPFloodRule struct {
	Enabled bool
	// SpeedLimit bounds the requests of a client, SameURILimit its requests for one URI;
	// SameURIKey decides which URIs are one.
	SpeedLimit   ratelimit.Rates
	SameURILimit ratelimit.Rates
	SameURIKey   SameURIKey
	// FailureLimit bounds how often a client may run into the two limits above; beyond it the
	// client is blocked for FailureBlockDuration.
	FailureLimit         ratelimit.Rates
	FailureBlockDuration time.Duration
}

type AdaptiveTrafficAnalyzerRule struct {
	Enabled          bool                `yaml:"enabled"`
	AnalysisInterval time.Duration       `yaml:"analysis_interval" validate:"min=0s"`
	WindowBuckets    int                 `yaml:"window_buckets" validate:"min=0"`
	BrowserEvidence  BrowserEvidenceRule `yaml:"browser_evidence"`
	URIDetection     URIDetectionRule    `yaml:"uri_detection"`
	IPDetection      IPDetectionRule     `yaml:"ip_detection"`
}

// BrowserEvidenceRule decides which clients look like browsers; URI detection, IP detection
// and the challenge_unverified action all use it.
type BrowserEvidenceRule struct {
	TTL             time.Duration `yaml:"ttl" validate:"min=0s"`
	DistinctPages   int           `yaml:"distinct_pages" validate:"min=0"`
	AssetExtensions []string      `yaml:"asset_extensions"`
}

// BaselineRule controls the reference rate learned from browser-like clients.
type BaselineRule struct {
	HalfLife             time.Duration `yaml:"half_life" validate:"min=0s"`
	Warmup               time.Duration `yaml:"warmup" validate:"min=0s"`
	MinReferenceRequests int64         `yaml:"min_reference_requests" validate:"min=0"`
}

type IPDetectionRule struct {
	Enabled             bool          `yaml:"enabled"`
	Action              action.Action `yaml:"action" validate:"omitempty,oneof=observe challenge_unverified challenge block"`
	BlockDuration       time.Duration `yaml:"block_duration" validate:"min=0s"`
	MaxBlockDuration    time.Duration `yaml:"max_block_duration" validate:"min=0s"`
	ScoreThreshold      int           `yaml:"score_threshold" validate:"min=0"`
	HotURIMinHits       int64         `yaml:"hot_uri_min_hits" validate:"min=0"`
	MinFailures         int64         `yaml:"min_failures" validate:"min=0"`
	FailRateThreshold   float64       `yaml:"fail_rate_threshold" validate:"min=0,max=1"`
	ScanPathsThreshold  int           `yaml:"scan_paths_threshold" validate:"min=0"`
	MaxBroadcastPerTick int           `yaml:"max_broadcast_per_tick" validate:"min=0"`
}

// URIDetectionRule finds hot URIs and sets the action applied to them.
type URIDetectionRule struct {
	Action         action.Action `yaml:"action" validate:"omitempty,oneof=observe challenge_unverified challenge block"`
	BlockDuration  time.Duration `yaml:"block_duration" validate:"min=0s"`
	MinRequests    int64         `yaml:"min_requests" validate:"min=0"`
	MinDistinctIPs int           `yaml:"min_distinct_ips" validate:"min=0"`
	Sustain        time.Duration `yaml:"sustain" validate:"min=0s"`
	RatioThreshold float64       `yaml:"ratio_threshold" validate:"min=0"`
	FallbackShare  float64       `yaml:"fallback_share" validate:"min=0,max=1"`
	Baseline       BaselineRule  `yaml:"baseline"`
}

type CountryRule struct {
	Enabled       bool
	DefaultAction action.Action
	UnknownAction action.Action
	Countries     map[string]action.Action
}
