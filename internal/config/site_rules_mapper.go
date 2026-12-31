package config

import (
	"fmt"
	"server_torii/internal/action"
	"server_torii/internal/aibot"
	"server_torii/internal/feature"
	"server_torii/internal/integrity"
	"server_torii/internal/ratelimit"
	"server_torii/internal/rules"
	"server_torii/internal/scanner"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const DefaultAltchaCost = 5000

// ruleSetWrapper is a site's Server.yml as it is written.
type ruleSetWrapper struct {
	Lists            *[]listWrapper               `yaml:"lists"`
	CountryRule      *countryRuleWrapper          `yaml:"country_rule"`
	Challenge        *challengeRuleWrapper        `yaml:"challenge"`
	HTTPFlood        *httpFloodRuleWrapper        `yaml:"http_flood"`
	VerifyBot        *verifyBotRuleWrapper        `yaml:"verify_bot"`
	BrowserIntegrity *browserIntegrityRuleWrapper `yaml:"browser_integrity"`
	Scanner          *scannerRuleWrapper          `yaml:"scanner"`
	TrafficAnalyzer  *AdaptiveTrafficAnalyzerRule `yaml:"traffic_analyzer"`
	CustomRules      *customRulesWrapper          `yaml:"custom_rules"`
}

// missingSections returns the names of the sections the file leaves out, in the order of the
// example configuration.
func (w *ruleSetWrapper) missingSections() []string {
	var missing []string
	for _, section := range []struct {
		name    string
		present bool
	}{
		{"lists", w.Lists != nil},
		{"country_rule", w.CountryRule != nil},
		{"challenge", w.Challenge != nil},
		{"http_flood", w.HTTPFlood != nil},
		{"verify_bot", w.VerifyBot != nil},
		{"browser_integrity", w.BrowserIntegrity != nil},
		{"scanner", w.Scanner != nil},
		{"traffic_analyzer", w.TrafficAnalyzer != nil},
		{"custom_rules", w.CustomRules != nil},
	} {
		if !section.present {
			missing = append(missing, section.name)
		}
	}
	return missing
}

type verifyBotRuleWrapper struct {
	Enabled bool     `yaml:"enabled"`
	Bots    []string `yaml:"bots"`
	Block   []string `yaml:"block"`
}

// mapVerifyBotRule accepts the crawlers Torii can verify, and the AI crawlers it can refuse; an
// empty list verifies or refuses none.
func mapVerifyBotRule(wrapper *verifyBotRuleWrapper, dest *VerifyBotRule) error {
	dest.Enabled = wrapper.Enabled
	dest.Bots = make(map[string]bool, len(wrapper.Bots))
	for _, name := range wrapper.Bots {
		bot := strings.ToLower(strings.TrimSpace(name))
		if !slices.Contains(Bots, bot) {
			return fmt.Errorf("verify_bot.bots: unknown crawler %q: expected one of %s", name, strings.Join(Bots, ", "))
		}
		if dest.Bots[bot] {
			return fmt.Errorf("verify_bot.bots: %s is listed twice", bot)
		}
		dest.Bots[bot] = true
	}
	dest.Block = make(map[string]bool, len(wrapper.Block))
	for _, name := range wrapper.Block {
		bot := strings.ToLower(strings.TrimSpace(name))
		// google is a search engine in bots, and the operator of AI crawlers here: the bare name
		// would read as blocking Googlebot.
		if slices.Contains(Bots, bot) && !slices.Contains(AIBotKinds, bot) {
			if slices.Contains(aibot.Operators(), bot) {
				return fmt.Errorf("verify_bot.block: unknown AI crawler %q: alone it is the search engine; for the AI crawlers "+
					"of %s write %s/ai_user and so on, or one crawler by name", name, bot, bot)
			}
			return fmt.Errorf("verify_bot.block: unknown AI crawler %q: it is a search engine, and block takes AI crawlers only", name)
		}
		if !blockableAIBot(bot) {
			// The operators that can stand alone: not the ones that are also a search engine.
			operators := slices.DeleteFunc(aibot.Operators(), func(operator string) bool { return slices.Contains(Bots, operator) })
			return fmt.Errorf("verify_bot.block: unknown AI crawler %q: expected a kind (%s), an operator (%s), "+
				"the two as in openai/ai_search for a kind the operator has, or one crawler: %s",
				name, strings.Join(AIBotKinds, ", "), strings.Join(operators, ", "), strings.Join(aibot.Tokens(), ", "))
		}
		if dest.Block[bot] {
			return fmt.Errorf("verify_bot.block: %s is listed twice", bot)
		}
		// A kind cannot be both let through and refused. One crawler of a kind that is let
		// through can be refused: the others of the kind are still let through.
		if dest.Bots[bot] {
			return fmt.Errorf("verify_bot: %s is in both bots and block", bot)
		}
		dest.Block[bot] = true
	}
	return nil
}

// blockableAIBot reports whether name, in lower case, is one verify_bot.block takes: a kind of
// AI crawler, an operator, an operator and a kind it has a crawler of, or one crawler.
func blockableAIBot(name string) bool {
	if slices.Contains(AIBotKinds, name) || slices.Contains(aibot.Operators(), name) || aibot.Named(name) != nil {
		return true
	}
	operator, kind, ok := strings.Cut(name, "/")
	category, isKind := strings.CutPrefix(kind, "ai_")
	return ok && isKind && aibot.Runs(operator, aibot.Category(category))
}

type browserIntegrityRuleWrapper struct {
	Enabled bool          `yaml:"enabled"`
	Action  action.Action `yaml:"action" validate:"required,oneof=observe challenge block"`
	Rules   []string      `yaml:"rules"`
}

// mapBrowserIntegrityRule accepts the rules the check has; an empty list finds nothing.
func mapBrowserIntegrityRule(wrapper *browserIntegrityRuleWrapper, dest *BrowserIntegrityRule) error {
	if err := validateStruct(wrapper, "browser_integrity"); err != nil {
		return err
	}
	dest.Enabled = wrapper.Enabled
	dest.Action = wrapper.Action
	dest.Rules = make(map[string]bool, len(wrapper.Rules))
	for _, name := range wrapper.Rules {
		rule := strings.ToLower(strings.TrimSpace(name))
		if !slices.Contains(integrity.Rules, rule) {
			return fmt.Errorf("browser_integrity.rules: unknown rule %q: expected one of %s", name, strings.Join(integrity.Rules, ", "))
		}
		if dest.Rules[rule] {
			return fmt.Errorf("browser_integrity.rules: %s is listed twice", rule)
		}
		dest.Rules[rule] = true
	}
	return nil
}

type scannerRuleWrapper struct {
	Enabled       bool              `yaml:"enabled"`
	HitLimit      []string          `yaml:"hit_limit"`
	BlockDuration time.Duration     `yaml:"block_duration" validate:"min=0s"`
	Rules         map[string]string `yaml:"rules"`
}

// mapScannerRule gives every rule of package scanner the action the section has for it, or
// else the one it has for the group of the rule. A rule neither names is left to continue.
func mapScannerRule(wrapper *scannerRuleWrapper, dest *ScannerRule) error {
	if err := validateStruct(wrapper, "scanner"); err != nil {
		return err
	}
	dest.Enabled = wrapper.Enabled
	dest.BlockDuration = wrapper.BlockDuration
	var err error
	if dest.HitLimit, err = ratelimit.ParseRates(wrapper.HitLimit); err != nil {
		return fmt.Errorf("scanner.hit_limit: %w", err)
	}
	configured := make(map[string]action.Action, len(wrapper.Rules))
	for name, value := range wrapper.Rules {
		key := strings.ToLower(strings.TrimSpace(name))
		if !scanner.IsGroup(key) && !scanner.IsRule(key) {
			return fmt.Errorf("scanner.rules: unknown rule %q: expected a group (%s) or a rule of one, such as %s",
				name, strings.Join(scanner.Groups, ", "), scanner.Rules[0].ID)
		}
		if _, exists := configured[key]; exists {
			return fmt.Errorf("scanner.rules: %s is listed twice", key)
		}
		act, err := action.Parse(value, action.ActionContinue, action.ActionObserve, action.ActionChallenge, action.ActionBlock)
		if err != nil {
			return fmt.Errorf("scanner.rules.%s: %w", key, err)
		}
		configured[key] = act
	}
	dest.Actions = make(map[string]action.Action)
	for i := range scanner.Rules {
		rule := &scanner.Rules[i]
		act, exists := configured[rule.ID]
		if !exists {
			act = configured[rule.Group]
		}
		if act != action.ActionNone && act != action.ActionContinue {
			dest.Actions[rule.ID] = act
		}
	}
	return nil
}

type customRulesWrapper struct {
	Enabled bool                `yaml:"enabled"`
	Rules   []customRuleWrapper `yaml:"rules"`
}

type customRuleWrapper struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Enabled     *bool    `yaml:"enabled"`
	Expression  string   `yaml:"expression"`
	Action      string   `yaml:"action"`
	Skip        []string `yaml:"skip"`
}

type httpFloodRuleWrapper struct {
	Enabled              bool          `yaml:"enabled"`
	SpeedLimit           []string      `yaml:"speed_limit" validate:"min=1,dive"`
	SameURILimit         []string      `yaml:"same_uri_limit" validate:"min=1,dive"`
	SameURIKey           SameURIKey    `yaml:"same_uri_key" validate:"required,oneof=full path canonical"`
	FailureLimit         []string      `yaml:"failure_limit" validate:"min=1,dive"`
	FailureBlockDuration time.Duration `yaml:"failure_block_duration" validate:"required,min=1s"`
}

type challengeRuleWrapper struct {
	Enabled              bool          `yaml:"enabled"`
	Mode                 ChallengeMode `yaml:"mode" validate:"required,oneof=hcaptcha altcha external"`
	ExternalSecret       string        `yaml:"external_secret" validate:"required_if=Mode external,omitempty,min=16"`
	ClearanceTTL         time.Duration `yaml:"clearance_ttl" validate:"required,min=1s"`
	SessionTTL           time.Duration `yaml:"session_ttl" validate:"required_unless=Mode external,omitempty,min=1s"`
	HCaptchaSecret       string        `yaml:"hcaptcha_secret" validate:"required_if=Mode hcaptcha"`
	AltchaHMACSecret     string        `yaml:"altcha_hmac_secret"`
	AltchaCost           int           `yaml:"altcha_cost" validate:"min=0"` // 0 means DefaultAltchaCost
	RedirectURL          string        `yaml:"redirect_url" validate:"required_if=Mode external,omitempty,url"`
	FailureLimit         []string      `yaml:"failure_limit" validate:"min=1,dive"`
	FailureBlockDuration time.Duration `yaml:"failure_block_duration" validate:"required,min=1s"`
}

type countryRuleWrapper struct {
	Enabled       bool              `yaml:"enabled"`
	DefaultAction yaml.Node         `yaml:"default_action"`
	UnknownAction yaml.Node         `yaml:"unknown_action"`
	Countries     map[string]string `yaml:"countries"`
}

// A zero node means omitted; an explicit empty or null action is invalid.
func countryActionOrDefault(node yaml.Node) (action.Action, error) {
	if node.Kind == 0 {
		return action.ActionContinue, nil
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return "", fmt.Errorf("country action must be a string")
	}
	return parseCountryAction(node.Value)
}

func parseCountryAction(value string) (action.Action, error) {
	return action.Parse(value, action.ActionContinue, action.ActionBlock, action.ActionChallenge)
}

func mapCountryRule(wrapper *countryRuleWrapper, dest *CountryRule) error {
	var err error
	dest.Enabled = wrapper.Enabled
	if dest.DefaultAction, err = countryActionOrDefault(wrapper.DefaultAction); err != nil {
		return fmt.Errorf("country_rule.default_action: %w", err)
	}
	if dest.UnknownAction, err = countryActionOrDefault(wrapper.UnknownAction); err != nil {
		return fmt.Errorf("country_rule.unknown_action: %w", err)
	}
	dest.Countries = make(map[string]action.Action, len(wrapper.Countries))
	for code, value := range wrapper.Countries {
		normalized, err := normalizeCountryCode(code)
		if err != nil {
			return fmt.Errorf("country_rule.countries: %w", err)
		}
		if _, exists := dest.Countries[normalized]; exists {
			return fmt.Errorf("country_rule.countries: %s is listed twice", normalized)
		}
		act, err := parseCountryAction(value)
		if err != nil {
			return fmt.Errorf("country_rule.countries.%s: %w", normalized, err)
		}
		dest.Countries[normalized] = act
	}
	return nil
}

func normalizeCountryCode(code string) (string, error) {
	normalized := strings.ToUpper(strings.TrimSpace(code))
	if len(normalized) != 2 ||
		normalized[0] < 'A' || normalized[0] > 'Z' ||
		normalized[1] < 'A' || normalized[1] > 'Z' {
		return "", fmt.Errorf("%q must contain exactly two ASCII letters", code)
	}
	return normalized, nil
}

func mapChallengeRule(wrapper *challengeRuleWrapper, dest *ChallengeRule) error {
	if err := validateStruct(wrapper, "challenge"); err != nil {
		return err
	}
	dest.Enabled = wrapper.Enabled
	dest.Mode = wrapper.Mode
	dest.ExternalSecret = wrapper.ExternalSecret
	dest.ClearanceTTL = wrapper.ClearanceTTL
	dest.SessionTTL = wrapper.SessionTTL
	dest.HCaptchaSecret = wrapper.HCaptchaSecret
	// Whoever knows this secret signs challenges of their own, as easy as they like.
	if wrapper.AltchaHMACSecret == DefaultGlobalSecret {
		return fmt.Errorf("challenge.altcha_hmac_secret: this is the public value from the example configuration; remove it to use a key derived from global_secret, or set a secret of your own")
	}
	dest.AltchaHMACSecret = wrapper.AltchaHMACSecret
	dest.AltchaCost = wrapper.AltchaCost
	if dest.AltchaCost == 0 {
		dest.AltchaCost = DefaultAltchaCost
	}
	dest.RedirectURL = wrapper.RedirectURL
	dest.FailureBlockDuration = wrapper.FailureBlockDuration

	var err error
	if dest.FailureLimit, err = ratelimit.ParseRates(wrapper.FailureLimit); err != nil {
		return fmt.Errorf("challenge.failure_limit: %w", err)
	}
	return nil
}

// mapAdaptiveTrafficAnalyzerRule copies the section and fills the thresholds it leaves at zero
// with their defaults.
func mapAdaptiveTrafficAnalyzerRule(wrapper *AdaptiveTrafficAnalyzerRule, dest *AdaptiveTrafficAnalyzerRule) error {
	if err := validateStruct(wrapper, "traffic_analyzer"); err != nil {
		return err
	}
	*dest = *wrapper
	NormalizeAdaptiveTrafficAnalyzerRule(dest)
	return nil
}

func mapHTTPFloodRule(wrapper *httpFloodRuleWrapper, dest *HTTPFloodRule) error {
	if err := validateStruct(wrapper, "http_flood"); err != nil {
		return err
	}
	dest.Enabled = wrapper.Enabled
	dest.SameURIKey = wrapper.SameURIKey
	dest.FailureBlockDuration = wrapper.FailureBlockDuration
	for _, list := range []struct {
		key  string
		in   []string
		dest *ratelimit.Rates
	}{
		{"speed_limit", wrapper.SpeedLimit, &dest.SpeedLimit},
		{"same_uri_limit", wrapper.SameURILimit, &dest.SameURILimit},
		{"failure_limit", wrapper.FailureLimit, &dest.FailureLimit},
	} {
		rates, err := ratelimit.ParseRates(list.in)
		if err != nil {
			return fmt.Errorf("http_flood.%s: %w", list.key, err)
		}
		*list.dest = rates
	}
	return nil
}

// mapCustomRules compiles every enabled rule; any error rejects the whole file so a reload keeps the old rules.
func mapCustomRules(wrapper *customRulesWrapper, dest *rules.CustomRules, lists rules.Lists) error {
	dest.Enabled = wrapper.Enabled
	dest.Rules = make([]*rules.Rule, 0, len(wrapper.Rules))
	seen := make(map[string]bool, len(wrapper.Rules))
	for i, w := range wrapper.Rules {
		label := fmt.Sprintf("custom_rules rule #%d", i+1)
		if w.ID != "" {
			label = fmt.Sprintf("custom_rules rule %q", w.ID)
		}
		if w.ID == "" {
			return fmt.Errorf("%s: id is required", label)
		}
		if seen[w.ID] {
			return fmt.Errorf("%s: duplicate id", label)
		}
		seen[w.ID] = true
		act, err := rules.ParseAction(w.Action)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		var skipMask uint32
		switch {
		case act == action.ActionSkip && len(w.Skip) == 0:
			return fmt.Errorf("%s: skip action requires a non-empty skip list", label)
		case act != action.ActionSkip && len(w.Skip) > 0:
			return fmt.Errorf("%s: skip list is only valid with the skip action", label)
		case act == action.ActionSkip:
			if skipMask, err = feature.ParseSkipTargets(w.Skip); err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
		}
		prog, err := rules.Compile(w.Expression, lists)
		if err != nil {
			return fmt.Errorf("%s: expression %s", label, err)
		}
		if w.Enabled != nil && !*w.Enabled {
			continue
		}
		dest.Rules = append(dest.Rules, &rules.Rule{
			ID:          w.ID,
			Description: w.Description,
			Action:      act,
			SkipMask:    skipMask,
			Program:     prog,
		})
	}
	return nil
}
