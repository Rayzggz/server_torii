package check

import (
	"log/slog"
	"server_torii/internal/action"
	"server_torii/internal/config"
	"server_torii/internal/ratelimit"
	"server_torii/internal/request"
	"server_torii/internal/scanner"
	"server_torii/internal/state"
)

// Scanner applies the rules of package scanner the site gives an action: a request with the
// signature of a vulnerability scanner gets the action of the rule it matches. When it
// matches several, a block comes before a challenge and a challenge before an observation.
// The rule is named in Torii-Reason.
//
// With a hit limit a block or a challenge is carried out only for a client whose requests
// matched more often than the limit allows; until then the match is counted and written to
// the events. A block that is carried out also blocks the client for the block duration of
// the site.
func Scanner(reqData request.UserRequest, ruleSet *config.RuleSet, decision *action.Decision, rt *state.Runtime) {
	site := ruleSet.Scanner
	if site == nil || len(site.Actions) == 0 {
		return
	}
	rule, act := scannerFinding(reqData, site)
	if rule == "" {
		return
	}
	if act == action.ActionObserve {
		rt.Event(reqData, slog.LevelInfo, "scanner", slog.String("rule", rule))
		return
	}

	exceeded, limited := scannerHitLimit(reqData, site, rt)
	if limited && exceeded == nil {
		rt.Event(reqData, slog.LevelInfo, "scanner", slog.String("rule", rule), slog.String("action", "counted"))
		return
	}
	decision.Detail = rule
	if exceeded != nil {
		decision.Note = "hit_limit " + exceeded.String()
	}
	if act == action.ActionBlock && site.BlockDuration > 0 {
		cause, rate := "Scanner "+rule, ratelimit.Rate{}
		if exceeded != nil {
			rate = *exceeded
		}
		blockClient(reqData, rt, cause, rate, site.BlockDuration)
		// The block starts the count anew: when it ends the client gets the whole limit again.
		if counter := rt.LimitersFor(reqData.Site).ScannerHitLimitCounter.Load(); counter != nil {
			counter.Reset(reqData.ClientKey())
		}
	}
	applyAction(reqData, decision, rt, act)
}

// scannerFinding returns the rule that decides about the request, and its action: the first
// rule with the action block the request matches, or else the first with challenge, or else
// the first with observe. It returns "" for a request that matches no rule with an action.
func scannerFinding(reqData request.UserRequest, site *config.ScannerRule) (string, action.Action) {
	req := scanner.New(reqData.Uri, reqData.UserAgent, reqData.Headers)
	var challenge, observed string
	for i := range scanner.Rules {
		rule := &scanner.Rules[i]
		act, applies := site.Actions[rule.ID]
		if !applies ||
			act == action.ActionChallenge && challenge != "" ||
			act == action.ActionObserve && (observed != "" || challenge != "") ||
			!req.Matches(rule) {
			continue
		}
		switch act {
		case action.ActionBlock:
			return rule.ID, action.ActionBlock
		case action.ActionChallenge:
			challenge = rule.ID
		case action.ActionObserve:
			observed = rule.ID
		}
	}
	switch {
	case challenge != "":
		return challenge, action.ActionChallenge
	case observed != "":
		return observed, action.ActionObserve
	}
	return "", action.ActionNone
}

// scannerHitLimit counts a match of the client and returns the limit the client is now above,
// or nil when it is above none. limited reports whether the site has a limit that could be
// counted against: without one every match is acted on.
func scannerHitLimit(reqData request.UserRequest, site *config.ScannerRule, rt *state.Runtime) (exceeded *ratelimit.Rate, limited bool) {
	if len(site.HitLimit) == 0 {
		return nil, false
	}
	counter := rt.LimitersFor(reqData.Site).ScannerHitLimitCounter.Load()
	if counter == nil {
		rt.Error(reqData, "Scanner hit counter is not initialized; the hit limit is skipped")
		return nil, false
	}
	key := reqData.ClientKey()
	counter.Add(key, 1)
	for i := range site.HitLimit {
		if counter.Query(key, site.HitLimit[i].Window) > site.HitLimit[i].Limit {
			return &site.HitLimit[i], true
		}
	}
	return nil, true
}
