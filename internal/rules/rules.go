package rules

import (
	"server_torii/internal/action"
	"strings"
)

// ParseAction validates an action name from configuration.
//
//	allow     pass immediately, skipping every later check
//	skip      skip the listed checks, keep evaluating rules
//	continue  stop evaluating rules, run the checks that follow
//	log       log only, keep evaluating rules
//	block     forbid the request
//	challenge stop evaluating rules and make the client prove itself, unless a later check
//	          ends the request with something stricter
func ParseAction(name string) (action.Action, error) {
	return action.Parse(name, action.ActionAllow, action.ActionSkip, action.ActionContinue, action.ActionLog,
		action.ActionBlock, action.ActionChallenge)
}

// Rule is one compiled custom rule.
type Rule struct {
	ID          string
	Description string
	Action      action.Action
	SkipMask    uint32
	Program     *Program
}

// letsOff reports whether the action takes a request out of checks that would judge it.
func letsOff(act action.Action) bool {
	return act == action.ActionAllow || act == action.ActionSkip || act == action.ActionContinue
}

// Matches reports whether the rule applies to the request in ctx. A rule that lets the request
// off needs the expression to hold for every form of the URI, so "/static/../admin" does not
// get what "/static/" is granted. A rule that acts against the request, or only logs it, needs
// one: no spelling of a path gets around it.
func (r *Rule) Matches(ctx *Context) bool {
	if letsOff(r.Action) {
		return r.Program.EvalAll(ctx)
	}
	return r.Program.Eval(ctx)
}

// CustomRules is the ordered rule list of a site; disabled rules are dropped at load time.
type CustomRules struct {
	Enabled bool
	Rules   []*Rule
}

// String gives a short label for logs.
func (r *Rule) String() string {
	return strings.ToUpper(string(r.Action)) + " id=" + r.ID
}
