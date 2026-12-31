package config

import (
	"maps"
	"path/filepath"
	"server_torii/internal/action"
	"server_torii/internal/ratelimit"
	"server_torii/internal/scanner"
	"slices"
	"strings"
	"testing"
	"time"
)

// groupActions gives every rule of a group the action.
func groupActions(group string, act action.Action) map[string]action.Action {
	actions := make(map[string]action.Action)
	for _, rule := range scanner.Rules {
		if rule.Group == group {
			actions[rule.ID] = act
		}
	}
	return actions
}

func TestScannerRules(t *testing.T) {
	secretsButOne := func(id string, act action.Action) map[string]action.Action {
		actions := groupActions("secrets", action.ActionBlock)
		if delete(actions, id); act != action.ActionContinue {
			actions[id] = act
		}
		return actions
	}
	for _, tt := range []struct {
		name, rules string
		want        map[string]action.Action
		err         string
	}{
		{"no rules", "{}", nil, ""},
		{"group", "{secrets: block}", groupActions("secrets", action.ActionBlock), ""},
		{"group, challenged", "{tools: challenge}", groupActions("tools", action.ActionChallenge), ""},
		{"group, observed", "{stack: observe}", groupActions("stack", action.ActionObserve), ""},
		{"group left to continue", "{secrets: continue}", nil, ""},
		{"one rule", "{stack.php: block}", map[string]action.Action{"stack.php": action.ActionBlock}, ""},
		{"rule before its group", "{secrets.env: challenge, secrets: block}", secretsButOne("secrets.env", action.ActionChallenge), ""},
		{"rule after its group", "{secrets: block, secrets.env: observe}", secretsButOne("secrets.env", action.ActionObserve), ""},
		{"rule excepted from its group", "{secrets: block, secrets.dotfiles: continue}", secretsButOne("secrets.dotfiles", action.ActionContinue), ""},
		{"rule of a group left to continue", "{secrets: continue, secrets.env: block}", map[string]action.Action{"secrets.env": action.ActionBlock}, ""},
		{"normalized", "{' Stack.PHP ': block}", map[string]action.Action{"stack.php": action.ActionBlock}, ""},

		{"unknown group", "{secret: block}", nil, `scanner.rules: unknown rule "secret"`},
		{"unknown rule", "{secrets.nope: block}", nil, `scanner.rules: unknown rule "secrets.nope"`},
		{"rule without its group", "{env: block}", nil, `scanner.rules: unknown rule "env"`},
		{"empty name", "{'': block}", nil, `scanner.rules: unknown rule ""`},
		{"unknown rule left to continue", "{nope: continue}", nil, `scanner.rules: unknown rule "nope"`},
		{"listed twice", "{secrets: block, SECRETS: observe}", nil, "scanner.rules: secrets is listed twice"},
		{"action that does not apply", "{secrets: allow}", nil, "scanner.rules.secrets: "},
		{"unknown action", "{secrets.env: captcha}", nil, "scanner.rules.secrets.env: "},
		{"action in upper case", "{secrets: BLOCK}", nil, "scanner.rules.secrets: "},
		{"no action", "{secrets: }", nil, "scanner.rules.secrets: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Switched off, the section is read all the same.
			for _, enabled := range []string{"true", "false"} {
				rs, err := LoadRules(siteDirectory(t, "scanner:\n  enabled: "+enabled+"\n  rules: "+tt.rules+"\n"))
				if tt.err != "" {
					if err == nil || !strings.Contains(err.Error(), tt.err) {
						t.Fatalf("error = %v, want %q", err, tt.err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				if rs.Scanner.Enabled != (enabled == "true") || !maps.Equal(rs.Scanner.Actions, tt.want) {
					t.Fatalf("scanner = %+v, want enabled %s and %v", rs.Scanner, enabled, tt.want)
				}
			}
		})
	}
}

func TestScannerSection(t *testing.T) {
	if _, err := LoadRules(siteDirectory(t, "scanner: {enabled: true, action: block}")); err == nil || !strings.Contains(err.Error(), `unknown field "action"`) {
		t.Errorf("unknown field: error = %v", err)
	}
	dir := siteDirectory(t, "")
	complete := completeServerRules("scanner: {enabled: true}\n")
	writeRawFile(t, filepath.Join(dir, "Server.yml"), strings.Replace(complete, "scanner: {enabled: true}\n", "", 1))
	if _, err := LoadRules(dir); err == nil || !strings.Contains(err.Error(), "missing sections: scanner.") {
		t.Errorf("without the section: error = %v", err)
	}
}

// The example blocks the groups that suit every site, and is switched off.
func TestExampleScannerRules(t *testing.T) {
	rs, err := LoadRules(exampleRulesDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[string]action.Action)
	for _, group := range []string{"secrets", "exploits", "tools", "webshells", "devices"} {
		maps.Copy(want, groupActions(group, action.ActionBlock))
	}
	if rs.Scanner.Enabled || !maps.Equal(rs.Scanner.Actions, want) {
		t.Fatalf("scanner = %+v, want it off with %v", rs.Scanner, want)
	}
	if !slices.Equal(rs.Scanner.HitLimit, ratelimit.Rates{{Limit: 3, Window: 300}}) || rs.Scanner.BlockDuration != 10*time.Minute {
		t.Fatalf("hit_limit = %v, block_duration = %s", rs.Scanner.HitLimit, rs.Scanner.BlockDuration)
	}
}

func TestScannerLimits(t *testing.T) {
	for _, tt := range []struct {
		name, settings string
		limit          ratelimit.Rates
		block          time.Duration
		err            string
	}{
		{"left out", "", nil, 0, ""},
		{"empty", "hit_limit: []\n  block_duration: 0s", nil, 0, ""},
		{"one limit", "hit_limit: [\"3/5m\"]\n  block_duration: 10m", ratelimit.Rates{{Limit: 3, Window: 300}}, 10 * time.Minute, ""},
		{"several limits", "hit_limit: [\"3/1m\", \"10/1h\", \"5/90s\"]", ratelimit.Rates{{Limit: 3, Window: 60}, {Limit: 10, Window: 3600}, {Limit: 5, Window: 90}}, 0, ""},
		{"block without a limit", "block_duration: 90s", nil, 90 * time.Second, ""},

		{"not a rate", `hit_limit: ["often"]`, nil, 0, "scanner.hit_limit: unexpected rate format: often"},
		{"limit of zero", `hit_limit: ["0/5m"]`, nil, 0, "scanner.hit_limit: rate limit must be positive"},
		{"negative window", `hit_limit: ["3/-5m"]`, nil, 0, "scanner.hit_limit: rate time window must be positive"},
		{"window without a unit", `hit_limit: ["3/300"]`, nil, 0, "scanner.hit_limit: unexpected time unit"},
		{"same window twice", `hit_limit: ["3/5m", "10/300s"]`, nil, 0, "scanner.hit_limit: rates 3/5m and 10/300s are for the same window"},
		{"negative duration", "block_duration: -1s", nil, 0, "scanner.block_duration: "},
		{"duration without a unit", "block_duration: 600", nil, 0, "`600` is not a duration"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rs, err := LoadRules(siteDirectory(t, "scanner:\n  enabled: false\n  "+tt.settings+"\n"))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(rs.Scanner.HitLimit, tt.limit) || rs.Scanner.BlockDuration != tt.block {
				t.Fatalf("scanner = %+v, want %v and %s", rs.Scanner, tt.limit, tt.block)
			}
			// The counter covers the longest window.
			if got := rs.CounterWindows().ScannerHit; got != tt.limit.MaxWindow() {
				t.Fatalf("ScannerHit = %d, want %d", got, tt.limit.MaxWindow())
			}
		})
	}
}
