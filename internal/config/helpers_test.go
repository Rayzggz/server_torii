package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exampleRulesPath = "../../config_example/rules/default"

// decodeServerRules decodes the text of a Server.yml the way the loader does.
func decodeServerRules(data []byte) (ruleSetWrapper, error) {
	var wrapper ruleSetWrapper
	err := decodeStrict(data, &wrapper)
	return wrapper, err
}

// siteDirectory makes the directory of a site whose Server.yml has the given sections; the
// sections left out are added, switched off.
func siteDirectory(t *testing.T, settings string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "Server.yml"), settings)
	return dir
}

func mustMkdirAll(t *testing.T, path string) {
	t.Helper()

	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", path, err)
	}
}

func writeRuleFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()

	for name, content := range files {
		writeFile(t, filepath.Join(dir, name), content)
	}
}

// disabledSections is a complete Server.yml with every check switched off, by section.
var disabledSections = []struct{ name, text string }{
	{"lists", "lists: []\n"},
	{"country_rule", "country_rule: {enabled: false}\n"},
	{"challenge", "challenge: {enabled: false, mode: hcaptcha, hcaptcha_secret: test-hcaptcha-secret, clearance_ttl: 60s, session_ttl: 120s, failure_limit: [\"3/1m\"], failure_block_duration: 60s}\n"},
	{"http_flood", "http_flood: {enabled: false, speed_limit: [\"5/10s\"], same_uri_limit: [\"3/10s\"], same_uri_key: full, failure_limit: [\"3/30s\"], failure_block_duration: 300s}\n"},
	{"verify_bot", "verify_bot: {enabled: false}\n"},
	{"browser_integrity", "browser_integrity: {enabled: false, action: challenge, rules: []}\n"},
	{"scanner", "scanner: {enabled: false, rules: {secrets: block}}\n"},
	{"traffic_analyzer", "traffic_analyzer: {enabled: false}\n"},
	{"custom_rules", "custom_rules: {enabled: false}\n"},
}

// completeServerRules adds, switched off, every section the text of a Server.yml leaves out, so
// a test only writes the sections it is about.
func completeServerRules(content string) string {
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	for _, section := range disabledSections {
		if !strings.HasPrefix(content, section.name+":") && !strings.Contains(content, "\n"+section.name+":") {
			content += section.text
		}
	}
	return content
}

// writeFile writes a file of a site. A Server.yml is completed with the sections it leaves out;
// writeRawFile writes it as it is.
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if filepath.Base(path) == "Server.yml" {
		content = completeServerRules(content)
	}
	writeRawFile(t, path, content)
}

// exampleRulesDirectory copies the shipped example rules, giving them an ALTCHA secret of their
// own: the one they ship with is public and refused, like the global_secret of the example.
func exampleRulesDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(exampleRulesPath)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "Server.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), DefaultGlobalSecret) {
		t.Fatal("the example rules no longer carry the public ALTCHA secret")
	}
	writeRawFile(t, path, strings.ReplaceAll(string(data), DefaultGlobalSecret, "test-only-altcha-secret"))
	return dir
}

func writeRawFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q) failed: %v", path, err)
	}
}
