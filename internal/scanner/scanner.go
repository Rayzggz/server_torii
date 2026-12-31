// Package scanner knows the requests of vulnerability scanners: clients that arrive and try
// one known weakness after another. It looks at one request by itself, and only at what such
// a request is unmistakable by: a file no site serves on purpose, the payload of one known
// exploit, the name a scanning tool gives itself.
//
// The library is built in. A rule is in it only when a visitor with a browser, or an
// application of the site, has no reason to send what it matches: a rule that is merely
// unusual for a visitor is left out, and so is anything that needs the request body, which
// Torii never sees. What a site could serve on purpose is kept in groups of their own
// (wordpress, panels, stack) that are meant for the sites that do not.
//
// The Scanner check applies the rules a site gives an action, and custom rules read the rule
// a request matches as the field torii.scanner.
package scanner

import (
	"net/http"
	"strings"
)

// Rule is one signature of the library.
type Rule struct {
	// ID is the name the configuration, custom rules and Torii-Reason use: the group, a dot,
	// and the name of the rule within it.
	ID string
	// Group is the part of ID before the dot.
	Group string
	// Description says what the rule matches.
	Description string

	match func(*Request) bool
}

// The groups. The first five match what no website serves; the last three match what the
// software of some sites does serve, and are for the sites without that software.
const (
	GroupSecrets   = "secrets"
	GroupExploits  = "exploits"
	GroupTools     = "tools"
	GroupWebshells = "webshells"
	GroupDevices   = "devices"
	GroupWordPress = "wordpress"
	GroupPanels    = "panels"
	GroupStack     = "stack"
)

// Groups are all the groups, in the order of the library.
var Groups = []string{
	GroupSecrets, GroupExploits, GroupTools, GroupWebshells, GroupDevices,
	GroupWordPress, GroupPanels, GroupStack,
}

// Rules is the library, in the order First tries it.
var Rules = []Rule{
	// secrets: files that hold credentials or source code and are never linked to.
	rule("secrets.env", "an environment file: .env, .env.local, .env.bak", func(r *Request) bool {
		return r.anySegment(isEnvFile)
	}),
	rule("secrets.vcs", "the metadata of a version control system: /.git/, /.svn/, /.hg/, /.bzr/", func(r *Request) bool {
		return r.hasSegment(vcsDirs)
	}),
	rule("secrets.keys", "private keys and credential files: .ssh/, .aws/, id_rsa, .git-credentials, .npmrc", func(r *Request) bool {
		return r.hasSegment(keyFiles)
	}),
	rule("secrets.dotfiles", "files of the server or of a shell: .htpasswd, .htaccess, .bash_history", func(r *Request) bool {
		return r.hasSegment(dotFiles)
	}),
	rule("secrets.backups", "a copy of a configuration file or a database dump: wp-config.php.bak, config.php~, dump.sql", func(r *Request) bool {
		last := r.last()
		if _, found := backupFiles[last]; found {
			return true
		}
		// A copy of wp-config.php: the file itself is left to the wordpress group, and a page
		// about it, wp-config.html, is not a copy.
		if strings.HasPrefix(last, ".wp-config.") {
			return true
		}
		if !strings.HasPrefix(last, "wp-config.") {
			return false
		}
		for _, suffix := range copySuffixes {
			if strings.HasSuffix(last, suffix) {
				return true
			}
		}
		return false
	}),

	// exploits: the payload or the address of one known vulnerability.
	rule("exploits.traversal", "a path that climbs out of the site to a system file: ../../etc/passwd", func(r *Request) bool {
		// The file alone is a page about it as well: /wiki/etc/passwd. A client that asks for
		// it from the root, or climbs to it, wants the file.
		switch strings.TrimRight(r.path, "/") {
		case "/etc/passwd", "/etc/shadow", "/proc/self/environ":
			return true
		}
		// The last step up leads straight to the file: ../etc/passwd, not ../docs/etc/passwd.
		// ....//....//etc/passwd survives a filter that removes ../ once.
		return hasAny(r.path, climbs...) || hasAny(collapseSlashes(r.query), climbs...)
	}),
	rule("exploits.log4shell", "a JNDI lookup for Log4j (CVE-2021-44228) in the URI or a header", func(r *Request) bool {
		if isJNDILookup(r.path) || isJNDILookup(r.query) {
			return true
		}
		for _, v := range r.braced() {
			if isJNDILookup(v) {
				return true
			}
		}
		return false
	}),
	rule("exploits.shellshock", "a Bash function definition in a header (CVE-2014-6271)", func(r *Request) bool {
		for _, v := range r.braced() {
			// The definition is the whole value: a script in a cookie has it somewhere inside.
			if strings.HasPrefix(strings.TrimSpace(v), "() {") {
				return true
			}
		}
		return false
	}),
	rule("exploits.ognl", "an OGNL expression for Struts or Confluence in the URI or a header", func(r *Request) bool {
		payloads := []string{"#_memberaccess", "@java.lang.runtime@getruntime", "@ognl.ognlcontext@"}
		if hasAny(r.path, payloads...) || hasAny(r.query, payloads...) {
			return true
		}
		for _, v := range r.braced() {
			if hasAny(v, payloads...) {
				return true
			}
		}
		return false
	}),
	rule("exploits.spring", "a class loader assignment for Spring (CVE-2022-22965)", func(r *Request) bool {
		return hasAny(r.query, "class.module.classloader", "class.classloader.")
	}),
	rule("exploits.phpunit", "eval-stdin.php of PHPUnit (CVE-2017-9841)", func(r *Request) bool {
		return r.last() == "eval-stdin.php"
	}),
	rule("exploits.php_cgi", "PHP options passed in the query string (CVE-2012-1823, CVE-2024-4577)", func(r *Request) bool {
		// The query string is the command line: it starts with a hyphen, or the soft hyphen
		// Windows turns into one.
		if !strings.HasPrefix(r.query, "-") && !strings.HasPrefix(r.query, "\xad") {
			return false
		}
		return hasAny(r.query, "allow_url_include", "auto_prepend_file")
	}),
	rule("exploits.thinkphp", "a controller call or pearcmd inclusion for ThinkPHP", func(r *Request) bool {
		if hasAny(r.path, thinkPHPCalls...) || hasAny(r.query, thinkPHPCalls...) {
			return true
		}
		return strings.Contains(r.query, "pearcmd") && strings.Contains(r.query, "config-create")
	}),
	rule("exploits.laravel", "the solution runner of Laravel Ignition (CVE-2021-3129)", func(r *Request) bool {
		return strings.Contains(r.path, "/_ignition/execute-solution")
	}),
	rule("exploits.exchange", "ProxyShell and ProxyLogon of Exchange: a mailbox address inside autodiscover.json", func(r *Request) bool {
		if !strings.Contains(r.path, "/autodiscover/autodiscover.json") {
			return false
		}
		uri := r.path + "?" + r.query
		return strings.Contains(uri, "@") && hasAny(uri, "/powershell", "/mapi/nspi", "/mapi/emsmdb", "/ews/")
	}),
	rule("exploits.command", "a shell command that downloads a file, appended to a value: ;wget http://…", func(r *Request) bool {
		return hasAny(r.path, shellCommands...) || hasAny(r.query, shellCommands...)
	}),

	// tools: the name a scanning tool gives itself in the User-Agent.
	rule("tools.attack", "a vulnerability scanner or attack tool by its User-Agent: sqlmap, Nikto, Nuclei, WPScan", func(r *Request) bool {
		ua := r.agent()
		return ua == "hello, world" || hasWord(ua, attackTools...)
	}),
	rule("tools.survey", "a scanner that surveys the whole Internet, by its User-Agent: Censys, Shodan, zgrab, masscan", func(r *Request) bool {
		return hasWord(r.agent(), surveyTools...)
	}),

	// webshells: the file names attackers give the shells they leave behind.
	rule("webshells.names", "a web shell by its file name: alfa.php, wso.php, c99.php, r57.php", func(r *Request) bool {
		_, found := webshellFiles[r.last()]
		return found || r.hasSegment(webshellDirs)
	}),

	// devices: the management interfaces of routers, cameras and VPN appliances.
	rule("devices.routers", "the interface of a router or camera: /HNAP1, /boaform, /GponForm, /cgi-bin/luci", func(r *Request) bool {
		return under(r.path, routerPaths...)
	}),
	rule("devices.vpn", "the interface of a VPN or network appliance: /remote/fgt_lang, /dana-na/auth, /+CSCOE+, /tmui/login.jsp", func(r *Request) bool {
		return under(r.path, vpnPaths...)
	}),

	// wordpress: for a site that does not run WordPress.
	rule("wordpress.paths", "a file or directory of WordPress: wp-login.php, wp-admin, wp-content, wp-includes", func(r *Request) bool {
		return r.anySegment(func(s string) bool {
			if !strings.HasPrefix(s, "wp-") {
				return s == "wlwmanifest.xml"
			}
			_, found := wordPressNames[s]
			return found
		})
	}),
	rule("wordpress.xmlrpc", "xmlrpc.php", func(r *Request) bool {
		return r.last() == "xmlrpc.php"
	}),

	// panels: for a site that has none of these at a public address.
	rule("panels.database", "a database administration tool: phpMyAdmin, Adminer", func(r *Request) bool {
		return r.hasSegment(databasePanels)
	}),
	rule("panels.java", "the management of a Java server: Tomcat manager, Spring actuator, Jolokia, WebLogic console", func(r *Request) bool {
		return hasAny(r.path, javaPanels...)
	}),
	rule("panels.debug", "a debugging page: phpinfo.php, /server-status, /_profiler, /telescope/requests, elmah.axd", func(r *Request) bool {
		_, found := debugFiles[r.last()]
		return found || under(r.path, debugPaths...)
	}),

	// stack: for a site that serves nothing written in that language.
	rule("stack.php", "any PHP script: .php, .phtml", func(r *Request) bool {
		return r.hasExtension(phpExtensions)
	}),
	rule("stack.asp", "any ASP or ASP.NET page: .asp, .aspx, .ashx, .asmx, .axd", func(r *Request) bool {
		return r.hasExtension(aspExtensions)
	}),
	rule("stack.jsp", "any Java page: .jsp, .jspx", func(r *Request) bool {
		return r.hasExtension(jspExtensions)
	}),
	rule("stack.cgi", "any CGI script: /cgi-bin/, .cgi", func(r *Request) bool {
		return r.hasExtension(cgiExtensions) || r.hasSegment(cgiDirs)
	}),
}

func rule(id, description string, match func(*Request) bool) Rule {
	group, _, _ := strings.Cut(id, ".")
	return Rule{ID: id, Group: group, Description: description, match: match}
}

// IsGroup reports whether name is a group of the library.
func IsGroup(name string) bool {
	for _, group := range Groups {
		if group == name {
			return true
		}
	}
	return false
}

// IsRule reports whether name is the ID of a rule of the library.
func IsRule(name string) bool {
	for i := range Rules {
		if Rules[i].ID == name {
			return true
		}
	}
	return false
}

// Request is one request to be matched. Its URI is decoded once, however many rules are
// tried. It is not safe for concurrent use.
type Request struct {
	uri       string
	userAgent string
	headers   http.Header

	parsed bool
	// path and query are the two parts of the URI, percent-decoded and in lower case.
	path  string
	query string

	segmentsDone bool
	segments     []string

	agentDone bool
	lowerUA   string

	bracedDone   bool
	bracedValues []string

	firstDone bool
	first     string
}

// New returns the request with the given URI, User-Agent and headers, as the connector
// passed them on.
func New(uri, userAgent string, headers http.Header) *Request {
	return &Request{uri: uri, userAgent: userAgent, headers: headers}
}

// Matches reports whether the request matches the rule.
func (r *Request) Matches(rule *Rule) bool {
	r.parse()
	return rule.match(r)
}

// First returns the ID of the first rule of the library the request matches, or "".
func (r *Request) First() string {
	if !r.firstDone {
		r.firstDone = true
		for i := range Rules {
			if r.Matches(&Rules[i]) {
				r.first = Rules[i].ID
				break
			}
		}
	}
	return r.first
}

func (r *Request) parse() {
	if r.parsed {
		return
	}
	r.parsed = true
	uri := r.uri
	if i := strings.IndexByte(uri, '#'); i >= 0 {
		uri = uri[:i]
	}
	path, query, _ := strings.Cut(uri, "?")
	r.path = collapseSlashes(decode(path, false))
	r.query = decode(query, true)
}

// last returns the last segment of the path, whether or not a slash follows it: the file name.
func (r *Request) last() string {
	path := strings.TrimRight(r.path, "/")
	return path[strings.LastIndexByte(path, '/')+1:]
}

func (r *Request) pathSegments() []string {
	if !r.segmentsDone {
		r.segmentsDone = true
		r.segments = strings.Split(strings.TrimPrefix(r.path, "/"), "/")
	}
	return r.segments
}

func (r *Request) anySegment(match func(string) bool) bool {
	for _, segment := range r.pathSegments() {
		if match(segment) {
			return true
		}
	}
	return false
}

func (r *Request) hasSegment(names map[string]struct{}) bool {
	for _, segment := range r.pathSegments() {
		if _, found := names[segment]; found {
			return true
		}
	}
	return false
}

// hasExtension reports whether a segment of the path has one of the extensions: /a.php and
// /a.php/b both name a PHP script.
func (r *Request) hasExtension(extensions map[string]struct{}) bool {
	for _, segment := range r.pathSegments() {
		if dot := strings.LastIndexByte(segment, '.'); dot >= 0 {
			if _, found := extensions[segment[dot+1:]]; found {
				return true
			}
		}
	}
	return false
}

func (r *Request) agent() string {
	if !r.agentDone {
		r.agentDone = true
		r.lowerUA = strings.ToLower(strings.TrimSpace(r.userAgent))
	}
	return r.lowerUA
}

// braced returns, in lower case, the User-Agent and the header values that have a brace:
// the payloads that travel in headers all need one. What the connector adds about the
// request is not what the client sent.
func (r *Request) braced() []string {
	if r.bracedDone {
		return r.bracedValues
	}
	r.bracedDone = true
	if strings.IndexByte(r.userAgent, '{') >= 0 {
		r.bracedValues = append(r.bracedValues, r.agent())
	}
	for name, values := range r.headers {
		if strings.HasPrefix(name, "Torii-") {
			continue
		}
		for _, v := range values {
			if strings.IndexByte(v, '{') >= 0 {
				r.bracedValues = append(r.bracedValues, strings.ToLower(v))
			}
		}
	}
	return r.bracedValues
}

// decode returns s percent-decoded and with its ASCII letters in lower case. An escape that
// is not valid stays as it is. What is still escaped afterwards is decoded once more: a
// scanner escapes twice to get past a filter. plus turns a plus sign into a space, as in a
// query string.
func decode(s string, plus bool) string {
	s = decodeOnce(s, plus)
	if strings.IndexByte(s, '%') >= 0 {
		s = decodeOnce(s, false)
	}
	return s
}

func decodeOnce(s string, plus bool) string {
	i := 0
	for ; i < len(s); i++ {
		if c := s[i]; c == '%' || c >= 'A' && c <= 'Z' || plus && c == '+' {
			break
		}
	}
	if i == len(s) {
		return s
	}
	out := make([]byte, 0, len(s))
	out = append(out, s[:i]...)
	for ; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			c = unhex(s[i+1])<<4 | unhex(s[i+2])
			i += 2
		case plus && c == '+':
			c = ' '
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out = append(out, c)
	}
	return string(out)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// collapseSlashes makes one slash of several: //.env is /.env.
func collapseSlashes(path string) string {
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	return path
}

func hasAny(s string, parts ...string) bool {
	for _, part := range parts {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

// under reports whether path is one of dirs or lies below one: /hnap1 and /hnap1/x are under
// /hnap1, /hnap1-explained is not.
func under(path string, dirs ...string) bool {
	for _, dir := range dirs {
		if strings.HasPrefix(path, dir) && (len(path) == len(dir) || path[len(dir)] == '/') {
			return true
		}
	}
	return false
}

// hasWord reports whether s has one of the words with no letter directly before or after it:
// "nuclei" is in "nuclei/3.1" and not in "nucleicacid".
func hasWord(s string, words ...string) bool {
	for _, word := range words {
		for from := 0; ; {
			i := strings.Index(s[from:], word)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(word)
			if (start == 0 || !isLetter(s[start-1])) && (end == len(s) || !isLetter(s[end])) {
				return true
			}
			from = start + 1
		}
	}
	return false
}

func isLetter(c byte) bool {
	return c >= 'a' && c <= 'z'
}

// isJNDILookup reports whether s, in lower case, has a JNDI lookup for Log4j: written out, or
// hidden in nested lookups that spell the name: ${${lower:j}ndi:…}, ${${env:X:-j}ndi:…}.
// Nesting alone is what a template has, ${${a}}, and so is one lookup alone, ${upper:x}.
func isJNDILookup(s string) bool {
	return hasAny(s, "${jndi:", "${::-") || strings.Contains(s, "${${") && hasAny(s, ":-", "${lower:", "${upper:")
}

// isEnvFile reports whether a path segment names an environment file or a copy of one: .env,
// .envrc, .env~, and .env followed by the name of an environment or of a copy, as in
// .env.local, .env-prod, .env_backup, .env.production.bak. Anything else that starts alike is
// not one: .env.md, .env.d.ts, .env-files-explained. Neither is a template a project
// publishes, which holds no secrets: .env.example, .env.local.sample.
func isEnvFile(segment string) bool {
	rest, found := strings.CutPrefix(segment, ".env")
	if !found {
		return false
	}
	switch rest {
	case "", "rc":
		return true
	}
	switch rest[0] {
	case '.', '-', '_':
		for _, suffix := range envTemplates {
			if strings.HasSuffix(rest, suffix) {
				return false
			}
		}
		word, _, _ := strings.Cut(rest[1:], ".")
		_, known := envNames[word]
		return known
	}
	// What a scanner appends to get past a filter on the name: .env~, .env%00, .env;.css
	c := rest[0]
	return !isLetter(c) && (c < '0' || c > '9')
}
