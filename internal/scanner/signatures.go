package scanner

// What the rules look for. Everything is in lower case: the request is compared in lower case.

func set(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, name := range names {
		m[name] = struct{}{}
	}
	return m
}

var (
	vcsDirs = set(".git", ".svn", ".hg", ".bzr")

	keyFiles = set(
		".ssh", ".aws", ".kube", ".gnupg",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		".git-credentials", ".npmrc", ".pypirc", ".netrc", ".pgpass", ".my.cnf",
		".dockercfg", ".s3cfg", ".boto",
	)

	dotFiles = set(
		".htpasswd", ".htaccess",
		".bash_history", ".zsh_history", ".sh_history", ".mysql_history", ".psql_history",
		".bashrc", ".bash_profile", ".profile",
	)

	backupFiles = set(
		"config.php.bak", "config.php~", "config.php.old", "config.php.save", "config.php.swp", "config.php.orig",
		".config.php.swp", "config.inc.php.bak", "config.inc.php~",
		"configuration.php.bak", "configuration.php~", "settings.php.bak", "settings.php~",
		"localsettings.php.bak", "localsettings.php~", "web.config.bak", "web.config.old",
		"database.yml", "secrets.yml",
		"dump.sql", "backup.sql", "database.sql", "db.sql", "mysql.sql", "db_backup.sql",
		"dump.sql.gz", "backup.sql.gz", "database.sql.gz", "db.sql.gz",
	)

	// What follows .env in the name of an environment file: the environment, or what marks a copy.
	envNames = set(
		"local", "prod", "production", "dev", "development", "stage", "staging", "test", "testing",
		"live", "docker", "ci", "php", "bak", "backup", "old", "save", "orig", "swp", "swo", "txt", "copy", "zip", "1", "2",
	)
	envTemplates = []string{".example", ".sample", ".template", ".dist", ".defaults"}

	// What marks a copy of a file.
	copySuffixes = []string{
		".bak", ".backup", ".old", ".save", ".orig", ".swp", ".swo", ".txt", ".copy", ".tmp",
		".zip", ".gz", ".tar", ".rar", ".7z", ".1", ".2", "~",
	}

	climbs = []string{
		"../etc/passwd", "../etc/shadow", "../proc/self/environ", "../windows/win.ini", "../win.ini", "../boot.ini",
		`..\etc\passwd`, `..\windows\win.ini`, `..\win.ini`, `..\boot.ini`,
	}

	thinkPHPCalls = []string{
		`think\app/invokefunction`, `think\container/invokefunction`, `think\request/input`,
		`think\view\driver\php/display`, `think\template\driver\file/write`,
	}

	// A command separator directly in front of a download, with no space between: a value
	// that ends and a command that starts. A command a person pastes into a search has spaces
	// around the separator, and sh -c "$(wget https://…)" is how people install software.
	shellCommands = []string{
		"${ifs}",
		";wget http", "|wget http", ";curl http", "|curl http",
		";wget+http", "|wget+http", ";curl+http", "|curl+http",
	}

	attackTools = []string{
		"sqlmap", "nikto", "nuclei", "nmap scripting engine", "wpscan", "dirbuster", "gobuster",
		"feroxbuster", "fuzz faster u fool", "wfuzz", "acunetix", "nessus", "openvas", "whatweb",
		"zmeu", "morfeus", "jorgee", "havij", "w3af", "arachni", "netsparker", "commix",
		"joomscan", "cmsmap", "droopescan", "xsstrike", "l9explore", "l9tcpid",
	}

	surveyTools = []string{
		"censysinspect", "shodan", "zgrab", "masscan", "expanse, a palo alto networks",
		"internet-measurement", "internetmeasurement", "netsystemsresearch", "leakix", "onyphe",
		"binaryedge", "criminalip", "zoomeye", "modatscanner", "project25499",
	}

	webshellFiles = set(
		"alfa.php", "alfanew.php", "alfa-rex.php", "alfacgiapi.php", "wso.php", "wsoyanz.php",
		"c99.php", "c100.php", "r57.php", "b374k.php", "indoxploit.php", "gel4y.php", "marijuana.php",
		"xleet.php", "xleet-shell.php", "lufix.php", "priv8.php", "0byte.php", "wp-22.php",
		"webshell.php",
	)
	webshellDirs = set("alfacgiapi", "alfa_data")

	routerPaths = []string{
		"/hnap1", "/boaform", "/gponform", "/cgi-bin/luci", "/goform", "/setup.cgi",
		"/cgi-bin/nobody", "/cgi-bin/mainfunction.cgi", "/cgi-bin/viewlog.asp",
		"/picsdesc.xml", "/ctrlt/deviceupgrade", "/tmunblock.cgi", "/soap.cgi",
		"/nmaplowercheck", "/evox/about",
	}
	vpnPaths = []string{
		"/remote/fgt_lang", "/remote/logincheck", "/dana-na/auth", "/dana-ws",
		"/+cscoe+", "/+cscol+", "/tmui/login.jsp", "/mgmt/tm/util/bash", "/global-protect/login.esp",
		"/global-protect/portal", "/vpns/portal/scripts", "/sslvpn_logon.shtml",
	}

	wordPressNames = set(
		"wp-login.php", "wp-admin", "wp-content", "wp-includes", "wp-json", "wp-cron.php",
		"wp-config.php", "wp-signup.php", "wp-activate.php", "wp-trackback.php", "wp-comments-post.php",
		"wp-load.php", "wp-settings.php", "wp-mail.php", "wp-links-opml.php", "wp-blog-header.php",
	)

	databasePanels = set(
		"phpmyadmin", "mysqladmin", "phpmyadmin2", "phpmyadmin3",
		"phpmyadmin4", "phppgadmin", "adminer", "adminer.php",
	)

	javaPanels = []string{
		"/manager/html", "/host-manager/html", "/actuator/env", "/actuator/heapdump", "/actuator/gateway",
		"/actuator/jolokia", "/jolokia/", "/console/login/loginform.jsp", "/wls-wsat/",
		"/_async/asyncresponseservice", "/druid/index.html", "/solr/admin/",
	}

	debugFiles = set("phpinfo.php", "info.php", "elmah.axd", "trace.axd")
	debugPaths = []string{
		"/server-status", "/server-info", "/_profiler", "/telescope/requests", "/_debugbar", "/debug/default/view",
	}

	phpExtensions = set("php", "php3", "php4", "php5", "php7", "phtml", "phar")
	aspExtensions = set("asp", "aspx", "ashx", "asmx", "axd")
	jspExtensions = set("jsp", "jspx")
	cgiExtensions = set("cgi")
	cgiDirs       = set("cgi-bin")
)
