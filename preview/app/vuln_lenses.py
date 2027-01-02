"""Lens-driven vulnerability detection for the Smartoai.code swarm.

Every agent in the roster has a lens (its speciality) and every subagent has
a focus. This module turns those words into real work:

- ``classify_lens(text)`` maps a lens or focus sentence to the security
  categories it covers, so every one of the 881 agents and 874 subagents gets
  real checks to run instead of the same generic pass.
- ``categories_for_file(path, text)`` picks the categories that apply to a
  file from its language and content.
- ``review(path, body, first_line, category)`` runs that category's checks over
  a chunk and returns findings: title, severity, CWE, why it is exploitable
  and the exact fix.

The checks target vulnerabilities that actually get applications hacked:
hardcoded credentials, injection of every kind, XSS, broken access control,
unsafe deserialisation, traversal, SSRF, crypto misuse, JWT attacks, debug
mode, CORS mistakes, cloud and container misconfiguration, supply chain and
more. Everything runs locally with regular expressions — no API key needed.
"""

from __future__ import annotations

import re

# --------------------------------------------------------------------- checks


def _c(pattern: str, title: str, severity: str, cwe: str, why: str, fix: str,
       flags: int = 0) -> dict:
    return {
        "rx": re.compile(pattern, flags),
        "title": title,
        "severity": severity,
        "cwe": cwe,
        "why": why,
        "fix": fix,
    }


I = re.IGNORECASE  # noqa: E741  (readability inside check tables)

# --------------------------------------------------------------- categories
#
# Each category: title, the file extensions it applies to ("*" = every text
# file) and its line checks. File-level checks live in FILE_CHECKS below.

PY_WEB = {"py", "rb", "php", "java", "go", "js", "ts", "jsx", "tsx", "cs"}
JS_WEB = {"js", "ts", "jsx", "tsx", "vue", "svelte", "mjs", "cjs"}
WEB_ALL = PY_WEB | JS_WEB | {"html", "htm", "ejs", "hbs", "erb", "jinja", "twig"}
CODE_ALL = WEB_ALL | {"c", "cc", "cpp", "h", "hpp", "rs", "swift", "kt", "scala", "sh", "bash", "ps1"}

CATEGORIES: dict[str, dict] = {
    "secrets": {
        "title": "Hardcoded secrets and keys",
        "exts": {"*"},
        "checks": [
            _c(r"AKIA[0-9A-Z]{16}", "AWS access key hardcoded in source", "critical", "CWE-798",
               "A long-lived AWS access key sits in the code. Anyone with the repository can use "
               "it to reach your cloud account and everything inside it.",
               "Delete the key, rotate it in AWS IAM now, and load it from an environment "
               "variable or a secret manager instead."),
            _c(r"(?i)aws.{0,24}(secret|private).{0,12}['\"][A-Za-z0-9/+=]{40}['\"]",
               "AWS secret access key hardcoded", "critical", "CWE-798",
               "The AWS secret key next to this line gives full API access to the account.",
               "Rotate the key immediately and load it from the environment at runtime."),
            _c(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
               "Private key committed to the source", "critical", "CWE-798",
               "A private key is part of the repository. Anyone who clones it can impersonate "
               "your servers, sign tokens or decrypt traffic.",
               "Remove it from the repository and from git history, generate a new key pair and "
               "keep the private key outside the repository."),
            _c(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}",
               "GitHub token hardcoded in source", "critical", "CWE-798",
               "This GitHub token can read private repositories and push code as you.",
               "Revoke the token in GitHub settings and load a new one from the environment."),
            _c(r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token hardcoded", "high", "CWE-798",
               "This Slack token gives access to workspace messages and files.",
               "Revoke the token in Slack and load the replacement from the environment."),
            _c(r"sk_live_[0-9a-zA-Z]{20,}", "Stripe live secret key hardcoded", "critical", "CWE-798",
               "A live Stripe secret key lets anyone charge cards, issue refunds and read customer "
               "payment data from your account.",
               "Roll the key in the Stripe dashboard and load it from the environment only."),
            _c(r"AIza[0-9A-Za-z_-]{35}", "Google API key hardcoded", "high", "CWE-798",
               "This Google API key can be abused for billing fraud and data access if it is "
               "not restricted.",
               "Restrict the key by API and referrer in the Google console, rotate it and keep "
               "it in the environment."),
            _c(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}", "SendGrid API key hardcoded", "high", "CWE-798",
               "This key allows sending mail as your domain, which enables phishing from your "
               "own address.",
               "Revoke the key in SendGrid and load it from the environment."),
            _c(r"SK[0-9a-fA-F]{32}\b", "Twilio API key hardcoded", "high", "CWE-798",
               "This Twilio key can send messages and calls billed to your account.",
               "Rotate the key in the Twilio console and load it from the environment."),
            _c(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}",
               "JSON Web Token hardcoded in source", "high", "CWE-798",
               "A real token sits in the code. If it is a session or service token, anyone with "
               "the repository can replay it and act as that user.",
               "Remove the token, invalidate it and fetch tokens at runtime."),
            _c(r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s:@]+@",
               "Database connection string with password in code", "high", "CWE-798",
               "The database password is part of the source, so anyone with repository access can "
               "connect directly to your database.",
               "Move the connection string to an environment variable and rotate the password."),
            _c(r"(?i)(?:api[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|passwd|password)\s*[:=]\s*['\"][A-Za-z0-9_\-./+=!@#$%]{12,}['\"]",
               "Secret value hardcoded in source", "high", "CWE-798",
               "A credential is written directly in the code and leaks with every copy of the "
               "repository.",
               "Move the value to an environment variable or secret store and rotate it."),
        ],
    },
    "injection-sql": {
        "title": "SQL injection",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(execute|executemany|query|raw|exec)\s*\(\s*f['\"][^'\"]*\{",
               "SQL built from an f-string", "critical", "CWE-89",
               "The query string is built with a Python f-string, so any variable inside it can "
               "carry SQL. An attacker can read, change or delete the whole database.",
               "Use a parameterised query: cursor.execute(\"SELECT ... WHERE id = %s\", (value,))."),
            _c(r"(?i)(execute|executemany|query|raw)\s*\(\s*['\"][^'\"]*['\"]\s*(%|\+|\.format)",
               "SQL built by string concatenation or formatting", "critical", "CWE-89",
               "The query is glued together with + or % formatting. User input inside it becomes "
               "part of the SQL command.",
               "Use bound parameters passed separately from the SQL text."),
            _c(r"(?i)(SELECT\s+\S+\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)[^;\n]{0,140}(\+\s*\w|\.format\(|%\s*\()",
               "SQL statement built dynamically in code", "high", "CWE-89",
               "This SQL statement is assembled at runtime from pieces, which is how injection "
               "gets in.",
               "Keep the SQL text constant and pass every value as a bound parameter."),
            _c(r"(?i)(SELECT\s+.+WHERE|WHERE\s+\w+\s*=\s*['\"]?\s*\+)",
               "WHERE clause concatenated from input", "high", "CWE-89",
               "A WHERE clause built by concatenation lets an attacker change the condition and "
               "log in without a password or dump every row.",
               "Replace the concatenation with a bound parameter placeholder."),
            _c(r"(?i)=\s*['\"][^'\"]*['\"]\s*\+\s*\w+",
               "Query value concatenated into a string", "high", "CWE-89",
               "A string value is glued together with + here. Inside SQL this is direct "
               "injection: the input becomes part of the query logic.",
               "Pass values as bound parameters, never concatenated into the SQL text."),
            _c(r"(?i)(knex\.raw|sequelize\.literal|Sequelize\.literal)\s*\(\s*`[^`]*\$\{",
               "Raw SQL with template interpolation", "critical", "CWE-89",
               "A template literal with ${} inside raw() puts untrusted input straight into the "
               "SQL text.",
               "Use query bindings: knex.raw('SELECT * FROM t WHERE id = ?', [id])."),
            _c(r"(?i)(ORDER BY|GROUP BY)\s*(\+|\$\{|['\"]\s*\+)",
               "ORDER BY or GROUP BY built from input", "high", "CWE-89",
               "Sort columns cannot be bound as parameters, so building them from input is a "
               "direct injection point.",
               "Map the input against a fixed allow-list of column names."),
        ],
    },
    "injection-command": {
        "title": "Command injection",
        "exts": PY_WEB | {"sh", "bash"},
        "checks": [
            _c(r"(?i)\bos\.system\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\+|\.format)|\w+\s*\+)",
               "os.system runs a shell command built from variables", "critical", "CWE-78",
               "The command line is built dynamically. If any part comes from a request, an "
               "attacker can append their own commands and take over the server.",
               "Use subprocess.run with a list of arguments and shell=False; validate every "
               "value against an allow-list."),
            _c(r"(?i)\bos\.popen\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\+|\.format)|\w+)",
               "os.popen runs a shell command built from variables", "critical", "CWE-78",
               "The string passed to os.popen goes through a shell, so metacharacters in user "
               "input run arbitrary commands.",
               "Use subprocess.run([program, arg, ...], shell=False) and check the arguments."),
            _c(r"(?i)subprocess\.\w+\([^)]*shell\s*=\s*True",
               "subprocess runs through a shell", "high", "CWE-78",
               "shell=True hands the command to /bin/sh. Any variable in it that carries user "
               "input becomes command injection.",
               "Drop shell=True and pass the program and its arguments as a list."),
            _c(r"(?i)(child_process\.)?exec(Sync)?\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|\w+\s*\+)",
               "Node child_process runs a command built from input", "critical", "CWE-78",
               "exec() runs a real shell. A user-controlled piece of this command lets an "
               "attacker run anything on the server.",
               "Use execFile or spawn with an argument array and never build a shell string."),
            _c(r"(?i)\b(shell_exec|popen|passthru|proc_open)\s*\(\s*(\$|['\"][^'\"]*['\"]\s*\.)",
               "PHP shell function runs a command with a variable", "critical", "CWE-78",
               "The command string contains a variable. With user input in it, an attacker runs "
               "arbitrary shell commands on the host.",
               "Avoid the shell entirely; if unavoidable, escape with escapeshellarg() and "
               "validate against an allow-list."),
            _c(r"(?i)Runtime\.getRuntime\(\)\.exec\s*\(\s*[^\"')]*\+",
               "Java exec called with a concatenated string", "critical", "CWE-78",
               "The command line is built by concatenation, so request data can add extra "
               "commands.",
               "Use ProcessBuilder with a fixed command list and validated arguments."),
            _c(r"(?i)exec\s*\(\s*['\"][^'\"]*['\"]\s*\+\s*\w+",
               "Command built by string concatenation", "critical", "CWE-78",
               "Concatenating input into an executed string is a direct command injection.",
               "Pass arguments as a fixed list and validate every dynamic value."),
        ],
    },
    "injection-code": {
        "title": "Code injection (eval and friends)",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)\beval\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))", "eval() called on dynamic input",
               "critical", "CWE-95",
               "eval executes arbitrary code. With request data reaching it, an attacker runs "
               "code of their choice inside your application.",
               "Remove eval. Parse the data with json.loads or ast.literal_eval instead."),
            _c(r"(?i)(?<![\w.])exec\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))", "exec() runs dynamic code",
               "critical", "CWE-95",
               "exec() executes whatever string it receives. User input reaching it is full "
               "server compromise.",
               "Remove exec and replace it with explicit, allow-listed behaviour."),
            _c(r"(?i)new\s+Function\s*\(", "new Function() compiles a string into code",
               "critical", "CWE-95",
               "Building functions from strings is eval in disguise and gives the same access to "
               "an attacker.",
               "Replace with a normal function or a lookup table of allowed operations."),
            _c(r"(?i)(setTimeout|setInterval)\s*\(\s*['\"]",
               "Timer scheduled from a string", "high", "CWE-95",
               "A string passed to setTimeout is evaluated as code, which is a code injection "
               "point when the string contains input.",
               "Pass a function reference instead of a string."),
            _c(r"(?i)\bassert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
               "PHP assert() runs a request value as code", "critical", "CWE-95",
               "Old PHP versions evaluate strings passed to assert, so this executes attacker "
               "code.",
               "Remove assert and use explicit validation with filter_input."),
        ],
    },
    "xss": {
        "title": "Cross-site scripting",
        "exts": WEB_ALL,
        "checks": [
            _c(r"(?i)\.(innerHTML|outerHTML)\s*=\s*(?!['\"]\s*['\"])[^=;]*(\$\{|\+|\w+\.|\w+\[|req|params|query|search|hash|input)",
               "HTML injected through innerHTML from a variable", "high", "CWE-79",
               "This sink writes a variable into the page as HTML. If the variable carries user "
               "input, an attacker runs JavaScript in your users' sessions and steals them.",
               "Use textContent for text, or sanitize with DOMPurify before setting innerHTML."),
            _c(r"(?i)insertAdjacentHTML\s*\(\s*[^,]+,\s*(?!['\"])[^)]*(\+|`|\w+\.|\w+\[)",
               "insertAdjacentHTML called with dynamic content", "high", "CWE-79",
               "The HTML string here is built at runtime; user input inside it executes as "
               "script in every visitor's browser.",
               "Build nodes with createElement and textContent instead of raw HTML strings."),
            _c(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!['\"])[^}]+",
               "dangerouslySetInnerHTML fed with a variable", "high", "CWE-79",
               "React skips its XSS protection for this value. User input reaching it is stored "
               "or reflected XSS.",
               "Sanitize with DOMPurify and never pass raw user data to __html."),
            _c(r"(?i)document\.write\s*\(\s*(?!['\"])[^)]*(\+|`|\w+\.)",
               "document.write with dynamic content", "medium", "CWE-79",
               "document.write injects raw HTML into the document and is a classic DOM XSS sink.",
               "Build the DOM with createElement/textContent instead."),
            _c(r"(?i)v-html\s*=\s*['\"]", "Vue v-html renders raw HTML", "high", "CWE-79",
               "v-html bypasses Vue's escaping. If the value comes from a user, this is stored "
               "XSS in your app.",
               "Use {{ }} interpolation for text, or sanitize the HTML with DOMPurify."),
            _c(r"(?i)\|\s*safe\b", "Jinja |safe disables escaping", "medium", "CWE-79",
               "The safe filter turns off auto-escaping. If this value contains user input, it "
               "renders as live HTML and script.",
               "Remove |safe; if HTML is required, sanitize it with bleach first."),
            _c(r"(?i)mark_safe\s*\(\s*(?!['\"])[^)]*(\+|f['\"]|\w+\.)",
               "mark_safe called on a dynamic string", "high", "CWE-79",
               "mark_safe tells Django the string is trusted HTML. User input inside it becomes "
               "XSS.",
               "Never mark_safe user data; build the output with format_html so values are "
               "escaped."),
            _c(r"(?i)echo\s+\$_(GET|POST|REQUEST|COOKIE)",
               "PHP echoes request data without escaping", "critical", "CWE-79",
               "The request value is printed straight into the page, which is textbook reflected "
               "XSS.",
               "Escape with htmlspecialchars($value, ENT_QUOTES, 'UTF-8') on output."),
            _c(r"(?i)\$\([^)]*\)\.html\s*\(\s*(?!['\"])[^)]*(\+|`|\w+\.)",
               "jQuery .html() fed with dynamic content", "medium", "CWE-79",
               ".html() writes raw markup into the page; input in it becomes DOM XSS.",
               "Use .text() for text or escape the HTML first."),
            _c(r"(?i)onmessage\s*[:=]\s*function[^}]{0,200}innerHTML",
               "WebSocket message written to innerHTML", "high", "CWE-79",
               "Data arriving over the socket is trusted here. If the server ever reflects other "
               "users' data, it becomes stored XSS.",
               "Set textContent or sanitize the message with DOMPurify."),
        ],
    },
    "template-injection": {
        "title": "Server-side template injection",
        "exts": PY_WEB | {"html", "htm", "erb", "jinja", "twig"},
        "checks": [
            _c(r"(?i)render_template_string\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\+)|\w+\s*\+)",
               "render_template_string built from dynamic input", "critical", "CWE-1336",
               "The template itself is built at runtime. User input inside a Jinja template can "
               "call arbitrary Python — remote code execution.",
               "Keep templates in files and pass values as template variables, never in the "
               "template text."),
            _c(r"(?i)(jinja2\.)?Template\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\+)|\w+\s*\+)",
               "Template compiled from a dynamic string", "critical", "CWE-1336",
               "Compiling a template from concatenated input gives server-side template "
               "injection and remote code execution.",
               "Load templates from files and pass data as context variables."),
            _c(r"(?i)(ejs|pug|handlebars|nunjucks)\.render\s*\(\s*(?!['\"])[^)]*(\+|`|\w+\.)",
               "Template engine renders a dynamic string", "critical", "CWE-1336",
               "The template text is built from variables, so request data can inject template "
               "code that executes on the server.",
               "Render template files and pass user values only as data."),
        ],
    },
    "path-traversal": {
        "title": "Path traversal and unsafe file access",
        "exts": PY_WEB | {"html", "htm"},
        "checks": [
            _c(r"(?i)(send_file|send_from_directory)\s*\([^)]*(request|req\.|params|args|query|filename|path\b)",
               "File served from a request-controlled path", "high", "CWE-22",
               "The file path comes from the request. An attacker can use ../ to read any file "
               "the process can open, including keys and /etc/passwd.",
               "Resolve the path and verify it stays inside the allowed directory before "
               "serving."),
            _c(r"(?i)(?<![\w.])open\s*\(\s*(f['\"][^'\"]*\{|[^,)]*(\+|%|\.format)[^,)]*)",
               "File opened with a path built from variables", "high", "CWE-22",
               "If any part of this path comes from user input, ../ sequences escape the "
               "intended folder and read or overwrite arbitrary files.",
               "Validate the final path with os.path.realpath against an allowed root."),
            _c(r"(?i)(readFile|readFileSync|createReadStream|sendFile)\s*\([^)]*(req\.|params|query|\+\s*\w|\$\{)",
               "Node file read built from request data", "high", "CWE-22",
               "The path is assembled from request values, so ../ escapes the folder and reads "
               "arbitrary files.",
               "Use path.basename() on the input and join it to a fixed root, then verify the "
               "resulting path."),
            _c(r"(?i)(include|require)(_once)?\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
               "PHP include from request data", "critical", "CWE-98",
               "Including a request-controlled path lets an attacker run any PHP file on the "
               "system or a remote one — full takeover.",
               "Never include user input. Map the input to a fixed list of allowed files."),
            _c(r"(?i)file_get_contents\s*\(\s*\$_(GET|POST|REQUEST)",
               "PHP reads a file named by the request", "high", "CWE-22",
               "The request chooses the file, so an attacker reads /etc/passwd or your "
               "configuration and keys.",
               "Use a fixed allow-list of readable files."),
            _c(r"(?i)extractall\s*\(", "Archive extracted without path checks (zip slip)", "high", "CWE-22",
               "extractall trusts the paths inside the archive. A crafted archive writes files "
               "anywhere on disk, including over your code.",
               "Check every member name for .. and absolute paths, or extract into a clean "
               "empty directory and verify each target path."),
            _c(r"(?i)path\.(join|resolve)\s*\([^)]*(req\.|request\.|params|query)",
               "Path joined from request data", "medium", "CWE-22",
               "Joining request data into a path without normalising lets ../ escape the "
               "directory.",
               "Normalise with path.resolve and verify the prefix against the allowed root."),
            _c(r"(?i)filepath\.Join\s*\([^)]*(req|r\.URL|query|param)",
               "Go file path joined from request data", "high", "CWE-22",
               "The request controls part of the file path, enabling traversal outside the "
               "served directory.",
               "Clean the path and confirm it is still inside the allowed base directory."),
        ],
    },
    "ssrf": {
        "title": "Server-side request forgery",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)requests\.(get|post|put|delete|head|request)\s*\(\s*(?!['\"]https?://[^'\"]*['\"])[^)]*(\w+\s*[,)]|f['\"]|\+|%)",
               "HTTP request to a variable URL", "high", "CWE-918",
               "The destination URL comes from a variable. If a user controls it, the server "
               "fetches internal services, cloud metadata and admin panels on their behalf.",
               "Validate the URL against an allow-list of hosts and block private IP ranges and "
               "link-local addresses like 169.254.169.254."),
            _c(r"(?i)(urlopen|urlretrieve)\s*\(\s*(?!['\"])[^)]*(\w+|\+|f['\"])",
               "urllib fetch to a variable URL", "high", "CWE-918",
               "urlopen with a dynamic URL lets an attacker point the server at internal "
               "systems and steal cloud credentials from the metadata endpoint.",
               "Parse the URL and allow only expected schemes and hosts."),
            _c(r"(?i)(axios\.(get|post|put|delete)|fetch)\s*\(\s*(?!['\"])[^,)]*(\w+|\+|`|\$\{)",
               "fetch/axios called with a dynamic URL", "high", "CWE-918",
               "The URL is built at runtime. With user input in it, the server becomes an open "
               "proxy into your internal network.",
               "Allow-list the destination hosts and reject private and metadata addresses."),
            _c(r"(?i)http\.(Get|Post)\s*\(\s*(?![\"])[^)]*(\w+|\+)",
               "Go http call to a variable URL", "high", "CWE-918",
               "The target URL is dynamic, enabling server-side request forgery against internal "
               "services.",
               "Validate the host against an allow-list and resolve and block private IPs."),
            _c(r"(?i)curl_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,\s*\$",
               "PHP curl to a variable URL", "high", "CWE-918",
               "The request URL comes from a variable, so user input can aim the server at "
               "internal endpoints.",
               "Validate the URL against an allow-list of schemes and hosts."),
        ],
    },
    "open-redirect": {
        "title": "Open redirect",
        "exts": WEB_ALL,
        "checks": [
            _c(r"(?i)(redirect|RedirectResponse|redirect_to)\s*\(\s*[^)]*(request|req\.|args|params|query|next|url\b)",
               "Redirect target taken from the request", "medium", "CWE-601",
               "The redirect destination comes from user input. Attackers send links on your "
               "domain that land on their phishing page, which defeats user trust.",
               "Only redirect to relative paths or an allow-list of known hosts."),
            _c(r"(?i)res\.redirect\s*\(\s*[^)]*(req\.|query|params|body)",
               "Express redirect from request data", "medium", "CWE-601",
               "The next URL is user-controlled, so your login flow becomes a phishing launch "
               "pad.",
               "Validate that the target is a local path (starts with / and not //)."),
            _c(r"(?i)window\.location\s*=\s*[^;]*(searchParams|location\.search|location\.hash|URLSearchParams)",
               "Client-side redirect built from the URL", "medium", "CWE-601",
               "The page redirects to a value taken from the query string — an open redirect "
               "used for phishing.",
               "Validate the target against an allow-list before assigning it."),
        ],
    },
    "deserialization": {
        "title": "Unsafe deserialisation",
        "exts": PY_WEB | {"rb"},
        "checks": [
            _c(r"(?i)(c?[Pp]ickle)\.(loads?|Unpickler)\s*\(", "pickle.load on untrusted data",
               "critical", "CWE-502",
               "Pickle can execute arbitrary code while loading. Any request data reaching this "
               "call is remote code execution.",
               "Use JSON or another data-only format; never unpickle untrusted bytes."),
            _c(r"(?i)yaml\.(load|unsafe_load|load_all)\s*\((?![^)]*SafeLoader)",
               "yaml.load without SafeLoader", "critical", "CWE-502",
               "The default YAML loader can construct arbitrary Python objects and execute code "
               "from crafted input.",
               "Use yaml.safe_load, or pass Loader=yaml.SafeLoader explicitly."),
            _c(r"(?i)\b(marshal\.loads?|shelve\.open|jsonpickle\.decode|torch\.load|joblib\.load)\s*\(",
               "Unsafe deserialisation of data", "high", "CWE-502",
               "These loaders can execute code contained in the data they read.",
               "Use a data-only format and verify the source of the bytes before loading."),
            _c(r"(?i)unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
               "PHP unserialize on request data", "critical", "CWE-502",
               "Unserializing attacker data lets them instantiate classes and trigger magic "
               "methods — a known path to remote code execution in PHP apps.",
               "Use json_decode on request data instead of unserialize."),
            _c(r"(?i)ObjectInputStream|XMLDecoder\.readObject",
               "Java deserialisation of untrusted data", "high", "CWE-502",
               "Java deserialisation of attacker bytes is the source of countless remote code "
               "execution exploits.",
               "Use a data-only format such as JSON and add look-ahead object filters."),
            _c(r"(?i)(node-serialize|serialize-to-js).{0,40}unserialize\s*\(|\bvm\.runInNewContext\s*\(",
               "Node unserialize or vm runs attacker data", "critical", "CWE-502",
               "These evaluate the payload as code, so crafted input executes on the server.",
               "Use JSON.parse for data and never evaluate input in a vm."),
        ],
    },
    "crypto": {
        "title": "Weak cryptography and transport security",
        "exts": {"*"},
        "checks": [
            _c(r"(?i)hashlib\.(md5|sha1)\(|hash\(['\"](md5|sha1)['\"]|createHash\(['\"](md5|sha1)['\"]|MessageDigest\.getInstance\(['\"](MD5|SHA-1)['\"]",
               "Weak hash algorithm (MD5/SHA-1)", "medium", "CWE-328",
               "MD5 and SHA-1 are broken. Used for passwords they fall to cracking rigs; used "
               "for signatures they can be forged.",
               "Use SHA-256 for integrity and a password hash like scrypt, bcrypt or Argon2 "
               "for passwords."),
            _c(r"(?i)(password|passwd|pwd).{0,40}(md5|sha1)\(|((md5|sha1)\().{0,40}(password|passwd|pwd)",
               "Password hashed with MD5 or SHA-1", "critical", "CWE-916",
               "Passwords hashed with fast broken algorithms are recovered in minutes with "
               "commodity hardware after a database leak.",
               "Hash passwords with Argon2, bcrypt or scrypt and a per-user salt."),
            _c(r"(?i)(MODE_ECB|AES/ECB|aes-\d+-ecb|ECB\s+mode)",
               "ECB mode encryption", "high", "CWE-327",
               "ECB encrypts identical blocks to identical output, leaking the structure of the "
               "plaintext — famous for the ECB penguin.",
               "Use an authenticated mode such as AES-GCM with a random nonce."),
            _c(r"(?i)verify\s*=\s*False\b|verify_ssl\s*=\s*False",
               "TLS certificate verification turned off", "high", "CWE-295",
               "With verification off, anyone on the network path can silently intercept and "
               "alter the traffic.",
               "Remove verify=False and fix the certificate chain instead."),
            _c(r"(?i)rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0",
               "Node TLS verification disabled", "critical", "CWE-295",
               "Every TLS connection from this process now accepts forged certificates, which "
               "opens all traffic to interception.",
               "Remove this setting; use a proper CA bundle if a private CA is involved."),
            _c(r"(?i)InsecureSkipVerify\s*:\s*true",
               "Go TLS InsecureSkipVerify enabled", "high", "CWE-295",
               "Certificate checks are off, so man-in-the-middle attacks go unnoticed.",
               "Verify the certificate and pin the CA for internal services."),
            _c(r"(?i)ssl\._create_unverified_context|CERT_NONE|check_hostname\s*=\s*False",
               "Unverified TLS context", "high", "CWE-295",
               "The TLS context accepts any certificate, defeating the purpose of TLS.",
               "Use ssl.create_default_context() with certificate verification on."),
            _c(r"(?i)(token|secret|session|api[_-]?key).{0,40}random\.(random|randint|randrange|choice)\(|Math\.random\(\).{0,40}(token|secret|session|key)|(?:token|secret|session|key).{0,40}Math\.random\(\)",
               "Security token generated with a predictable random source", "critical", "CWE-338",
               "random.random and Math.random are predictable. Tokens built from them can be "
               "predicted and used to hijack sessions or reset passwords.",
               "Use secrets.token_urlsafe / crypto.randomBytes / crypto/rand for every token."),
            _c(r"(?i)\b(iv|salt)\s*=\s*b?['\"][^'\"]{4,}['\"]",
               "Hardcoded IV or salt", "medium", "CWE-329",
               "A fixed IV or salt breaks the security of the cipher or the password hash.",
               "Generate a fresh random IV per encryption and a unique salt per password."),
            _c(r"(?i)\b(DES|ARC4|RC4|Blowfish)\b.{0,30}(new|create|encrypt|cipher|Crypto)",
               "Obsolete cipher in use", "medium", "CWE-327",
               "DES, RC4 and Blowfish are broken or too weak for modern use.",
               "Use AES-GCM or ChaCha20-Poly1305."),
        ],
    },
    "jwt": {
        "title": "JWT attacks",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)jwt\.decode\s*\([^)]*verify\s*=\s*False",
               "JWT decoded without signature verification", "critical", "CWE-347",
               "The token is accepted without checking its signature, so anyone can forge a "
               "token for any user, including admin.",
               "Verify with the correct key and pin the allowed algorithms: "
               "jwt.decode(token, key, algorithms=[\"HS256\"])."),
            _c(r"(?i)algorithms?\s*[=:]\s*\[?\s*['\"]none['\"]",
               "JWT 'none' algorithm allowed", "critical", "CWE-347",
               "Allowing alg none means unsigned tokens are accepted, so anyone can mint valid "
               "admin tokens.",
               "Allow only the exact algorithm you sign with, never none."),
            _c(r"(?i)jwt\.decode\s*\((?![^)]*algorithms)[^)]*\)",
               "jwt.decode without pinned algorithms", "medium", "CWE-347",
               "Without an explicit algorithms list, some libraries accept attacker-chosen "
               "algorithms and tokens signed with the wrong key type.",
               "Pass algorithms=[\"HS256\"] (or your exact algorithm) to jwt.decode."),
            _c(r"(?i)(jwt\.sign|jwt\.encode|JWT\.encode)\s*\([^)]*['\"][A-Za-z0-9_\-]{8,}['\"]\s*[,)]",
               "JWT signed with a hardcoded secret", "high", "CWE-798",
               "The signing key is in the source, so anyone with the repository can mint valid "
               "tokens for any account.",
               "Load the signing key from the environment and rotate it."),
            _c(r"(?i)(jwt\.sign|jwt\.encode)\s*\((?![^)]*expiresIn)(?![^)]*exp)[^)]*\)",
               "JWT issued with no expiry", "low", "CWE-613",
               "Tokens that never expire stay valid forever if they leak.",
               "Set a short expiry (expiresIn) and use refresh tokens for long sessions."),
        ],
    },
    "auth-session": {
        "title": "Authentication and session flaws",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(SECRET_KEY|JWT_SECRET|APP_SECRET|SIGNING_KEY)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
               "Application secret key hardcoded", "high", "CWE-798",
               "This secret signs sessions and cookies. Anyone with the repository can forge "
               "login sessions for any user, including admins.",
               "Load it from the environment and rotate it; rotation logs everyone out, which "
               "is the correct response to a leak."),
            _c(r"(?i)(SESSION_COOKIE_SECURE\s*[:=]\s*False|SESSION_COOKIE_HTTPONLY\s*[:=]\s*False)",
               "Session cookie flags turned off", "high", "CWE-614",
               "Without Secure the cookie travels over plain HTTP; without HttpOnly JavaScript "
               "can read it, so one XSS steals every session.",
               "Set SESSION_COOKIE_SECURE=True and SESSION_COOKIE_HTTPONLY=True."),
            _c(r"(?i)SameSite\s*=\s*['\"]?None|SESSION_COOKIE_SAMESITE\s*=\s*['\"]None",
               "Cookie SameSite set to None", "medium", "CWE-1275",
               "SameSite=None sends the cookie on cross-site requests, which reopens the door "
               "to CSRF.",
               "Use SameSite=Lax (or Strict) unless a cross-site flow truly requires None."),
            _c(r"(?i)@app\.route\([^)]*(admin|internal|manage)[^)]*\)",
               "Admin route defined in this file", "info", "CWE-862",
               "This file defines an admin route. If no authentication decorator protects it, "
               "anyone can reach admin functions.",
               "Protect every admin route with an authentication and role check."),
            _c(r"(?i)Authorization.*Basic\s+[A-Za-z0-9+/=]{12,}",
               "Basic auth credentials hardcoded", "high", "CWE-798",
               "A Basic authorization header with baked-in credentials is readable by anyone "
               "with the code.",
               "Load credentials from the environment or replace with a proper auth flow."),
            _c(r"(?i)[?&](password|passwd|pwd|token|api_key)=[^&\s'\"]{4,}",
               "Credential carried in a URL query string", "medium", "CWE-598",
               "URLs are logged in proxies, browser history and analytics, so this credential "
               "leaks in many places.",
               "Send credentials in headers or the request body instead."),
        ],
    },
    "headers-cors": {
        "title": "CORS and security header mistakes",
        "exts": WEB_ALL,
        "checks": [
            _c(r"(?i)Access-Control-Allow-Origin['\"]?\s*[,:=]\s*['\"]\*['\"]",
               "CORS allows every origin", "high", "CWE-942",
               "Any website can read responses from this API in a logged-in user's browser if "
               "credentials are allowed, and any site can call it otherwise.",
               "Echo back only an allow-list of trusted origins."),
            _c(r"(?i)(CORS\s*\(\s*app\s*\)|origins?\s*[=:]\s*\[?\s*['\"]\*['\"]|origin\s*:\s*true\s*,\s*credentials\s*:\s*true)",
               "CORS opened to all origins (or credentials with any origin)", "critical", "CWE-942",
               "This configuration lets any website make authenticated requests to your API and "
               "read the answers — full cross-site data theft.",
               "List the exact origins you trust and never combine wildcard origin with "
               "credentials."),
            _c(r"(?i)['\"]?unsafe-eval['\"]?", "CSP allows unsafe-eval", "low", "CWE-79",
               "unsafe-eval lets injected script call eval, which weakens the content security "
               "policy against XSS.",
               "Remove unsafe-eval from the policy and refactor code that needs it."),
        ],
    },
    "csrf": {
        "title": "Cross-site request forgery",
        "exts": PY_WEB | {"html", "htm", "erb", "jinja", "twig"},
        "checks": [
            _c(r"(?i)@csrf_exempt|csrf_exempt\s*\(", "CSRF protection disabled on a route", "high", "CWE-352",
               "This endpoint accepts state-changing requests with no CSRF token, so any website "
               "can trigger actions as the logged-in user.",
               "Remove csrf_exempt and send the CSRF token with the request."),
            _c(r"(?i)WTF_CSRF_(CHECK_DEFAULT|ENABLED)\s*[:=]\s*False|csrfProtection\s*\(\s*\{\s*csrf\s*:\s*false",
               "CSRF protection disabled application-wide", "high", "CWE-352",
               "Every form in the application can now be submitted from any other website on "
               "behalf of your users.",
               "Re-enable CSRF protection and include tokens in all forms and AJAX calls."),
            _c(r"(?i)<form[^>]*method\s*=\s*['\"]?post",
               "HTML form posts state to the server", "info", "CWE-352",
               "If this form has no CSRF token, another site can submit it on behalf of your "
               "logged-in users.",
               "Include the framework's CSRF token in the form as a hidden field."),
        ],
    },
    "file-upload": {
        "title": "File upload flaws",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(file|upload|f)\.filename\s*[\)\]]|save\s*\(\s*(os\.path\.join|path\.join|filepath\.join)\s*\([^)]*filename",
               "Upload saved under the client's filename", "high", "CWE-434",
               "The uploaded file keeps the name the client sent, so ../ in the name escapes the "
               "upload folder and overwrites code or configuration — often remote code execution.",
               "Generate your own filename (uuid) and store the original name as metadata only."),
            _c(r"(?i)(secure_filename|sanitize_filename|allowed_extensions|ALLOWED_EXTENSIONS|ALLOWED_TYPES)\s*(=|\()",
               "Upload validation present", "info", "CWE-434",
               "This file handles uploads. Keep the extension allow-list strict and verify "
               "content, not just the name.",
               "Allow only the exact extensions you need and verify the file content type."),
        ],
    },
    "mass-assignment": {
        "title": "Mass assignment / over-posting",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(\*\*request\.(json|form|args|data|GET|POST)|\.create\s*\(\s*\*\*|Object\.assign\s*\(\s*\w+\s*,\s*req\.body|_\.merge\s*\(\s*\w+\s*,\s*req\.body|\.create\s*\(\s*req\.body\)|\.update\s*\(\s*req\.body\))",
               "Request body bound directly to a model", "high", "CWE-915",
               "Every field in the request is written to the object, so an attacker adds "
               "\"role\": \"admin\" or \"verified\": true and gives themselves privileges.",
               "Copy only the fields you expect explicitly, or use a schema that allow-lists "
               "writable fields."),
        ],
    },
    "xxe": {
        "title": "XML external entities",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)resolve_entities\s*=\s*True|resolveEntities\s*\(\s*true|XMLParser\s*\(\s*(?!.*resolve_entities\s*=\s*False)",
               "XML parser with entity resolution on", "high", "CWE-611",
               "The parser resolves external entities, so crafted XML reads local files and can "
               "reach internal services from the server.",
               "Use defusedxml or explicitly set resolve_entities=False and disallow DTDs."),
            _c(r"(?i)\b(etree\.parse|minidom\.parse|xml\.sax\.parse|DocumentBuilderFactory|SAXParserFactory)\s*\(",
               "XML parsed from input", "medium", "CWE-611",
               "This parser is vulnerable to XXE unless hardened; crafted documents can read "
               "server files.",
               "Use defusedxml in Python or disable DTDs and external entities in the factory."),
        ],
    },
    "graphql": {
        "title": "GraphQL exposure",
        "exts": PY_WEB | {"graphql", "gql"},
        "checks": [
            _c(r"(?i)introspection\s*:\s*true|graphiql\s*:\s*true",
               "GraphQL introspection or playground enabled", "medium", "CWE-200",
               "Introspection hands attackers your whole schema, including hidden admin "
               "operations, which makes every other attack easier.",
               "Disable introspection and GraphiQL in production."),
            _c(r"(?i)depthLimit\s*:\s*null|queryDepthLimit\s*:\s*0|disableDepthLimit",
               "GraphQL query depth limit disabled", "medium", "CWE-400",
               "Without a depth limit, one deeply nested query can exhaust the server CPU and "
               "take the API down.",
               "Set a query depth and complexity limit."),
        ],
    },
    "rate-limit": {
        "title": "Missing rate limits on auth endpoints",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(@app\.route\([^)]*(login|signin|sign-in|register|signup|reset|forgot|otp|verify)[^)]*\)|router\.(post|put)\s*\(\s*['\"][^'\"]*(login|signin|register|reset|otp|verify)[^'\"]*['\"])",
               "Authentication endpoint defined here", "info", "CWE-307",
               "Login, register and reset endpoints without a rate limit can be brute-forced "
               "until an account falls over.",
               "Add rate limiting and lockout/backoff on every authentication endpoint."),
        ],
    },
    "cloud-config": {
        "title": "Cloud, container and IaC misconfiguration",
        "exts": {"yaml", "yml", "json", "tf", "tfvars", "dockerfile", "sh", "bash", "ps1", "env", "ini", "toml"},
        "checks": [
            _c(r"(?i)public-read-write|['\"]?public['\"]?\s*[:,]\s*['\"]?(read|public)",
               "Storage made public", "critical", "CWE-732",
               "This bucket or storage resource is public. Everyone on the internet can read — "
               "and with read-write, overwrite — the data inside it.",
               "Block public access and grant each identity only the objects it needs."),
            _c(r"0\.0\.0\.0/0", "Network open to the whole internet (0.0.0.0/0)", "critical", "CWE-284",
               "This rule exposes a port to every address on the internet, so scanners will "
               "find and attack the service within minutes.",
               "Restrict the CIDR to your own networks or put the service behind a VPN or "
               "load balancer with authentication."),
            _c(r"(?i)privileged\s*:\s*true|--privileged\b",
               "Container runs privileged", "critical", "CWE-250",
               "A privileged container can access host devices and kernel features; escaping it "
               "is trivial and gives root on the host.",
               "Remove privileged: true and grant only the specific capabilities required."),
            _c(r"(?i)allowPrivilegeEscalation\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|hostIPC\s*:\s*true",
               "Container shares host namespaces or keeps privilege escalation", "high", "CWE-250",
               "Sharing the host network or process namespace, or allowing privilege escalation, "
               "makes container escape much easier.",
               "Set allowPrivilegeEscalation: false and never share hostNetwork/hostPID unless "
               "unavoidable."),
            _c(r"(?i)runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false|USER\s+root\b",
               "Container runs as root", "high", "CWE-250",
               "Root inside the container is one kernel bug away from root on the host.",
               "Create a non-root user in the image and set runAsNonRoot: true."),
            _c(r"(?i)curl\s+[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b|wget\s+[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b",
               "Remote script piped into a shell", "critical", "CWE-829",
               "Downloading a script and piping it straight into a shell runs whatever the "
               "remote server sends — a supply-chain takeover point.",
               "Download, verify a checksum or signature, then run the file."),
            _c(r"(?i)FROM\s+\S+:latest\b", "Docker image pinned to :latest", "low", "CWE-829",
               ":latest changes without warning, so builds are not reproducible and can pull "
               "a compromised or broken image.",
               "Pin the image to a specific version or digest."),
            _c(r"(?i)block_public_acls\s*[:=]\s*false|ignore_public_acls\s*[:=]\s*false|BlockPublicPolicy\s*[:=]\s*false",
               "Public-access block disabled", "high", "CWE-732",
               "The guard that keeps storage private is switched off, so one wrong policy makes "
               "the bucket world-readable.",
               "Enable all four public-access block settings."),
        ],
    },
    "supply-chain": {
        "title": "Supply chain and CI risks",
        "exts": {"yaml", "yml", "json", "sh", "bash", "ps1", "toml", "js", "ts", "dockerfile"},
        "checks": [
            _c(r"(?i)['\"](preinstall|postinstall|install)['\"]\s*:\s*['\"][^'\"]*(curl|wget|http://|Invoke-WebRequest)",
               "Install hook downloads and runs code", "critical", "CWE-829",
               "A package install hook fetches code from the network and runs it — a classic "
               "supply-chain backdoor position.",
               "Remove network calls from install hooks; vendor what you need instead."),
            _c(r"(?i)(npm\s+install|pip\s+install|gem\s+install)\s+https?://",
               "Dependency installed over plain HTTP", "high", "CWE-829",
               "The dependency is fetched over plain HTTP, so anyone on the network path can "
               "swap it for a malicious package.",
               "Install from the official registry over HTTPS and pin exact versions."),
            _c(r"(?i)uses\s*:\s*[\w.-]+/[\w.-]+@(main|master|latest)\b",
               "CI action pinned to a moving branch", "medium", "CWE-829",
               "Pinning an action to main or master means a compromise of that repository runs "
               "in your pipeline with your secrets.",
               "Pin actions to a full commit SHA."),
            _c(r"(?i)(NPM_TOKEN|PYPI_TOKEN|AWS_SECRET_ACCESS_KEY|DOCKER_PASSWORD)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
               "Registry or CI secret written into a workflow file", "critical", "CWE-798",
               "A pipeline secret is stored in the file itself instead of the secret store, so "
               "everyone with repository access has it.",
               "Move it to the repository's encrypted secrets and reference it from there."),
        ],
    },
    "client-exposure": {
        "title": "Secrets exposed in client code",
        "exts": JS_WEB | {"html", "htm"},
        "checks": [
            _c(r"(?i)(NEXT_PUBLIC_|REACT_APP_|VITE_|EXPO_PUBLIC_)\w*(SECRET|TOKEN|PRIVATE|PASSWORD|API_KEY)",
               "Secret exposed through a public frontend env variable", "critical", "CWE-200",
               "Variables with these prefixes are baked into the JavaScript bundle and served "
               "to every visitor — the secret is public.",
               "Move the value to server-side code and call your own API from the frontend."),
            _c(r"(?i)(apiKey|api_key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
               "Credential hardcoded in client-side code", "high", "CWE-798",
               "Anything in frontend code ships to the browser, so this credential is public.",
               "Keep credentials on the server and expose only the calls the frontend needs."),
        ],
    },
    "logging": {
        "title": "Sensitive data in logs",
        "exts": CODE_ALL,
        "checks": [
            _c(r"(?i)(console\.(log|info|debug)|print|logger\.(info|debug|warn)|log\.(info|debug))\s*\([^)]{0,80}(password|passwd|secret|token|api[_-]?key|authorization|credit)",
               "Secret written to logs", "medium", "CWE-532",
               "Passwords and tokens in logs end up in log files, monitoring tools and backups, "
               "where far more people can read them.",
               "Log a redacted value or an identifier, never the secret itself."),
        ],
    },
    "errors-debug": {
        "title": "Debug output and error leaks",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)app\.run\s*\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True|app\.debug\s*=\s*True|FLASK_DEBUG\s*=\s*1",
               "Debug mode enabled", "critical", "CWE-489",
               "Debug mode exposes an interactive debugger in the browser — with Werkzeug's "
               "debugger this is direct remote code execution by design.",
               "Turn debug off in production; drive it from an environment variable that is "
               "off by default."),
            _c(r"(?i)(return|res\.send|jsonify)\s*\(?\s*(str|repr)\s*\(\s*e(rr)?\s*\)|traceback\.(format_exc|print_exc)\s*\(\s*\)",
               "Internal error details returned to the client", "medium", "CWE-209",
               "Stack traces and exception text reveal file paths, versions and query structure "
               "that attackers use to plan the next step.",
               "Log the details server-side and return a generic error message to the client."),
        ],
    },
    "websocket": {
        "title": "WebSocket security",
        "exts": JS_WEB | {"py", "go"},
        "checks": [
            _c(r"ws://[^'\"\s]+", "WebSocket over plain ws://", "medium", "CWE-319",
               "An unencrypted WebSocket can be read and altered by anyone on the network, "
               "including session tokens in its messages.",
               "Use wss:// for every WebSocket connection."),
        ],
    },
    "business-logic": {
        "title": "Business logic abuse",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)\b(amount|price|total|discount|quantity|credit)\s*[:=]\s*(request|req\.|params|args|query|body\.|form\[)",
               "Price or amount taken from the request", "high", "CWE-840",
               "The client controls what it is charged. Changing this number in the request "
               "buys anything for any price.",
               "Compute every price, discount and total on the server from your own catalogue."),
            _c(r"(?i)\b(coupon|promo|discount|voucher)\w*\s*[:=]\s*(request|req\.|params|args|body\.)",
               "Coupon or discount code accepted from the client", "medium", "CWE-840",
               "Discounts applied from client input can be replayed or invented, giving away "
               "product for free.",
               "Validate every code server-side against the account, expiry and usage rules."),
        ],
    },
    "privilege": {
        "title": "Privilege escalation",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(is_admin|isAdmin|is_superuser|is_staff|role|permission)\s*[:=]\s*(request|req\.|params|args|query|body\.|form\[|json\.get)",
               "Role or admin flag set from request data", "critical", "CWE-269",
               "The user tells the server what role it should have. One modified request makes "
               "anyone an admin.",
               "Set roles only on the server from your own user records, never from request "
               "data."),
            _c(r"(?i)if\s+(request|req\.|params|args)\.\w*admin",
               "Admin decision driven by request data", "critical", "CWE-285",
               "Access is granted based on a value the client sends, so adding admin=true "
               "opens every admin function.",
               "Check the authenticated session's role from the server-side user record."),
        ],
    },
    "email-injection": {
        "title": "Email and header injection",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(subject|from|to|reply-to)\s*[:=]\s*(request|req\.|\$_(GET|POST|REQUEST))",
               "Email header built from request data", "high", "CWE-93",
               "Request data in a mail header lets an attacker add extra headers (Bcc:, more "
               "recipients) and send mail as your domain.",
               "Validate and strip CR/LF from every header value and use the mail library's "
               "structured API."),
            _c(r"(?i)header\s*\([^)]*(Location|Set-Cookie)[^)]*(\\r|\\n|\$_(GET|POST|REQUEST))",
               "HTTP header built from request data", "high", "CWE-113",
               "CR/LF characters in header values let an attacker split the response and inject "
               "their own headers and body.",
               "Reject CR/LF in header values and encode user data properly."),
        ],
    },
    "ai-slop": {
        "title": "AI-generated code slop",
        "exts": CODE_ALL,
        "checks": [
            _c(r"(?i)lorem ipsum",
               "Placeholder lorem ipsum text in shipped code", "low", "",
               "Filler text where real content belongs is a hallmark of generated-and-never-reviewed code.",
               "Replace placeholder copy with real content, or remove it."),
            _c(r"(?i)\bas an ai\b|\blanguage model\b|i (?:cannot|can't|am unable to) (?:provide|help)",
               "Assistant self-reference left in the code", "medium", "",
               "Text that talks about being an AI assistant was pasted into the product and never cleaned up.",
               "Rewrite the text as product copy meant for your users."),
            _c(r"(?i)(?:rest of (?:the )?(?:code|logic|implementation|function)|implementation omitted|left as an exercise|for brevity|in a real (?:app|application)[^.\n]{0,40}would)",
               "Implementation left unwritten in shipped code", "medium", "",
               "The code says a chunk of the feature was never written - an unfinished stub in production.",
               "Write the missing logic, or remove the stub so the gap is tracked, not shipped."),
            _c(r"(?i)YOUR_[A-Z0-9_]+_HERE|your[-_ ]?(?:api[-_ ]?key|secret|token|password)[-_ ]?here|sk-your[-_]",
               "Placeholder credential left in the code", "medium", "",
               "A stand-in value where a real secret belongs: the feature fails, or worse, authenticates as nobody.",
               "Load real credentials from the environment and delete the placeholder."),
            _c(r"(?i)\b(?:mock|fake|dummy|sample)(?:Data|Users|Posts|Items|Records|Response)?\s*[:=]\s*[\[{]",
               "Mock/fake data built into shipped code", "low", "",
               "Handmade stand-in data in the product is demo code that survived into the release.",
               "Serve real data from your backend; keep mocks in tests only."),
            _c(r"(?i)picsum\.photos|placehold\.co|dummyimage\.com|via\.placeholder|placekitten\.com",
               "Placeholder image service in shipped code", "low", "",
               "Stock stand-in images in the product look unfinished because they are.",
               "Host the real images with the app and reference them directly."),
            _c(r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?\s*\}",
               "Empty error handler swallows failures", "low", "",
               "An empty catch hides every failure it covers - the generated-code shortcut that turns bugs into mysteries.",
               "Handle the error: log it with context, fall back visibly, or rethrow."),
            _c(r"\b(?:TODO|FIXME)\b",
               "Unfinished-work marker left in shipped code", "info", "",
               "Open TODO/FIXME markers in shipped code are unfinished work the next reader has to rediscover.",
               "Finish the work or move the marker into your tracker with an owner."),
            _c(r"\bdebugger\s*;",
               "debugger statement left in shipped code", "low", "",
               "A stray debugger; pauses execution when devtools are open - debugging scaffolding that reached production.",
               "Remove the debugger statement."),
            _c(r"\balert\s*\(",
               "alert() call left in shipped code", "low", "",
               "alert() popups are demo/debug scaffolding end users should never see.",
               "Replace alerts with proper in-app notifications, or remove them."),
        ],
    },
    "nosql": {
        "title": "NoSQL injection",
        "exts": JS_WEB | {"py", "java"},
        "checks": [
            _c(r"(?i)\$where\s*['\"]?\s*[:=]\s*(?!['\"])[^,)]*(\w+|\+|`|\$\{)",
               "$where clause built from a variable", "critical", "CWE-943",
               "$where runs JavaScript inside the database. User input here lets an attacker "
               "run code in MongoDB and dump every collection.",
               "Use query operators with typed values, never $where."),
            _c(r"(?i)\.find(One)?\(\s*\{\s*\w+\s*:\s*(req\.(body|query|params)|request\.(json|args|form))",
               "MongoDB query fed with a request object", "high", "CWE-943",
               "Passing the request object into a query lets an attacker send {\"$ne\": null} "
               "or {\"$gt\": \"\"} and bypass the check entirely.",
               "Extract the expected field and cast it to a string before querying."),
        ],
    },
    "llm-ai": {
        "title": "AI / LLM application risks",
        "exts": {"cs", "go", "java", "js", "jsx", "mjs", "php", "py", "rb", "ts", "tsx"},
        "checks": [
            _c(r"(?i)(exec|eval|Function\s*\(|subprocess|os\.system|shell_exec)[^\n]{0,80}(response|reply|answer|completion|ai_?output|model_?output|llm_?output|generated)",
               "Model output executed as code or a shell command", "high", "CWE-94",
               "Text produced by a language model is passed to code execution. Whoever can steer "
               "the prompt (the user, or poisoned retrieved documents) controls the command that runs.",
               "Never execute model output. Parse it against a strict schema, allow-list the "
               "actions it may request, and confirm anything destructive with the user."),
            _c(r"(?i)(innerHTML|dangerouslySetInnerHTML|document\.write|\.html\s*\()[^\n]{0,80}(response|completion|ai_?output|model_?output|llm)",
               "Model output rendered as HTML", "high", "CWE-79",
               "The model's answer is inserted into the page as markup. A prompt-injected answer "
               "becomes stored script in every visitor's browser.",
               "Render model output as plain text, or sanitise it with a strict HTML allow-list "
               "before insertion."),
            _c(r"(?i)(tool_?call|function_?call|run_tool|execute_tool|call_tool)[^\n]{0,120}(\+|f[\"']|\$\{)",
               "Prompt text concatenated into a tool call", "medium", "CWE-74",
               "User or model text is glued into the arguments of a tool (shell, database, API) "
               "by string building, so separators in the text change what the tool does.",
               "Pass arguments as structured values, never by string concatenation, and validate "
               "every argument against the tool's schema before running it."),
            _c(r"sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}",
               "AI provider API key hardcoded in source", "critical", "CWE-798",
               "An OpenAI or Anthropic key sits in the code. Anyone with the repository can spend "
               "your billing quota and impersonate your application to the provider.",
               "Revoke the key at the provider, load the replacement from the environment on the "
               "server only, and never ship it in a client bundle."),
            _c(r"(?i)while\s*\(?\s*(true|True|1)\s*\)?[^\n]{0,160}(agent|llm|completion|chat)",
               "Unbounded agent loop around model calls", "medium", "CWE-400",
               "An agent loop keeps calling the model until it decides to stop. A crafted prompt "
               "can run it forever and turn your API bill into a denial of service.",
               "Cap iterations, tokens and wall-clock time per request, and refuse work beyond the cap."),
            _c(r"(?i)system_?prompt[^\n]{0,80}(res\.|return|jsonify|throw|raise|console\.|print\()",
               "System prompt sent to the client or an error path", "low", "CWE-200",
               "The system prompt (your instructions, tools and secrets) reaches a response or an "
               "error message, handing attackers a map of how to steer the model.",
               "Keep the system prompt server-side only; return errors without prompt content."),
        ],
    },
    "prototype-pollution": {
        "title": "Prototype pollution and unsafe deep merges",
        "exts": {"cjs", "htm", "html", "js", "jsx", "mjs", "ts", "tsx"},
        "checks": [
            _c(r"\[\s*['\"]__proto__['\"]\s*\]\s*=",
               "Direct __proto__ assignment", "high", "CWE-1321",
               "Writing to __proto__ changes the object's prototype for every object in the process, "
               "which lets an attacker reprograms behaviour or bypass checks everywhere.",
               "Reject __proto__, constructor and prototype keys in user-supplied objects before merging."),
            _c(r"(?i)(merge|deepmerge|extend|defaultsDeep|setWith|assign)[^\n]{0,60}(req\.body|req\.params|req\.query|body|input|user_?data|JSON\.parse)",
               "Deep merge of untrusted input", "high", "CWE-1321",
               "User-controlled JSON is deep-merged into application objects. Crafted keys such as "
               "__proto__ pollute every object and can turn off security checks.",
               "Validate and pick allowed fields explicitly before merging; never merge raw request bodies."),
            _c(r"constructor\s*\[\s*['\"]prototype['\"]\s*\]\s*=",
               "Write through constructor.prototype", "high", "CWE-1321",
               "Assigning through constructor.prototype is the classic prototype-pollution payload "
               "shape; it rewrites defaults for all objects.",
               "Block constructor.prototype paths in untrusted keys and freeze prototypes where possible."),
            _c(r"Object\.assign\s*\([^,]+,[^\n]{0,80}(JSON\.parse|req\.body|params|query)",
               "Object.assign over parsed user JSON", "medium", "CWE-1321",
               "Object.assign copies attacker-chosen keys (including __proto__) onto a shared target.",
               "Copy only an explicit allow-list of fields from parsed input."),
        ],
    },
    "mobile": {
        "title": "Mobile app (Android / iOS) risks",
        "exts": {"java", "kt", "kts", "m", "mm", "plist", "swift", "xml"},
        "checks": [
            _c(r"addJavascriptInterface\s*\(",
               "Android WebView JavaScript bridge exposed", "high", "CWE-925",
               "A Java object is given to web page script. Any page loaded in the WebView (or injected "
               "into it) can call these methods with the app's privileges.",
               "Remove the bridge where possible; if needed, pin the loaded origins, annotate with "
               "@JavascriptInterface and re-check every call."),
            _c(r"setJavaScriptEnabled\s*\(\s*true\s*\)",
               "WebView JavaScript enabled", "medium", "CWE-79",
               "Script is enabled inside the WebView, so any XSS or hostile page becomes native-app code execution paths.",
               "Load only trusted origins, enable JS only when required, and never bridge it to native APIs."),
            _c(r"android:usesCleartextTraffic\s*=\s*[\"']true[\"']|NSAllowsArbitraryLoads",
               "Cleartext HTTP allowed app-wide", "medium", "CWE-319",
               "The app permits unencrypted HTTP, so tokens and personal data can be read or changed "
               "by anyone on the network path.",
               "Require HTTPS everywhere and pin certificates for API hosts."),
            _c(r"android:exported\s*=\s*[\"']true[\"']",
               "Component exported to other apps", "medium", "CWE-862",
               "An exported activity, service or receiver can be started by any other app on the device, "
               "bypassing your in-app permission checks.",
               "Export only what other apps truly need, and enforce signature-level permissions on the rest."),
            _c(r"(?i)userContentController[^\n]{0,80}add\s*\(",
               "WKWebView message handler reachable from web content", "medium", "CWE-79",
               "A native message handler installed in the WebView trusts messages from web content, so "
               "a hostile page can drive native behaviour.",
               "Validate the origin and payload of every message before acting on it."),
        ],
    },
    "desktop-apps": {
        "title": "Desktop app (Electron / Tauri) risks",
        "exts": {"cjs", "htm", "html", "js", "jsx", "mjs", "ts", "tsx"},
        "checks": [
            _c(r"nodeIntegration\s*:\s*true",
               "Renderer has full Node integration", "high", "CWE-668",
               "Page script gets Node access, so any XSS in the window is full operating-system code execution.",
               "Keep nodeIntegration off and expose only narrow, validated APIs through a preload script."),
            _c(r"contextIsolation\s*:\s*false",
               "Context isolation disabled", "medium", "CWE-668",
               "Without context isolation, preload code and page code share one world and page script can reach privileged APIs.",
               "Enable context isolation and pass a small explicit bridge to the renderer."),
            _c(r"shell\.openExternal\s*\([^\n]{0,80}(url|link|href|input|target)",
               "User-supplied URL opened by the OS", "high", "CWE-601",
               "A URL from the page or a link is handed to the operating system handler, which can launch "
               "other applications or custom protocols with attacker-chosen arguments.",
               "Parse the URL, allow-list https/http schemes and hosts, and confirm before opening."),
            _c(r"(?i)(webSecurity|enableRemoteModule)\s*:\s*false|disablewebsecurity|--disable-web-security",
               "Web security features disabled", "high", "CWE-319",
               "The renderer runs with web security off, removing same-origin protections between your UI and the network.",
               "Re-enable web security; fix the underlying CORS or loading problem instead."),
            _c(r"ipcMain\.(on|handle)\s*\(",
               "IPC handler exposed to the renderer", "low", "CWE-862",
               "Every ipcMain handler is reachable from renderer script. Each one must treat its arguments "
               "as hostile and validate them before acting.",
               "Validate sender and arguments in every handler; never pass renderer input to shell, fs or eval."),
        ],
    },
    "game-engines": {
        "title": "Game engine (Unity / Unreal / Godot) risks",
        "exts": {"cpp", "cs", "gd", "gdscript", "h", "hpp", "js"},
        "checks": [
            _c(r"Assembly\.Load(?:FromFile|From)?\s*\(",
               "Managed assembly loaded at runtime", "high", "CWE-426",
               "Code is loaded from a file or byte array at runtime. If that file can come from a mod, a "
               "download or a save, loading it is code execution.",
               "Load only signed, expected assemblies from trusted locations and verify signatures."),
            _c(r"AssetBundle\.LoadFromFile\s*\(",
               "Asset bundle loaded from disk path", "medium", "CWE-502",
               "Serialized asset bundles are parsed from a path. A crafted bundle from a mod or download "
               "reaches the deserializer with full trust.",
               "Load bundles only from trusted sources and prefer memory-safe, schema-checked formats."),
            _c(r"\bOS\.execute\s*\(",
               "OS command executed from script", "medium", "CWE-78",
               "GDScript runs an operating-system command. Any script or mod that reaches this line controls the machine.",
               "Never pass user or mod input to OS.execute; allow-list exact commands if it is unavoidable."),
            _c(r"(?i)\b(cheat|cheats|god_?mode|noclip|fly_?mode)\b[^\n]{0,30}[:=]\s*(true|1|enabled)",
               "Cheat / debug capability enabled", "medium", "CWE-489",
               "A cheat or debug flag is switched on in shipped code, giving any player who finds it "
               "unlimited powers in your game and economy.",
               "Compile cheat paths out of release builds and gate them behind server-side checks."),
            _c(r"(?i)(setcurrency|setcoins|addcurrency|addcoins|setscore)\s*\([^\n]{0,60}(player|client|local|input|value\s*\))",
               "Economy value set from the client", "high", "CWE-472",
               "Balances, currency or scores are set from values the client supplies. A modified client "
               "simply tells the truth it wants (free currency, fake leaderboards).",
               "Compute and verify economy values on the server; treat client numbers as display only."),
        ],
    },
    "smart-contracts": {
        "title": "Smart contract (Solidity / EVM) risks",
        "exts": {"sol"},
        "checks": [
            _c(r"tx\.origin\s*==",
               "Authorization decided by tx.origin", "high", "CWE-862",
               "tx.origin is the transaction initiator, not the calling contract. A phishing contract "
               "the owner calls will satisfy tx.origin == owner and drain the vault.",
               "Authorise with msg.sender plus role checks; never use tx.origin for access control."),
            _c(r"\.delegatecall\s*\(\s*[a-zA-Z_][\w.]*",
               "delegatecall target is a variable", "high", "CWE-829",
               "delegatecall executes foreign code with this contract's storage and balance. A variable "
               "target lets whoever sets it rewrite balances and ownership.",
               "Pin delegatecall targets to immutable audited implementations behind a timelock/multisig."),
            _c(r"\bselfdestruct\s*\(",
               "selfdestruct present in contract", "medium", "CWE-477",
               "selfdestruct destroys the contract and force-sends its ether. If this function is reachable "
               "by the wrong caller, the contract and its funds are gone.",
               "Gate destruction behind multisig + timelock, or remove selfdestruct entirely."),
            _c(r"(?:blockhash|block\.timestamp|block\.number)[^\n]{0,80}(?:%|random|rand|winner|shuffle|pick)",
               "Block values used as randomness", "medium", "CWE-337",
               "Block hashes and timestamps are public and miner-influenceable, so lotteries, raffles and "
               "game outcomes built on them can be rigged by whoever orders transactions.",
               "Use a verifiable randomness oracle (VRF) for anything that decides value."),
            _c(r"approve\s*\([^,]+,\s*(?:type\(uint256\)\.max|2\s*\*\s*\*\s*256|MAX_UINT)",
               "Unlimited token approval granted", "medium", "CWE-770",
               "Approving type(uint256).max hands the spender permanent, unlimited access to this "
               "contract's tokens - one compromised spender drains everything, forever.",
               "Approve only the exact amount needed, and reset allowances when no longer required."),
            _c(r"unchecked\s*\{",
               "unchecked arithmetic block", "low", "CWE-191",
               "unchecked{} disables overflow/underflow checks. Fine for gas, but any accounting inside "
               "must be proven overflow-safe or balances wrap silently.",
               "Keep unchecked blocks to provably-safe loops; add explicit bounds checks elsewhere."),
        ],
    },
    "browser-extensions": {
        "title": "Browser extension (manifest) risks",
        "exts": {"json", "js", "ts", "jsx", "html"},
        "checks": [
            _c(r"<all_urls>|\*://\*/\*",
               "Extension requests every-site host permission", "medium", "CWE-359",
               "All-URLs host permission lets this extension read and modify every page the user visits - "
               "the permission store reviewers and attackers both focus on first.",
               "Request only the origins you need; prefer activeTab for on-demand access."),
            _c(r"externally_connectable",
               "Extension accepts messages from websites", "low", "CWE-862",
               "externally_connectable opens a channel from any website (unless matches is pinned) into "
               "extension pages with privileged APIs.",
               "Pin matches to your own domains and validate every incoming message."),
            _c(r"webRequestBlocking",
               "Blocking webRequest interception permission", "low", "CWE-691",
               "Blocking webRequest can rewrite any response the browser receives; stores scrutinise it "
               "because the same power undoes HTTPS protections on behalf of pages.",
               "Use declarativeNetRequest for blocking/redirect rules instead."),
            _c(r"matches[^\n]{0,80}(?:<all_urls>|\*://\*/\*)",
               "Content script injected into every page", "medium", "CWE-359",
               "A content script matching <all_urls> runs on banking, email and every sensitive origin, "
               "where any bug becomes credential theft.",
               "Restrict matches to the sites the feature truly needs."),
            _c(r"nativeMessaging",
               "Extension bridges to a native host program", "low", "CWE-862",
               "nativeMessaging lets web-originated code drive a local executable through the extension - "
               "the bridge code must treat all input as hostile.",
               "Validate native-host messages strictly and keep the native binary's surface minimal."),
            _c(r"unsafe-eval",
               "unsafe-eval in extension Content Security Policy", "low", "CWE-95",
               "unsafe-eval re-enables eval/Function in extension pages, removing the CSP protection MV3 relies on.",
               "Remove unsafe-eval; refactor to compiled templates without dynamic code."),
        ],
    },
    "cms-apps": {
        "title": "CMS application (WordPress etc.) risks",
        "exts": {"php"},
        "checks": [
            _c(r"wp_ajax_nopriv_",
               "WordPress AJAX handler open to logged-out users", "high", "CWE-862",
               "wp_ajax_nopriv_ exposes the handler to unauthenticated visitors. Anything it trusts "
               "(IDs, prices, file paths) is attacker-controlled by default.",
               "Require login (wp_ajax_) or add capability checks + nonces and strict input validation."),
            _c(r"admin_post_nopriv_",
               "WordPress admin-post handler open to logged-out users", "high", "CWE-862",
               "admin_post_nopriv_ accepts unauthenticated POSTs - writes, deletes and uploads become "
               "public endpoints without nonce and capability checks.",
               "Verify wp_verify_nonce and current_user_can() before doing anything stateful."),
            _c(r"eval\s*\(\s*base64_decode",
               "eval() of base64-decoded PHP (dropper shape)", "high", "CWE-95",
               "base64 into eval is the webshell/dropper signature: the executed code is invisible at review time.",
               "Remove it; if a template truly needs code, store it as reviewed PHP files."),
            _c(r"create_function\s*\(",
               "create_function() builds code from strings", "high", "CWE-94",
               "create_function is eval with a nicer name - its arguments become executed PHP.",
               "Replace with an anonymous function or a named callable."),
            _c(r"(?:include|require|eval|unserialize)\s*\(?\s*\$_REQUEST",
               "Request input flows into include/eval/unserialize", "high", "CWE-98",
               "Feeding $_REQUEST into include/eval/unserialize hands file inclusion, code execution or "
               "object injection to anyone who can send a request.",
               "Never pass request data to these sinks; allow-list file/action names instead."),
            _c(r"unserialize\s*\(\s*base64_decode",
               "unserialize() of base64 request data", "high", "CWE-502",
               "unserialize() on decoded request bytes triggers PHP object injection through gadget chains in any loaded class.",
               "Switch the payload to JSON; unserialize only data you produced and integrity-protected."),
        ],
    },
    "ui-quality": {
        "title": "Interface quality and accessibility basics",
        "exts": {"html", "htm", "tsx", "jsx", "vue", "svelte", "astro", "ejs", "hbs", "twig", "cshtml", "razor", "erb", "php"},
        "checks": [
            _c(r"(?i)<img\b(?![^>]*\balt\s*=)[^>]*>", "Image without alt text", "low", "CWE-707",
               "An image with no alt attribute is invisible to screen readers and shows nothing useful when it fails to load.",
               "Add alt text describing the image, or alt='' if it is purely decorative."),
            _c(r"(?i)<html\b(?![^>]*\blang\s*=)[^>]*>", "Document without lang attribute", "low", "CWE-707",
               "Without lang, assistive technology pronounces the page in the wrong language voice and translation tools cannot help the user.",
               "Add lang='en' (or the page's actual language) to the <html> tag."),
            _c(r"(?i)href\s*=\s*[\"'](?:#|javascript:|/#)[\"']", "Placeholder link (href='#' or javascript:)", "low", "CWE-707",
               "A link that goes nowhere dumps keyboard and screen-reader users at the top of the page and reads as unfinished product.",
               "Point the link at its real destination, or use a <button> for script-only actions."),
            _c(r"(?i)<(div|span)\b[^>]*\sonclick\s*=", "Clickable <div>/<span> instead of a button", "medium", "CWE-707",
               "A div with onclick cannot be tabbed to, has no keyboard activation and no accessible name - it looks clickable and is not operable.",
               "Use a real <button> or <a>; reserve divs for layout."),
            _c(r"(?i)<iframe\b(?![^>]*\btitle\s*=)[^>]*>", "Embedded frame without a title", "low", "CWE-707",
               "Untitled iframes are announced as anonymous frames by screen readers; users cannot tell what is embedded or why.",
               "Give every iframe a descriptive title attribute."),
            _c(r"(?i)<input\b(?![^>]*aria-label)(?![^>]*aria-labelledby)[^>]*\bplaceholder\s*=", "Input relies on placeholder text without an aria-label", "low", "CWE-707",
               "Placeholder text disappears as soon as the user types and is not reliably announced as the field's name - it is a hint, not a label.",
               "Add a persistent <label> (or aria-label) for every input; keep placeholder as a format hint only."),
        ]
    },
    "timing-attacks": {
        "title": "Timing attacks on secret comparison",
        "exts": PY_WEB | {"c", "cpp", "h", "rs", "kt", "swift", "scala"},
        "checks": [
            _c(r"(?i)\b(password|passwd|pwd|secret|token|api_?key|auth_token|hmac|signature|digest|otp|pin|hash)\b[\w$.\[\]'\"]{0,30}\s*(===|!==|==|!=)(?!=)",
               "Secret compared with == / ===", "medium", "CWE-208",
               "String equality returns as soon as bytes differ, so response timing leaks how many leading bytes of the secret were correct — byte by byte, an attacker can recover tokens, hashes and passwords.",
               "Compare secrets in constant time: hmac.compare_digest (Python), crypto.timingSafeEqual (Node), MessageDigest.isEqual (Java)."),
            _c(r"(?i)(===|!==|==|!=)\s*[\w$.]*(password|secret|token|api_?key|otp|hmac|signature|digest|hash)",
               "Secret compared with == / === (operand on the right)", "medium", "CWE-208",
               "Equality checks short-circuit on the first differing byte, leaking the secret through timing one byte at a time.",
               "Use a constant-time comparison (compare_digest / timingSafeEqual / hashes.equal) for every secret check."),
            _c(r"(?i)\b(token|secret|password|hash|signature|hmac)\b[\w$]*\s*\.\s*(equals|equalsIgnoreCase)\s*\(",
               "Secret compared with .equals()", "medium", "CWE-208",
               "String.equals short-circuits at the first mismatch, so timing reveals the secret prefix byte by byte.",
               "Use MessageDigest.isEqual or a constant-time comparator for secret values."),
        ]
    },
    "redos": {
        "title": "ReDoS: regexes attackers can stall",
        "exts": PY_WEB | {"pl", "pm", "r"},
        "checks": [
            _c(r"(?i)(?:new\s+RegExp|RegExp)\s*\(\s*[^)\n]*(?:req\.|request\.|params|query|input|body|user|payload)",
               "User input compiled into a regular expression", "high", "CWE-1333",
               "Building a regex from request data lets an attacker supply a pattern engineered for catastrophic backtracking — one request can pin a CPU core for minutes.",
               "Never compile user input as a regex. Use fixed patterns with validated parameters, or escaped literal searches."),
            _c(r"(?i)\bre\.(?:compile|match|search|fullmatch|finditer|sub)\s*\(\s*[^)\n]*(?:request|input|param|query|body|payload|user)",
               "User input compiled into a Python regex", "high", "CWE-1333",
               "re.compile/search over attacker-controlled patterns enables catastrophic backtracking (ReDoS) with a single crafted request.",
               "Use constant patterns; validate or escape user data before it reaches the regex engine."),
            _c(r"\((?:\?:)?[^()\n\\]*(?:\+|\*|\{)[^()\n\\]*\)\s*(?:\+|\*|\{)",
               "Regex with nested quantifiers (catastrophic backtracking)", "high", "CWE-1333",
               "A quantified group containing its own quantifier — (a+)+, (\\w+\\s?)* — explodes exponentially on near-matching input. Attackers craft exactly that input.",
               "Rewrite without nested quantifiers (use possessive quantifiers/atomic groups where supported) and test against long near-miss strings."),
        ]
    },
    "clickjacking": {
        "title": "Clickjacking and frame embedding",
        "exts": WEB_ALL,
        "checks": [
            _c(r"<iframe\b(?![^>]*\bsandbox\b)",
               "iframe without a sandbox attribute", "medium", "CWE-1021",
               "An unsandboxed iframe can run scripts, submit forms and follow redirects in its own origin context; embedding hostile or compromised frames inherits that power.",
               "Add sandbox with only the tokens the frame truly needs (e.g. sandbox=\"allow-scripts\")."),
            _c(r"(?i)frame-ancestors\s+[^;'\"]*\*",
               "CSP frame-ancestors allows framing by any site", "medium", "CWE-1021",
               "frame-ancestors * lets any website embed this page in a frame — the classic setup for clickjacking UI-redress attacks.",
               "Restrict frame-ancestors to 'self' or the specific origins that must embed you."),
            _c(r"(?i)X-Frame-Options[^\\n]{0,60}(ALLOWALL|ALLOW-FROM)",
               "X-Frame-Options permits framing (ALLOWALL / ALLOW-FROM)", "medium", "CWE-1021",
               "ALLOWALL/ALLOW-FROM disables frame protection, leaving the page open to clickjacking overlays.",
               "Send X-Frame-Options: DENY (or SAMEORIGIN) and the CSP equivalent frame-ancestors 'self'."),
        ]
    },
    "oauth-oidc": {
        "title": "OAuth / OIDC flow flaws",
        "exts": WEB_ALL,
        "checks": [
            _c(r"(?i)response_type\s*=\s*['\"][^'\"]*\btoken\b",
               "Implicit flow requested (response_type includes token)", "high", "CWE-359",
               "The implicit flow returns access tokens in the URL (browser history, Referer headers, logs) where they leak easily. Modern guidance forbids it for new clients.",
               "Use the authorization-code flow with PKCE; never request tokens via response_type=token."),
            _c(r"[?&](?:access_token|id_token)\s*=",
               "Access/id token placed in a URL query string", "medium", "CWE-359",
               "Tokens in URLs land in browser history, proxy and server logs, analytics, and Referer headers sent to third parties.",
               "Carry tokens in the Authorization header or POST body, never in the query string."),
            _c(r"(?i)redirect_uri[^\\n]{0,80}(req\.|request\.|headers?\[[^\]]*(?:host|referer)|getHeader)",
               "redirect_uri built from request data", "high", "CWE-601",
               "Deriving redirect_uri from Host/Referer/request input lets an attacker steer the authorization code or token to a domain they control.",
               "Send a fixed redirect_uri from an allowlist of pre-registered URIs; never build it from request data."),
            _c(r"(?i)grant_type\s*=\s*['\"]password['\"]",
               "Resource-owner password grant used", "medium", "CWE-287",
               "The password grant forces the client to collect raw user passwords, defeating MFA and phishing resistance and training users to hand over credentials.",
               "Move to authorization-code + PKCE (or device flow for constrained clients)."),
        ]
    },
    "postmessage": {
        "title": "postMessage origin validation",
        "exts": JS_WEB | {"html", "htm"},
        "checks": [
            _c(r"addEventListener\(\s*['\"]message['\"]",
               "Message event listener (verify event.origin in the handler)", "high", "CWE-346",
               "Any window or iframe can postMessage this page. Unless the handler checks event.origin (and source), attacker content can drive the handler with forged data.",
               "Check event.origin against an explicit allowlist before trusting event.data; ignore everything else."),
            _c(r"\.postMessage\([^)\n]*['\"]\*['\"]",
               "postMessage sent with wildcard targetOrigin '*'", "high", "CWE-862",
               "With '*', the message — often containing tokens or user data — is delivered to whatever window/iframe ends up as the recipient, including a malicious opener.",
               "Pass the exact target origin (location.origin or the partner's origin) instead of '*'."),
            _c(r"(?i)\.postMessage\([^)\n]*(token|secret|password|credential|api_?key)",
               "Sensitive value sent via postMessage", "medium", "CWE-359",
               "Secrets sent with postMessage can be intercepted by any script in the recipient frame or a navigated-away replacement frame.",
               "Don't post credentials to frames; if unavoidable, pin the exact origin and keep the payload minimal."),
        ]
    },
    "token-storage": {
        "title": "Tokens stored in web-accessible storage",
        "exts": JS_WEB | {"html", "htm"},
        "checks": [
            _c(r"(?i)(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\([^)\n]*(token|jwt|auth|session|secret|password|credential|api_?key)",
               "Auth token/secret written to web storage", "high", "CWE-922",
               "localStorage/sessionStorage are readable by every script on the origin — one XSS flaw turns stored tokens into full account takeover, and they never expire on their own.",
               "Keep sessions in HttpOnly, Secure, SameSite cookies the page's JS cannot read; shorten token lifetimes."),
            _c(r"(?i)(?:localStorage|sessionStorage)\s*\[[^\]\n]*(token|jwt|auth|session|secret|password)",
               "Auth token/secret in web storage (bracket form)", "medium", "CWE-922",
               "Bracket-access web storage has the same exposure: any injected script can read the token straight out.",
               "Move the token to an HttpOnly cookie; keep only non-sensitive UI state in web storage."),
            _c(r"(?i)document\.cookie\s*=\s*[^;\n]*(token|jwt|session|auth)",
               "Session/token cookie set from JavaScript", "medium", "CWE-1004",
               "Cookies set via document.cookie cannot be HttpOnly, so any XSS reads the session token; they are also easy to set without Secure/SameSite.",
               "Set session cookies from the server with HttpOnly; Secure and SameSite=Lax/Strict."),
            _c(r"(?i)indexedDB[^\\n]{0,80}(token|secret|password|credential)",
               "Secret handled with IndexedDB", "low", "CWE-922",
               "IndexedDB content is readable by all same-origin scripts and persists on disk; storing secrets there widens exposure beyond the session.",
               "Avoid persisting secrets client-side; if offline sync needs them, encrypt with a non-extractable CryptoKey."),
        ]
    },
    "load-resilience": {
        "title": "Load, pressure and resilience behaviour",
        "exts": PY_WEB | {"rs", "c", "cpp", "h"},
        "checks": [
            _c(r"http\.ListenAndServe(?:TLS)?\s*\(",
               "Go HTTP server started with no timeouts (Slowloris surface)", "medium", "CWE-400",
               "ListenAndServe serves with a bare http.Server: no ReadHeaderTimeout, ReadTimeout or WriteTimeout, so slow-drip clients can hold connections and goroutines forever.",
               "Serve via &http.Server{ReadHeaderTimeout, ReadTimeout, WriteTimeout, IdleTimeout} with values your slowest legitimate client can meet."),
            _c(r"Executors\.newCachedThreadPool\s*\(",
               "Unbounded cached thread pool", "medium", "CWE-400",
               "A cached pool creates threads on demand with no ceiling; a load spike (or an attacker manufacturing one) converts traffic into thread and memory exhaustion.",
               "Bound the pool: newFixedThreadPool(n) or a ThreadPoolExecutor with a bounded queue and rejection policy."),
            _c(r"ThreadPoolExecutor\s*\(\s*\)",
               "ThreadPoolExecutor with default (unbounded) workers", "medium", "CWE-400",
               "ThreadPoolExecutor() without max_workers defaults to min(32, cpu+4) threads today but pins an implicit, unreviewed capacity; submitted work queues without bound behind it.",
               "Pass explicit max_workers and queue bounds you have load-tested; monitor queue depth."),
            _c(r"\b(?:Queue|PriorityQueue|LifoQueue)\s*\(\s*\)",
               "Unbounded in-memory queue", "low", "CWE-400",
               "A queue with no maxsize grows until the process is OOM-killed whenever producers run even slightly ahead of consumers.",
               "Give the queue a maxsize and define backpressure behaviour when it fills (block with timeout, shed, or spill)."),
            _c(r"requests\.(?:get|post|put|delete|patch|head|request)\s*\((?![^)]*timeout)",
               "HTTP request with no timeout on the call line", "medium", "CWE-400",
               "A dependency that stalls will stall this thread forever; under load, stalled workers accumulate until the service stops answering anyone.",
               "Pass timeout=(connect, read) to every outbound request and handle the timeout as a defined error path."),
            _c(r"create_connection\s*\((?![^)]*timeout)",
               "Raw socket connection with no timeout", "medium", "CWE-400",
               "create_connection without a timeout blocks indefinitely on an unresponsive peer — the classic way a slow dependency cascades into a full outage.",
               "Pass timeout= and design the reconnect/backoff path around it."),
        ]
    },
    "idor-ownership": {
        "title": "Object-level authorization (IDOR / BOLA)",
        "exts": PY_WEB,
        "checks": [
            _c(r"(?i)(?:findById|findOne|findUnique|get_object_or_404|objects\.(?:get|filter)|getObject)\s*\([^)]*(?:req\.params|request\.|params\.|args\.get|id\s*=\s*[^)]*(?:req|request|params))",
               "Object fetched by a user-supplied id", "high", "CWE-639",
               "Fetching by the id alone, with no owner/tenant predicate visible, is the IDOR shape: change the id, read someone else's record. The fix is scoping the query to the caller.",
               "Add the ownership predicate to the query itself: findOne({ id, ownerId: currentUser.id }) — authorisation in the lookup, not a hope afterwards."),
            _c(r"(?i)where\s+id\s*=\s*['\"][^'\"]*['\"]\s*\+",
               "Row fetched by concatenated id", "high", "CWE-639",
               "A WHERE id built by string concatenation from request data is both injection-prone and object-level-authorisation-free: ids are enumerable and unscoped.",
               "Bind the id as a parameter and add the owner/tenant predicate (WHERE id = ? AND owner_id = ?)."),
            _c(r"(?i)objects\.(?:filter|get)\s*\([^)]*\bid\s*=",
               "ORM lookup filtered by id only", "medium", "CWE-639",
               "Filtering by id alone returns the object to whoever asks; without an owner filter in the same query, enumeration of ids is full cross-account access.",
               "Chain the owner scope: objects.filter(id=..., owner=current_user) (and let the ORM enforce it everywhere)."),
        ]
    },
}

# ------------------------------------------------------------- file-level
#
# Checks that look at the whole file: (match filename regex OR predicate,
# title, severity, cwe, why, fix, line_hint). line_hint is a regex used to
# locate the reported line; when it is None the finding lands on line 1.

FILE_CHECKS: list[dict] = [
    {
        "name": "env-file",
        "filename": r"(^|/)\.env(\.[\w-]+)?$",
        "skip_name": r"\.(example|sample|template|dist)$",
        "title": ".env file committed to the repository",
        "severity": "critical",
        "cwe": "CWE-798",
        "why": "Environment files hold live credentials — database passwords, API keys, token "
               "secrets. Committed to the repository they leak to everyone with access.",
        "fix": "Remove it from the repository and git history, rotate every secret it held, and "
               "commit only an .env.example with empty values.",
        "line_hint": None,
    },
    {
        "name": "private-key-file",
        "filename": r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(pem|key|p12|pfx)$",
        "skip_name": r"\.(example|pub)$",
        "title": "Private key file in the repository",
        "severity": "critical",
        "cwe": "CWE-798",
        "why": "A private key file ships with the code. Anyone with a copy can authenticate as "
               "your servers and decrypt your traffic.",
        "fix": "Delete the key from the repository and history, generate a new one and keep "
               "private keys outside version control.",
        "line_hint": None,
    },
    {
        "name": "dockerfile-root",
        "filename": r"(^|/)Dockerfile(\.[\w-]+)?$",
        "skip_name": r"$^",
        "predicate": lambda text: "FROM" in text.upper() and not re.search(r"(?im)^\s*USER\s+\S+", text),
        "title": "Docker image never leaves root",
        "severity": "medium",
        "cwe": "CWE-250",
        "why": "No USER instruction means the container runs everything as root, so any code "
               "execution bug starts with maximum power inside the container.",
        "fix": "Add a non-root user (useradd) and a USER instruction before the entrypoint.",
        "line_hint": r"(?im)^\s*FROM\b",
    },
    {
        "name": "k8s-secret-literal",
        "filename": r"\.(yaml|yml)$",
        "skip_name": r"$^",
        "predicate": lambda text: bool(re.search(r"(?i)kind:\s*Secret", text))
        and bool(re.search(r"(?i)stringData:\s*\n\s*\w+:\s*\S+", text)),
        "title": "Kubernetes Secret with literal values in the repository",
        "severity": "high",
        "cwe": "CWE-798",
        "why": "The Secret manifest contains the actual secret values in plain text, so every "
               "reader of the repository has them.",
        "fix": "Use a sealed secret, external secret store or a secrets operator, and rotate "
               "the exposed values.",
        "line_hint": r"(?i)stringData:",
    },
    {
        "name": "docker-compose-privileged",
        "filename": r"(^|/)docker-compose[\w.-]*\.(yaml|yml)$",
        "skip_name": r"$^",
        "predicate": lambda text: bool(re.search(r"(?i)privileged\s*:\s*true", text)),
        "title": "docker-compose runs a privileged container",
        "severity": "critical",
        "cwe": "CWE-250",
        "why": "Privileged containers share nearly all host capabilities. Any breakout gives "
               "full control of the machine.",
        "fix": "Remove privileged: true and add only the specific capabilities the service "
               "needs.",
        "line_hint": r"(?i)privileged\s*:\s*true",
    },
    {
        "name": "login-no-ratelimit",
        "filename": r"\.(py|js|ts|jsx|tsx|php|rb|go|java)$",
        "skip_name": r"$^",
        "predicate": lambda text: bool(re.search(r"(?i)(login|signin|sign-in)", text))
        and bool(re.search(r"(?i)(@app\.route|@router|router\.(post|get)|@PostMapping|@GetMapping)", text))
        and not re.search(r"(?i)(ratelimit|rate_limit|limiter|throttle|slowdown|express-rate-limit|flask-limiter)", text),
        "title": "Authentication endpoints with no rate limiting in this file",
        "severity": "medium",
        "cwe": "CWE-307",
        "why": "This file defines authentication routes and no rate limiter appears anywhere in "
               "it, so passwords can be brute-forced at full speed.",
        "fix": "Add per-IP and per-account rate limiting with increasing delays to every login "
               "and reset endpoint.",
        "line_hint": r"(?i)(login|signin|sign-in)",
    },
]

# ------------------------------------------------------------- classification
#
# The words in each agent's lens and each subagent's focus are mapped to the
# categories they cover. Keyword rules run in order; every agent ends up with
# at least one real category, so the whole roster does real work.

_LENS_KEYWORDS: list[tuple[str, str]] = [
    # (regex over the lens/focus text, category key)
    (r"(?i)sql|nosql|query|database|orm", "injection-sql"),
    (r"(?i)nosql|mongo|\$where", "nosql"),
    (r"(?i)command|shell|exec|eval|template engine|os command", "injection-command"),
    (r"(?i)code injection|expression language|server-side include", "injection-code"),
    (r"(?i)template injection|template engine|ssti|jinja|freemarker", "template-injection"),
    (r"(?i)xss|script|html rendering|innerhtml|v-html|dangerouslyset|dom sink|frontend framework", "xss"),
    (r"(?i)access control|idor|bola|ownership|authorization|function-level", "privilege"),
    (r"(?i)privilege|role|admin|impersonat|permission", "privilege"),
    (r"(?i)auth|session|login|token|password|mfa|brute|recovery|account", "auth-session"),
    (r"(?i)jwt|json web token", "jwt"),
    (r"(?i)secret|credential|api key|private key|default credential", "secrets"),
    (r"(?i)crypto|hash|ecb|tls|certificate|random|key use|cipher|key length", "crypto"),
    (r"(?i)deserial|pickle|yaml|unserialize|java object|json type", "deserialization"),
    (r"(?i)traversal|zip slip|symlink|file read|file write|outside the (intended )?folder", "path-traversal"),
    (r"(?i)ssrf|request forgery|metadata|dns rebinding|user-supplied url|open proxy", "ssrf"),
    (r"(?i)redirect|header injection|host header|cache poisoning", "open-redirect"),
    (r"(?i)upload|extension check|content type", "file-upload"),
    (r"(?i)csrf|samesite|state change|get side effect", "csrf"),
    (r"(?i)xxe|xml|billion laughs|svg", "xxe"),
    (r"(?i)mass assignment|over-posting|hidden form|field injection|schema", "mass-assignment"),
    (r"(?i)cloud|iac|bucket|iam|security group|terraform|kubernetes|docker|container", "cloud-config"),
    (r"(?i)supply chain|dependency|install hook|package source|ci script", "supply-chain"),
    (r"(?i)client bundle|source map|comment|public repository|frontend", "client-exposure"),
    (r"(?i)log|privacy|sensitive data|error page|analytics", "logging"),
    (r"(?i)error handling|stack trace|debug|verbose|information leak", "errors-debug"),
    (r"(?i)rate limit|abuse|captcha|exhaustion|resource", "rate-limit"),
    (r"(?i)business logic|price|amount|coupon|workflow|currency|rounding|payment|financial|refund|webhook|signature|replay|nonce|idempoten", "business-logic"),
    (r"(?i)email|notification|mail template|reset link", "email-injection"),
    (r"(?i)graphql|query depth|batching|introspection|api security", "graphql"),
    (r"(?i)websocket|real-time|message trust", "websocket"),
    (r"(?i)memory|native|buffer|integer|format string|ffi", "injection-code"),
    (r"(?i)tenant|multi-tenant|cross-account|shared cache", "privilege"),
    (r"(?i)cache|cdn|http|cors|cookie|vary", "headers-cors"),
    (r"(?i)admin-only|hidden route|flag", "privilege"),
    (r"(?i)unsafe default|demo code|production", "errors-debug"),
    (r"(?i)file permission|temp file", "path-traversal"),
    (r"(?i)deserial|unsafe parser", "deserialization"),
    (r"(?i)input trace|entry point|dangerous sink|trust boundar|encoding|bypass", "injection-sql"),
    (r"(?i)ownership|every id|sibling route", "privilege"),
    (r"(?i)resource exhaustion|missing limit|limit", "rate-limit"),
    (r"(?i)revocation|lifetime|replay", "auth-session"),
    (r"(?i)logging|error message|leaked data", "logging"),
    (r"(?i)webhook|callback|signature", "business-logic"),
    (r"(?i)step|workflow|skipped", "business-logic"),
    (r"(?i)cleanup|open fallback|error path", "errors-debug"),
    (r"(?i)cloud config|internal metadata", "cloud-config"),
    (r"(?i)mass assignment|schema", "mass-assignment"),
    (r"(?i)parser|xml", "xxe"),
    (r"(?i)ai[- ]?(generated|written|code)|code quality|placeholder|unfinished|slop|boilerplate|demo code|generated code", "ai-slop"),
    (r"(?i)llm|language model|prompt injection|model output|retrieval|rag pipeline", "llm-ai"),
    (r"(?i)prototype pollution|__proto__|deep merge|constructor\.prototype", "prototype-pollution"),
    (r"(?i)android|ios|iphone|webview|wkwebview|mobile app", "mobile"),
    (r"(?i)electron|tauri|desktop|preload|ipcMain|nodeintegration", "desktop-apps"),
    (r"(?i)unity|unreal|godot|game engine|asset bundle|mod dll", "game-engines"),
    (r"(?i)solidity|smart contract|\bweb3\b|\bevm\b|delegatecall|reentrancy", "smart-contracts"),
    (r"(?i)browser extension|chrome extension|content script|extension permission|manifest\.json", "browser-extensions"),
    (r"(?i)(accessibility|wcag|alt text|screen reader|keyboard navigat\w*|heading order|heading hierarchy|landmark|touch target|focus visible|focus order|interface quality|ui review|interface review|usability review|colour contrast|color contrast)", "ui-quality"),
    (r"(?i)(privacy-by-design|data protection review|gdpr|dsar|data subject request|subprocessor|cookie consent audit|consent (banner|flow|audit))", "client-exposure"),
    (r"(?i)\blegal\b|compliance|license attribution|attribution notice|terms of service", "client-exposure"),
    (r"(?i)wordpress|drupal|joomla|woocommerce|wp-ajax|cms plugin", "cms-apps"),
    (r"(?i)saml|oauth|oidc|single sign-on|sso flow", "auth-session"),
    (r"(?i)\biot\b|embedded device|firmware|mqtt|rtos|telemetry device", "secrets"),
    (r"(?i)firmware update|ota update|signed update|device provisioning", "supply-chain"),
    (r"(?i)timing attack|side[- ]channel|constant[- ]time|compare[_-]digest|timingSafeEqual", "timing-attacks"),
    (r"(?i)redos|regex denial|catastrophic backtracking|nested quantifier", "redos"),
    (r"(?i)clickjack|frame-ancestors|x-frame-options|ui redress|frame bust", "clickjacking"),
    (r"(?i)oauth|oidc|openid|pkce|authorization code|redirect_uri|implicit flow", "oauth-oidc"),
    (r"(?i)postmessage|window\.message|cross-origin messaging|targetorigin", "postmessage"),
    (r"(?i)localstorage|sessionstorage|indexeddb|token storage|web storage", "token-storage"),
    (r"(?i)\bload\b|\bpressure\b|scalab\w*|resilien\w*|backoff|thread pool|connection pool|graceful shutdown|health endpoint|throughput|saturation|capacity plan", "load-resilience"),
    (r"(?i)idor|bola|object-level|ownership check|owner scoping|cross-account access|row-level author", "idor-ownership"),
]

# Wave 24: two more supply-chain checks appended to the existing category.
# (curl|sh piping and :latest images are already covered in cloud-config.)
CATEGORIES["supply-chain"]["checks"].extend([
    _c(r'"[^"]+"\s*:\s*"latest"', "Dependency pinned to 'latest'", "medium", "CWE-1357",
       "A 'latest' dependency version means every install can silently pull different "
       "code than the code you reviewed.",
       "Pin the dependency to an exact version and commit the lockfile."),
    _c(r"git\+https://\S+@(?!\d+\.\d+\.\d+|[0-9a-f]{40})", "Dependency fetched from a moving git ref", "medium", "CWE-1357",
       "Installing from a git branch or short ref lets the upstream repository change "
       "your build inputs at any time.",
       "Pin git dependencies to a full commit SHA or a released version."),
])


_ALL_KEYS = list(CATEGORIES.keys())


def classify_lens(text: str) -> list[str]:
    """Map a lens or focus sentence to the categories it covers."""
    found: list[str] = []
    for pattern, key in _LENS_KEYWORDS:
        if key not in found and re.search(pattern, text or ""):
            found.append(key)
    return found or ["injection-sql", "xss", "auth-session"]


def categories_for_file(rel_path: str, text: str) -> list[str]:
    """The categories that apply to one file, most valuable first."""
    suffix = rel_path.rsplit(".", 1)[-1].lower() if "." in rel_path else ""
    name = rel_path.rsplit("/", 1)[-1].lower()
    out: list[str] = []

    def wanted(key: str) -> None:
        if key not in out:
            out.append(key)

    # Secrets and crypto matter in every file worth reading.
    wanted("secrets")
    if suffix in CODE_ALL:
        wanted("crypto")
    for key in CATEGORIES:
        if key in {"secrets", "crypto"}:
            continue
        exts = CATEGORIES[key]["exts"]
        if "*" in exts or suffix in exts:
            wanted(key)
    # Config-looking files get the cloud pass even without a known extension.
    if re.search(r"(?i)docker|compose|k8s|kube|terraform|\.tf$|helm|chart", name) and "cloud-config" not in out:
        out.append("cloud-config")
    return out


def file_level_findings(rel_path: str, text: str, first_line: int = 1) -> list[dict]:
    """Checks that look at the whole file rather than one line."""
    items: list[dict] = []
    name = rel_path.rsplit("/", 1)[-1].lower()
    for check in FILE_CHECKS:
        if not re.search(check["filename"], name if check["filename"].startswith("(^|/)") else rel_path, re.I):
            continue
        skip = check.get("skip_name")
        if skip and re.search(skip, name, re.I):
            continue
        predicate = check.get("predicate")
        if predicate is not None and not predicate(text):
            continue
        line = first_line
        hint = check.get("line_hint")
        if hint:
            match = re.search(hint, text)
            if match:
                line = first_line + text[: match.start()].count("\n")
        items.append({
            "line": line,
            "title": check["title"],
            "severity": check["severity"],
            "why": check["why"],
            "fix": check["fix"],
            "cwe": check["cwe"],
            "old": "",
        })
    return items


def review(path: str, body: str, first_line: int, category: str) -> list[dict]:
    """Run one category's checks over one chunk. Returns finding dicts."""
    items: list[dict] = []
    spec = CATEGORIES.get(category)
    lines = body.splitlines()
    if spec is not None:
        for offset, line in enumerate(lines):
            stripped = line.strip()
            # Security lenses skip comment lines (noise). The ai-slop lens is
            # the exception: its markers (TODOs, "rest of the code...", lorem
            # ipsum) usually live in comments, which is exactly the evidence.
            if not stripped or (category != "ai-slop"
                                and stripped.startswith(("#", "//", "*", "/*", "--", "rem "))):
                continue
            for check in spec["checks"]:
                if check["rx"].search(line):
                    items.append({
                        "line": first_line + offset,
                        "title": check["title"],
                        "severity": check["severity"],
                        "why": check["why"],
                        "fix": check["fix"],
                        "cwe": check["cwe"],
                        "old": stripped[:500],
                    })
                    break  # one finding per line per category keeps reports clean
    return items


def review_file(rel_path: str, text: str, first_line: int, categories: list[str]) -> list[dict]:
    """Run several categories plus file-level checks over a whole file."""
    items: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for category in categories:
        for item in review(rel_path, text, first_line, category):
            key = (item["line"], item["title"])
            if key not in seen:
                seen.add(key)
                item["category"] = category
                items.append(item)
    for item in file_level_findings(rel_path, text, first_line):
        key = (item["line"], item["title"])
        if key not in seen:
            seen.add(key)
            item["category"] = "file-level"
            items.append(item)
    return items


def category_title(key: str) -> str:
    spec = CATEGORIES.get(key)
    return spec["title"] if spec else "Deep analysis"


def category_keys() -> list[str]:
    return list(_ALL_KEYS)
