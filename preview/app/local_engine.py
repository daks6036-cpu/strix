"""Strix local engine - the same scan without Docker.

The full Strix agent runs its tools inside a Docker sandbox. When this machine
has no Docker, the app runs this module instead, so a scan still works:

* rule scan of the uploaded source (secrets, injection, weak crypto, ...),
* live HTTP check when the target is a URL,
* AI code review through the provider saved in Settings (LiteLLM),
* artifacts written in the Strix run format (``vulnerabilities.json``, one
  markdown file per finding, ``vulnerabilities.csv``, ``penetration_test_report.md``,
  ``run.json``, ``findings.sarif``).

It reuses the Strix report writers when they import, so a run made here opens in
the real Strix viewer.

Usage:
    python3 local_engine.py --source <path|url> --run-dir <dir> [--instruction <text>]
"""

from __future__ import annotations

from envcompat import env_value

import argparse
import bisect
import csv
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path


# A big file must still be read. The rule scan reads the whole file, and the AI
# review splits it into parts, so nothing is dropped just because it is large.
MAX_FILE_BYTES = 200_000_000
MAX_FILES = 100_000
MAX_FINDINGS = 5000
MAX_PER_RULE = 4
AI_MAX_FILES = int(env_value("AI_MAX_FILES") or 200)
AI_MAX_CALLS = int(env_value("AI_MAX_CALLS") or 600)
AI_CHUNK_CHARS = 12_000
AI_CHUNK_OVERLAP_CHARS = 1_200
AI_MAX_CHUNKS_PER_FILE = int(env_value("AI_MAX_CHUNKS") or 60)

# The white hat step. Every finding is turned into a patch where that is safe.
try:  # noqa: PLC0415
    from fixer import write_fixes as _write_fixes

    FIXER = True
except Exception:  # noqa: BLE001
    FIXER = False
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".nuxt", "coverage", ".mypy_cache", ".pytest_cache", "vendor",
    "test", "tests", "__tests__", "e2e", "cypress", "fixtures", "spec", "stories",
}
GENERATED_FILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.lock", "cargo.lock", "poetry.lock", "go.sum", "gemfile.lock",
    "pipfile.lock", "bun.lockb", "package.json",
}
GENERATED_SUFFIX = (".min.js", ".min.css", ".bundle.js", ".map", ".d.ts")
TEXT_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
    ".php", ".rb", ".go", ".java", ".kt", ".cs", ".rs", ".c", ".h", ".cpp",
    ".hpp", ".swift", ".scala", ".sql", ".sh", ".bash", ".yml", ".yaml",
    ".json", ".env", ".conf", ".ini", ".toml", ".xml", ".html", ".htm",
    ".ejs", ".hbs", ".pug", ".twig", ".tf", ".dockerfile", ".md", ".txt",
    ".lock", ".gradle", ".properties", ".pl", ".lua", ".ex", ".exs", ".rules",
    ".sol", ".dart", ".gd", ".plist", ".kts", ".luau", ".m", ".mm", ".groovy",
    ".css",
    ".scss",
    ".cshtml",
    ".razor",
    ".mustache",
    ".handlebars",
    ".example",
    ".sample",
    ".cc",
    ".cxx",
    ".astro",
    ".erb",
}

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# (id, title, severity, cwe, pattern, extensions, why, fix)
RULES = [
    ("aws-key", "Hardcoded AWS access key", "critical", "CWE-798",
     re.compile(r"AKIA[0-9A-Z]{16}"), None,
     "A long-lived AWS access key sits in the source. Anyone with the repository can use it.",
     "Remove the key, rotate it in AWS, and load it from an environment variable or secret store."),
    ("private-key", "Private key committed to the repository", "critical", "CWE-798",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), None,
     "A private key is part of the source tree.",
     "Delete the key from history, generate a new pair, and keep the key outside the repository."),
    ("generic-secret", "Hardcoded secret in code", "high", "CWE-798",
     re.compile(r"(?i)(?:api[_-]?key|secret|token|passwd|password|access[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9_\-./+=]{12,}['\"]"),
     None,
     "A secret value is written directly in the code.",
     "Move the value to an environment variable or secret manager."),
    ("sql-concat", "SQL query built by string concatenation", "high", "CWE-89",
     re.compile(r"(?i)(?:execute|query|executemany|raw)\s*\(\s*(?:f['\"]|['\"].*(?:\+|%|\.format|\.\.))"),
     None,
     "User input can change the SQL that runs, which allows injection.",
     "Use parameterised queries or an ORM binding for every value."),
    ("command-injection", "Shell command built from input", "high", "CWE-78",
     re.compile(r"(?i)(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output))\s*\([^)]*(?:shell\s*=\s*True|f['\"]|\+)"),
     None,
     "A shell command is built from a string that may carry user input.",
     "Pass an argument list, keep shell=False, and validate the input."),
    ("shell-variable", "Shell command run from a variable", "high", "CWE-78",
     re.compile(r"(?:os\.system|os\.popen)\s*\(\s*(?!['\"])\S"), None,
     "A shell call runs a value that may carry user input, so an attacker can add their own command.",
     "Run a fixed program with an argument list, and validate the input first."),
    ("eval", "Dynamic code execution (eval/exec)", "high", "CWE-95",
     re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|new\s+Function\s*\("),
     None,
     "Input reaches eval, so an attacker can run code.",
     "Remove eval. Use a parser or a lookup table of allowed operations."),
    ("pickle", "Unsafe deserialisation", "high", "CWE-502",
     re.compile(r"(?i)(?:pickle\.loads?|yaml\.load\s*\((?![^)]*Loader)|marshal\.loads|new\s+ObjectInputStream)"),
     None,
     "Deserialising untrusted data can run arbitrary code.",
     "Use JSON, or yaml.safe_load, and verify the input source."),
    ("tls-verify-off", "TLS certificate check disabled", "medium", "CWE-295",
     re.compile(r"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE|verify_ssl\s*=\s*False"),
     None,
     "A disabled certificate check makes a man-in-the-middle attack possible.",
     "Keep certificate checks on and install the needed CA instead."),
    ("debug-on", "Debug mode enabled", "medium", "CWE-489",
     re.compile(r"(?i)(?:app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True|debug\s*:\s*true)"),
     None,
     "Debug mode shows stack traces and, for some frameworks, a console to the public.",
     "Disable debug mode outside local development."),
    ("weak-hash", "Weak hash function", "medium", "CWE-327",
     re.compile(r"(?i)hashlib\.(?:md5|sha1)\s*\(|createHash\(['\"](?:md5|sha1)"),
     None,
     "MD5 and SHA-1 are not safe for passwords or signatures.",
     "Use bcrypt, argon2 or scrypt for passwords, and SHA-256 for integrity."),
    ("random-token", "Non-cryptographic randomness for a token", "medium", "CWE-338",
     re.compile(r"(?i)(?:token|secret|otp|password|nonce)\w*\s*=\s*(?:Math\.random|\brandom\.(?:random|randint|choice))"),
     None,
     "Predictable randomness lets an attacker guess tokens.",
     "Use secrets.token_urlsafe in Python, or crypto.randomBytes in Node."),
    ("cors-star", "CORS allows every origin", "medium", "CWE-942",
     re.compile(r"(?i)(?:Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]?\*|cors\(\s*\{?\s*origin\s*:\s*['\"]\*)"),
     None,
     "Any site can read responses from this API.",
     "List the trusted origins and send them back with the request origin check."),
    ("innerhtml", "DOM sink fed with HTML", "medium", "CWE-79",
     re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\("),
     None,
     "Untrusted text can land in the DOM as HTML, which allows cross-site scripting.",
     "Use textContent, or sanitise the HTML before it reaches the DOM."),
    ("jwt-none", "JWT signature not verified", "high", "CWE-347",
     re.compile(r"(?i)verify_signature['\"]?\s*[:=]\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[\s*['\"]none['\"]"),
     None,
     "A token is accepted without a valid signature, so anyone can forge one.",
     "Verify the signature and allow only the algorithms you use."),
    ("path-open", "File path taken from user input", "medium", "CWE-22",
     re.compile(r"(?i)(?:open|readFile|readFileSync|sendFile|send_file)\s*\(\s*(?:req\.|request\.|params\[|request\.args|input\()"),
     None,
     "A path from the request can leave the intended folder.",
     "Resolve the path and check that it stays inside the allowed folder."),
        ("flask-secret", "Flask session secret set in code", "high", "CWE-798",
     re.compile(r"(?i)(?:app\.secret_key|SECRET_KEY)\s*=\s*['\"][^'\"]{6,}['\"]"), None,
     "A fixed session key lets an attacker sign their own session cookies.",
     "Read the key from the environment and use a long random value."),
    ("github-token", "GitHub token committed to the repository", "critical", "CWE-798",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"), None,
     "A GitHub token sits in the source. Anyone with the code can use it on your repositories.",
     "Revoke the token on GitHub, then load a new one from an environment variable or secret store."),
    ("slack-token", "Slack token committed to the repository", "critical", "CWE-798",
     re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), None,
     "A Slack token sits in the source and can read or post workspace messages.",
     "Revoke the token in Slack, then load a new one from the environment."),
    ("google-api-key", "Google API key committed to the repository", "high", "CWE-798",
     re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), None,
     "A Google API key sits in the source. Restrict keys and keep them out of code.",
     "Move the key to an environment variable or secret store, and limit it in Google Cloud."),
    ("db-url-password", "Database URL with a password in code", "high", "CWE-798",
     re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/'\"`]+:[^@\s'\"`]+@"), None,
     "A database connection string with a password is part of the source.",
     "Load the connection string from the environment, rotate the password, and limit the database user."),
    ("open-redirect", "Redirect target taken from request input", "medium", "CWE-601",
     re.compile(r"(?i)(?:redirect|RedirectResponse|res\.redirect)\s*\(\s*(?:req\.|request\.|params\[)"), None,
     "An attacker can send users to another site through your trusted link.",
     "Allow only known local paths or an explicit list of allowed hosts before redirecting."),
    ("cookie-no-httponly", "Cookie set without HttpOnly", "medium", "CWE-1004",
     re.compile(r"(?i)httponly\s*=\s*False|httpOnly\s*:\s*false"), None,
     "Scripts on the page can read the cookie, so one XSS bug steals the session.",
     "Set HttpOnly and Secure on every session cookie."),
    ("ssrf-fetch", "Server-side request to a URL from user input", "high", "CWE-918",
     re.compile(r"(?i)(?:requests\.(?:get|post)|urlopen|axios\.(?:get|post)|fetch|http\.get)\s*\(\s*(?:req\.|request\.|params\[|request\.args|request\.form|user_?url|url\s*=\s*req\.)"), None,
     "A user can make the server call an internal address, such as a cloud metadata service.",
     "Allow only http and https, resolve the host and block private IP ranges, and use an allow list."),
    ("docker-privileged", "Container runs in privileged mode or mounts the Docker socket", "high", "CWE-250",
     re.compile(r"(?i)(?:privileged\s*:\s*true|--privileged\b|/var/run/docker\.sock)"),
     (".yml", ".yaml", ".json", ".sh", ".tf"),
     "A privileged container or the Docker socket gives full control of the host.",
     "Remove privileged mode and do not mount the Docker socket. Use a read-only root file system and a non-root user."),
    ("gha-injection", "Untrusted event text in a GitHub Actions script", "high", "CWE-78",
     re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)[^}]*\}\}"),
     (".yml", ".yaml"),
     "A pull request title or comment can inject shell commands into this workflow.",
     "Pass the value through an environment variable, put it in quotes, and never place it directly in run."),
    # These patterns look for abuse paths, not only crashes: logic that works as
    # designed can still let one user read or change another user's data.
    ("authz-object-lookup", "Object looked up by request id with no owner check", "high", "CWE-639",
     re.compile(r"(?i)(?:findOne|findUnique|find_by_id|get_object_or_404|findById)\s*\(\s*(?:req\.(?:params|query|body)|request\.(?:args|GET|form)|params\[)"),
     None,
     "An attacker can change the id in the request and ask for another user's record. This is an IDOR (insecure direct object reference).",
     "Load the object, then check that its owner or tenant matches the signed-in user before you return or change it."),
    ("jwt-no-verify", "JWT accepted without a signature check", "critical", "CWE-347",
     re.compile(r"(?i)verify_signature['\"]?\s*:\s*False|jwt\.decode\([^\n)]*verify\s*=\s*False|jwt\.verify\([^,\n]+,\s*(?:None|['\"]{2})|algorithms\s*=\s*\[\s*['\"]none['\"]"),
     None,
     "Someone can write their own token and set any user id or role. A valid signature is not required.",
     "Always verify the signature with a fixed allowed algorithm list and a server-side secret or public key."),
    ("insecure-deserialize", "Untrusted data passed to an unsafe deserialiser", "high", "CWE-502",
     re.compile(r"(?i)pickle\.loads?\s*\(|yaml\.load\s*\((?![^\n)]*SafeLoader)|marshal\.loads\s*\(|dill\.loads\s*\(|node-serialize|unserialize\s*\("),
     None,
     "A crafted input can run code while it is being deserialised.",
     "Use JSON for data. If YAML is needed, use safe_load or SafeLoader. Never unpickle data from a user."),
    ("tls-no-verify", "TLS certificate check is turned off", "high", "CWE-295",
     re.compile(r"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
     None,
     "An attacker on the network can read or change traffic that the app believes is private.",
     "Turn certificate checks back on. If a private CA is used, load that CA into the trust store."),
    ("path-from-request", "File path taken from request input", "high", "CWE-22",
     re.compile(r"(?i)(?:open|send_file|readFile|readFileSync|File\.read|os\.path\.join|writeFile)\s*\(\s*(?:req\.|request\.|params\[|request\.args|request\.GET)"),
     None,
     "An attacker can use ../ in the path to read or overwrite files outside the intended folder.",
     "Resolve the path and check it stays inside a fixed base folder. Better, map ids to names in a table."),
    ("template-injection", "Template built from user input", "high", "CWE-1336",
     re.compile(r"(?i)render_template_string\s*\(\s*(?:f['\"]|.*(?:\+|%|\.format)|req\.|request\.)|ejs\.render\s*\(\s*(?:req\.|request\.)"),
     None,
     "An attacker can put template code in the input and run it on the server.",
     "Render a fixed template and pass user input only as escaped data."),
    ("csrf-exempt", "CSRF protection turned off on a handler", "medium", "CWE-352",
     re.compile(r"(?i)@csrf\.exempt|csrf_exempt\s*\("),
     None,
     "Another site can make a signed-in user send a state-changing request without knowing it.",
     "Keep CSRF protection on, or require a per-session token or SameSite cookies for state changes."),
    ("mass-assignment", "Request body written straight into a model", "high", "CWE-915",
     re.compile(r"(?i)(?:update|create|patch)\s*\(\s*(?:req\.body|request\.json|request\.form|\*\*request\.(?:json|form))"),
     None,
     "An attacker can add fields such as role or isAdmin and raise their own access.",
     "Pick allowed fields one by one, or use a schema that rejects unknown fields."),
    ("flask-debug", "Web framework debug mode left on", "high", "CWE-489",
     re.compile(r"\.run\s*\([^\n)]*debug\s*=\s*True|app\.debug\s*=\s*True"),
     (".py",),
     "The interactive debugger can show secrets and may allow code execution if it is exposed.",
     "Run with debug off in every shared environment."),
    # ============================ credential and secret scanning ============================
    ("stripe-key", "Stripe live secret key in source", "critical", "CWE-798",
     re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), None,
     "A live Stripe secret key can move money and must never sit in the source tree.",
     "Revoke the key in the Stripe dashboard and load the replacement from the environment."),
    ("openai-key", "AI provider API key in source", "critical", "CWE-798",
     re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}"), None,
     "An AI provider key in source lets anyone spend the account quota and read its data.",
     "Revoke the key and load it from an environment variable or secret manager."),
    ("anthropic-key", "Anthropic API key in source", "critical", "CWE-798",
     re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), None,
     "An Anthropic API key in source can be used by anyone with repository access.",
     "Revoke the key and load it from an environment variable."),
    ("sendgrid-key", "SendGrid API key in source", "critical", "CWE-798",
     re.compile(r"SG\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{22,}"), None,
     "A SendGrid key lets an attacker send mail as the organisation.",
     "Revoke the key in SendGrid and load the new one from a secret store."),
    ("slack-webhook", "Slack incoming webhook in source", "high", "CWE-798",
     re.compile(r"hooks\.slack\.com/services/[A-Za-z0-9/_-]+"), None,
     "Anyone with this webhook can post messages into the Slack workspace.",
     "Delete the webhook, create a new one, and keep it in a secret store."),

    ("discord-token", "Discord bot token in source", "critical", "CWE-798",
     re.compile(r"(?:mfa\.[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{25,})"), None,
     "A Discord bot token lets an attacker control the bot and read its servers.",
     "Reset the token in the Discord developer portal and load it from the environment."),
    ("twilio-sid", "Twilio account credentials in source", "critical", "CWE-798",
     re.compile(r"AC[0-9a-fA-F]{32}"), None,
     "Twilio account SIDs paired with a key let an attacker send SMS and make calls.",
     "Rotate the Twilio credentials and store them outside the repository."),
    ("npm-token", "npm publishing token in source", "critical", "CWE-798",
     re.compile(r"npm_[A-Za-z0-9]{36}"), None,
     "An npm token can publish malicious versions of the package.",
     "Revoke the token on npmjs.com and load the new one from a secret store."),
    ("gcp-service-account", "Google service account key file", "critical", "CWE-798",
     re.compile(r'"type"\s*:\s*"service_account"'), None,
     "A service account key grants the full access of that account to anyone who reads it.",
     "Delete the key from the repository and use workload identity instead."),
    ("azure-storage-key", "Azure storage account key in source", "critical", "CWE-798",
     re.compile(r"(?i)AccountKey=[A-Za-z0-9+/=]{20,}"), None,
     "An Azure storage key gives full control of the storage account.",
     "Rotate the key in the Azure portal and load it from the environment."),
    ("jwt-secret-hardcoded", "JWT signing secret hardcoded", "high", "CWE-798",
     re.compile(r"(?i)jwt[_-]?secret\s*[:=]\s*['\"][^'\"]{4,}['\"]"), None,
     "A hardcoded JWT secret lets an attacker forge valid login tokens.",
     "Load the signing secret from the environment and rotate it."),
    ("creds-in-url", "Credentials embedded in a URL", "high", "CWE-598",
     re.compile(r"://[^/\s:'\"]+:[^/\s:'\"]+@"), None,
     "URL credentials leak through logs, referrers and version control.",
     "Use an auth header or a credential store instead of embedding the password."),
    ("default-password", "Default or trivial password in code", "high", "CWE-521",
     re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"](?:admin|password|pass|changeme|123456|letmein|secret|qwerty|root|test)['\"]"), None,
     "A default password is the first thing every attacker tries.",
     "Require a strong password at setup and store only its hash."),
    ("hardcoded-admin", "Hardcoded administrator login", "medium", "CWE-798",
     re.compile(r"(?i)(?:user(?:name)?|login)\s*[:=]\s*['\"](?:admin|root)['\"]"), None,
     "A fixed admin login gives attackers half of the credential pair for free.",
     "Provision the first administrator at install time instead of in the source."),
    # ============================ injection ============================
    ("ldap-injection", "LDAP query built from input", "high", "CWE-90",
     re.compile(r"(?i)ldap[^\n]{0,60}(?:search|compare)\s*\([^)]*(?:\+|f['\"]|%|\.format)"), None,
     "User input can change the LDAP filter and read or alter directory data.",
     "Escape LDAP filter values, or use a filter builder that escapes for you."),
    ("xpath-injection", "XPath query built from input", "high", "CWE-643",
     re.compile(r"(?i)(?:xpath|selectNodes|selectSingleNode)\s*\([^)]*(?:\+|f['\"]|\$\{)"), None,
     "User input can change the XPath expression and read data it should not.",
     "Use parameterised XPath variables instead of building the query string."),
    ("nosql-injection", "NoSQL operator taken from request data", "high", "CWE-943",
     re.compile(r"(?i)(?:find|aggregate|\$where)\s*\(\s*\{[^}]*(?:req\.|request\.|params\[|\$_)"), None,
     "An attacker can inject operators such as $gt or $where and bypass filters.",
     "Allow-list every query field and compare with explicit values."),
    ("header-injection", "Response header built from request data", "medium", "CWE-113",
     re.compile(r"(?i)(?:setHeader|addHeader|res\.header)\s*\([^)]*(?:req\.|request\.|params\[|\$_)"), None,
     "Input in a response header enables response splitting and cache poisoning.",
     "Reject newlines in header values and map input through an allow-list."),
    ("php-eval", "PHP eval on request data", "critical", "CWE-95",
     re.compile(r"(?i)(?:eval|assert)\s*\(\s*['\"]?\s*\$_(?:GET|POST|REQUEST|COOKIE)"), None,
     "Request data reaches eval, so an attacker can run any PHP code.",
     "Remove eval. Use a lookup table of allowed operations."),
    ("php-exec", "PHP shell execution on request data", "critical", "CWE-78",
     re.compile(r"(?i)(?:system|exec|passthru|shell_exec|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"), None,
     "Request data reaches a shell, so an attacker can run any command on the server.",
     "Avoid the shell entirely. If a command is required, use an allow-list of arguments."),
    ("php-unserialize", "PHP unserialize on untrusted data", "high", "CWE-502",
     re.compile(r"(?i)unserialize\s*\(\s*(?:\$_|\$row\b|\$data\b|\$input\b)"), None,
     "Unserialising untrusted data can run code through object injection.",
     "Use json_decode instead, or pass allowed_classes to unserialize."),
    ("php-include-lfi", "PHP include or require on request data", "critical", "CWE-98",
     re.compile(r"(?i)(?:include|require|include_once|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)"), None,
     "Request data chooses the included file, which allows local file inclusion.",
     "Map the input to a fixed set of allowed files, and never build a path from raw input."),
    ("php-mysql-concat", "Legacy mysql_query with concatenated SQL", "high", "CWE-89",
     re.compile(r"(?i)mysql_query\s*\(\s*['\"][^'\"]*\$"), None,
     "The deprecated mysql_query with concatenation allows SQL injection.",
     "Use PDO or mysqli with parameter binding."),
    ("php-md5-password", "Password hashed with MD5 in PHP", "high", "CWE-916",
     re.compile(r"(?i)md5\s*\(\s*\$(?:pass|password|pwd)"), None,
     "MD5 is fast to crack and unsuitable for password storage.",
     "Use password_hash and password_verify."),
    ("java-exec", "Java command execution with concatenated input", "critical", "CWE-78",
     re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\([^)]*(?:\+|String\.format)"), None,
     "A concatenated command string lets an attacker run arbitrary programs.",
     "Pass a fixed argument array and validate every value."),
    ("java-deser", "Java unsafe deserialisation", "high", "CWE-502",
     re.compile(r"(?:XMLDecoder|XStream\b[^;\n]{0,40}(?:fromXML|readObject))"), None,
     "Deserialising untrusted XML or objects can run code during parsing.",
     "Use JSON with an explicit schema, and never deserialise untrusted object streams."),
    ("java-sql-concat", "Java SQL statement built with concatenation", "high", "CWE-89",
     re.compile(r"(?i)execute(?:Query|Update)?\s*\(\s*['\"][^'\"]*\+"), (".java", ".kt"),
     "Concatenated SQL lets an attacker change the query.",
     "Use PreparedStatement and bind every value."),
    ("java-random-token", "Java token generated with predictable randomness", "medium", "CWE-338",
     re.compile(r"(?i)(?:token|sessionid|secret)\w*\s*=\s*(?:new\s+Random|Math\.random)"), (".java", ".kt"),
     "Math.random and new Random are predictable, so tokens can be guessed.",
     "Use java.security.SecureRandom for every security value."),
    ("ruby-yaml", "Ruby YAML.load on untrusted data", "high", "CWE-502",
     re.compile(r"YAML\.load(?:_stream)?\s*\((?![^)]*safe)"), (".rb",),
     "YAML.load can deserialise arbitrary Ruby objects and run code.",
     "Use YAML.safe_load and allow-list the permitted classes."),
    ("ruby-send", "Ruby dynamic dispatch on request data", "high", "CWE-470",
     re.compile(r"(?i)\.(?:send|public_send|constantize)\s*\(\s*params"), (".rb",),
     "An attacker can call any method or resolve any class through params.",
     "Map the input to an allow-list of permitted method or class names."),
    ("ruby-backtick", "Ruby shell command with interpolated input", "high", "CWE-78",
     re.compile(r"`[^`]*#\{[^`]*\}`"), (".rb",),
     "Interpolated values inside backticks run through the shell.",
     "Use the array form of system or Open3 and keep the shell out."),
    ("go-exec", "Go shell execution with composed command", "critical", "CWE-78",
     re.compile(r"(?i)exec\.Command\s*\(\s*['\"](?:sh|bash|cmd)['\"]\s*,\s*['\"]-c['\"]\s*,"), (".go",),
     "Running sh -c with a composed string lets an attacker add commands.",
     "Run the program directly with separate arguments."),
    ("go-sql-concat", "Go SQL query built by formatting", "high", "CWE-89",
     re.compile(r"(?i)(?:db|tx)\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf|['\"][^'\"]*\+)"), (".go",),
     "Formatted SQL lets an attacker change the query.",
     "Use placeholders with database/sql argument binding."),
    ("dotnet-deser", ".NET unsafe deserialisation", "high", "CWE-502",
     re.compile(r"(?i)(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|ObjectStateFormatter)"), (".cs",),
     "These formatters can run code while deserialising untrusted data.",
     "Use System.Text.Json or DataContractSerializer with explicit types."),
    ("dotnet-sql-concat", ".NET SQL command built from strings", "high", "CWE-89",
     re.compile(r"(?i)(?:new\s+SqlCommand|ExecuteNonQuery|ExecuteReader)\s*\([^)]*(?:string\.Format|\+)"), (".cs",),
     "A composed command text lets an attacker change the SQL.",
     "UseSqlParameter and bind every value."),
    ("dotnet-process", ".NET process started with composed arguments", "high", "CWE-78",
     re.compile(r"(?i)Process\.Start\s*\([^)]*(?:\+|string\.format)", re.I), (".cs",),
     "Composed arguments to cmd or PowerShell allow command injection.",
     "Use ArgumentList with fixed arguments and validate the input."),
    ("node-child-exec", "Node child_process exec with composed input", "critical", "CWE-78",
     re.compile(r"(?i)(?:child_process\.)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*\+|req\.|request\.)"), (".js", ".mjs", ".cjs", ".ts"),
     "Composed strings to exec run through a shell, so input can add commands.",
     "Use execFile or spawn with an argument array."),
    ("node-sql-template", "Node SQL built with template literals", "high", "CWE-89",
     re.compile(r"(?i)(?:query|execute|raw)\s*\(\s*`[^`]*\$\{"), (".js", ".mjs", ".cjs", ".ts"),
     "Values interpolated into SQL text allow injection.",
     "Use parameter binding with ? or $1 placeholders."),
    ("node-path-traversal", "Node path built from request data", "high", "CWE-22",
     re.compile(r"(?:path\.join|path\.resolve)\s*\([^)]*(?:req\.|request\.|params\[)"), (".js", ".mjs", ".cjs", ".ts"),
     "Request data in a filesystem path allows reading or writing outside the root.",
     "Resolve the path and confirm it stays inside the allowed directory."),
    ("node-send-file", "File sent to the client from request data", "high", "CWE-22",
     re.compile(r"(?:res|response)\.sendFile\s*\(\s*(?:req\.|request\.)"), (".js", ".mjs", ".cjs", ".ts"),
     "Request data chooses the served file, which allows path traversal.",
     "Map the request to an allow-list of files, and verify the resolved path."),
    ("python-mark-safe", "Django mark_safe on an f-string", "high", "CWE-79",
     re.compile(r"mark_safe\s*\(\s*f['\"]"), (".py",),
     "mark_safe disables escaping, so script in the value runs in the page.",
     "Return the value normally and let the template escape it."),
    ("python-traversal", "Python path built from request data", "high", "CWE-22",
     re.compile(r"(?:os\.path\.join|Path\s*\()\s*[^\n]{0,80}(?:request\.(?:args|form|values|files)|req\.)"), (".py",),
     "Request data in a path allows reading or writing outside the root.",
     "Use a fixed base directory and verify the resolved path stays inside it."),
    ("python-chmod-permissive", "World-writable file permissions", "medium", "CWE-732",
     re.compile(r"(?i)(?:os\.)?chmod\s*\([^,]+,\s*(?:0o?777|0o?666)"), (".py", ".sh"),
     "World-writable files let any local user replace their content.",
     "Grant the least permission needed, usually 0o600 or 0o755."),
    ("python-mktemp", "Insecure temporary file race", "medium", "CWE-377",
     re.compile(r"tempfile\.mktemp\s*\("), (".py",),
     "mktemp returns a predictable name that another process can claim first.",
     "Use tempfile.NamedTemporaryFile or mkstemp."),
    # ============================ cross-site scripting ============================
    ("xss-document-write", "document.write fed from page or input data", "medium", "CWE-79",
     re.compile(r"document\.write\s*\(\s*(?!['\"`])[a-zA-Z_$]"), (".js", ".mjs", ".cjs", ".ts", ".html", ".htm"),
     "Writing a variable into the document runs any script inside it.",
     "Assign to textContent, or build nodes with createElement."),
    ("xss-jquery-html", "jQuery html() fed from request or location data", "medium", "CWE-79",
     re.compile(r"\$\([^)]*\)\s*\.html\s*\([^)]*(?:req\.|request\.|location\.|params|input\.|\$_)"), (".js", ".mjs", ".cjs", ".ts", ".html", ".htm"),
     "HTML built from request data runs script in the visitor's page.",
     "Use .text() instead of .html() for values."),
    ("xss-react-danger", "React dangerouslySetInnerHTML with raw HTML", "medium", "CWE-79",
     re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html:"), (".js", ".jsx", ".ts", ".tsx"),
     "Raw HTML in the value runs script in the visitor's page.",
     "Sanitise the HTML with a vetted library, or render plain text."),
    ("xss-php-echo", "PHP echo of request data", "high", "CWE-79",
     re.compile(r"(?i)echo\s+\$_(?:GET|POST|REQUEST|COOKIE|SERVER)"), (".php",),
     "Request data printed into the page runs script in the visitor's browser.",
     "Print values with htmlspecialchars and the correct charset."),
    ("xss-servlet", "Java servlet prints request data", "medium", "CWE-79",
     re.compile(r"(?i)out\.println\s*\(\s*request\.getParameter"), (".java", ".kt"),
     "Request data printed into the page runs script in the visitor's browser.",
     "HTML-encode the value before writing it to the response."),
    ("xss-erb", "Ruby ERB renders raw or unescaped values", "medium", "CWE-79",
     re.compile(r"<%=\s*(?:raw\s*\(|[^%>]*\.html_safe|params\b)"), (".rb", ".erb"),
     "Unescaped output runs script in the visitor's page.",
     "Render escaped output; pass html_safe only for vetted constant HTML."),
    ("xss-angular-bypass", "Angular security bypass on rendered content", "high", "CWE-79",
     re.compile(r"bypassSecurityTrust(?:Html|Script|Url)"), (".ts", ".html"),
     "Bypassing the sanitiser lets script run in the application context.",
     "Remove the bypass and sanitise the value with DomSanitizer.sanitize."),
    # ============================ cryptography ============================
    ("crypto-des", "Obsolete DES or 3DES cipher", "medium", "CWE-327",
     re.compile(r"(?i)Cipher\.getInstance\(\s*['\"](?:DES|DESede|3DES)|\bdes\.new\("), None,
     "DES keys are too short to resist modern cracking.",
     "Use AES-256-GCM or ChaCha20-Poly1305."),
    ("crypto-rc4", "Obsolete RC4 cipher", "medium", "CWE-327",
     re.compile(r"(?i)(?:Cipher\.getInstance\(\s*['\"]RC4|\bARC4\b|\brc4\b)"), None,
     "RC4 has known biases and is broken for nearly all uses.",
     "Use AES-256-GCM or ChaCha20-Poly1305."),
    ("crypto-ecb", "Block cipher used in ECB mode", "medium", "CWE-327",
     re.compile(r"(?i)(?:AES/ECB|['\"]ECB['\"]|MODE_ECB)"), None,
     "ECB leaks patterns in the plaintext and is not semantically secure.",
     "Use GCM or CBC with a random IV and an HMAC."),
    ("crypto-default-aes", "AES used without a mode and padding", "medium", "CWE-327",
     re.compile(r"Cipher\.getInstance\(\s*['\"]AES['\"]\s*\)"), (".java", ".kt"),
     "Cipher.getInstance(\"AES\") defaults to ECB on most platforms.",
     "Request AES/GCM/NoPadding explicitly."),
    ("crypto-static-iv", "Hardcoded initialisation vector", "medium", "CWE-329",
     re.compile(r"(?i)(?:\biv\b|nonce)\s*[:=]\s*['\"][A-Za-z0-9+/=]{8,}['\"]"), None,
     "A fixed IV makes identical plaintexts produce identical ciphertexts.",
     "Generate a random IV per message and store it with the ciphertext."),
    ("crypto-php-rand", "PHP rand used for a security value", "medium", "CWE-338",
     re.compile(r"(?i)(?:token|session|password|salt|otp)\w*\s*=\s*(?:rand|mt_rand|uniqid)\s*\("), (".php",),
     "rand and mt_rand are predictable, so the value can be guessed.",
     "Use random_bytes or random_int."),
    # ============================ infrastructure and supply chain ============================
    ("curl-pipe-shell", "Downloaded script piped into a shell", "high", "CWE-494",
     re.compile(r"(?i)(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh)\b"), None,
     "The downloaded content runs with full privileges and can change without notice.",
     "Pin the download to a checksum or a signed package from a registry."),
    ("docker-env-secret", "Secret passed as a build argument or environment value", "high", "CWE-798",
     re.compile(r"(?i)(?:^|\n)\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\w*\s*[= ]\s*\S+"), None,
     "Build arguments and image environment values are readable by anyone with the image.",
     "Load secrets at run time from a secret manager or mounted file."),
    ("docker-add-remote", "Dockerfile ADD fetches a remote resource", "medium", "CWE-494",
     re.compile(r"(?i)^ADD\s+https?://"), (".dockerfile",),
     "ADD over the network is not pinned and can deliver different content each build.",
     "Download with a verified checksum in a RUN step, or use a pinned base image."),
    ("k8s-privileged", "Container runs in privileged mode", "high", "CWE-250",
     re.compile(r"(?i)privileged\s*:\s*true"), (".yml", ".yaml", ".json", ".tf"),
     "A privileged container can take over the host node.",
     "Drop privileged mode and add only the capabilities that are required."),
    ("k8s-host-namespaces", "Container shares host namespaces", "high", "CWE-668",
     re.compile(r"(?i)(?:hostNetwork|hostPID)\s*:\s*true"), (".yml", ".yaml", ".json", ".tf"),
     "Sharing host namespaces lets the workload escape its isolation.",
     "Keep the pod network and PID namespaces separate from the host."),
    ("tf-public-bucket", "Cloud storage exposed publicly", "high", "CWE-732",
     re.compile(r"(?i)acl\s*=\s*\"public-read\"|publicly_accessible\s*=\s*true|block_public_acls\s*=\s*false"), (".tf", ".yml", ".yaml"),
     "A public bucket exposes every object it holds to the internet.",
     "Block public access and serve content through an authenticated path."),
    ("tf-open-firewall", "Firewall rule opens a port to the internet", "high", "CWE-284",
     re.compile(r"(?i)0\.0\.0\.0/0[\s\S]{0,120}?(?:from_port\s*=\s*(?:22|3389|0)\b|description\s*=\s*\"[^\"\n]*(?:ssh|rdp))"), (".tf",),
     "A rule that opens SSH or RDP to the world invites brute-force attacks.",
     "Restrict source ranges to known networks and use a VPN or bastion."),
    ("tf-no-encryption", "Storage or database left unencrypted", "medium", "CWE-311",
     re.compile(r"(?i)(?:storage_encrypted|encrypted)\s*=\s*false"), (".tf",),
     "Unencrypted storage is exposed if the underlying disk or backup leaks.",
     "Set encryption to true and manage the keys in a key management service."),
    ("ssl-old-tls", "Web server allows TLS 1.0 or 1.1", "medium", "CWE-326",
     re.compile(r"(?i)ssl_protocols[^\n]*\bTLSv1(?:\.1)?\b"), (".conf", ".ini", ".yml", ".yaml"),
     "Old TLS versions have known weaknesses and fail modern compliance checks.",
     "Allow only TLS 1.2 and 1.3."),
    ("cors-credentials-star", "CORS wildcard combined with credentials", "high", "CWE-942",
     re.compile(r"(?is)Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]?\*.{0,160}?Access-Control-Allow-Credentials['\"]?\s*[,:]\s*['\"]?true"), None,
     "Any origin can read authenticated responses, which exposes user data.",
     "Echo only trusted origins, and never pair credentials with a wildcard."),
    ("gha-script-injection", "GitHub Actions runs untrusted text inside a script", "critical", "CWE-78",
     re.compile(r"\$\{\{\s*github\.event\.(?:issue|comment|review|pull_request)\.(?:title|body|head\.ref|head\.label)"), (".yml", ".yaml"),
     "Pull request text is attacker controlled and runs with the workflow's secrets.",
     "Pass the value through an env var and quote it in the script."),
    # ============================ web and browser ============================
    ("postmessage-no-origin", "message event accepted without origin check", "medium", "CWE-346",
     re.compile(r"addEventListener\(\s*['\"]message['\"]"), (".js", ".mjs", ".cjs", ".ts", ".html", ".htm"),
     "Any site can post messages to this handler and drive the page.",
     "Check event.origin against an allow-list before trusting the data."),
    ("target-blank-noopener", "target _blank without rel noopener", "low", "CWE-1022",
     re.compile(r"(?i)target\s*=\s*['\"]_blank['\"](?![^<>]{0,200}rel\s*=\s*['\"][^'\"]*noopener)"), (".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte"),
     "The opened page can reach back into the opener through window.opener.",
     "Add rel=\"noopener noreferrer\" to every target _blank link."),
    ("open-redirect-input", "Redirect target taken from request data", "medium", "CWE-601",
     re.compile(r"(?i)(?:redirect|Redirect|Location)\s*\(?\s*[:=]?\s*['\"]?(?:request\.(?:args|form|values)|req\.(?:query|body)|params\[|\$_(?:GET|POST|REQUEST))"), None,
     "An attacker can send users to a phishing page through a trusted link.",
     "Redirect only to relative paths from an allow-list."),
    # ============================ AI and LLM security ============================
    ("llm-prompt-concat", "LLM prompt built from request data", "high", "CWE-77",
     re.compile(r"(?i)(?:prompt|system_prompt|messages)\s*(?:\+=|=)\s*(?:f?['\"][^'\"]*\{|[^;\n]*\+\s*(?:request|req|user_input|input\())"), None,
     "User text can carry prompt injection and steer the model into unsafe actions.",
     "Place user text inside a delimited block and instruct the model to treat it as data."),
    ("llm-shell-tool", "LLM agent given an unrestricted shell tool", "high", "CWE-78",
     re.compile(r"(?i)(?:ShellTool|shell_tool|PALChain|LLMMathChain)"), None,
     "A model that can run arbitrary shell commands can be steered into running them.",
     "Give the agent an allow-list of narrow tools instead of a general shell."),
    # ====================== generated-code anti-patterns ======================
    ("plaintext-password-compare", "password compared in plain text", "high", "CWE-256",
     re.compile(r"(?i)(?:password|passwd|pwd)\s*(?:===|==|!==|!=)\s*[A-Za-z_$][\w$.]*?(?:stored|saved|expected|record|db_password|hashed)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".rb", ".java", ".go", ".cs"),
     "Comparing a password against a stored value with == suggests the stored value is readable plaintext - one database leak and every account is open.",
     "Store only a salted hash (argon2/bcrypt) and verify with the library's constant-time compare."),
    ("client-role-trust", "admin/role decision trusted from browser storage", "high", "CWE-807",
     re.compile(r"(?i)(?:localStorage|sessionStorage)\.getItem\(\s*['\"][^'\"]*(?:admin|role|permission|privilege)[^'\"]*['\"]|\b(?:isAdmin|userRole|role)\b\s*(?:===|==)\s*['\"]admin['\"]"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm"),
     "A role flag read from browser storage can be edited by the user in devtools - 'admin' becomes whatever they type.",
     "Enforce roles on the server for every privileged action; the browser may only hide buttons cosmetically."),
    ("location-href-param", "page redirect target taken from URL parameters", "medium", "CWE-601",
     re.compile(r'(?i)location(?:\.href)?\s*=\s*[^;\n]{0,80}(?:URLSearchParams|searchParams\.get|\.get\(\s*[\'"](?:redirect|next|url|return|continue|target)[\'"])'), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "Redirecting to a URL taken from the address bar turns your trusted domain into a phishing trampoline.",
     "Allow only relative paths from a small allow-list; reject absolute and protocol-relative URLs."),
    ("postmessage-star-send", "message sent to any origin with postMessage", "medium", "CWE-942",
     re.compile(r"postMessage\([^;]{0,160}?,\s*['\"]\*['\"]"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "Target origin '*' hands the message - which may carry tokens or personal data - to whatever frame or opener receives it.",
     "Name the exact trusted origin as the target, never '*'."),

    # ====================== request-data-to-sink flows ======================
    # Single-line rules miss the shape of real attacks: tainted input travelling
    # a few lines into a dangerous sink. These match source-to-sink flows
    # inside one file (bounded window), the classic exploit paths.
    ("sqli-flow", "request data flows into a database query", "high", "CWE-89",
     re.compile(r"(?s)(?:req\.(?:body|query|params)|request\.(?:json|args|values|form|data))\b.{0,300}?\b(?:\.query\(|\.execute\(|cursor\.execute\(|\.run\()"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php"),
     "Untrusted input travels from the request into a database call without an obvious parameter binding - the shape of SQL injection even when a single-line check misses it.",
     "Bind values as parameters ($1, ?) and never concatenate request data into SQL text."),
    ("command-flow", "request data flows into command execution", "high", "CWE-78",
     re.compile(r"(?s)(?:(?:req\.|request\.)[^\n]{0,200}?\b(?:exec|execSync|spawn|spawnSync|system|popen|shell_exec)\s*\(|\b(?:exec|execSync|spawn|spawnSync|system|popen|shell_exec)\s*\([^;\n]{0,200}?(?:req\.|request\.))"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "Data from the request reaches a command runner - if any of it is attacker-controlled, this is remote code execution.",
     "Allow-list the exact command and arguments; never build commands from request data."),
    ("xss-flow", "request data flows into innerHTML", "high", "CWE-79",
     re.compile(r"(?s)(?:\.innerHTML\s*=[^\n]{0,250}?(?:req\.|request\.|location\.search|document\.URL|window\.name)|(?:req\.|request\.|location\.search|document\.URL|window\.name)[^\n]{0,250}?\.innerHTML\s*=)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "Untrusted data reaching innerHTML is stored or reflected XSS: injected script runs in your users' browsers with their sessions.",
     "Render as text, or sanitize with a real HTML sanitizer before assigning innerHTML."),
    ("file-read-flow", "request data flows into a file read", "high", "CWE-22",
     re.compile(r"(?s)(?:(?:req\.|request\.)[^\n]{0,200}?\b(?:readFile|readFileSync|sendFile|send_file|createReadStream)\s*\(|\b(?:readFile|readFileSync|sendFile|send_file|createReadStream)\s*\([^;\n]{0,200}?(?:req\.|request\.))"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php"),
     "A path influenced by the request is opened directly - ../ sequences turn this into reading arbitrary files such as .env or /etc/passwd.",
     "Resolve against an allow-listed base directory and reject paths that escape it."),

    # ====================== dangerous files shipped ======================
    # These judge the file's name, not its contents: a .env or a private key
    # inside the upload is a secret already handed to anyone who downloads it.
    # The extension ("FILENAME",) is a marker handled specially by rule_scan.
    ("env-file-shipped", "environment file with secrets shipped in the upload", "critical", "CWE-200",
     re.compile(r"(?i)(?:^|/)\.env(?:\.(?!example$|sample$|template$|test$)[^/]+)?$"), ("FILENAME",),
     "An environment file in the uploaded source carries live secrets to anyone who can download the project.",
     "Remove it from the upload, rotate every value it held, and keep it local with a .gitignore entry."),
    ("private-key-file", "private key file shipped in the upload", "critical", "CWE-321",
     re.compile(r"(?i)(?:^|/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|[^/]+\.(?:key|pem))$"), ("FILENAME",),
     "A private key in the source can be copied by anyone with the download and used to impersonate this server.",
     "Delete the key from the project, rotate it everywhere it was trusted, and load keys from outside the repo."),
    ("git-credentials-file", "stored git credentials shipped in the upload", "critical", "CWE-200",
     re.compile(r"(?i)(?:^|/)\.git-credentials$"), ("FILENAME",),
     "This file stores repository passwords or tokens in plain text next to the code.",
     "Remove it, revoke the tokens it held, and switch to a credential helper or short-lived tokens."),
    ("gcp-key-file", "cloud service-account key shipped in the upload", "critical", "CWE-321",
     re.compile(r"(?i)(?:^|/)[^/]*(?:service[-_]?account|credentials)[^/]*\.json$"), ("FILENAME",),
     "A cloud service-account key in the upload grants its full API permissions to whoever downloads it.",
     "Delete the key file, disable that key in the cloud console, and issue short-lived credentials instead."),
    ("sql-dump-shipped", "database dump shipped in the upload", "high", "CWE-359",
     re.compile(r"(?i)(?:^|/)[^/]*(?:dump|backup)[^/]*\.sql(?:\.gz)?$"), ("FILENAME",),
     "A SQL dump usually contains real user rows - emails, hashes and personal data - in plain text.",
     "Remove dumps from the project, keep backups in private storage, and purge any copies already shared."),
    # ====================== secrets in the browser ======================
    ("client-env-secret", "secret placed in a browser-exposed environment variable", "high", "CWE-798",
     re.compile(r"\b(?:NEXT_PUBLIC_|REACT_APP_|VITE_|EXPO_PUBLIC_|GATSBY_)[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|API_KEY|SERVICE_ROLE)[A-Z0-9_]*"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm"),
     "Variables with these prefixes are inlined into the JavaScript bundle every visitor downloads, so the secret is public.",
     "Keep secrets server-side only; expose nothing but public identifiers to the browser."),
    ("service-role-client", "Supabase service-role key used in client code", "critical", "CWE-798",
     re.compile(r"(?i)service[_-]?role"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm"),
     "The service-role key bypasses row-level security entirely; in browser code anyone can read the key and own the database.",
     "Use the anon key with proper policies in the browser, and keep service_role only on your server."),
    ("localstorage-token", "auth token stored in localStorage", "high", "CWE-922",
     re.compile(r"(?i)localStorage\.setItem\(\s*['\"][^'\"]*(?:token|auth|session|password|secret|api[_-]?key)[^'\"]*['\"]"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm"),
     "Any script on the page - including a single XSS bug or a rogue third-party script - can read this token and steal the session.",
     "Keep session tokens in an HttpOnly, Secure, SameSite cookie the browser sends automatically."),
    ("sessionstorage-token", "auth token stored in sessionStorage", "medium", "CWE-922",
     re.compile(r"(?i)sessionStorage\.setItem\(\s*['\"][^'\"]*(?:token|auth|session|password|secret|api[_-]?key)[^'\"]*['\"]"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm"),
     "sessionStorage is readable by every script on the page for as long as the tab lives.",
     "Prefer an HttpOnly cookie; if storage is unavoidable, keep only short-lived, low-privilege tokens there."),
    ("asyncstorage-token", "auth token stored in AsyncStorage on mobile", "high", "CWE-922",
     re.compile(r"(?i)AsyncStorage\.setItem\(\s*['\"][^'\"]*(?:token|auth|session|password|secret)[^'\"]*['\"]"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "AsyncStorage is plain unencrypted storage on the device; a rooted phone or a backup extract gives the token away.",
     "Store mobile tokens in the platform keychain/keystore (expo-secure-store, StrongBox) instead."),
    # ====================== cookies and sessions ======================
    ("flask-cookie-insecure", "cookie set without the Secure flag", "high", "CWE-614",
     re.compile(r"set_cookie\((?![^)]*\bsecure\s*=\s*True)"), (".py",),
     "Without Secure, the browser will happily send this cookie over plain HTTP, where anyone on the network path can read it.",
     "Pass secure=True (and httponly=True, samesite='Lax') on every sensitive cookie."),
    ("express-cookie-insecure", "cookie set with Secure disabled", "high", "CWE-614",
     re.compile(r"\.cookie\([^;]{0,400}?secure\s*:\s*false"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "secure:false explicitly allows this cookie over plain HTTP.",
     "Set secure:true in production so the cookie only travels over HTTPS."),
    ("express-session-secret", "hard-coded session secret in express-session", "high", "CWE-798",
     re.compile(r"session\(\s*\{[^}]{0,400}?secret\s*:\s*['\"][^'\"]{4,}['\"]"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "Anyone who reads this source can forge signed session cookies for any user.",
     "Load the session secret from the environment and rotate it regularly."),
    # ====================== open backends ======================
    ("firebase-rules-open", "Firebase rules allow everyone to read and write", "critical", "CWE-862",
     re.compile(r"(?i)allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true"), (".rules",),
     "With rules like this the database or storage bucket is world-readable and world-writable - no account needed.",
     "Require authentication and ownership checks, e.g. allow read, write: if request.auth != null && request.auth.uid == resource.data.ownerId."),
    ("static-serve-root", "web root served as static files", "high", "CWE-22",
     re.compile(r"(?:express\.static\(\s*(?:__dirname|['\"]\.['\"]|['\"]/['\"])|StaticFiles\([^)]*directory\s*=\s*['\"]\.['\"]|\.static\(\s*__dirname)"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"),
     "Serving the project root exposes source code, .env files and configs to anyone who asks for them.",
     "Serve one dedicated public directory only, and keep everything else outside the web root."),
    ("fastapi-docs-open", "API docs published without protection", "low", "CWE-200",
     re.compile(r"FastAPI\((?![^)]*docs_url\s*=\s*None)"), (".py",),
     "Anyone can open /docs and learn every route, parameter and model - a free map for an attacker.",
     "Disable docs in production (docs_url=None, redoc_url=None, openapi_url=None) or put them behind auth."),
    # ====================== trusting the client ======================
    ("xff-header-trust", "X-Forwarded-For header trusted for identity decisions", "medium", "CWE-348",
     re.compile(r"(?i)(?:req|request)\.headers(?:\.get)?\(\s*['\"]x-forwarded-for['\"]|headers\[\s*['\"]x-forwarded-for['\"]\]|\bX_FORWARDED_FOR\b"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb", ".go"),
     "Any client can send a fake X-Forwarded-For; trusting it lets attackers spoof their IP for rate limits, logs and allow-lists.",
     "Believe forwarding headers only from your own proxy, and strip them at the edge otherwise."),
    ("price-from-request", "price or amount taken from the request", "high", "CWE-807",
     re.compile(r"(?i)\b(?:amount|price|total|fee)\b\s*[:=]\s*(?:req\.(?:body|query|params)|request\.(?:json|form|args|values|data)|body\[|data\[)"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php"),
     "The client sets what they pay: change one field and a paid plan costs a cent, or a refund becomes a payout.",
     "Read prices from your own catalogue on the server and ignore any amount the client sends."),
    ("stored-card-column", "card number or CVV column in the data model", "high", "CWE-359",
     re.compile(r"(?i)\b(?:card_?number|credit_?card|cvv|cvc)\b[^;\n]{0,40}?\b(?:varchar|text|integer|bigint|char\s*\(|models\.(?:CharField|IntegerField)|Column\s*\()"),
     (".sql", ".py", ".js", ".ts", ".tsx", ".jsx", ".rb", ".php", ".java"),
     "Storing card numbers puts the whole database breach on you - and CVV storage is banned by card rules outright.",
     "Never store PAN/CVV; tokenise through a PCI provider and keep only their token."),
    # ====================== code and command execution ======================
    ("ai-output-exec", "AI model output executed as code", "critical", "CWE-94",
     re.compile(r"(?:\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|\bFunction\s*\()[^)]{0,160}?(?:response|completion|output|generated|answer|output_text|message\.content|\.content\b|choices\[)"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"),
     "Model output can be steered by anyone who writes into the prompt; executing it turns prompt injection into remote code execution.",
     "Treat model output as untrusted text: render it escaped, never evaluate or run it."),
    ("spawn-shell-true", "child process run through a shell", "high", "CWE-78",
     re.compile(r"shell\s*:\s*true\b"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "With shell:true the command string is interpreted by a shell, so metacharacters in any input become command injection.",
     "Pass an argv array with shell off, and allow-list the executable and its fixed arguments."),
    ("webview-js-interface", "native bridge exposed to web content", "high", "CWE-749",
     re.compile(r"addJavascriptInterface\s*\("), (".java", ".kt"),
     "Every page the WebView loads can call this bridge; one malicious page reaches native app privileges.",
     "Only add the bridge to pages you fully control, and validate every call's origin and arguments."),
    ("webview-wildcard-origin", "WebView allows every navigation origin", "high", "CWE-295",
     re.compile(r"originWhitelist\s*=\s*\{?\s*(?:\[?\s*['\"]\*['\"]|\{[^}]*['\"]\*['\"])"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "originWhitelist ['*'] lets the WebView load and trust any site, including attacker pages that abuse the bridge.",
     "List the exact origins the WebView may open, nothing wider."),
    # ====================== transport and CORS ======================
    ("cors-reflect-origin", "CORS reflects any requesting origin", "medium", "CWE-942",
     re.compile(r"cors\(\s*\{[^}]{0,300}?origin\s*:\s*true"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "origin:true mirrors the caller's Origin back as trusted - combined with credentials, any site can call your API as the user.",
     "Echo only an explicit allow-list of origins, and never reflect unknown ones."),
    ("cleartext-http-request", "server or app calls a plain HTTP URL", "medium", "CWE-319",
     re.compile(r"(?i)(?:fetch|axios(?:\.\w+)?|requests\.(?:get|post|put|patch|request)|urlopen|https?\.request|baseURL|baseUrl|apiUrl|API_URL)\s*[:=(]?\s*['\"]http://(?!localhost|127\.0\.0\.1|\[::1\])"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".py", ".php", ".html", ".htm"),
     "Plain HTTP can be read and rewritten by anyone on the network path between this app and that URL.",
     "Use HTTPS everywhere, and pin APIs to TLS endpoints you control."),
    # ====================== data exposure ======================
    ("s3-public-acl", "S3 object granted public-read", "high", "CWE-359",
     re.compile(r"(?i)\bacl\b\s*[:=]\s*['\"]public-read['\"]"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".php", ".java", ".go"),
     "public-read makes the object downloadable by anyone who knows or guesses its URL - uploads are rarely meant to be world-readable.",
     "Use private buckets with short-lived signed URLs for anything not meant for the public."),
    ("secret-in-log", "credential written to a log line", "medium", "CWE-532",
     re.compile(r"(?i)(?:console\.(?:log|error|warn|info)|logger\.\w+|print\s*\(|log\.)[^;\n]{0,200}?(?:\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client_secret)\b|\btoken\s*[:=])"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".php", ".java", ".go", ".cs"),
     "Log lines end up in log drains, error trackers and support tickets - secrets written there are quietly copied everywhere.",
     "Log identifiers, not credentials; scrub secret-looking fields before anything reaches a logger."),
    ("traceback-to-client", "full traceback built where it can reach a caller", "low", "CWE-209",
     re.compile(r"(?:traceback\.format_exc\s*\(|format_exc\s*\(\)|sys\.exc_info\s*\()"), (".py",),
     "Tracebacks leak file paths, line numbers and library internals that map the server for an attacker.",
     "Log tracebacks server-side only; return a generic error with a reference id to the caller."),
    # ====================== more exploit shapes (2026 round) ======================
    ("dom-insert-adjacent-html", "untrusted data passed to insertAdjacentHTML", "high", "CWE-79",
     re.compile(r"insertAdjacentHTML\s*\([^,]{1,60},\s*(?!['\"`])"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "insertAdjacentHTML parses its second argument as HTML; feeding it anything but a trusted literal is DOM XSS.",
     "Build nodes with textContent, or sanitize the string with a real HTML sanitizer first."),
    ("dom-outer-html", "assignment to outerHTML with dynamic data", "medium", "CWE-79",
     re.compile(r"\.outerHTML\s*=\s*(?!['\"`])"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "Assigning non-literal data to outerHTML re-parses it as markup - the same XSS sink as innerHTML.",
     "Set textContent instead, or sanitize before assigning outerHTML."),
    ("eval-function-ctor", "Function constructor builds code from strings", "high", "CWE-95",
     re.compile(r"new\s+Function\s*\("), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "new Function() compiles its arguments as code - eval by another name, with the same injection risk.",
     "Remove dynamic code generation; dispatch through a fixed table of named functions."),
    ("settimeout-string-code", "setTimeout given a variable or expression as code", "medium", "CWE-95",
     re.compile(r"setTimeout\s*\(\s*[A-Za-z_$][\w.$]*\s*,"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "A non-function first argument to setTimeout is evaluated as code when the timer fires.",
     "Always pass a function reference: setTimeout(() => task(), delay)."),
    ("prototype-pollution-write", "direct write to __proto__", "high", "CWE-1321",
     re.compile(r"__proto__\s*[:=]|\[\s*['\"]__proto__['\"]\s*\]\s*="), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json"),
     "Writing to __proto__ mutates Object.prototype for the whole process; attacker-supplied keys here poison every later check.",
     "Reject __proto__/constructor/prototype keys in merged or parsed objects; use Object.create(null) maps."),
    ("metadata-endpoint-call", "hardcoded cloud metadata endpoint address", "high", "CWE-918",
     re.compile(r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb", ".go", ".java", ".sh"),
     "Application code should never call the cloud instance metadata service directly; that endpoint hands out the machine's cloud credentials and is the first stop in SSRF attacks.",
     "Get credentials from your platform's identity provider; block metadata addresses at the network layer too."),
    ("websocket-cleartext-url", "cleartext ws:// websocket to a non-local host", "medium", "CWE-319",
     re.compile(r"new\s+WebSocket\s*\(\s*['\"]ws://(?!localhost|127\.0\.0\.1|\[::1\])"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "ws:// sends every frame - including auth tokens - unencrypted; anyone on the path can read or inject messages.",
     "Use wss:// everywhere except local development."),
    ("graphql-introspection-enabled", "GraphQL introspection/schema exposure enabled", "low", "CWE-200",
     re.compile(r"introspection\s*:\s*true\b|__schema\b|__type\s*\(\s*name\s*:"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".php"),
     "Introspection hands attackers the full API map - every type, field and resolver - for free recon.",
     "Disable introspection and the GraphQL playground in production."),
    ("jwt-in-query-string", "JWT or token carried in the URL query string", "medium", "CWE-359",
     re.compile(r"[?&](?:access_token|auth_token|jwt|token|bearer)\s*="), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".html", ".htm"),
     "Tokens in URLs land in server logs, proxy logs, browser history and Referer headers - they leak long after the request ends.",
     "Send tokens in the Authorization header or a secure cookie, never the query string."),
    ("password-in-query-string", "password or secret in the URL query string", "high", "CWE-598",
     re.compile(r"[?&](?:password|passwd|pwd|secret|api_?key|apikey)\s*="), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb", ".html", ".htm"),
     "Passwords and API keys in URLs are written to logs and history in plain text and shared whenever the link is shared.",
     "Move credentials into headers or request bodies over TLS; rotate any key already exposed in URLs."),
    ("session-id-in-query", "session identifier in the URL query string", "medium", "CWE-598",
     re.compile(r"[?&](?:sessionid|session_id|jsessionid|sid)\s*="), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".html", ".htm"),
     "Session ids in URLs leak through logs, history and Referer headers, enabling session hijacking.",
     "Carry the session in a Secure, HttpOnly cookie; never in the URL."),
    ("sql-fstring-execute-py", "f-string SQL passed to execute", "high", "CWE-89",
     re.compile(r"\bexecute(?:many)?\s*\(\s*f[\"']"), (".py",),
     "An f-string SQL statement interpolates values straight into the query text - classic SQL injection even when the values look harmless.",
     "Use bound parameters: execute('... WHERE id = ?', (value,))."),
    ("sql-printf-format-py", "printf-style string formatting builds SQL", "high", "CWE-89",
     re.compile(r"\bexecute(?:many)?\s*\([^;\n]{0,140}%"), (".py",),
     "The % operator is string interpolation; %-formatted SQL has no escaping between data and query syntax.",
     "Bind parameters with placeholders instead of formatting values into the SQL text."),
    ("sql-order-by-input", "sort/order clause built from request data", "high", "CWE-89",
     re.compile(r"(?i)(?:order\s*by|orderby|sortby|sort_by|order_by)[^;\n]{0,120}(?:\$\{|req\.|request\.|\+\s*[A-Za-z_$])"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "ORDER BY and sort fields cannot use bound parameters, so interpolating them is injection with extra steps.",
     "Map the requested field through an allow-list of real column names before putting it in the query."),
    ("xml-external-entities", "XML parser configured to resolve external entities", "high", "CWE-611",
     re.compile(r"(?:resolveEntities|processEntities|externalEntities|resolve_entities)\s*[:=]\s*(?:true|True)|\bdoctype\b[^;\n]{0,80}\bSYSTEM\b"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".php", ".java", ".xml"),
     "Resolving external entities lets a crafted document read local files or reach internal services (XXE).",
     "Disable DTDs and external entity resolution in every XML parser."),
    ("yaml-unsafe-load-py", "yaml.load without SafeLoader", "high", "CWE-502",
     re.compile(r"yaml\.load\s*\((?![^;\n]{0,160}(?:SafeLoader|safe_load|CSafeLoader))"), (".py",),
     "yaml.load constructs arbitrary Python objects from the document - a crafted YAML file is remote code execution.",
     "Use yaml.safe_load, or pass Loader=yaml.SafeLoader explicitly."),
    ("marshal-deserialize", "marshal format used to deserialize data", "medium", "CWE-502",
     re.compile(r"\bmarshal\.loads?\s*\(|\bMarshal\.load\s*\("), (".py", ".rb"),
     "marshal/Marshal loads can instantiate arbitrary objects; it is a code format, not a data format, and must never touch untrusted input.",
     "Deserialize with JSON or a schema-validated format; keep marshal strictly internal if used at all."),
    ("zip-extract-js", "zip entries extracted without path validation calls", "medium", "CWE-22",
     re.compile(r"\.extractAllTo\s*\("), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "extractAllTo writes entries under its target directory; entries named ../escape can overwrite files outside it (Zip Slip).",
     "Validate every entry path resolves inside the target directory before writing."),
    ("tar-extractall-unsafe", "tarfile extractall without a safety filter", "medium", "CWE-22",
     re.compile(r"(?s)tarfile\b.{0,600}?\.extractall\s*\((?![^;\n]{0,80}filter\s*=)"), (".py",),
     "extractall without filter='data' honours absolute paths and ../ entries - a crafted archive escapes the target directory.",
     "Pass filter='data' to extractall (Python 3.12+) or validate each member path yourself."),
    ("debug-route-exposed", "debug console or diagnostics route wired into the app", "medium", "CWE-489",
     re.compile(r"(?:app|router|route|path|url|bp|blueprint)\b[^;\n]{0,70}?['\"][^'\"]*(?:/__debug__|/debug/|/actuator|/pprof|/_debug)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".php", ".go", ".java"),
     "Debug consoles and diagnostics endpoints are unauthenticated superpowers shipped to production - they run code, dump state or reveal internals.",
     "Remove debug routes from production builds; gate anything similar behind real admin auth."),
    ("swagger-module-setup", "Swagger/OpenAPI docs UI mounted in server code", "low", "CWE-200",
     re.compile(r"SwaggerModule\.setup\s*\("), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "Mounted API docs advertise every endpoint to anyone who finds them - recon as a feature.",
     "Disable the docs UI in production, or put it behind authentication."),
    ("error-stack-in-response", "exception stack sent back to the client", "low", "CWE-209",
     re.compile(r"(?:res|response|reply)\.(?:json|send|status)\s*\([^;\n]{0,140}\.stack\b|(?:json|send)\s*\(\s*\{[^;\n]{0,100}\bstack\s*:"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"),
     "Stack traces reveal file paths, library versions and code structure - a roadmap for targeted attacks.",
     "Log the stack server-side; return a generic error with a correlation id."),
    ("cache-host-header-trust", "Host header taken from X-Forwarded-Host", "low", "CWE-444",
     re.compile(r"x-forwarded-host|HTTP_X_FORWARDED_HOST|forwarded['\"]?\s*,\s*host"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "X-Forwarded-Host is client-controlled unless a trusted proxy overwrites it; trusting it poisons caches and password-reset links.",
     "Only read forwarded headers from your own proxy, and build absolute URLs from a configured canonical host."),
    ("postmessage-to-sink", "message-event data reaches an HTML or code sink", "high", "CWE-79",
     re.compile(r"(?s)(?:addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=).{0,320}?(?:eval\s*\(|\.innerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\()"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "Data arriving via postMessage flows into HTML or code execution - any site that can open or frame you can drive it.",
     "Check event.origin against an allow-list, and never render message data as HTML."),
    ("server-redirect-user-input", "server redirect target taken from the request", "medium", "CWE-601",
     re.compile(r"\bredirect\s*\(\s*(?:req\.|request\.|\w+\.(?:args|query|params|body|form))|res\.redirect\s*\([^;\n]{0,120}?(?:req\.|request\.)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "Redirecting to a URL taken from the request turns your domain into a trusted-looking phishing trampoline.",
     "Allow-list redirect targets, or only permit relative paths you construct yourself."),
    ("cookie-samesite-none-insecure", "SameSite=None cookie without Secure", "medium", "CWE-614",
     re.compile(r"sameSite\s*:\s*['\"]none['\"][^;\n]{0,100}secure\s*:\s*false|secure\s*:\s*false[^;\n]{0,100}sameSite\s*:\s*['\"]none['\"]"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "SameSite=None opts out of CSRF protection, and without Secure the cookie also travels over plain HTTP.",
     "Only use SameSite=None over HTTPS with Secure set; prefer Lax or Strict otherwise."),
    ("timing-unsafe-hash-compare", "hash or signature compared with === instead of a constant-time compare", "low", "CWE-208",
     re.compile(r"(?:computed|expected|provided|stored|calculated)(?:Hash|Digest|HMAC|Signature|Mac)[^;\n]{0,90}(?:===|!==)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "String === exits at the first differing byte, leaking how much of a guessed hash is correct - byte by byte, over the network.",
     "Use crypto.timingSafeEqual on equal-length buffers for secret comparisons."),
    ("auth-bypass-flag", "authentication bypass/disable flag in code", "medium", "CWE-862",
     re.compile(r"\b(?:BYPASS_AUTH|DISABLE_AUTH|SKIP_AUTH|AUTH_DISABLED|DEV_AUTH|DISABLED_AUTH)\b[^;\n]{0,50}(?:=\s*(?:true|1|['\"]true['\"])|:\s*(?:true|1))|\bif\s*\([^;\n]{0,60}\b(?:BYPASS|DISABLE_AUTH)\w*"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "A switch that turns authentication off tends to ship in the wrong position exactly once - in production.",
     "Delete auth-bypass switches from shipped code; test auth paths with real test accounts."),
    ("account-enumeration-messages", "login response reveals whether an account exists", "medium", "CWE-204",
     re.compile(r"(?:user not found|no such user|account doesn['\"]t exist|email not registered|no account found|user does not exist)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "Telling attackers which emails have accounts makes credential stuffing and targeted phishing far cheaper.",
     "Return one generic 'invalid email or password' for every failure mode."),
    ("weak-password-policy", "password minimum length set very low", "low", "CWE-521",
     re.compile(r"(?:password[^;\n]{0,90}min(?:Length)?\s*[:=]\s*[1-6]\b|min(?:Length)?\s*[:=]\s*[1-6]\b[^;\n]{0,90}password)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb"),
     "A 6-character (or shorter) minimum accepts passwords attackers try first; length is the cheapest real defence.",
     "Require at least 12 characters and check against known-breached lists."),
    ("auth-rate-limit-disabled", "rate limiting explicitly disabled on an auth path", "low", "CWE-307",
     re.compile(r"(?:login|sign-?in|auth|register|signup)[^;\n]{0,90}(?:rateLimit|rate_limit|throttle|limiter)\s*[:=]\s*(?:false|0|off|None)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb"),
     "Turning throttling off on login/signup removes the speed limit on password guessing.",
     "Keep rate limits on every credential endpoint; lock or back off after repeated failures."),
    ("grpc-insecure-port", "gRPC server bound to an insecure plaintext port", "medium", "CWE-319",
     re.compile(r"add_insecure_port\s*\(|insecure_channel\s*\("), (".py", ".go", ".js", ".mjs", ".cjs"),
     "add_insecure_port/insecure_channel send RPCs - often with auth metadata - in cleartext.",
     "Use TLS credentials (add_secure_port / insecure_channel replaced with a secure channel)."),
    ("method-override-enabled", "HTTP method override middleware enabled", "low", "CWE-733",
     re.compile(r"method-override\s*\(|methodOverride\s*\(|['\"]X-HTTP-Method-Override['\"]|MethodOverride"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "Method override lets a GET (or any simple request) masquerade as PUT/DELETE, widening CSRF and cache-poisoning surface.",
     "Enable method override only when unavoidable, and never for state-changing routes reachable cross-site."),
    ("cors-null-origin", "CORS allows the 'null' origin", "low", "CWE-942",
     re.compile(r"origin\s*:\s*['\"]null['\"]|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]null['\"]"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb"),
     "Origin 'null' is sent by sandboxed iframes and file:// pages - allowing it lets any local HTML read your API responses.",
     "Never allow 'null'; enumerate your real origins explicitly."),
    ("dom-clobbering-sink", "unsanitized lookup of window/document properties from the URL", "medium", "CWE-79",
     re.compile(r"(?:window|document|location\.hash|location\.search)\[[^\]]{0,60}(?:location|hash|search|URLSearchParams)"), (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "Reading arbitrary window/document properties keyed by URL data is the DOM-clobbering pattern that defeats later guards.",
     "Allow-list the property names you read; never index globals with attacker-chosen keys."),
    ("go-insecure-skip-verify", "Go TLS verification disabled (InsecureSkipVerify)", "high", "CWE-295",
     re.compile(r"InsecureSkipVerify\s*:\s*true"), (".go",),
     "Go clients and servers are told to accept any certificate, so TLS provides no authentication against man-in-the-middle attacks.",
     "Remove InsecureSkipVerify and configure a proper CA bundle (or cert pool) for your endpoints."),
    ("dotnet-dangerous-cert-validator", ".NET accepts any server certificate", "high", "CWE-295",
     re.compile(r"DangerousAcceptAnyServerCertificateValidator"), (".cs",),
     "The dangerous any-certificate validator disables TLS authentication for every HTTPS call in the process.",
     "Use a validator that pins your expected CA/chain, or the default system validation."),
    ("java-trust-all-manager", "Java all-trusting X509TrustManager (empty certificate check)", "high", "CWE-295",
     re.compile(r"(?s)X509TrustManager.{0,400}?checkServerTrusted\s*\([^)]*\)\s*\{\s*\}"), (".java", ".kt"),
     "An empty checkServerTrusted accepts every certificate, silently removing TLS authentication from the connection.",
     "Delegate to the default trust manager instead of swallowing certificate errors."),
    ("java-hostname-verifier-always-true", "Java hostname verification always returns true", "high", "CWE-295",
     re.compile(r"(?s)(?:set(?:Default)?HostnameVerifier|new\s+HostnameVerifier).{0,300}?(?:->\s*true|return\s+true)"), (".java", ".kt"),
     "The hostname verifier accepts any host, so a certificate for any name is treated as valid for your API.",
     "Use the default hostname verifier (HttpsURLConnection default) or verify against your expected hosts."),
    ("python-ssl-unverified-context", "Python SSL context created without verification", "medium", "CWE-295",
     re.compile(r"_create_unverified_context\s*\(|check_hostname\s*=\s*False"), (".py",),
     "An unverified SSL context (or check_hostname disabled) stops certificate and hostname checking on TLS connections.",
     "Use ssl.create_default_context() and keep hostname checking enabled."),
    ("android-debuggable-app", "Android app marked debuggable", "high", "CWE-489",
     re.compile(r"android:debuggable\s*=\s*[\x22']true[\x22']"), (".xml",),
     "A debuggable production build lets anyone attach a debugger (run-as) and read app-private data and keys.",
     "Set android:debuggable to false (or remove it) for release builds."),
    ("android-allow-backup-data", "Android app data backed up to external storage", "low", "CWE-359",
     re.compile(r"android:allowBackup\s*=\s*[\x22']true[\x22']"), (".xml",),
     "allowBackup copies app-private files (including tokens and databases) into backups that may leave the device.",
     "Set allowBackup=false or exclude sensitive files with dataExtractionRules/backup rules."),
    ("android-webview-ssl-error-proceed", "Android WebView ignores SSL errors (handler.proceed)", "high", "CWE-295",
     re.compile(r"(?s)onReceivedSslError.{0,400}?\.proceed\s*\(\)"), (".java", ".kt"),
     "Proceeding past SSL errors in the WebView lets any network attacker serve arbitrary content inside your app chrome.",
     "Cancel the load on SSL error (handler.cancel()) and surface a safe error page."),
    ("ios-arbitrary-loads-true", "iOS App Transport Security allows arbitrary loads", "medium", "CWE-319",
     re.compile(r"(?s)NSAllowsArbitraryLoads.{0,80}?<true\s*/>"), (".plist", ".xml"),
     "NSAllowsArbitraryLoads disables ATS protections app-wide, permitting cleartext and weak TLS to every host.",
     "Scope exceptions to NSAllowsArbitraryLoadsInDomains for the specific hosts that need them."),
    ("flutter-bad-certificate-true", "Flutter accepts any TLS certificate", "high", "CWE-295",
     re.compile(r"badCertificateCallback[^\n]{0,120}=>\s*true"), (".dart",),
     "A badCertificateCallback returning true accepts expired, wrong-host and attacker certificates alike.",
     "Return false (default validation) and fix the certificate chain instead."),
    ("unity-certificate-handler-always-true", "Unity CertificateHandler validates nothing", "high", "CWE-295",
     re.compile(r"(?s)ValidateCertificate.{0,200}?return\s+true\s*;"), (".cs",),
     "A CertificateHandler that returns true unconditionally disables TLS authentication for UnityWebRequest calls.",
     "Implement real chain/host validation, or use the platform default validation."),
    ("unity-playerprefs-economy", "Game economy value stored in PlayerPrefs", "medium", "CWE-472",
     re.compile(r"PlayerPrefs\.(?:Set|Get)Int\s*\(\s*[\x22'][^\"']*(?:coin|gem|currency|gold|money|balance|score)", re.I), (".cs",),
     "PlayerPrefs is a plain local plist/file: players can edit coins, gems or score directly and the game will trust it.",
     "Keep economy values server-side; PlayerPrefs is display cache only, never authority."),
    ("unity-openurl-variable", "Unity opens a variable URL with the OS handler", "medium", "CWE-601",
     re.compile(r"Application\.OpenURL\s*\(\s*[a-zA-Z_][\w.]*\s*\)"), (".cs",),
     "A variable URL handed to Application.OpenURL can be any scheme (tel:, sms:, file:, custom app links) the platform supports.",
     "Parse the URL, allow-list https/http hosts, and only then open it."),
    ("godot-load-variable-path", "Godot loads a resource from a variable path", "low", "CWE-22",
     re.compile(r"(?<![\w.])(?:load|preload)\s*\(\s*[a-zA-Z_][\w.]*\s*\)"), (".gd",),
     "load()/preload() on a variable path will happily read outside res:// if the path is user- or mod-controlled.",
     "Validate the path stays inside your trusted resource roots before loading."),
    ("godot-cleartext-download", "Godot downloads over cleartext HTTP", "medium", "CWE-319",
     re.compile(r"[\x22']http://"), (".gd",),
     "HTTP downloads in a game can be swapped by any network attacker (mods, updates, telemetry endpoints).",
     "Use HTTPS for every remote resource and signed/verified updates."),
    ("unreal-console-command-variable", "Unreal console command built from a variable", "medium", "CWE-78",
     re.compile(r"ExecuteConsoleCommand\s*\([^)]*(?:FString|\+)"), (".cpp", ".h", ".hpp", ".cs"),
     "Console commands assembled from strings give whoever controls the string full engine console power (exec, open, quit).",
     "Allow-list exact commands server-side; never feed network/file data into ExecuteConsoleCommand."),
    ("sqlalchemy-text-concat", "SQLAlchemy text() built by concatenation or f-string", "high", "CWE-89",
     re.compile(r"text\s*\(\s*(?:f[\x22']|[^)\n]*\+)"), (".py",),
     "text() with an f-string or concatenated fragments is raw SQL - any value glued in is injectable.",
     "Use bound parameters (:name with a dict) and never interpolate values into text()."),
    ("knex-raw-interpolation", "Knex raw() with template interpolation or concatenation", "high", "CWE-89",
     re.compile(r"\.raw\s*\(\s*(?:`[^`]*\$\{|[^)\n]*\+)"), (".js", ".mjs", ".cjs", ".ts", ".tsx"),
     "knex.raw() is raw SQL; ${} interpolation or string concatenation puts request data straight into the query.",
     "Use raw('... ?', [value]) bindings, and validate identifiers separately."),
    ("sequelize-literal-interpolation", "Sequelize literal() built from a variable", "medium", "CWE-89",
     re.compile(r"\.literal\s*\(\s*(?:`[^`]*\$\{|[a-zA-Z_$][\w$]*\s*(?:\+|\)))"), (".js", ".ts", ".tsx"),
     "Sequelize.literal() inserts its argument verbatim into SQL, so interpolated/variable fragments are injectable.",
     "Prefer bound parameters/attributes; reserve literal() for constant fragments only."),
    ("prisma-raw-unsafe", "Prisma raw query escape hatch used ($queryRawUnsafe)", "high", "CWE-89",
     re.compile(r"\$queryRawUnsafe|\$executeRawUnsafe"), (".js", ".ts", ".tsx", ".cs"),
     "The Unsafe raw APIs skip parameter binding entirely - interpolated values become SQL/structure.",
     "Use $queryRaw with Prisma.sql tagged templates so values are bound parameters."),
    ("django-cursor-format-execute", "Django cursor.execute with f-string/format SQL", "high", "CWE-89",
     re.compile(r"\.execute\s*\(\s*f[\x22']|\.execute\([^\n]{0,160}\.format\s*\("), (".py",),
     "Formatting values into the SQL string (f-string/.format) before cursor.execute is classic SQL injection.",
     "Pass parameters as the second argument: cursor.execute(sql, [values])."),
    ("fastapi-cors-wildcard-origins", "FastAPI CORS allows every origin", "medium", "CWE-942",
     re.compile(r"allow_origins\s*=\s*\[\s*[\x22']\*[\x22']"), (".py",),
     "allow_origins=['*'] lets any website call your API from a browser; combined with credentials it becomes data theft.",
     "List your real front-end origins explicitly, especially with allow_credentials."),
    ("flask-cors-wildcard", "Flask-CORS configured with wildcard origins", "medium", "CWE-942",
     re.compile(r"CORS\s*\([^)]*origins\s*=\s*[\x22']\*[\x22']"), (".py",),
     "Flask-CORS with origins='*' opens the API to every website that can get a victim's browser to call it.",
     "Restrict origins to your deployed frontends."),
    ("reflect-regex-origin", "CORS origin reflected by regex", "low", "CWE-942",
     re.compile(r"allow_origin_regex\s*=\s*r?[\x22']"), (".py",),
     "A permissive allow_origin_regex reflects attacker origins with credentials, which is equivalent to wildcard CORS.",
     "Anchor the regex to your exact domains (full-match, escaped dots, https only)."),
    ("grpc-reflection-enabled", "gRPC server reflection enabled", "low", "CWE-200",
     re.compile(r"enable_server_reflection|addReflection|ReflectionService\(\)|ServerReflection\(\)"), (".py", ".js", ".go", ".cs", ".java"),
     "Server reflection lets anyone enumerate every RPC and message shape - a free API map for attackers. Keep it off in production.",
     "Disable reflection in production builds; enable it only behind auth locally."),
    ("bcrypt-low-cost-factor", "bcrypt cost factor set dangerously low", "low", "CWE-916",
     re.compile(r"(?:genSalt|gensalt)\(\s*[0-9]\s*\)|bcrypt\.hash\(\s*[^,;\n]{1,80},\s*[0-9]\s*\)"), (".js", ".ts", ".java", ".py", ".rb"),
     "A single-digit bcrypt cost (<=9) is far too fast to brute-force offline if the hash database leaks.",
     "Use cost >= 10 (12 sensible) for password hashing."),
    ("laravel-dd-dump-debug", "Laravel dd()/dump() debugging call shipped", "low", "CWE-489",
     re.compile(r"(?<![\w$])(?:dd|dump|ray)\s*\(\s*\$"), (".php",),
     "dd()/dump() halt execution and print variables (often including requests/secrets) to the browser in production.",
     "Remove debug calls before release; use structured logging instead."),
    ("php-create-function", "PHP create_function() builds code from strings", "high", "CWE-94",
     re.compile(r"create_function\s*\("), (".php",),
     "create_function() is eval in disguise - any value in its arguments becomes executed PHP code.",
     "Use an anonymous function or a named callable instead."),
    ("php-preg-replace-e-modifier", "PHP preg_replace with the /e eval modifier", "high", "CWE-95",
     re.compile(r"preg_replace\s*\(\s*[\x22'][^\"'\n]*\/[a-zA-Z]*e[a-zA-Z]*[\x22']"), (".php",),
     "The /e modifier makes preg_replace eval() the replacement string - a notorious code-execution sink.",
     "Use preg_replace_callback with an explicit closure, never /e."),
    ("wordpress-nopriv-ajax", "WordPress AJAX handler exposed to unauthenticated users", "high", "CWE-862",
     re.compile(r"wp_ajax_nopriv_"), (".php",),
     "wp_ajax_nopriv_ registers the handler for logged-out visitors too - any input it trusts is attacker-controlled.",
     "Add capability checks and nonces, or use wp_ajax_ (authenticated) unless public access is truly required."),
    ("wordpress-nopriv-admin-post", "WordPress admin-post handler exposed unauthenticated", "high", "CWE-862",
     re.compile(r"admin_post_nopriv_"), (".php",),
     "admin_post_nopriv_ accepts unauthenticated POSTs; without nonce/capability checks it is a public write endpoint.",
     "Verify a nonce and current_user_can() inside the handler."),
    ("eval-base64-decode", "eval() of base64-decoded content", "high", "CWE-94",
     re.compile(r"eval\s*\(\s*(?:base64_decode|atob\s*\(|Buffer\.from\([^;\n]{0,60}base64)"), (".php", ".js", ".ts", ".py"),
     "Decoding base64 straight into eval is the classic obfuscated dropper shape - the payload is invisible in review.",
     "Never eval decoded content; store data as data and parse it with a safe parser."),
    ("csharp-process-interpolated", "C# Process.Start with interpolated string", "medium", "CWE-78",
     re.compile(r"Process\.Start\s*\(\s*\$\""), (".cs",),
     "An interpolated Process.Start argument string is a shell command template - every hole is attacker input.",
     "Use ProcessStartInfo with ArgumentList (no shell) and allow-listed arguments."),
    ("rust-shell-command-new", "Rust Command spawning a shell binary", "medium", "CWE-78",
     re.compile(r"Command::new\s*\(\s*\"(?:sh|bash|cmd)\""), (".rs",),
     "Spawning sh/bash/cmd from Rust puts you back in shell-injection territory for every argument that follows.",
     "Invoke the target binary directly with .arg() values, never through a shell."),
    ("go-text-template-import", "Go text/template import (no HTML escaping)", "low", "CWE-79",
     re.compile(r"[\x22']text/template[\x22']"), (".go",),
     "text/template performs no contextual HTML escaping; rendering user data with it into HTML is XSS. Use html/template for HTML.",
     "Use html/template for HTML output; reserve text/template for plain text."),
    ("solidity-tx-origin-auth", "Solidity authorization via tx.origin", "high", "CWE-862",
     re.compile(r"tx\.origin\s*=="), (".sol",),
     "tx.origin is the original transaction sender, not the contract caller - phishing contracts can pass tx.origin == owner checks.",
     "Authorise with msg.sender (and proper role checks) instead of tx.origin."),
    ("solidity-delegatecall-variable-target", "delegatecall to a variable address", "high", "CWE-862",
     re.compile(r"\.delegatecall\s*\(\s*[a-zA-Z_][\w.]*"), (".sol",),
     "delegatecall runs foreign code in your contract's storage context; a variable target means upgradable-to-anything storage takeover.",
     "Restrict delegatecall targets to immutable, audited implementations."),
    ("solidity-selfdestruct-present", "Contract contains selfdestruct", "medium", "CWE-477",
     re.compile(r"\bselfdestruct\s*\("), (".sol",),
     "selfdestruct forcibly destroys the contract and sweeps its ether - if reachable by the wrong caller, funds and logic vanish.",
     "Gate it behind multisig/timelock ownership, or remove it entirely."),
    ("solidity-block-variable-randomness", "Block values used as randomness in Solidity", "medium", "CWE-337",
     re.compile(r"(?:blockhash|block\.timestamp|block\.number)[^\n]{0,80}(?:%|random|rand|winner|shuffle|pick)"), (".sol",),
     "Block hashes/timestamps/numbers are public and miner-influenceable - lotteries and games built on them are riggable.",
     "Use a VRF (e.g. Chainlink VRF) for any randomness that decides value."),
    ("extension-host-permission-all-urls", "Browser extension requests all-URLs host permission", "medium", "CWE-359",
     re.compile(r"<all_urls>|\*://\*/\*"), (".json",),
     "All-URLs host permission lets the extension read/modify every site the user visits - it will be flagged and abused.",
     "Request only the hosts you need (activeTab + specific patterns)."),
    ("extension-webrequest-blocking-permission", "Extension uses blocking webRequest", "low", "CWE-691",
     re.compile(r"webRequestBlocking"), (".json", ".js"),
     "Blocking webRequest can rewrite any page's traffic - stores reject or heavily scrutinise this pattern.",
     "Prefer declarativeNetRequest rules that do not intercept page content."),
    ("extension-externally-connectable", "Extension accepts connections from any website", "low", "CWE-862",
     re.compile(r"externally_connectable"), (".json",),
     "externally_connectable lets web pages talk to your extension; without a strict matches list, any site can drive it.",
     "Pin matches to your own domains only and validate every message."),
    ("html-http-subresource", "HTML page loads a subresource over cleartext HTTP", "medium", "CWE-319",
     re.compile(r"(?:src|href)\s*=\s*[\x22']http://", re.I), (".html", ".htm"),
     "Script/style/image subresources fetched over http:// on an https page can be swapped by network attackers (mixed-content script injection).",
     "Load every subresource over HTTPS (protocol-relative is not enough)."),
    ("vue-v-html-sink", "Vue v-html binds raw HTML", "high", "CWE-79",
     re.compile(r"v-html\s*="), (".vue", ".html", ".htm", ".jsx", ".tsx"),
     "v-html renders its value as HTML - any user/API data bound here is stored XSS by design.",
     "Prefer text interpolation {{ }}; if HTML is required, sanitise with DOMPurify first."),
    ("svelte-html-sink", "Svelte {@html} renders raw HTML", "high", "CWE-79",
     re.compile(r"\{@html"), (".svelte",),
     "{@html} injects unescaped HTML; bound user data becomes XSS payloads in every visitor's browser.",
     "Render text by default; sanitise with DOMPurify before any {@html} use."),
    ("ember-htmlsafe-call", "Ember htmlSafe() called on dynamic content", "medium", "CWE-79",
     re.compile(r"\.htmlSafe\s*\("), (".js", ".ts"),
     "htmlSafe() marks a string as trusted markup, bypassing Handlebars escaping for it.",
     "Only htmlSafe() constant, developer-written markup; escape user text first."),
    ("window-open-variable-url", "window.open() called with a variable URL", "medium", "CWE-601",
     re.compile(r"window\.open\s*\(\s*[a-zA-Z_$][\w$.]*\s*[,)]"), (".js", ".ts", ".jsx", ".tsx"),
     "Opening a variable URL allows javascript:/data:/file: schemes and arbitrary phishing destinations from page data.",
     "Parse with new URL(), allow-list https: (and hosts), and add noopener."),
    ("location-replace-variable", "location.replace/assign() with a variable URL", "medium", "CWE-601",
     re.compile(r"location\.(?:replace|assign)\s*\(\s*[a-zA-Z_$][\w$.]*\s*\)"), (".js", ".ts", ".jsx", ".tsx"),
     "Navigating to a variable URL permits open redirects and javascript: scheme execution in older engines.",
     "Validate the URL against an allow-list of internal paths before navigating."),
    ("js-session-cookie-write", "Session-like cookie written from JavaScript", "medium", "CWE-565",
     re.compile(r"document\.cookie\s*=[^;\n]{0,120}(?:token|session|sid|auth)"), (".js", ".ts", ".jsx", ".tsx"),
     "document.cookie values are readable by all page script (no HttpOnly possible) - a session/token cookie set here is XSS-stealable.",
     "Set session identifiers from the server with HttpOnly; keep JS cookies for non-sensitive prefs only."),
    ("docker-unpinned-base-image", "Docker base image unpinned (no tag or :latest)", "low", "CWE-829",
     re.compile(r"(?m)^FROM\s+[\w.~/-]+(?::latest)?\s*$"), None,
     "Unpinned or :latest base images let a compromised or changed upstream silently become your production runtime.",
     "Pin base images by digest (image@sha256:...) in the Dockerfile."),
    ("wget-pipe-shell", "Download piped straight into a shell (wget)", "medium", "CWE-494",
     re.compile(r"wget[^\n|]{0,100}\|\s*(?:sudo\s+)?(?:sh|bash)\b"), (".sh", ".py", ".js", ".yml", ".yaml"),
     "Piping a network download into sh/bash executes whatever the server (or a MITM/DNS hijack) returns, with no chance to inspect.",
     "Download to a file, verify a pinned checksum/signature, then run it."),
    ("gha-pull-request-target", "GitHub Actions pull_request_target trigger", "medium", "CWE-78",
     re.compile(r"pull_request_target"), (".yml", ".yaml"),
     "pull_request_target runs workflows in the base-repo context (with secrets) while checking out attacker-controlled PR code - the classic Actions privilege trap.",
     "Never checkout PR head code in pull_request_target workflows; split untrusted builds from privileged jobs."),
    ("jdbc-ssl-disabled", "JDBC connection with SSL explicitly disabled", "low", "CWE-295",
     re.compile(r"useSSL\s*=\s*false|verifyServerCertificate\s*=\s*false", re.I), (".java", ".kt", ".properties", ".xml"),
     "useSSL=false sends database credentials and queries in cleartext to the server.",
     "Require SSL with certificate verification for database connections."),
    ("dotnet-trust-server-certificate", "SQL Server connection trusts any certificate", "medium", "CWE-295",
     re.compile(r"TrustServerCertificate\s*=\s*(?:True|true)"), (".cs", ".json", ".config"),
     "TrustServerCertificate=true accepts any TLS certificate for the database, enabling credential interception.",
     "Install the proper CA and set TrustServerCertificate=false (Encrypt=true)."),
    ("mysql-sslmode-disabled", "MySQL SSL mode disabled/optional in connection string", "low", "CWE-295",
     re.compile(r"SslMode\s*=\s*(?:None|Disabled)|sslMode\s*=\s*(?:DISABLED|PREFERRED)"), (".cs", ".java", ".js", ".json"),
     "SslMode=None/Disabled/PREFERRED allows silent fallback to cleartext database connections.",
     "Require VERIFY_IDENTITY/REQUIRED with a proper CA."),
    ("mongodb-local-no-credentials", "MongoDB URI targets a local host without credentials", "low", "CWE-798",
     re.compile(r"mongodb(?:\+srv)?://(?:localhost|127\.0\.0\.1|mongo|db)(?::\d+)?(?:[/\s\"'])"), None,
     "A credential-less mongodb:// URI to a local/typical host means the database likely runs with auth disabled.",
     "Enable MongoDB authentication and pass credentials via environment/secret store."),
    ("php-display-errors-on", "PHP display_errors enabled in source", "low", "CWE-209",
     re.compile(r"display_errors\s*[:=]\s*(?:On|1|true)|error_reporting\s*\(\s*E_ALL\s*\)", re.I), (".php",),
     "display_errors/E_ALL in shipped code prints stack traces, paths and query fragments to attackers.",
     "Turn display_errors off in production and log errors server-side."),
    ("wordpress-debug-display-on", "WordPress debug display enabled", "low", "CWE-200",
     re.compile(r"define\(\s*['\x22']WP_DEBUG_DISPLAY['\x22']\s*,\s*true"), (".php",),
     "WP_DEBUG_DISPLAY=true prints PHP notices/warnings (paths, SQL fragments) into pages for anyone to read.",
     "Keep WP_DEBUG_DISPLAY false; debug into the log file instead."),
    ("ruby-marshal-load", "Ruby Marshal.load deserializes untrusted bytes", "high", "CWE-502",
     re.compile(r"Marshal\.(?:load|restore)\s*\("), (".rb",),
     "Marshal.load on attacker bytes is arbitrary code execution by design (gadget chains in app dependencies).",
     "Use JSON/YAML.safe_load with permitted classes for untrusted data."),
    ("jsonpickle-decode", "jsonpickle.decode reconstructs arbitrary objects", "high", "CWE-502",
     re.compile(r"jsonpickle\.decode\s*\("), (".py",),
     "jsonpickle.decode instantiates classes named in the payload - crafted JSON becomes code execution.",
     "Parse untrusted JSON with json.loads into plain dicts; never reconstruct objects from wire data."),
    ("websocket-token-in-url", "Realtime token carried in the socket URL query", "medium", "CWE-359",
     re.compile(r"wss?://[^\s\"']{0,200}[?&](?:token|access_token|auth|api_?key)="), (".js", ".ts", ".py", ".html"),
     "Tokens in URLs land in proxy/browser logs, Referer headers and monitoring history where they outlive the session.",
     "Authenticate the handshake with a short-lived ticket header/cookie, not a query token."),
    ("api-key-in-query-string", "API key/access token passed as a URL query parameter", "medium", "CWE-359",
     re.compile(r"[?&](?:api_?key|access_token|auth_token|key)=[A-Za-z0-9_.\-]{8,}"), None,
     "Query-string keys are logged by proxies, analytics and error reports, and leaked via Referer to third parties.",
     "Send keys in the Authorization header (or short-lived signed URLs) instead of the query string."),
    ("torch-load-unsafe", "torch.load deserializes a pickle payload", "high", "CWE-502",
     re.compile(r"torch\.load\s*\("), (".py",),
     "torch.load unpickles the file: a crafted .pt/.pth model file is arbitrary code execution on load.",
     "Load with weights_only=True, or use safetensors for model weights."),
    ("joblib-cloudpickle-load-file", "joblib/cloudpickle load executes serialized code", "medium", "CWE-502",
     re.compile(r"joblib\.load\s*\(|cloudpickle\.loads?\s*\("), (".py",),
     "joblib.load/cloudpickle reconstruct pickled objects - loading an untrusted artifact is code execution.",
     "Only load artifacts from trusted sources; prefer safetensors/JSON formats for interchange."),
    ("numpy-allow-pickle-load", "numpy load with allow_pickle enabled", "medium", "CWE-502",
     re.compile(r"(?:np|numpy)\.load\s*\([^)]*allow_pickle\s*=\s*True"), (".py",),
     "allow_pickle=True makes np.load unpickle object arrays from the file - crafted .npy/.npz files execute code.",
     "Keep allow_pickle=False (default) and store plain numeric arrays."),
    ("pandas-read-pickle-file", "pandas read_pickle on a file", "medium", "CWE-502",
     re.compile(r"read_pickle\s*\("), (".py",),
     "read_pickle unpickles its input; a hostile pickle file is code execution the moment it is read.",
     "Use CSV/Parquet/JSON for data interchange; read_pickle only fully trusted local files."),
    ("cordova-access-wildcard", "Cordova/PhoneGap access origin is wildcard", "medium", "CWE-942",
     re.compile(r"<access\s+origin\s*=\s*[\x22']\*[\x22']"), (".xml",),
     "access origin='*' lets the WebView load and XHR to any origin, gutting the app's network whitelist.",
     "Enumerate only the APIs your app legitimately calls."),
    ("unity-webrequest-cleartext", "UnityWebRequest over cleartext HTTP", "medium", "CWE-319",
     re.compile(r"UnityWebRequest\.(?:Get|Post|Put)\s*\(\s*[\x22']http://"), (".cs",),
     "Game API calls over http:// expose session tokens and allow response tampering (fake prices, fake inventory) on the network path.",
     "Use https:// for all UnityWebRequest endpoints; pin certificates where possible."),
    ("roblox-loadstring-exec", "Lua loadstring() executes a dynamic string", "high", "CWE-94",
     re.compile(r"loadstring\s*\("), (".lua", ".luau"),
     "loadstring compiles and runs whatever string it is given - with game:HttpGet that is remote code execution by design.",
     "Never loadstring network/user strings; implement features, not remote code loaders."),
    ("css-expression-legacy", "Legacy CSS expression() in stylesheet", "low", "CWE-79",
     re.compile(r"expression\s*\(\s*[^)]{1,80}\)"), (".css", ".html"),
     "CSS expression() executed script in old IE and still signals copy-pasted unsafe legacy code holding dynamic values.",
     "Remove expression(); compute styles in JS with escaped values."),
    ("gha-persist-credentials-true", "Actions checkout persists write credentials", "low", "CWE-798",
     re.compile(r"persist-credentials\s*:\s*true"), (".yml", ".yaml"),
     "persist-credentials keeps the GITHUB_TOKEN/powerful checkout credential on disk for every later step (including third-party actions) to steal.",
     "Set persist-credentials: false unless a later step genuinely pushes with it."),
    ("docker-socket-mounted", "Docker socket mounted into a container", "medium", "CWE-250",
     re.compile(r"/var/run/docker\.sock|/run/docker\.sock"), (".yml", ".yaml", ".json", ".toml"),
     "Mounting the host docker.sock is root-equivalent on the host: anyone who reaches the container can spawn privileged siblings.",
     "Use a docker-proxy with scoped access, or rootless/podman socketless designs."),
    ("k8s-hostpath-volume", "Kubernetes hostPath volume declared", "low", "CWE-22",
     re.compile(r"hostPath\s*:"), (".yml", ".yaml"),
     "hostPath mounts node filesystem paths into the pod - a mis-aimed path is host compromise and data theft.",
     "Prefer ConfigMaps/PVCs; if hostPath is unavoidable, pin the exact directory and read-only mode."),
    ("sql-rls-disabled-permissive", "Row-level security disabled or wide-open policy", "medium", "CWE-862",
     re.compile(r"(?i)DISABLE\s+ROW\s+LEVEL\s+SECURITY|USING\s*\(\s*true\s*\)"), (".sql",),
     "Disabling RLS (or a USING(true) policy) removes the per-row tenant guard that client-facing backends rely on.",
     "Enable RLS and write per-tenant policies (auth.uid() = owner_id)."),
    ("sql-grant-all-to-public", "GRANT ALL to PUBLIC or wildcard host", "medium", "CWE-250",
     re.compile(r"(?i)GRANT\s+ALL[^\n]{0,100}TO\s+(?:PUBLIC|[\x22']%[\x22'])"), (".sql",),
     "GRANT ALL ... TO PUBLIC/% hands full rights to every account (or every host), including anonymous/wildcard logins where applicable.",
     "Grant least-privilege per named role and schema."),
    ("client-hardcoded-api-key", "API key or secret hardcoded in browser-shipped code", "high", "CWE-798",
     re.compile(r"(?i)\b(?:api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|access[_-]?token|encryption[_-]?key)\b\s*[:=]\s*['\x22][A-Za-z0-9_\-\.]{12,}['\x22]"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm", ".dart"),
     "Code that ships to the browser is public: anyone can read the key out of it and call your APIs as you. Secrets belong on your server, injected from the environment.",
     "Remove the literal. Call your own backend endpoint holding the key server-side, or use a short-lived scoped token issued per user."),
    ("bearer-token-literal-client", "Bearer token literal in browser-shipped code", "high", "CWE-798",
     re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.=]{20,}"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm", ".dart"),
     "A bearer token written into client code is visible to every visitor and works until it expires - it is a credential published to the world.",
     "Fetch tokens per user from your auth endpoint at runtime; never ship a shared literal token in client code."),
    ("jwt-literal-in-client", "Signed JWT literal in browser-shipped code", "high", "CWE-798",
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm", ".dart"),
     "A complete signed JWT baked into shipped code acts as a standing credential for whoever extracts it, long after the developer forgets it is there.",
     "Remove the literal and mint scoped, short-lived tokens per session from your server."),
    ("connection-string-in-client", "Database connection string with password in client code", "critical", "CWE-798",
     re.compile(r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|mssql)://[^/\s'\x22]{1,64}:[^/\s'\x22]{1,64}@"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm", ".dart"),
     "A database URI with credentials in browser-shipped code hands full database access to anyone who opens devtools. Databases must never be reachable from clients directly.",
     "Delete the connection string from client code, rotate that password now, and route all data access through your authenticated server API."),
    ("sourcemap-url-shipped", "Source map reference shipped with the bundle", "low", "CWE-200",
     re.compile(r"sourceMappingURL\s*=\s*\S+\.map\b"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss"),
     "A sourceMappingURL comment tells attackers exactly where to fetch your original, commented source code - including anything accidentally left in comments.",
     "Generate source maps for builds you debug yourself, but do not publish them with production bundles (or publish them behind auth)."),
    ("env-example-real-secret", "Real-looking secret committed in an env example file", "medium", "CWE-798",
     re.compile(r"(?im)^[A-Z][A-Z0-9_]{2,}\s*=\s*(?!(?:[^\n]*(?:example|placeholder|changeme|your[-_]|xxxx)))[A-Za-z0-9_\-\./+=:@]{16,}\s*$"),
     (".example", ".sample"),
     ".env.example files are meant to show variable NAMES with dummy values. A long real-looking value here is usually a copied production secret, and rotates with the repo forever.",
     "Replace the value with an obvious placeholder (your-token-here) and rotate the real secret if it was ever live."),
    ("xss-document-writeln", "document.writeln() writes dynamic content (XSS sink)", "high", "CWE-79",
     re.compile(r"document\.writeln\s*\("),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"),
     "document.writeln injects markup straight into the page, including any untrusted values concatenated into the call.",
     "Build DOM nodes with textContent/createElement, or sanitise with DOMPurify before any HTML insertion."),
    ("xss-ejs-unescaped-output", "EJS unescaped output <%- renders raw HTML (XSS sink)", "high", "CWE-79",
     re.compile(r"<%-"),
     (".ejs",),
     "<%- prints its value without HTML-escaping. Any user-controlled value printed this way executes as markup in visitors' browsers.",
     "Use <%= for values (escaped). Reserve <%- for fully trusted, sanitised HTML only."),
    ("xss-handlebars-unescaped", "Triple-stache {{{ }}} prints unescaped HTML (XSS sink)", "high", "CWE-79",
     re.compile(r"\{\{\{"),
     (".hbs", ".handlebars", ".mustache", ".html", ".htm"),
     "Triple-stache outputs raw HTML by design. If any part of the value is user-controlled, that is stored or reflected XSS.",
     "Use double-stache {{ }} (escaped) for values; triple-stache only for HTML you sanitised server-side."),
    ("xss-twig-raw-filter", "Twig |raw filter disables escaping (XSS sink)", "high", "CWE-79",
     re.compile(r"\|\s*raw\b"),
     (".twig",),
     "|raw tells Twig to print the value unescaped. User data printed with |raw is XSS waiting for its first payload.",
     "Drop |raw and let Twig escape; sanitise trusted HTML explicitly at the boundary where it is produced."),
    ("xss-razor-html-raw", "@Html.Raw() prints unescaped HTML (XSS sink)", "high", "CWE-79",
     re.compile(r"@Html\.Raw\s*\("),
     (".cshtml", ".razor"),
     "Html.Raw bypasses Razor encoding entirely. Any model value containing user input becomes executable markup.",
     "Print values normally (Razor encodes them); Html.Raw only for HTML sanitised with a dedicated sanitiser."),
    ("xss-jquery-append-html", "jQuery append/prepend inserts an HTML string variable (XSS sink)", "medium", "CWE-79",
     re.compile(r"\.(?:append|prepend|after|before)\s*\(\s*[A-Za-z_$][\w$]*(?:[Hh]tml|[Ss]tring|[Cc]ontent|[Mm]arkup)[\w$]*\s*\)"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "jQuery parses string arguments as HTML, so appending a variable named like HTML/content executes any markup inside it.",
     "Append DOM nodes built with textContent, or pass the string through DOMPurify first."),
    ("rehype-raw-html", "rehype-raw enabled (raw HTML passes through markdown)", "medium", "CWE-79",
     re.compile(r"\brehype-raw\b"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "rehype-raw lets raw HTML embedded in markdown reach the browser untouched - script and event handlers included - whenever user-authored markdown is rendered.",
     "Only enable rehype-raw on fully trusted markdown; for user content, sanitise the output with rehype-sanitize."),
    ("csp-unsafe-inline", "Content-Security-Policy allows 'unsafe-inline'", "medium", "CWE-693",
     re.compile(r"(?i)(?:content-security-policy|contentSecurityPolicy|default-src|script-src|style-src)[^\n]{0,220}?unsafe-inline"),
     None,
     "'unsafe-inline' disables the script-execution protection CSP exists for: any injected inline script runs. It is the most common reason a CSP stops nothing.",
     "Use nonces or hashes for the scripts you trust and drop 'unsafe-inline' from script-src."),
    ("csp-unsafe-eval", "Content-Security-Policy allows 'unsafe-eval'", "medium", "CWE-693",
     re.compile(r"(?i)(?:content-security-policy|contentSecurityPolicy|default-src|script-src|style-src)[^\n]{0,220}?unsafe-eval"),
     None,
     "'unsafe-eval' permits eval()-style code execution, re-opening the exact injection class CSP is meant to close.",
     "Remove 'unsafe-eval'; if a library truly needs it, scope the exception to the narrowest directive and page set."),
    ("csp-wildcard-source", "Content-Security-Policy allows any origin (* or bare scheme)", "high", "CWE-693",
     re.compile(r"(?i)(?:default-src|script-src|connect-src|frame-src|child-src|worker-src)\s+(?:\*|https?:)"),
     None,
     "A wildcard or bare https: source lets the browser load scripts/connect to any origin on the internet - the policy is present but permits everything.",
     "Enumerate the exact origins your app needs for each directive; delete bare * and scheme-only sources."),
    ("helmet-csp-disabled", "Helmet content-security-policy explicitly disabled", "medium", "CWE-693",
     re.compile(r"(?i)contentSecurityPolicy\s*:\s*false"),
     (".js", ".mjs", ".cjs", ".ts"),
     "helmet({ contentSecurityPolicy: false }) turns the CSP off entirely while keeping the appearance of hardened headers.",
     "Configure a real CSP with helmet (directives for your origins) instead of disabling it."),
    ("django-insecure-security-settings", "Django security settings switched off", "high", "CWE-693",
     re.compile(r"(?i)(?:SECURE_SSL_REDIRECT|SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*=\s*False\b|SECURE_HSTS_SECONDS\s*=\s*0\b|X_FRAME_OPTIONS\s*=\s*['\x22]ALLOWALL"),
     (".py",),
     "SECURE_SSL_REDIRECT=False, insecure session/CSRF cookies, zero HSTS or X_FRAME_OPTIONS=ALLOWALL each quietly downgrade Django's transport and framing protections in production.",
     "Set SECURE_SSL_REDIRECT=True, SECURE_HSTS_SECONDS to a year or more, secure cookies True, and a restrictive X_FRAME_OPTIONS."),
    ("flask-insecure-cookie-config", "Flask session cookie Secure/HttpOnly explicitly disabled", "medium", "CWE-614",
     re.compile(r"(?i)(?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY)['\x22]?\s*(?:\]\s*)?=\s*False\b"),
     (".py",),
     "Disabling Secure lets the session cookie travel over plain HTTP; disabling HttpOnly lets any XSS read it straight out of document.cookie.",
     "Set SESSION_COOKIE_SECURE=True and SESSION_COOKIE_HTTPONLY=True (Flask defaults) and remove the overrides."),
    ("x-frame-options-allowall", "Clickjacking protection opened (ALLOWALL / frame-ancestors *)", "medium", "CWE-1021",
     re.compile(r"(?i)(?:X-Frame-Options['\x22]?\s*[:,]\s*['\x22]?ALLOWALL|frame-ancestors\s+\*)"),
     None,
     "ALLOWALL or frame-ancestors * invites any site to frame your pages - the classic clickjacking setup for tricking logged-in users into actions.",
     "Use X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors 'self' with your trusted embedders listed explicitly."),
    ("referrer-policy-unsafe-url", "Referrer-Policy unsafe-url leaks full URLs cross-origin", "low", "CWE-200",
     re.compile(r"(?i)Referrer-Policy['\x22]?\s*[:,]\s*['\x22]?unsafe-url"),
     None,
     "unsafe-url sends the entire current URL - path, query and any tokens in it - to every cross-origin destination the page links or loads.",
     "Use strict-origin-when-cross-origin (the modern default) so only origins, never paths or queries, leave your site."),
    ("hsts-max-age-too-short", "HSTS max-age shorter than one year", "low", "CWE-319",
     re.compile(r"(?i)Strict-Transport-Security[^\n]{0,100}?max-age\s*=\s*\d{1,7}(?!\d)"),
     None,
     "Browsers forget HSTS when max-age lapses; a short value quietly re-opens the downgrade window HSTS exists to close.",
     "Set max-age to at least 31536000 (one year), ideally with includeSubDomains once every subdomain is HTTPS-ready."),
    ("android-cleartext-traffic-enabled", "Android cleartext (plain HTTP) traffic permitted", "medium", "CWE-319",
     re.compile(r"(?i)usesCleartextTraffic\s*=\s*['\x22]true['\x22]"),
     (".xml", ".kts", ".java", ".kt"),
     "usesCleartextTraffic=true allows the app to send data - logins, tokens, personal data - over unencrypted HTTP wherever a URL asks for it.",
     "Set usesCleartextTraffic=false and migrate every endpoint to HTTPS; allow cleartext only for specific local domains via networkSecurityConfig."),
    ("ios-ats-exception-insecure-loads", "iOS ATS exception allows insecure HTTP loads", "high", "CWE-319",
     re.compile(r"NSExceptionAllowsInsecureHTTPLoads"),
     (".plist",),
     "This ATS exception permanently whitelists plain-HTTP loads for a domain, bypassing transport encryption for everything sent there.",
     "Remove the exception and move the domain to HTTPS; keep ATS exceptions only for legacy endpoints on a dated removal plan."),
    ("godot-os-execute", "Godot OS.execute() runs external programs", "high", "CWE-78",
     re.compile(r"\bOS\.execute\s*\("),
     (".gd",),
     "OS.execute spawns external processes; with any variable in the arguments it is shell command injection inside the game client.",
     "Avoid OS.execute in shipped builds; if a launcher is unavoidable, pass a fixed executable with a fixed argument list and never user input."),
    ("cpp-system-shell-call", "C/C++ system() called with a variable (shell injection)", "high", "CWE-78",
     re.compile(r"(?<![\w.])system\s*\(\s*[A-Za-z_][\w.\[\]]*\s*\)"),
     (".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"),
     "system() hands its argument to a shell. A variable command string means whoever controls that value controls command execution.",
     "Replace system() with execve-style APIs passing an argv array (no shell), and validate every argument."),
    ("electron-node-integration-enabled", "Electron nodeIntegration enabled in a renderer", "high", "CWE-1188",
     re.compile(r"nodeIntegration\s*:\s*true"),
     (".js", ".mjs", ".cjs", ".ts"),
     "With nodeIntegration on, any XSS in the renderer is instant full remote code execution with the user's OS privileges.",
     "Set nodeIntegration:false and expose only narrow, validated APIs through a preload script with contextBridge."),
    ("electron-context-isolation-disabled", "Electron contextIsolation disabled", "high", "CWE-1188",
     re.compile(r"contextIsolation\s*:\s*false"),
     (".js", ".mjs", ".cjs", ".ts"),
     "contextIsolation:false merges preload and page worlds, so page scripts can reach whatever the preload exposed - Electron's own docs call this unsafe.",
     "Set contextIsolation:true (the modern default) and keep the preload surface minimal and typed."),
    ("electron-shell-openexternal-variable", "Electron shell.openExternal() called with a variable URL", "medium", "CWE-88",
     re.compile(r"shell\.openExternal\s*\(\s*[A-Za-z_$]"),
     (".js", ".mjs", ".cjs", ".ts"),
     "openExternal launches the OS handler for a URL. With attacker-influenced input that means phishing pages, file:// launches and custom-protocol abuse.",
     "Parse the URL first and allowlist only http(s):// hosts you intend to open."),
    ("docker-run-as-root", "Container image runs as root (USER root)", "medium", "CWE-250",
     re.compile(r"(?m)^\s*USER\s+root\b"),
     None,
     "A root process in a compromised container is one kernel flaw away from the host. Production images should drop privileges.",
     "Create an unprivileged user in the Dockerfile and set USER to it before the entrypoint."),
    ("k8s-image-latest-tag", "Container image pinned to :latest", "low", "CWE-1104",
     re.compile(r"(?i)\bimage\s*:\s*['\x22]?[\w./-]+:latest\b"),
     (".yml", ".yaml"),
     ":latest is a moving target: every pull can silently change what runs in production, breaking reproducibility and hiding supply-chain substitutions.",
     "Pin images by immutable tag or digest (name:1.4.2@sha256:...) promoted deliberately through your pipeline."),
    ("gha-permissions-write-all", "GitHub Actions permissions: write-all", "medium", "CWE-732",
     re.compile(r"(?i)permissions\s*:\s*write-all\b"),
     (".yml", ".yaml"),
     "write-all grants the workflow token full write access to the repository; any compromised step or action inherits total control.",
     "Grant only the scopes each job needs (contents: read by default) and elevate per-job where justified."),
    ("pip-trusted-host-bypass", "pip --trusted-host disables TLS verification for downloads", "medium", "CWE-295",
     re.compile(r"--trusted-host\b"),
     None,
     "--trusted-host tells pip to accept any certificate for that host, deleting the only check that downloaded packages are really from the package index.",
     "Remove --trusted-host and fix the index certificate chain; pin hashes (--require-hashes) for critical installs."),
    ("apt-allow-unauthenticated", "APT allow-unauthenticated skips package signature checks", "medium", "CWE-295",
     re.compile(r"allow-unauthenticated|AllowUnauthenticated"),
     None,
     "Unauthenticated APT installs accept packages without verifying their signatures - a mirror compromise becomes arbitrary code in your image.",
     "Remove the flag, import the distributor's signing key properly, and fail builds on untrusted repositories."),
    ("package-gpg-check-disabled", "Package manager GPG/signature check disabled", "medium", "CWE-295",
     re.compile(r"gpgcheck\s*=\s*0\b|--nogpgcheck\b"),
     None,
     "gpgcheck=0 / --nogpgcheck removes the signature verification that proves downloaded packages are the ones the distributor signed.",
     "Re-enable gpgcheck and install the correct repository signing keys."),
    ("shell-chmod-777", "chmod 777 makes files world-writable", "low", "CWE-276",
     re.compile(r"\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:777|a\+rwX)\b"),
     (".sh", ".yml", ".yaml"),
     "777 grants every local user read/write/execute: other accounts (and other containers on shared hosts) can tamper with scripts and data alike.",
     "Use least-privilege modes (750/640, or chown to the service user) instead of world-writable permissions."),
    ("curl-insecure-flag", "curl -k/--insecure skips TLS certificate verification", "high", "CWE-295",
     re.compile(r"\bcurl\b[^\n]{0,160}?(?:\s-[a-zA-Z]*k(?:\s|$)|--insecure\b)"),
     (".sh", ".yml", ".yaml"),
     "-k makes curl accept any certificate, so a network attacker can impersonate the download/update server and feed arbitrary content.",
     "Drop -k/--insecure and fix the CA trust; pin --cacert to your bundle where a private CA is required."),
    ("php-extract-request-data", "PHP extract() applied to request data", "high", "CWE-621",
     re.compile(r"extract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"),
     (".php",),
     "extract($_REQUEST) turns user-supplied keys into local variables - an attacker overwrites $is_admin, $db or any other variable simply by adding a form field.",
     "Never extract request arrays; read the specific keys you need ($_POST['name'] ?? '') with explicit validation."),
    ("node-serialize-deserialize", "node-serialize deserialises untrusted data (RCE sink)", "medium", "CWE-502",
     re.compile(r"require\(\s*['\x22]node-serialize['\x22]\s*\)|\bunserialize\s*\("),
     (".js", ".mjs", ".cjs", ".ts"),
     "node-serialize's unserialize executes embedded function definitions found in the payload - crafted input is remote code execution, by design of the format.",
     "Replace node-serialize with JSON.parse plus schema validation; never deserialise untrusted data with it."),
    ("graphql-playground-exposed", "GraphQL Playground exposed by server code", "medium", "CWE-200",
     re.compile(r"GraphQLPlayground|playground\s*:\s*true|graphql-playground"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"),
     "Playground is a full interactive API explorer. In production it hands attackers a ready-made query console against your schema.",
     "Disable playground/landing in production (playground: false), keeping it only in development environments."),
    ("django-debug-toolbar-exposed", "Django debug toolbar present in shipped code", "medium", "CWE-200",
     re.compile(r"debug_toolbar"),
     (".py",),
     "The debug toolbar exposes queries, settings, request data and timing internals. Shipped to production it becomes an information-disclosure endpoint.",
     "Remove debug_toolbar (and its URLconf) from production settings; DEBUG=False alone is not a safeguard if the toolbar routes stay mounted."),
    ("math-random-security-token", "Math.random() used to mint a security token or ID", "medium", "CWE-338",
     re.compile(r"(?i)(?:token|session|secret|otp|password|random[_-]?(?:id|key|code))[^\n]{0,80}?Math\.random\s*\(|Math\.random\s*\(\)[^\n]{0,80}?(?:token|session|secret|otp|password)"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "Math.random is a predictable PRNG: outputs can be reconstructed from observed values, making the tokens built from it guessable.",
     "Use crypto.randomBytes / crypto.randomUUID (or Web Crypto getRandomValues) for anything security-shaped."),
    ("webstorage-password-store", "Password stored in localStorage/sessionStorage", "high", "CWE-922",
     re.compile(r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\x22][^'\x22]*(?:password|passwd|pwd|secret)"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte"),
     "Web Storage survives the tab and is readable by every script on the origin - any XSS (or extension) lifts the stored password at leisure.",
     "Never persist passwords client-side. Keep the password in the login request only; store a short-lived, server-issued session token in an httpOnly cookie."),
    ("secret-logged-to-console", "Secret values printed to console/log output", "medium", "CWE-532",
     re.compile(r"(?i)(?:console\.log|print)\s*\([^)]{0,160}?(?:\$\{[^}]{0,40}?(?:password|secret|token)|(?:password|secret|api[_-]?key|token)\s*[:=]|\{(?:password|secret|token)\})"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"),
     "Passwords, secrets and tokens written to console or stdout end up in log drains, CI output and crash reports - readable by everyone with log access, forever.",
     "Remove the debug print; if operational logging is unavoidable, log only key names and a masked fingerprint, never values."),
    ("katex-trust-true", "KaTeX trust mode enabled (markup injection)", "low", "CWE-79",
     re.compile(r"(?i)katex[^\n]{0,160}?trust\s*:\s*true"),
     (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
     "trust:true lets TeX input emit links and HTML through \\href/\\url commands - user-authored math becomes clickable, script-adjacent markup.",
     "Leave trust disabled (the default) or supply a custom trust function that allowlists only safe commands."),
    ("redos-user-regex", "ReDoS: regular expression built from user input", "high", "CWE-1333",
     re.compile('(new\\s+RegExp\\s*\\(\\s*(req\\b|request\\b|user\\w*|input\\b|params\\b|query\\w*)|re\\.(compile|match|search|fullmatch)\\s*\\(\\s*(request\\.|req\\.|user_|input_))'),
     {'.js', '.jsx', '.py', '.ts', '.tsx'},
     "A regular expression compiled from attacker-controlled text can be crafted to backtrack catastrophically, burning a CPU core per request until the service falls over.",
     "Use constant patterns, cap input length before matching, and where patterns must vary, use a linear-time engine (RE2) or anchored character classes."),
    ("ssrf-host-string-check", "SSRF guard checks the host by string matching", "medium", "CWE-918",
     re.compile('(\\.includes\\(|\\.indexOf\\(|contains\\(|===?\\s*|!==?\\s*)[^\\n]{0,50}[\'\\"](localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0)[\'\\"]'),
     {'.go', '.js', '.php', '.py', '.rb', '.ts'},
     "Blocking SSRF by searching the URL string for 'localhost' or '127.0.0.1' misses 0x7f.0.0.1, 2130706433, [::1], DNS rebinding and redirects — the check looks right and stops nothing.",
     "Resolve the hostname, validate every resolved IP against private/reserved ranges, re-validate after redirects, and pin the validated IP for the connection."),
    ("graphql-get-mutation", "GraphQL mutation reachable over GET", "medium", "CWE-352",
     re.compile('(method\\s*:\\s*[\'\\"]GET[\'\\"][^\\n]{0,100}mutation|@app\\.(get|route)\\s*\\([^)]*mutation|router\\.get\\s*\\([^)]*mutation)'),
     {'.js', '.py', '.ts'},
     "Mutations over GET can be triggered cross-site by a simple visited link (CSRF) and are cached by proxies — a state-changing operation with safe-method semantics.",
     "Reject non-POST methods for mutations at the GraphQL endpoint (the Apollo/Express CSRF prevention setting does this) and authenticate mutations like any write."),
    ("session-cookie-no-httponly", "Session cookie set without HttpOnly", "medium", "CWE-1004",
     re.compile('res\\.cookie\\s*\\(\\s*[\'\\"](\\w*(session|token|auth|sid)\\w*)[\'\\"](?![^\\n]{0,120}httpOnly)'),
     {'.js', '.ts'},
     "A session cookie readable from JavaScript is one XSS away from theft: any injected script can read document.cookie and impersonate the user.",
     "Set httpOnly: true (plus secure: true and an explicit sameSite) on every session/auth cookie so scripts can use it but never read it."),
    ("http-response-splitting", "User input written into a response header (response splitting)", "high", "CWE-113",
     re.compile(r"(setHeader|addHeader|headers\.set|set_header)\s*\([^,]+,\s*[^)]*(req\.|request\.|params|query)"),
     {'.js', '.py', '.ts'},
     "Writing unsanitised request data into a response header lets an attacker inject CRLF sequences and forge additional headers or a whole second response body (cache poisoning).",
     "Validate header values against a strict allowlist and reject CR/LF; never reflect raw user input into headers."),
    ("weak-cipher-ecb-des", "Weak cipher mode: ECB, DES or createCipher", "high", "CWE-327",
     re.compile('(AES/ECB|DESede|createCipher\\s*\\(|getInstance\\s*\\(\\s*[\'\\"]DES|Cipher\\.getInstance\\s*\\(\\s*[\'\\"]DES)'),
     {'.cs', '.java', '.js', '.php', '.py', '.ts'},
     "ECB encrypts identical plaintext blocks to identical ciphertext, pattern leaks included; DES is brute-forceable in hours; createCipher derives key+IV from a password deterministically.",
     "Use AES-GCM or ChaCha20-Poly1305 with a random nonce per message and a key from a KDF (scrypt/Argon2) or KMS."),
    ("password-form-over-http", "Form submits over cleartext HTTP", "high", "CWE-319",
     re.compile('<form\\b[^>]*action\\s*=\\s*[\\"\']http://[^\\"\']*[\\"\']'),
     {'.htm', '.html'},
     "Submitting any form over http:// sends its fields readable by every hop between browser and server — credentials, tokens and personal data in the clear.",
     "Serve the whole site over HTTPS and make every form action https:// (redirect http to https at the edge)."),
    ("mixed-content-script-http", "Script loaded over HTTP: mixed content and MITM injection", "high", "CWE-319",
     re.compile('<script\\b[^>]*\\bsrc\\s*=\\s*[\\"\']http://'),
     {'.htm', '.html'},
     "An http:// script on an https page is blocked as mixed content in modern browsers — or, if the page itself is http, anyone on the network path can replace the script with their own.",
     "Load every subresource over https:// and add Subresource Integrity hashes for third-party scripts."),
    ("zipfile-extractall-nolimit", "Archive extracted without size limits (zip bomb)", "medium", "CWE-400",
     re.compile('ZipFile\\b[^\\n]{0,80}extractall\\s*\\('),
     {'.py'},
     "extractall trusts the archive completely: a 42.zip-style bomb expands to gigabytes and fills the disk, and member names can escape the target folder (zip slip).",
     "Stream members with per-file and total size caps and a compression-ratio limit, validate every target path stays inside the destination, and extract somewhere disposable."),
    ("nosql-operator-from-input", "NoSQL operator taken from request input", "critical", "CWE-943",
     re.compile('((req\\.(body|query|params)|request\\.(json|data|form)|args\\.get)[^\\n]{0,80}(\\$ne|\\$gt|\\$gte|\\$in|\\$regex|\\$where)|(\\$ne|\\$gt|\\$gte|\\$in|\\$regex|\\$where)[^\\n]{0,80}(req\\.|request\\.))'),
     {'.js', '.py', '.ts'},
     "When query objects come straight from the request body, JSON like {\"password\": {\"$ne\": null}} turns a login check into 'any user whose password is set' — NoSQL injection without a single quote.",
     "Coerce every field to its expected scalar type before querying; reject keys starting with $ and objects where scalars belong."),
    ("ws-server-no-verify", "WebSocket server without client verification", "medium", "CWE-862",
     re.compile('(new\\s+ws\\.Server\\s*\\(\\s*\\{(?![^}]*verifyClient)[^}]*\\bport\\b|websockets\\.serve\\s*\\()'),
     {'.js', '.py', '.ts'},
     "A WebSocket server that accepts every handshake has no authentication, no origin check and no per-client limits: anyone on the internet can connect and speak your protocol.",
     "Verify the session token during the upgrade (verifyClient / connection handler), check Origin for browser clients, and rate-limit connections and messages."),
    ("bind-all-interfaces", "Server binds all interfaces (0.0.0.0)", "low", "CWE-200",
     re.compile('(host\\s*=\\s*[\'\\"]0\\.0\\.0\\.0[\'\\"]|app\\.run\\s*\\([^)]*0\\.0\\.0\\.0|listen\\s*\\(\\s*\\d+\\s*,\\s*[\'\\"]0\\.0\\.0\\.0|bind\\s*\\(\\s*[\'\\"]0\\.0\\.0\\.0)'),
     {'.go', '.js', '.py', '.rb', '.ts'},
     "Binding 0.0.0.0 publishes the service on every interface — including LANs and cloud metadata-adjacent networks you did not intend. Dev servers bound this way have ended up internet-facing.",
     "Bind 127.0.0.1 by default; bind 0.0.0.0 only behind a firewall/reverse proxy, and never for debug or admin surfaces."),
    ("math-random-uuid-token", "Math.random used for tokens, UUIDs or session ids", "high", "CWE-338",
     re.compile('(Math\\.random[^\\n]{0,70}(uuid|token|session|otp|secret|code)|((uuid|token|session)_?\\w*\\s*=\\s*[^\\n]{0,50}Math\\.random))'),
     {'.js', '.jsx', '.ts', '.tsx'},
     "Math.random is a predictable PRNG: outputs can be reconstructed from a few observations, so reset tokens, session ids and OTPs built on it are guessable.",
     "Use crypto.randomBytes / crypto.randomUUID (or the platform CSPRNG) for anything an attacker needs to be unable to predict."),
    ("multer-no-filefilter", "Multer disk storage without a fileFilter", "medium", "CWE-434",
     re.compile('diskStorage\\s*\\(\\s*\\{(?![^}]*fileFilter)[^}]*destination'),
     {'.js', '.ts'},
     "diskStorage with only a destination accepts every file type and extension the client sends — including executable uploads if the folder is ever served or executed from.",
     "Add a fileFilter that allowlists extensions/MIME types, enforce size limits, store outside the web root with non-guessable names, and serve user files as downloads."),
    ("express-static-project-root", "Static middleware serves the project root", "high", "CWE-200",
     re.compile('express\\.static\\s*\\(\\s*(__dirname|process\\.cwd\\(\\)|[\'\\"]\\.[\'\\"]|[\'\\"]\\./[\'\\"])'),
     {'.js', '.ts'},
     "express.static pointed at the project root serves everything in it — .env files, source, .git — to anyone who asks for the path.",
     "Serve a dedicated public/ directory only, and keep secrets and dotfiles outside anything static middleware can reach."),
    ("error-stack-to-client", "Stack trace sent to API clients", "medium", "CWE-209",
     re.compile('(res\\.(json|send|status)[^\\n]{0,90}((err|error|e)\\.stack)|traceback\\.format_exc\\s*\\([^)]*\\)[^\\n]{0,40}(json|send|return|response))'),
     {'.js', '.py', '.ts'},
     "Stack traces disclose file paths, framework versions and internal structure — a free reconnaissance map for the next attack, handed to anyone who triggers an error.",
     "Log the stack server-side with a request id; return a generic message plus that id to the client."),
    ("assert-based-auth-check", "assert() used for an authorization check (stripped under -O)", "high", "CWE-703",
     re.compile('assert\\s+[^\\n]{0,70}(password|token|authenticated|is_admin|has_permission|permission)'),
     {'.py'},
     "Python asserts vanish when the interpreter runs with -O (common in containers and optimized workers) — an authorization check written as assert silently stops existing.",
     "Raise an explicit exception (403) instead of asserting access conditions; keep asserts for internal invariants only."),
    ("js-location-open-redirect", "DOM redirect to a value taken from the URL", "medium", "CWE-601",
     re.compile('location(\\.href)?\\s*=\\s*[^;\\n]{0,70}(location\\.(search|hash)|URLSearchParams|params\\.|query\\.|searchParams)'),
     {'.js', '.jsx', '.ts', '.tsx'},
     "Assigning location from a query/hash parameter turns your page into an open redirector: phishing links on your trusted domain send victims to attacker sites.",
     "Allowlist redirect targets (relative paths or known hosts) and ignore everything else."),
    ("oauth-authorize-no-state", "OAuth authorize URL built without a state parameter", "medium", "CWE-352",
     re.compile('(/oauth2?/authorize|/authorize\\?)[^\\s\\"\']*client_id=[^\\s\\"\']*(?![^\\s\\"\']*state=)'),
     {'.htm', '.html', '.js', '.py', '.ts'},
     "Without an unguessable state value that you verify on callback, an attacker can bind their account to a victim's session (login CSRF / account linking attack).",
     "Generate a random state per flow, store it server-side/session, and reject callbacks whose state does not match exactly."),
    ("iframe-sandbox-escape", "Iframe sandbox allows scripts and same-origin escape", "medium", "CWE-1021",
     re.compile('<iframe\\b[^>]*sandbox\\s*=\\s*[\\"\'][^\\"\']*allow-scripts[^\\"\']*allow-same-origin'),
     {'.htm', '.html'},
     "allow-scripts together with allow-same-origin lets a framed document remove its own sandbox attribute and reach the parent origin — the sandbox becomes decorative.",
     "Drop one of the two tokens (usually same-origin for untrusted embeds), or serve embeds from a separate sandbox origin."),
    ("script-no-sri", "External script loaded without SRI integrity", "low", "CWE-829",
     re.compile('<script(?![^>]*\\bintegrity\\s*=)[^>]*\\bsrc\\s*=\\s*[\\"\']https?://'),
     {'.htm', '.html'},
     "A CDN script without an integrity hash executes whatever the CDN (or anyone who compromises it) serves today — full script privileges in your origin, silently.",
     "Add integrity=\"sha384-…\" with crossorigin=\"anonymous\", or self-host critical scripts."),
    ("cookie-samesite-none-no-secure-flag", "SameSite=None cookie without the Secure flag", "medium", "CWE-614",
     re.compile('sameSite\\s*:\\s*([\'\\"])none\\1(?![^\\n]{0,60}secure\\s*:\\s*true)'),
     {'.js', '.py', '.ts'},
     "Browsers reject SameSite=None cookies without Secure — or worse, older stacks send them over http — either breaking cross-site auth mysteriously or leaking the cookie on cleartext hops.",
     "Pair SameSite=None with Secure: true, and only use None where cross-site cookies are genuinely required."),
    ("x-powered-by-exposed", "X-Powered-By header discloses the stack", "low", "CWE-200",
     re.compile('(header\\s*\\(\\s*[\'\\"]X-Powered-By[\'\\"]|expose_php\\s*=\\s*(1|On)|X-Powered-By\\s*:)'),
     {'.js', '.php', '.py', '.ts'},
     "X-Powered-By: Express / PHP/8.2 quietly advertises exact framework versions to every scanner — free fingerprinting for targeted exploits.",
     "Disable it (app.disable('x-powered-by'), expose_php = Off, or strip the header at the proxy)."),
    ("password-input-no-autocomplete", "Password field lacks autocomplete control", "low", "CWE-359",
     re.compile('(<input\\b(?![^>]*autocomplete\\s*=)[^>]*type\\s*=\\s*[\\"\']password[\\"\']|<input\\b[^>]*type\\s*=\\s*[\\"\']password[\\"\'](?![^>]*autocomplete\\s*=))'),
     {'.htm', '.html'},
     "Without autocomplete=\"current-password\" (or new-password on signup), browsers and password managers guess — autofilling credentials into the wrong form or storing them under the wrong origin.",
     "Set autocomplete=\"current-password\" on login forms and \"new-password\" on signup/change-password forms."),
    ("phpinfo-exposed", "phpinfo() shipped in production code", "high", "CWE-200",
     re.compile('\\bphpinfo\\s*\\('), {".php"},
     "phpinfo() dumps the full PHP configuration: paths, loaded modules, environment variables and server variables. It is a recon goldmine and proves nothing about your app that an attacker needs to know.",
     "Remove the call. If diagnostics are truly needed, gate them behind authentication and an environment check that can never be true in production."),
    ("spring-actuator-exposure-all", "Spring Actuator exposes every endpoint", "high", "CWE-200",
     re.compile('(?i)exposure\\.include\\s*=\\s*[^\\n]*(\\*|\\ball\\b)'), {".properties", ".yml", ".yaml", ".conf"},
     "Exposing all Actuator endpoints publishes heap dumps, environment values, configprops and thread dumps to anyone who can reach the port — credentials in env values included.",
     "Expose only the endpoints operations needs (health, info, prometheus), and protect them with authentication and network restrictions."),
    ("directory-listing-enabled", "Directory listing enabled on a web root", "medium", "CWE-200",
     re.compile('(?i)Options\\s+[^\\n]*\\+\\s*Indexes|Options\\s+Indexes\\b|autoindex\\s*[:=]\\s*(on|true)|\\blist_directory\\s*[:=]\\s*(true|on)|directory_listing\\s*[:=]\\s*(true|on)'),
     {".conf", ".yml", ".yaml", ".py", ".js", ".ts", ".properties"},
     "A live directory listing hands attackers a map of your files, backups and hidden paths for free. It is almost never intended in production.",
     "Disable indexes/autoindex and serve a 404 for directory requests; keep listings behind authentication on internal diagnostics hosts only."),
    ("js-session-cookie-no-samesite", "Session cookie set from JavaScript without SameSite", "low", "CWE-614",
     re.compile('document\\.cookie\\s*=\\s*(?![^\\n]*[Ss]ame[Ss]ite)[^\\n]*(?:session|token|jwt|auth)'),
     {".js", ".ts", ".jsx", ".tsx", ".vue", ".svelte"},
     "A JS-set session cookie carries no SameSite attribute on this line, so browsers may attach it to cross-site requests, and it cannot be HttpOnly — any XSS reads it.",
     "Set session cookies server-side with HttpOnly, Secure and SameSite=Lax or Strict."),
    ("php-move-uploaded-file", "Uploaded file stored via move_uploaded_file", "medium", "CWE-434",
     re.compile('move_uploaded_file\\s*\\('), {".php"},
     "move_uploaded_file stores whatever the client sent under a server-chosen name. Without explicit size, MIME and extension validation first, uploads become stored payloads or disk-fill attacks.",
     "Validate size, extension allowlist and MIME (fgetinfo) before moving, store outside the web root with a random name, and serve downloads through a controller."),
    ("go-http-server-no-timeouts", "Go ListenAndServe with no server timeouts (Slowloris)", "medium", "CWE-400",
     re.compile('http\\.ListenAndServe(?:TLS)?\\s*\\('), {".go"},
     "http.ListenAndServe uses a bare Server with no ReadHeaderTimeout/ReadTimeout/WriteTimeout: slow-loris clients can hold connections open indefinitely and exhaust the server.",
     "Use an &http.Server{ Addr: ..., ReadHeaderTimeout: ..., ReadTimeout: ..., WriteTimeout: ..., IdleTimeout: ... } and call ListenAndServe on it."),
    ("java-unbounded-thread-pool", "Java cached thread pool grows without bound", "medium", "CWE-400",
     re.compile('Executors\\.newCachedThreadPool\\s*\\('), {".java", ".kt"},
     "newCachedThreadPool creates threads as demand arrives and never caps them: a traffic spike - accidental or hostile - turns request load into thread/memory exhaustion.",
     "Use newFixedThreadPool(n) (or a ThreadPoolExecutor) with a bounded queue and a sensible maximum pool size."),
    ("python-unbounded-queue", "Python queue with no maxsize bound", "low", "CWE-400",
     re.compile('\\b(?:Queue|PriorityQueue|LifoQueue)\\s*\\(\\s*\\)'), {".py"},
     "An unbounded in-memory queue grows until the process runs out of memory whenever producers outrun consumers, even slightly, for long enough.",
     "Pass maxsize= and apply backpressure (blocking put with timeout, or drop/coalesce policy) when the queue is full."),
    ("graphql-batched-queries-allowed", "GraphQL batched queries enabled", "medium", "CWE-770",
     re.compile('(?i)allowBatchedHttpRequests\\s*:\\s*true|batchedQueries\\s*[:=]\\s*true|enableBatching\\s*[:=]\\s*true'),
     {".js", ".ts", ".jsx", ".tsx", ".py"},
     "Batching lets one HTTP request carry hundreds of operations, multiplying the cost of every abuse pattern (credential stuffing, scraping, expensive queries) per request.",
     "Disable batched queries unless a client truly needs them; if enabled, cap batch size and apply per-operation rate limits."),
    ("node-http-server-no-timeout", "Node HTTP server with no request timeouts configured", "medium", "CWE-400",
     re.compile('http\\.createServer\\s*\\([^)]*\\)(?![\\s\\S]*\\b(?:requestTimeout|headersTimeout|keepAliveTimeout|server\\.timeout)\\b)'),
     {".js", ".ts", ".mjs", ".cjs"},
     "No requestTimeout/headersTimeout/keepAliveTimeout appears near this server: slow-drip clients can pin connections and workers indefinitely (Slowloris).",
     "Set server.requestTimeout, server.headersTimeout and server.keepAliveTimeout to values your slowest legitimate client can meet."),
    ("express-trust-proxy-all", "Express trusts all proxies (trust proxy = true)", "medium", "CWE-348",
     re.compile('\\.set\\s*\\(\\s*[\'\\"]trust proxy[\'\\"]\\s*,\\s*true\\s*\\)'), {".js", ".ts", ".mjs", ".cjs"},
     "trust proxy true makes Express believe X-Forwarded-For from anyone, so rate limits, IP allowlists and audit logs key off attacker-controlled addresses.",
     "Set trust proxy to the exact hop count or your proxy addresses, never blanket true when the app is reachable directly."),
    ("node-vm-user-code", "Untrusted code executed in a Node vm context", "high", "CWE-94",
     re.compile(r"\bvm\.(?:runInNewContext|runInThisContext|runInContext)\s*\(\s*(?![\'\"`])[\w$.]|new\s+(?:vm\.)?Script\s*\(\s*(?![\'\"`])[\w$.]"), {".js", ".mjs", ".cjs", ".ts"},
     "Running a variable's contents as code inside node:vm means whoever controls that string owns the process — runInThisContext shares the real global object, and even runInNewContext is one escape from the host.",
     "Never execute strings as code on a server. If a sandbox is genuinely required, pass only literal, reviewed snippets, deny host access rigorously, and treat the feature as remote-code-execution by design."),
    ("php-include-user-input", "User input flows into include/require (LFI/RFI)", "high", "CWE-98",
     re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"), {".php"},
     "An include whose path comes straight from request input lets an attacker traverse to arbitrary files (local file inclusion) or pull remote code (remote file inclusion when allow_url_include is on) — usually straight to code execution.",
     "Build include paths from a fixed allow-list mapping keys to files; never concatenate user input into an include path, and disable allow_url_include."),
    ("cors-origin-reflection", "CORS reflects the request Origin back as trusted", "medium", "CWE-942",
     re.compile(r"(?i)(?:access-control-allow-origin[^\n]{0,80}(?:HTTP_ORIGIN|headers\.origin|req\.headers\.origin|headers\[['\"]origin['\"]\])|(?:allow_origins?|ACAO)[^\n]{0,80}(?:headers\.get\(\s*['\"]origin|HTTP_ORIGIN|req\.headers\.origin))"), {".js", ".ts", ".php", ".py"},
     "Echoing any caller's Origin into Access-Control-Allow-Origin with credentials allowed lets any website read authenticated responses cross-origin — the checks the browser normally enforces are switched off by your own header.",
     "Allow-list specific trusted origins and reflect only those; never echo the request Origin unconditionally, and never combine reflection with credentialed CORS."),
    ("debug-header-auth-bypass", "Authentication bypass behind a debug/admin header", "high", "CWE-862",
     re.compile(r"(?i)(?:headers\[['\"]x-(?:debug|admin|bypass|impersonate)|headers\.get\(['\"]x-(?:debug|admin|bypass)|getHeader\(['\"]x-(?:debug|admin|bypass)|HTTP_X_(?:DEBUG|ADMIN|BYPASS))"), {".js", ".ts", ".py", ".php", ".rb", ".java"},
     "Trusting a client-supplied X-Debug/X-Admin-style header to skip authentication is a backdoor anyone can walk through: headers are attacker-controlled input, not a trusted signal.",
     "Remove header-based bypasses from production entirely. Diagnostics belong behind real authentication, and shared-secret checks must be constant-time and env-gated."),
    ("forwarded-host-poisoning", "Forwarded/Host header used to build account links", "medium", "CWE-601",
     re.compile(r"(?is)(?:x-forwarded-host|http_x_forwarded_host|forwardedhost).{0,240}(?:password-reset|reset-password|verify-email|confirm-email|magic-link|activation)|(?:password-reset|reset-password|verify-email|confirm-email|magic-link|activation).{0,240}(?:x-forwarded-host|forwardedhost)"), {".js", ".ts", ".py", ".php", ".rb"},
     "Building password-reset or verification links from the Host/X-Forwarded-Host header lets an attacker poison the link your mail sends with their own domain — the victim's reset token travels to the attacker's server.",
     "Build account links from a fixed, configured canonical base URL, never from request headers. Host headers are untrusted input."),
    ("xpath-injection", "XPath built by string concatenation (XPath injection)", "high", "CWE-643",
     re.compile(r"(?i)(?:\.xpath\(|etree\.XPath\(|\.evaluate\(|newXPath|XPathFactory)[^\n]{0,40}(?:f['\"][^'\n]*['\"]\s*\+|f['\"]|['\"][^'\n]*['\"]\s*\+\s*\w)"), {".py", ".java", ".js", ".php"},
     "Concatenating user input into an XPath expression lets the input reshape the query — values like ' ] | //user[.*' turn a single-record lookup into a full-tree dump, the XML equivalent of SQL injection.",
     "Never concatenate input into XPath. Use bound variables (jdom/lxml variables) for values, and validate any input that must become part of a path expression."),
    ("ldap-injection", "LDAP search filter built by interpolation (LDAP injection)", "high", "CWE-90",
     re.compile(r"(?i)(?:\.search\s*\(|search_filter\s*=|filter\s*=)[^\n]{0,90}(?:f['\"]|['\"][^'\n]*['\"]\s*\+|%[sd]|\.format\()"), {".py", ".java", ".js", ".php"},
     "Interpolating user input into an LDAP search filter lets metacharacters (*)()\\NUL) rewrite the filter: wildcard-only searches enumerate every account, and crafted filters can bypass login checks.",
     "Escape filter values with the directory library's escape function (e.g. ldap3 escape_filter_chars) and never string-format user input into filter text."),
    ("log-injection-user-input", "Untrusted input written straight to logs (log injection)", "medium", "CWE-117",
     re.compile(r"\b(?:log|logger|console|logging)\w*\s*\.\s*\w+\s*\([^)\n]{0,90}(?:req\.(?:query|body|params|headers)|request\.(?:args|form|headers|json|data)|params\[)"), {".js", ".ts", ".py", ".java", ".rb", ".php"},
     "Writing raw request values into logs lets an attacker forge log lines with embedded newlines, bury real events, and plant misleading entries for incident responders — logs are evidence, and evidence must not be editable by the subject.",
     "Sanitise CR/LF from values before logging (or log structured fields with escaping), and log identifiers rather than raw payloads."),
]


# --------------------------------------------------------------------- helpers


def log(message: str) -> None:
    print(message, flush=True)


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]


def _dangerous_filename(rel_posix: str) -> bool:
    """True when one of the FILENAME_MARKER rules matches this relative path.

    Those rules judge the name itself (a shipped .env, a private key file, a
    SQL dump). Files they match stay in scope even when their extension is
    not a text extension, so the violation is always visible to the scan.
    """
    for _rule_id, _title, _sev, _cwe, pattern, exts, _why, _fix in RULES:
        if exts == ("FILENAME",) and pattern.search(rel_posix):
            return True
    return False


def _scope_priority(rel_posix: str, suffix: str) -> int:
    """Enterprise triage order: when a giant tree exceeds the file cap, the
    files most likely to hide auth, entry-point and API-surface risk are
    examined first and the cap falls on tests/docs/data at the tail."""
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    stem = name.rsplit(".", 1)[0]
    if (stem in ("main", "app", "server", "index", "run", "wsgi", "asgi")
            or "auth" in name or "login" in name or "session" in name or "token" in name
            or "/api/" in low or "routes" in name or "handler" in name
            or "controller" in name or "middleware" in low):
        return 0
    if any(part in low for part in ("test", "spec", "__tests__", "fixtures", "examples")):
        return 2
    if suffix in (".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".lock", ".xml"):
        return 3
    return 1


def _looks_minified(path: Path, size: int) -> bool:
    """Bundled/minified assets are skipped: they are build output, not source
    a reviewer (or an attacker target worth reporting) would act on."""
    if size < 65536 or path.suffix.lower() not in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".json"):
        return False
    try:
        with path.open("rb") as fh:
            sample = fh.read(16384)
    except OSError:
        return False
    if not sample:
        return False
    return sample.count(b"\n") < max(4, len(sample) // 200)


LAST_SCOPE_STATS: dict = {}


def source_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    candidates: list[tuple[int, str, Path]] = []
    skipped_generated = 0
    skipped_minified = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        lname = path.name.lower()
        if lname in GENERATED_FILES or lname.endswith(GENERATED_SUFFIX):
            skipped_generated += 1
            continue
        if path.suffix.lower() not in TEXT_EXT and path.name not in {
            "Dockerfile", "Makefile", ".env", "Procfile",
        } and not _dangerous_filename("/".join(rel_parts)):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            log(f"  skipped {path.name}: {size // 1024} KB is above the {MAX_FILE_BYTES // 1024} KB limit")
            continue
        if _looks_minified(path, size):
            skipped_minified += 1
            continue
        rel = "/".join(rel_parts)
        candidates.append((_scope_priority(rel, path.suffix.lower()), rel, path))
    candidates.sort(key=lambda item: (item[0], item[1]))
    picked = candidates[:MAX_FILES]
    LAST_SCOPE_STATS.clear()
    LAST_SCOPE_STATS.update({
        "candidates": len(candidates),
        "examined": len(picked),
        "capped": len(candidates) > MAX_FILES,
        "skipped_generated": skipped_generated,
        "skipped_minified": skipped_minified,
    })
    return [path for _prio, _rel, path in picked]



# One scan reads every file several times (rules, lenses, legal, slop, test
# reviews all open the same tree). Cache by (path, mtime_ns, size): a file the
# fixer rewrites changes mtime and is re-read, so results stay exact while
# repeat reads within a scan are free.
_READ_CACHE: dict = {}


def read_text(path: Path) -> str:
    try:
        st = path.stat()
        key = (str(path), st.st_mtime_ns, st.st_size)
    except OSError:
        return ""
    cached = _READ_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    if len(_READ_CACHE) > 6000:
        _READ_CACHE.clear()
    _READ_CACHE[key] = text
    return text


def finding(title, severity, *, description, remediation, cwe=None, file=None,
            line=None, snippet=None, cvss=None, confidence="high",
            analysis=None, evidence=None, endpoint=None, source="rule",
            fix_rule=None, proposed=None) -> dict:
    item = {
        "id": "",
        "title": title,
        "severity": severity,
        "timestamp": stamp(),
        "description": description,
        "remediation_steps": remediation,
        "finding_class": "code",
        "confidence": confidence,
        "source": source,
    }
    if cwe:
        item["cwe"] = cwe
    if cvss is not None:
        item["cvss"] = cvss
    if analysis:
        item["technical_analysis"] = analysis
    if evidence:
        item["evidence"] = evidence
    if file:
        location = {"file": file}
        if line:
            location["start_line"] = line
        if snippet:
            location["snippet"] = snippet
        item["code_locations"] = [location]
        item["endpoint"] = f"{file}:{line}" if line else file
    if endpoint:
        item["endpoint"] = endpoint
    if fix_rule:
        item["fix_rule"] = fix_rule
    if proposed:
        item["proposed_fix"] = proposed
    return item


# ------------------------------------------------------------------ rule scan


def lens_scan(files: list[Path], root: Path) -> list[dict]:
    """Run the specialist lens checks (injection, XSS, secrets, cloud, ...) on
    every file. This is the same engine the swarm agents use, so a plain scan
    finds what actually gets applications hacked, not only the simple rules."""
    try:
        import vuln_lenses
    except Exception as exc:  # noqa: BLE001
        log(f"  lens engine unavailable: {exc}")
        return []
    found: list[dict] = []
    for path in files:
        if len(found) >= MAX_FINDINGS:
            log("  the finding limit is reached, so the lens scan stops here")
            break
        text = read_text(path)
        if not text:
            continue
        rel = Path(path).name if root.is_file() else path.relative_to(root).as_posix()
        try:
            cats = vuln_lenses.categories_for_file(rel, text)
            items = vuln_lenses.review_file(rel, text, 1, cats)
        except Exception as exc:  # noqa: BLE001
            log(f"  lens scan failed on {rel}: {exc}")
            continue
        lines = text.splitlines()
        for item in items:
            line_no = int(item.get("line") or 1)
            snippet = lines[line_no - 1].strip()[:220] if 1 <= line_no <= len(lines) else ""
            found.append(
                finding(
                    item["title"],
                    item["severity"],
                    description=item["why"],
                    remediation=item["fix"],
                    cwe=item.get("cwe") or None,
                    file=rel,
                    line=line_no,
                    snippet=snippet,
                    analysis=f"Lens `{item.get('category', 'lens')}` matched this line in `{rel}`.",
                    evidence=f"`{snippet}`",
                    source="lens",
                    cvss={"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.1}.get(item["severity"]),
                )
            )
    return found




# ------------------------------------------------- wave 22: scan prefilter
# Every rule used to run a full regex over every file. Most patterns contain
# a literal that MUST appear in any match (e.g. "subprocess." or "eval(");
# checking for that literal with str.__contains__ first lets us skip the
# regex entirely when it cannot match. The extraction below is deliberately
# conservative: it only trusts literals at group depth 0, outside character
# classes, and only before any quantifier that could make them optional.
# If anything is ambiguous it returns None and the rule runs unfiltered, so
# the prefilter can only ever cost time, never a finding. Equivalence with
# the unfiltered scan is asserted by tests/benchmarks on real corpora.
_PREFILTER: list = []
_EXT_OK: dict = {}


def _split_top_alternatives(src: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_class = False
    class_fresh = False
    esc = False
    i = 0
    while i < len(src):
        ch = src[i]
        if esc:
            cur.append(ch)
            esc = False
            i += 1
            continue
        if ch == "\\":
            cur.append(ch)
            esc = True
            i += 1
            continue
        if in_class:
            cur.append(ch)
            if ch == "]" and not class_fresh:
                in_class = False
            elif ch == "^" and class_fresh:
                pass  # negation: a ] right after ^ is still class content
            else:
                class_fresh = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            class_fresh = True
            cur.append(ch)
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _skip_class(alt: str, i: int) -> int:
    """Index just past the character class starting at alt[i] == '['."""
    i += 1
    fresh = True
    while i < len(alt):
        ch = alt[i]
        if ch == "\\":
            i += 2
            fresh = False
            continue
        if ch == "]" and not fresh:
            return i + 1
        if ch == "^" and fresh:
            i += 1
            continue
        fresh = False
        i += 1
    return len(alt)


def _parse_group(alt: str, i: int):
    """Parse the group at alt[i] == '('. Returns (kind, content, end) where
    end is just past the closing paren. kind is 'plain' for capturing and
    non-capturing groups, 'skip' for lookarounds/comments/flag groups whose
    contents we never trust as mandatory literals."""
    j = i + 1
    kind = "plain"
    if alt.startswith("?:", j):
        j += 2
    elif alt.startswith("?P<", j):
        gt = alt.find(">", j)
        if gt == -1:
            return "skip", "", len(alt)
        j = gt + 1
    elif alt.startswith("?=", j) or alt.startswith("?!", j) or alt.startswith("?<=", j) or alt.startswith("?<!", j):
        kind = "skip"
        j += 3 if alt.startswith("?<", j) else 2
    elif alt.startswith("?#", j):
        close = alt.find(")", j)
        return "skip", "", (close + 1 if close != -1 else len(alt))
    elif alt.startswith("?", j):
        # (?i) flag group or (?i:...) scoped group
        depth = 0
        k = i
        while k < len(alt):
            ch = alt[k]
            if ch == "\\":
                k += 2
                continue
            if ch == "[":
                k = _skip_class(alt, k)
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return "skip", "", k + 1
            k += 1
        return "skip", "", len(alt)
    depth = 1
    k = j
    while k < len(alt):
        ch = alt[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            k = _skip_class(alt, k)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return kind, alt[j:k], k + 1
        k += 1
    return "skip", "", len(alt)


def _quantifier_min(alt: str, i: int):
    """(min_reps, next_index) for a quantifier at alt[i:], else (1, i)."""
    if i >= len(alt):
        return 1, i
    ch = alt[i]
    if ch == "*":
        i += 1
        if i < len(alt) and alt[i] in "?+":
            i += 1
        return 0, i
    if ch == "?":
        i += 1
        if i < len(alt) and alt[i] in "?+":
            i += 1
        return 0, i
    if ch == "+":
        i += 1
        if i < len(alt) and alt[i] in "?+":
            i += 1
        return 1, i
    if ch == "{":
        j = alt.find("}", i)
        if j == -1:
            return 1, i
        spec = alt[i + 1:j]
        m = re.match(r"(\d+)", spec)
        nxt = j + 1
        if nxt < len(alt) and alt[nxt] in "?+":
            nxt += 1
        return (int(m.group(1)) if m else 0), nxt
    return 1, i


def _and_or_groups(alt: str) -> list:
    """AND-of-OR literal groups for one alternative: a successful match must
    contain at least one literal from every returned group. Only literals of
    length >= 3 are kept. Anything ambiguous simply contributes nothing."""
    groups: list = []
    run: list[str] = []

    def flush() -> None:
        if run:
            groups.append({"".join(run)})
            run.clear()

    i = 0
    while i < len(alt):
        ch = alt[i]
        if ch == "\\" and i + 1 < len(alt):
            nxt = alt[i + 1]
            if nxt in ".\\/+-_":
                run.append(nxt)
            else:
                flush()
            i += 2
            continue
        if ch == "[":
            flush()
            i = _skip_class(alt, i)
            continue
        if ch == "(":
            flush()
            kind, content, end = _parse_group(alt, i)
            min_reps, end = _quantifier_min(alt, end)
            if kind == "plain" and min_reps >= 1 and content:
                branches = _split_top_alternatives(content)
                if len(branches) == 1:
                    groups.extend(_and_or_groups(branches[0]))
                else:
                    branch_groups = [_and_or_groups(b) for b in branches]
                    singletons = [
                        {next(iter(g)) for g in bg if len(g) == 1}
                        for bg in branch_groups
                    ]
                    if all(singletons):
                        common = set.intersection(*singletons)
                        for lit in common:
                            groups.append({lit})
                        groups.append({max(s, key=len) for s in singletons})
            i = end
            continue
        if ch in ".^$":
            flush()
            i += 1
            continue
        if ch in "*?+{":
            min_reps, nxt = _quantifier_min(alt, i)
            if min_reps == 0 and run:
                run.pop()  # last char optional; prefix stays mandatory
                flush()
            elif min_reps >= 1:
                flush()
            i = nxt if nxt > i else i + 1
            continue
        if ch == "|":  # defensive; callers split alternatives first
            flush()
            i += 1
            continue
        run.append(ch)
        i += 1
    flush()
    out = []
    for g in groups:
        kept = {lit for lit in g if len(lit) >= 3}
        if kept:
            out.append(frozenset(kept))
    return out


def _prefilter_table() -> list:
    global _PREFILTER
    if len(_PREFILTER) == len(RULES):
        return _PREFILTER
    table: list = []
    for _rid, _tit, _sev, _cwe, pattern, _exts, _why, _fix in RULES:
        entry = None
        try:
            alts: list = []
            ok = True
            for alt in _split_top_alternatives(pattern.pattern):
                gs = _and_or_groups(alt)
                if not gs:
                    ok = False
                    break
                alts.append(tuple(gs))
            if ok and alts:
                lower = bool(pattern.flags & re.IGNORECASE) or "(?i" in pattern.pattern
                entry = (tuple(alts), lower)
        except Exception:  # noqa: BLE001 - any doubt means no prefilter
            entry = None
        table.append(entry)
    _PREFILTER = table
    return table


def _allowed_rule_indexes(suffix: str) -> set:
    key = (len(RULES), suffix)
    got = _EXT_OK.get(key)
    if got is None:
        got = {i for i, r in enumerate(RULES) if not r[5] or suffix in r[5]}
        _EXT_OK[key] = got
    return got


def rule_scan(files: list[Path], root: Path) -> list[dict]:
    found: list[dict] = []
    for path in files:
        if len(found) >= MAX_FINDINGS:
            log("  the finding limit is reached, so the rule scan stops here")
            break
        rel = Path(path).name if root.is_file() else path.relative_to(root).as_posix()
        text = read_text(path)
        lines = text.splitlines()
        for rule_id, title, severity, cwe, pattern, exts, why, fix in RULES:
            if exts != ("FILENAME",) or not pattern.search(rel):
                continue
            found.append(
                finding(
                    title,
                    severity,
                    description=why,
                    remediation=fix,
                    cwe=cwe,
                    file=rel,
                    line=1,
                    snippet=rel,
                    analysis=f"Rule `{rule_id}` matched the file name `{rel}`.",
                    evidence=f"`{rel}`",
                    fix_rule=rule_id,
                    cvss={"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.1}.get(severity),
                )
            )
        if not text:
            continue
        if len(text) > 220_000:
            log(f"  {rel} is large ({len(text) // 1024} KB), so the whole file is read")
        _table = _prefilter_table()
        _allowed = _allowed_rule_indexes(path.suffix.lower())
        _line_starts = [0] + [m.start() + 1 for m in re.finditer("\n", text)]
        _text_lower: str | None = None
        _lit_cache: dict = {}
        for _idx, (rule_id, title, severity, cwe, pattern, exts, why, fix) in enumerate(RULES):
            if exts == ("FILENAME",):
                continue
            if _idx not in _allowed:
                continue
            _entry = _table[_idx]
            if _entry is not None:
                _alts, _lower = _entry
                if _lower:
                    if _text_lower is None:
                        _text_lower = text.lower()
                    _hay = _text_lower
                else:
                    _hay = text

                def _lit_present(_lit: str, _lower: bool = _lower, _hay: str = _hay) -> bool:
                    _key = (_lit, _lower)
                    _got = _lit_cache.get(_key)
                    if _got is None:
                        _got = (_lit.lower() if _lower else _lit) in _hay
                        _lit_cache[_key] = _got
                    return _got

                # Skip only when EVERY alternative has a literal group that
                # is completely absent (that alternative cannot match).
                if all(any(not any(_lit_present(_lit) for _lit in _grp) for _grp in _alt_groups)
                       for _alt_groups in _alts):
                    continue
            hits = 0
            for match in pattern.finditer(text):
                if hits >= MAX_PER_RULE:
                    break
                hits += 1
                line_no = bisect.bisect_right(_line_starts, match.start())
                snippet = lines[line_no - 1].strip()[:220] if line_no <= len(lines) else ""
                found.append(
                    finding(
                        title,
                        severity,
                        description=why,
                        remediation=fix,
                        cwe=cwe,
                        file=rel,
                        line=line_no,
                        snippet=snippet,
                        analysis=f"Rule `{rule_id}` matched this line in `{rel}`.",
                        evidence=f"`{snippet}`",
                        fix_rule=rule_id,
                        cvss={"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.1}.get(severity),
                    )
                )
        log(f"  scanned {rel}")
    return found


# ------------------------------------------------------------------- live check


def live_scan(url: str) -> list[dict]:
    found: list[dict] = []
    if "://" not in url:
        url = "https://" + url
    log(f"  sending a request to {url}")
    context = ssl.create_default_context()
    cookies: list[str] = []
    headers: dict[str, str] = {}
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "strix-local/1.0"})
        with urllib.request.urlopen(request, timeout=15, context=context) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            cookies = list(response.headers.get_all("Set-Cookie") or [])
            status = response.status
    except Exception as exc:  # noqa: BLE001
        log(f"  the request failed: {exc}")
        return [
            finding(
                "Target did not answer a plain request",
                "info",
                description=f"A GET request to {url} failed: {exc}",
                remediation="Check that the target is reachable from this machine.",
                endpoint=url,
                confidence="high",
                source="live",
            )
        ]

    log(f"  got HTTP {status} and {len(headers)} response headers")
    checks = [
        ("strict-transport-security", "HSTS header missing", "low", "CWE-319",
         "Traffic can fall back to plain HTTP.", "Send Strict-Transport-Security with a long max-age."),
        ("content-security-policy", "Content Security Policy missing", "medium", "CWE-693",
         "The browser has no rule set that limits script sources.",
         "Send a Content-Security-Policy header that allows only your own sources."),
        ("x-frame-options", "Framing protection missing", "low", "CWE-1021",
         "Another site can put this page in a frame and clickjack it.",
         "Send X-Frame-Options: DENY, or frame-ancestors in the CSP."),
        ("x-content-type-options", "MIME sniffing protection missing", "low", "CWE-693",
         "The browser may guess a content type and run a file it should not.",
         "Send X-Content-Type-Options: nosniff."),
        ("referrer-policy", "Referrer policy missing", "info", "CWE-200",
         "Full URLs can leak to other sites through the Referer header.",
         "Send Referrer-Policy: strict-origin-when-cross-origin."),
    ]
    for header, title, severity, cwe, why, fix in checks:
        if header not in headers:
            found.append(
                finding(title, severity, description=why, remediation=fix, cwe=cwe,
                        endpoint=url, confidence="medium",
                        analysis=f"The response from {url} had no `{header}` header.",
                        source="live")
            )
    if "server" in headers:
        found.append(
            finding(
                "Server banner shows the product and version",
                "info",
                description=f"The response advertises `{headers['server']}`, which helps an attacker pick an exploit.",
                remediation="Send a neutral Server header, or remove it.",
                cwe="CWE-200",
                endpoint=url,
                evidence=headers["server"],
                confidence="high",
                source="live",
            )
        )
    for cookie in cookies:
        lowered = cookie.lower()
        name = cookie.split("=", 1)[0]
        if "httponly" not in lowered or "secure" not in lowered:
            found.append(
                finding(
                    f"Cookie `{name}` lacks HttpOnly or Secure",
                    "medium",
                    description="Script can read the cookie, or it travels over plain HTTP.",
                    remediation="Set the HttpOnly and Secure flags on session cookies.",
                    cwe="CWE-1004",
                    endpoint=url,
                    evidence=cookie[:200],
                    source="live",
                )
            )
    return found


# -------------------------------------------------------------------- AI review

REVIEW_PROMPT = """You are a senior application security reviewer and exploit developer. Review the file below.
Return ONLY a JSON array. Each item must have these keys:
"title", "severity" (critical|high|medium|low|info), "description", "remediation",
"cwe" (like CWE-89), "line" (number or null), "snippet" (the offending line, max 200 chars),
"confidence" (high|medium|low), and "fixed_code": the corrected replacement for that one
line, or null when you cannot write a safe replacement. Keep the same language and style,
change only what the fix needs, and never invent a library that is not already imported
without adding its import line as part of fixed_code.
Look for injection (SQL, command, template, NoSQL, XPath), broken access control and
IDOR, missing authorisation, hardcoded secrets, unsafe deserialisation, path traversal
and zip slip, weak crypto, disabled TLS checks, SSRF, open redirect, CSRF, XXE, insecure
cookies, race conditions, mass assignment, unsafe file upload, cloud/IaC
misconfiguration, and supply-chain problems. Trace user input to each dangerous call.
Report only real, exploitable issues that you can point to in the code. Do not invent
issues. Do not report style problems. If the file has nothing, return [].

File: {name}
```
{code}
```"""


def parse_json_array(text: str) -> list[dict]:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("["), text.rfind("]")
    if start == -1 or end <= start:
        return []
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return []
    return [item for item in data if isinstance(item, dict)]


def split_chunks(text: str) -> list[tuple[int, str]]:
    """(first line number, chunk) pairs. A big file is split, never dropped."""
    lines = text.splitlines()
    total = len(lines)
    chunks: list[tuple[int, str]] = []
    start = 0
    while start < total:
        end = start
        size = 0
        while end < total and size < AI_CHUNK_CHARS:
            size += len(lines[end]) + 1
            end += 1
        chunks.append((start + 1, "\n".join(lines[start:end])))
        if end >= total:
            break
        step = end
        overlap = 0
        while step > start and overlap < AI_CHUNK_OVERLAP_CHARS:
            step -= 1
            overlap += len(lines[step]) + 1
        start = max(step, start + 1)
        if len(chunks) >= AI_MAX_CHUNKS_PER_FILE:
            log(f"  the file is still long after {AI_MAX_CHUNKS_PER_FILE} parts, so the review stops here")
            break
    return chunks


# Words that tell the review where to look hard first. A long file is split,
# and the risky parts are read before the quiet ones.
RISKY = re.compile(
    r"(?i)(?:eval\(|exec\(|os\.system|subprocess|execute\(|innerHTML|pickle\.load|"
    r"password|passwd|secret|token|auth|login|query\(|upload|deserial|verify\s*=\s*False|"
    r"request\.|req\.|params|\$_GET|\$_POST)"
)

RATE_WORDS = ("429", "quota", "rate limit", "rate_limit", "resource_exhausted", "overloaded")


def ask_model(model, prompt, api_key, api_base, attempts: int = 4) -> str | None:
    """One call, with a wait and a retry when the provider is rate limited."""
    from litellm import completion  # noqa: PLC0415

    delay = 6
    for attempt in range(1, attempts + 1):
        try:
            result = completion(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                api_key=api_key,
                api_base=api_base,
                temperature=0,
                timeout=180,
            )
            return result.choices[0].message.content or ""
        except Exception as exc:  # noqa: BLE001
            message = str(exc)
            limited = any(word in message.lower() for word in RATE_WORDS)
            log(f"  AI call failed (try {attempt}/{attempts}): {message[:180]}")
            if not limited or attempt == attempts:
                return None
            time.sleep(delay)
            delay = min(delay * 2, 45)
    return None


def ai_review(
    files: list[Path],
    root: Path,
    model: str | None,
    instruction: str,
    progress=None,
) -> list[dict]:
    if not model:
        log("  no AI provider saved, so the AI review step is skipped")
        return []
    try:
        import litellm  # noqa: F401, PLC0415
    except Exception as exc:  # noqa: BLE001
        log(f"  the AI client is not available: {exc}")
        return []

    api_key = os.environ.get("LLM_API_KEY") or None
    api_base = os.environ.get("LLM_API_BASE") or None
    found: list[dict] = []

    # Read the risky and the long files first, so a file budget never hides the
    # file that matters.
    scored: list[tuple[int, int, Path]] = []
    for path in files:
        text = read_text(path)
        hits = len(RISKY.findall(text)) if text else 0
        scored.append((hits, len(text), path))
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    picked = [item[2] for item in scored if item[1] > 0][:AI_MAX_FILES]
    log(f"  asking {model} to review {len(picked)} file(s), big files in parts")

    calls = 0
    for path in picked:
        if calls >= AI_MAX_CALLS:
            log("  the AI call limit is reached, so the AI review stops here")
            break
        code = read_text(path)
        if not code.strip():
            continue
        rel = Path(path).name if root.is_file() else path.relative_to(root).as_posix()
        chunks = split_chunks(code)
        if len(chunks) > 1:
            log(f"  {rel} is long ({len(code) // 1024} KB), so it goes in {len(chunks)} parts")
        # Not every part of a very long file can be sent. Keep the risky parts.
        if len(chunks) > AI_MAX_CHUNKS_PER_FILE:
            keep = sorted(
                range(len(chunks)),
                key=lambda i: len(RISKY.findall(chunks[i][1])),
                reverse=True,
            )[: AI_MAX_CHUNKS_PER_FILE]
            log(
                f"  {rel} has more parts than the limit, so the {AI_MAX_CHUNKS_PER_FILE}"
                " riskiest parts are reviewed"
            )
            chunks = [chunks[i] for i in sorted(keep)]
        total_parts = len(chunks)
        for index, (first_line, chunk) in enumerate(chunks, start=1):
            if calls >= AI_MAX_CALLS:
                break
            prompt = REVIEW_PROMPT.format(name=rel, code=chunk)
            if total_parts > 1:
                prompt += (
                    f"\n\nThis is part {index} of {total_parts} of the file. The part starts at"
                    f" line {first_line}. Give line numbers that count from the start of this part."
                )
            if instruction:
                prompt += f"\n\nExtra focus from the user: {instruction}"
            calls += 1
            content = ask_model(model, prompt, api_key, api_base)
            if content is None:
                continue
            items = parse_json_array(content)
            if not items and RISKY.search(chunk):
                # The model answered with nothing on a part that looks risky. Ask
                # once more, and name the risk words so it does not skim.
                calls += 1
                log(f"  {rel} part {index}: nothing found, so this part is asked again")
                words = sorted({w.lower() for w in RISKY.findall(chunk)})[:6]
                content = ask_model(
                    model,
                    prompt + f"\n\nLook again at these calls: {', '.join(words)}."
                    " Report each real issue with its line number.",
                    api_key,
                    api_base,
                )
                items = parse_json_array(content or "")
            log(f"  {rel} part {index}/{total_parts}: {len(items)} issue(s)")
            if progress is not None:
                # Publish at once, so the app shows findings during a long run.
                progress(found)
            chunk_lines = chunk.count("\n") + 1
            for item in items:
                severity = str(item.get("severity") or "medium").lower()
                if severity not in SEV_ORDER:
                    severity = "medium"
                line = item.get("line")
                absolute = None
                if isinstance(line, int) and line > 0:
                    if line > chunk_lines:
                        absolute = line  # the model already gave a file line
                    else:
                        absolute = first_line + line - 1
                found.append(
                    finding(
                        str(item.get("title") or "Issue found by the AI review"),
                        severity,
                        description=str(item.get("description") or ""),
                        remediation=str(item.get("remediation") or "Review the code and add a fix."),
                        cwe=str(item.get("cwe") or "") or None,
                        file=rel,
                        line=absolute,
                        snippet=str(item.get("snippet") or "")[:220] or None,
                        confidence=str(item.get("confidence") or "medium"),
                        analysis=f"The AI review of `{rel}` reported this issue.",
                        source="ai",
                        proposed=str(item.get("fixed_code") or "")[:2000] or None,
                    )
                )
    return found


# --------------------------------------------------------------------- writers


def finalize(reports: list[dict]) -> list[dict]:
    seen: set[tuple] = set()
    out: list[dict] = []
    for report in sorted(reports, key=lambda r: SEV_ORDER.get(r["severity"], 5)):
        loc = (report.get("code_locations") or [{}])[0]
        key = (report["title"].lower(), report.get("endpoint"), loc.get("start_line"))
        if key in seen:
            continue
        seen.add(key)
        report["id"] = f"vuln-{len(out) + 1:04d}"
        out.append(report)
    return out


def publish(run_dir: Path, reports: list[dict]) -> None:
    """Write the findings found so far. The app reads this file while the run goes."""
    try:
        ordered = finalize([dict(report) for report in reports]) if reports else []
        (run_dir / "vulnerabilities.json").write_text(
            json.dumps(ordered, indent=2), encoding="utf-8"
        )
    except OSError:
        pass


def write_with_strix(run_dir: Path, reports: list[dict], run_record: dict) -> bool:
    try:
        from strix.report.sarif import write_sarif
        from strix.report.writer import (
            write_executive_report,
            write_run_record,
            write_vulnerabilities,
        )
    except Exception:  # noqa: BLE001
        return False
    write_vulnerabilities(run_dir, reports, set())
    write_executive_report(run_dir, report_body(run_record, reports))
    try:
        write_sarif(run_dir, reports)
    except Exception:  # noqa: BLE001
        pass
    write_run_record(run_dir, run_record)
    return True


def write_plain(run_dir: Path, reports: list[dict], run_record: dict) -> None:
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(parents=True, exist_ok=True)
    for report in reports:
        (vuln_dir / f"{report['id']}.md").write_text(
            f"# {report['title']}\n\n**Severity:** {report['severity'].upper()}\n\n"
            f"## Description\n\n{report.get('description', '')}\n\n"
            f"## Remediation\n\n{report.get('remediation_steps', '')}\n",
            encoding="utf-8",
        )
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps(reports, indent=2), encoding="utf-8"
    )
    with (run_dir / "vulnerabilities.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["id", "title", "severity", "timestamp"])
        for report in reports:
            writer.writerow([report["id"], report["title"], report["severity"].upper(),
                             report["timestamp"]])
    (run_dir / "penetration_test_report.md").write_text(
        "# Security Penetration Test Report\n\n" + report_body(run_record, reports),
        encoding="utf-8",
    )
    (run_dir / "run.json").write_text(json.dumps(run_record, indent=2), encoding="utf-8")


def report_body(run_record: dict, reports: list[dict]) -> str:
    counts: dict[str, int] = {}
    for report in reports:
        counts[report["severity"]] = counts.get(report["severity"], 0) + 1
    summary = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items())) or "none"
    lines = [
        f"**Target:** {run_record.get('target')}",
        f"**Engine:** {run_record.get('engine')} (no Docker sandbox)",
        f"**Finished:** {run_record.get('end_time')}",
        "",
        "# Executive Summary",
        "",
        f"The scan reviewed the target and wrote {len(reports)} finding(s): {summary}.",
        "",
        "# Findings",
        "",
    ]
    for report in reports:
        where = report.get("endpoint") or "the target"
        lines.append(f"## {report['severity'].upper()} - {report['title']}")
        lines.append("")
        lines.append(f"- Location: `{where}`")
        lines.append(f"- {report.get('description', '')}")
        lines.append(f"- Fix: {report.get('remediation_steps', '')}")
        lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------------ re-check

RULE_PATTERN = {row[0]: row[4] for row in RULES}


def recheck_fixes(run_dir: Path, reports: list[dict]) -> dict:
    """Run each finding's rule again on the patched copy.

    A patch that passes the syntax check can still leave the hole open. This
    pass reads the patched line and says whether the rule still matches it.
    """
    path = run_dir / "fixes.json"
    try:
        plans = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(plans, list):
        return {}
    checked = 0
    closed = 0
    for plan in plans:
        if not isinstance(plan, dict):
            continue
        if plan.get("status") not in {"patched", "check"}:
            continue
        rule = plan.get("rule") or ""
        pattern = RULE_PATTERN.get(rule)
        target = run_dir / "patched" / str(plan.get("file") or "")
        line = plan.get("line")
        if pattern is None or not target.is_file() or not isinstance(line, int):
            continue
        try:
            rows = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if line < 1 or line > len(rows):
            continue
        checked += 1
        if not pattern.search(rows[line - 1]):
            plan["status"] = "verified"
            plan["summary"] = (plan.get("summary") or "") + " The rule no longer matches this line."
            closed += 1
    if not checked:
        return {"checked": 0, "closed": 0}
    try:
        from fixer import rewrite  # noqa: PLC0415

        counts = rewrite(run_dir, plans)
    except Exception:  # noqa: BLE001
        counts = None
    return {"checked": checked, "closed": closed, "counts": counts}


# ------------------------------------------------------------------------ main


def write_fix_prompt(run_dir: Path, reports: list[dict]) -> None:
    """One professional prompt that fixes every finding at once.

    ``fix_prompt.md`` is the master work order: give it to any coding agent
    and it carries every finding, its proof and its exact fix, ordered by
    severity, with acceptance criteria per fix.
    """
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranked = sorted(reports, key=lambda r: order.get(str(r.get("severity") or "info").lower(), 4))
    counts: dict[str, int] = {}
    for report in reports:
        sev = str(report.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
    summary = ", ".join(
        f"{n} {sev}" for sev, n in sorted(counts.items(), key=lambda kv: order.get(kv[0], 4))
    )
    lines = [
        "# Master fix prompt — apply every security fix below",
        "",
        "You are a senior application security engineer and a senior software engineer combined.",
        "Your job is to fix every finding below in this codebase. Work one finding at a time,",
        "in the order given (critical first). For each finding:",
        "",
        "1. Open the file at the exact line and confirm the problem is really there.",
        "2. Apply the smallest correct fix that closes the hole without changing behaviour",
        "   that legitimate users depend on. Prefer the suggested fix when it fits;",
        "   improve it when the codebase has a better pattern already in use.",
        "3. Keep the code style of the surrounding file (naming, imports, error handling).",
        "4. After the fix, re-read the changed function and check no other line in it",
        "   has the same problem; fix those too when they match the finding.",
        "5. Never introduce a new dependency without saying so explicitly.",
        "",
        f"Findings to fix: {len(ranked)} ({summary or 'none'}).",
        "",
        "---",
        "",
    ]
    for index, report in enumerate(ranked, start=1):
        sev = str(report.get("severity") or "info").upper()
        cwe = str(report.get("cwe") or "").strip()
        loc = (report.get("code_locations") or [{}])[0]
        where = str(loc.get("file") or report.get("endpoint") or "?")
        line = loc.get("start_line") or 0
        snippet = str(loc.get("snippet") or "").strip()
        lines += [
            f"## Fix {index}: [{sev}] {report.get('title')}",
            "",
            f"- File: `{where}`" + (f" line {line}" if line else ""),
        ]
        if cwe:
            lines.append(f"- {cwe}")
        if snippet:
            lines += ["- Current code:", "", "    " + snippet]
        if report.get("description"):
            lines += ["- Problem:", ""]
            lines += ["    " + ln for ln in str(report["description"]).splitlines()]
        if report.get("technical_analysis"):
            lines += ["- Evidence:", ""]
            lines += ["    " + ln for ln in str(report["technical_analysis"]).splitlines()[:6]]
        fix = str(report.get("remediation_steps") or "").strip()
        if fix:
            lines += ["- Suggested fix:", ""]
            lines += ["    " + ln for ln in fix.splitlines()]
        proposed = str(report.get("proposed_fix") or "").strip()
        if proposed:
            lines += ["- Replacement code:", "", "    " + proposed]
        lines += [
            "- Acceptance: the line no longer matches the vulnerable pattern,",
            "  and the file still parses and passes its tests.",
            "",
        ]
    lines += [
        "---",
        "",
        "When every fix is applied, run the test suite and the linter, then produce a short",
        "summary listing each finding and the exact change that closed it. If any finding",
        "cannot be fixed safely, explain why and propose the design change it needs.",
    ]
    (run_dir / "fix_prompt.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Strix local engine (no Docker).")
    parser.add_argument("--source", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--instruction", default="")
    parser.add_argument("--model", default=os.environ.get("STRIX_LLM") or "")
    args = parser.parse_args()

    started = time.time()
    run_dir = Path(args.run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    model = args.model or None
    source = args.source
    raw = Path(source)
    is_url = bool(re.match(r"^(?:https?://|[\w.-]+\.[a-z]{2,})", source, re.I)) and not raw.exists()

    log("Smartoai.code local engine - no Docker sandbox on this machine.")
    log(f"target: {source}")
    log(f"model: {model or 'none (rules only)'}")

    reports: list[dict] = []
    files: list[Path] = []
    if is_url:
        reports.extend(live_scan(source))
    else:
        root = raw if raw.is_dir() else raw
        files = source_files(root)
        log(f"found {len(files)} text file(s) to read")
        if not files:
            log("nothing to scan: the folder holds no readable source files")
        reports.extend(rule_scan(files, root))
        log(f"rule scan finished with {len(reports)} finding(s)")
        seen_keys = {
            (loc.get("file"), loc.get("start_line"), report.get("cwe"))
            for report in reports
            for loc in (report.get("code_locations") or [{}])
        }
        lens_found = 0
        for item in lens_scan(files, root):
            loc = (item.get("code_locations") or [{}])[0]
            key = (loc.get("file"), loc.get("start_line"), item.get("cwe"))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            reports.append(item)
            lens_found += 1
        log(f"lens scan added {lens_found} finding(s)")
        publish(run_dir, reports)
        rule_reports = list(reports)

        def progress(ai_found: list[dict]) -> None:
            publish(run_dir, rule_reports + ai_found)

        reports.extend(ai_review(files, root, model, args.instruction, progress))

    reports = finalize(reports)
    log(f"scan complete: {len(reports)} unique finding(s)")

    fix_counts = {"findings": len(reports), "patched": 0, "verified": 0, "manual": len(reports)}
    if reports and FIXER:
        log("white hat step: writing a patch for each finding that can be fixed safely")
        try:
            fix_counts = _write_fixes(run_dir, Path(source), reports)
            log(
                f"  {fix_counts['patched']} patch(es) written, {fix_counts['verified']} pass the"
                f" syntax check, {fix_counts['manual']} need a person"
            )
            checked = recheck_fixes(run_dir, reports)
            if checked.get("checked"):
                log(
                    f"  re-check: {checked['closed']} of {checked['checked']} patched line(s)"
                    " no longer match their rule"
                )
                fix_counts = checked.get("counts") or fix_counts
        except Exception as exc:  # noqa: BLE001
            log(f"  the white hat step failed: {exc}")

    run_name = run_dir.name
    run_record = {
        "run_id": run_name,
        "run_name": run_name,
        "engine": "vigil-local",
        "status": "completed",
        "start_time": datetime.fromtimestamp(started, UTC).isoformat(),
        "end_time": now_iso(),
        "target": source,
        "instruction": args.instruction,
        "scan_mode": "local",
        "model": model,
        "files_scanned": len(files),
        "targets_info": [{"type": "url" if is_url else "local_code", "value": source}],
        "llm_usage": {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cost": 0.0},
        "fixes": fix_counts,
    }
    if not write_with_strix(run_dir, reports, run_record):
        write_plain(run_dir, reports, run_record)
        log("the Strix report writers were not importable, so plain artifacts were written")
    if reports:
        write_fix_prompt(run_dir, reports)
        log("the master fix prompt was written to fix_prompt.md")
    log(f"artifacts written to {run_dir}")
    if reports:
        log("exit code 2 (findings found)")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

# Wave 13: fifty additional Shield rules (command execution, crypto misuse, token
# handling, injection variants, prototype pollution, SSRF/redirect, deserialization,
# archive extraction, regex denial-of-service). Each keeps the established tuple shape.
RULES.extend([
    ('py-os-system', 'Commands run through os.system', 'critical', 78, re.compile('os\\.system\\s*\\('), ('.py',), 'os.system invokes a shell with the argument as-is; any input reaching it becomes shell syntax, not data.', 'Use subprocess.run with an argv list and shell=False; never interpolate input.'),
    ('py-os-popen', 'Commands run through os.popen', 'critical', 78, re.compile('os\\.popen\\s*\\(|popen2|popen3'), ('.py',), 'os.popen spawns a shell; input reaching it is interpreted as commands.', 'Use subprocess with an argv list; shell=False.'),
    ('py-subprocess-shell-format', 'Shell runs the formatted command string', 'critical', 78, re.compile('shell\\s*=\\s*True[^\\n]{0,120}(?:%|\\.format\\s*\\(|f[\\"\']|\\+)'), ('.py',), 'A formatted string with shell=True puts interpolated values directly into shell syntax.', 'Pass an argv list, shell=False, and validate arguments.'),
    ('py-eval-exec-guards', 'eval/exec on an input-reachable expression', 'critical', 94, re.compile('\\b(?:eval|exec)\\s*\\([^)\\n]{0,120}(?:request|input\\w*|args\\[|argv|environ)'), ('.py',), 'eval/exec over request-derived text executes attacker-supplied code in process.', 'Never eval input; parse the data with a literal parser or a fixed dispatch table.'),
    ('js-child-exec-format', 'Child commands built with string formatting', 'critical', 78, re.compile('(?:exec|execSync)\\s*\\(\\s*(?:`[^`]*\\$\\{|[^)]*\\+|util\\.format)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'String-built commands are parsed by a shell; interpolated values become shell syntax.', 'Use execFile/spawn with an argv array and shell:false.'),
    ('js-child-exec-shell-true', 'exec with shell:true over a template', 'critical', 78, re.compile('exec\\w*\\s*\\([^)]*\\{[^}]*shell\\s*:\\s*true'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'shell:true routes the command through /bin/sh -c, so metacharacters in values execute.', 'Use execFile with args array; drop shell:true.'),
    ('js-eval-function', 'Code executed through the Function constructor', 'critical', 94, re.compile('(?:new\\s+)?Function\\s*\\('), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'The Function constructor compiles its arguments as code at runtime.', 'Replace with a lookup table of named handlers.'),
    ('js-vm-runincontext', 'vm module runs untrusted source in-process', 'high', 94, re.compile('vm\\.(?:runInContext|runInThisContext|runInNewContext|Script)\\s*\\('), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), "Node's vm is not a security boundary; code run this way escapes to the host context.", 'Run untrusted code in a separate process/container with no privileges.'),
    ('py-md5-sha1', 'MD5/SHA-1 used for security-sensitive hashing', 'high', 327, re.compile('(?:hashlib\\.)?(?:md5|sha1)\\s*\\('), ('.py',), 'MD5 and SHA-1 are collision-broken; neither may protect passwords, tokens, or signatures.', 'Use hashlib.sha256+ for data and bcrypt/argon2 for passwords.'),
    ('py-hashlib-new-weak', 'hashlib.new() names a weak digest', 'high', 327, re.compile('hashlib\\.new\\s*\\(\\s*[\\"\'](?:md5|md1|sha1)[\\"\']'), ('.py',), 'hashlib.new with a weak name selects a broken digest.', 'Use sha256 or stronger; passwords via argon2/bcrypt.'),
    ('py-random-seeded-fixed', 'Random seeded with a fixed value', 'medium', 338, re.compile('random\\.seed\\s*\\(\\s*(?:[0-9]+|[\\"\'][^\\"\']*[\\"\'])\\s*\\)'), ('.py',), 'A fixed seed makes the pseudo-random stream reproducible by anyone who reads the code.', 'Seed from os.urandom or remove seeding; use secrets for tokens.'),
    ('py-ssl-context-unverified', 'SSL context built without verification', 'high', 295, re.compile('ssl\\.(?:_create_unverified_context|create_default_context)\\s*\\([^)]*(?:CERT_NONE|check_hostname\\s*=\\s*False)'), ('.py',), 'Disabling hostname/chain verification lets any on-path party impersonate the endpoint.', 'Use ssl.create_default_context() with the CA bundle; verify in tests.'),
    ('js-tls-reject-unauthorized', 'TLS verification disabled in Node options', 'high', 295, re.compile('rejectUnauthorized\\s*:\\s*false'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), "rejectUnauthorized:false accepts any certificate, including an attacker's.", 'Verify certificates; pin CA or fingerprint where needed.'),
    ('js-crypto-createCipher-direct', 'createCipher derives keys without a KDF', 'high', 327, re.compile('createCipher\\s*\\('), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'createCipher derives key+IV from a password with MD5 and no salt — trivially brute-forced.', 'Use createCipheriv with a scrypt/PBKDF2-derived key and random IV.'),
    ('ruby-openssl-weak-digest', 'Weak digest names in Ruby OpenSSL', 'high', 327, re.compile('OpenSSL::Digest\\.new\\s*\\(\\s*[\\"\'](?:MD5|SHA1)[\\"\']|Digest::(?:MD5|SHA1)'), ('.rb',), 'MD5/SHA1 are broken for signatures and password storage.', 'Use SHA256+; passwords via bcrypt.'),
    ('js-jwt-decode-no-verify', 'JWT decoded without signature verification', 'high', 347, re.compile('jwt\\.decode\\s*\\([^)]*(?:complete\\s*:\\s*true|verify\\s*:\\s*false)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'decode() reads claims without checking the signature; forged tokens parse identically.', 'Use jwt.verify with the secret/public key on every request.'),
    ('py-jwt-decode-no-verify', 'PyJWT decode with verify disabled', 'high', 347, re.compile('jwt\\.decode\\s*\\([^)]*verify\\s*=\\s*False|options\\s*=\\s*\\{[^}]*verify_signature[^}]*False'), ('.py',), 'verify=False accepts tokens signed by anyone, or unsigned.', 'jwt.decode(token, key, algorithms=[...]) with verification on.'),
    ('py-jwt-algorithms-none-list', 'PyJWT allowed algorithms include none', 'critical', 347, re.compile('algorithms\\s*=\\s*\\[[^\\]]*[\\"\']none[\\"\']'), ('.py',), "Allowing 'none' accepts unsigned tokens.", "Remove 'none'; pin the expected algorithm list."),
    ('js-cookie-no-flags', 'Cookie written without Secure/HttpOnly/SameSite', 'medium', 1004, re.compile('document\\.cookie\\s*=\\s*[^;\\n]*?(?:token|session|auth)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Cookies set from script without flags ride plaintext HTTP and scripts alike.', 'Set Secure; Secure+SameSite for session cookies, HttpOnly server-side.'),
    ('py-password-compare-plaintext', 'Password compared as plaintext equality', 'critical', 798, re.compile('(?:password|passwd|pwd)\\s*==\\s*\\w+|==\\s*\\w*(?:password|passwd)'), ('.py',), 'Plaintext equality means passwords are stored unhashed somewhere reachable.', 'Store argon2/bcrypt hashes; compare with the verifier.'),
    ('generic-bearer-compare-shortcircuit', 'Bearer/token checked with plain equality', 'medium', 208, re.compile('(?:token|bearer|api_?key)\\s*==|==\\s*\\w*(?:token|api_?key)'), ('.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Plain == on secrets leaks length/prefix through timing and implies plaintext storage.', 'Hash-then compare_digest/constant-time compare.'),
    ('firebase-rest-open-db', 'Realtime Database REST rules left open', 'high', 284, re.compile('firebaseio\\.com[^\\n]{0,80}\\.json|databaseURL[^\\n]{0,40}(?:firebaseio|firebasedatabase)'), ('.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.json'), 'An open Realtime Database accepts world read/write over plain HTTPS REST.', 'Ship deny-all rules, grant per-user paths, and test with the emulator.'),
    ('oauth-state-missing', 'OAuth redirect built without state parameter', 'medium', 352, re.compile('authorize\\?[^\\"\'\\n]{0,200}(?:client_id|response_type)(?![^\\"\'\\n]{0,200}state=)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py'), 'Without state, the callback cannot be bound to the browser that started login (login CSRF).', 'Generate a random state, store it in the session, verify on callback.'),
    ('password-reset-token-in-log', 'Reset links or tokens written to logs', 'high', 532, re.compile('(?:log|print|console\\.\\w+)[^\\n]{0,120}(?:reset|verify)[^\\n]{0,40}(?:token|link|url)'), ('.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Reset/verify links in logs hand account takeover to anyone with log access.', 'Log a fingerprint/hash of the token, never the token itself.'),
    ('py-string-template-sql-orm', 'ORM query built by string formatting', 'high', 89, re.compile('\\.filter\\s*\\(\\s*f[\\"\']|\\.extra\\s*\\(\\s*f[\\"\']|raw\\s*\\(\\s*f[\\"\']'), ('.py',), 'Formatted ORM fragments bypass parameter binding and reintroduce SQL injection.', 'Use bound parameters / ORM expressions only.'),
    ('py-str-format-cursor', 'Cursor executed with a formatted query string', 'critical', 89, re.compile('\\.execute\\s*\\(\\s*(?:f[\\"\']|[^)\\n]*\\.format\\s*\\(|[^)\\n]*%\\s*\\()'), ('.py',), 'execute() with a formatted string concatenates input into SQL.', 'execute(sql, params) with %s placeholders.'),
    ('js-knex-raw-template', 'knex.raw called with a template literal', 'high', 89, re.compile('\\.raw\\s*\\(\\s*`'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'knex.raw with interpolation concatenates values into SQL text.', 'Use the query builder or raw(sql, bindings).'),
    ('js-sequelize-literal', 'Sequelize literal() embeds raw SQL fragments', 'high', 89, re.compile('literal\\s*\\(\\s*(?:`|\'|\\")'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'literal() splices the string straight into generated SQL.', 'Use bound replacements / Op operators; never interpolate.'),
    ('nosql-operator-injection', 'Request body merged into a database query', 'high', 943, re.compile('(?:find|findOne|update|deleteOne|query)\\s*\\(\\s*[^)]*(?:req\\.(?:body|query|params)|request\\.(?:json|data|args))'), ('.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A JSON body merged into a query can carry operators like $gt/$ne that reshape the predicate.', 'Pick fields explicitly; validate types; reject $-prefixed keys.'),
    ('py-yaml-unsafe-tag', 'YAML loaded with the unsafe loader on web input', 'critical', 502, re.compile('yaml\\.(?:load|unsafe_load)\\s*\\('), ('.py',), 'yaml.load constructs arbitrary Python objects — code execution by design.', 'yaml.safe_load for data; never load web input.'),
    ('js-objectassign-recursive', 'Recursive merge of untrusted JSON', 'critical', 1321, re.compile('(?:Object\\.assign|_\\.?assign|_.?(?:merge|mergeWith|extend|defaultsDeep))\\s*\\([^)]*(?:req\\.|JSON\\.parse|body)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Merging parsed JSON recursively copies __proto__ keys into Object.prototype.', 'Reject __proto__/constructor keys; merge onto null-prototype objects; validate schema.'),
    ('js-json-parse-merge-target', 'Spread/assign of parsed body onto defaults', 'high', 1321, re.compile('\\{\\s*\\.\\.\\.\\s*(?:JSON\\.parse|req\\.body)|\\bassign\\s*\\([^)]*JSON\\.parse'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Unvalidated parsed objects merged into defaults inherit prototype-polluting keys.', 'Validate against a schema; strip dangerous keys before merging.'),
    ('js-setter-proto-path', 'Nested setter walks dotted paths from input', 'high', 1321, re.compile('split\\s*\\(\\s*[\\"\']\\.[\\"\']\\s*\\)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A dotted-path setter fed by input happily writes __proto__.x / constructor.prototype.x.', 'Reject __proto__/constructor/prototype segments; cap depth.'),
    ('go-http-insecure-skip-verify', 'Go TLS verification skipped', 'high', 295, re.compile('InsecureSkipVerify\\s*:\\s*true'), ('.go',), 'InsecureSkipVerify accepts any certificate for every dial.', 'Remove it; configure RootCAs for internal PKI.'),
    ('js-fetch-cred-include-external', 'fetch sends credentials cross-origin by config', 'medium', 359, re.compile('fetch\\s*\\([^)]*credentials\\s*:\\s*[\\"\']include[\\"\']'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), "credentials:'include' attaches cookies to any URL the code fetches, including attacker-chosen ones.", 'Send credentials only to same-origin/first-party endpoints.'),
    ('header-injection-crlf', 'User input written into a response header', 'high', 113, re.compile('(?:addHeader|setHeader|sendHeader|header)\\s*\\([^)]*(?:req\\.|request\\.|params|query)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py'), 'Unsanitised values in headers allow CRLF splitting — response shaping/cache poisoning.', 'Validate/encode header values; reject CR/LF.'),
    ('py-open-redirect-next-param', 'Redirect target taken from the next/return parameter', 'high', 601, re.compile('redirect\\s*\\(\\s*(?:request\\.(?:args|form|GET|values)|next_url|return_?url)'), ('.py',), 'Redirecting to a caller-supplied path turns login flows into phishing trampolines.', 'Allowlist same-site relative paths only.'),
    ('py-dill-load', 'dill loads restore arbitrary objects', 'critical', 502, re.compile('dill\\.loads?\\s*\\('), ('.py',), 'dill reconstructs arbitrary Python objects including code — same danger as pickle.', 'Never load untrusted data with dill; use JSON.'),
    ('py-jsonpickle-decode', 'jsonpickle decodes into arbitrary classes', 'critical', 502, re.compile('jsonpickle\\.decode\\s*\\('), ('.py',), 'jsonpickle.decode instantiates classes named in the payload.', 'Parse with json.loads into plain data; map explicitly.'),
    ('rb-marshal-sink', 'Ruby Marshal.load on stored/request data', 'critical', 502, re.compile('Marshal\\.load\\s*\\('), ('.rb',), 'Marshal.load executes object construction from the byte stream.', 'Never load untrusted Marshal data; use JSON with a schema.'),
    ('js-serialize-deserialize', 'node-serialize unserializes with code execution', 'critical', 502, re.compile('(?:serialize|unserialize)\\s*\\('), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'node-serialize reconstructs functions (IIFE) embedded in the payload.', 'Use JSON.parse into plain data; validate shape.'),
    ('php-unserialize-allowed-classes', 'unserialize allows all classes', 'high', 502, re.compile('unserialize\\s*\\([^)]*\\)(?![^;]{0,60}allowed_classes)'), ('.php',), 'Without allowed_classes, any __wakeup/__unserialize gadgets in the codebase fire.', 'allowed_classes=false for data; explicit list otherwise.'),
    ('template-name-user-controlled', 'Template name supplied by the caller', 'high', 94, re.compile('render_template\\s*\\(\\s*(?:request|name\\s*=)'), ('.py',), 'A caller-chosen template name enables path traversal and SSTI-adjacent primitives.', 'Hard-code template names; pass data only.'),
    ('js-ejs-render-string-data', 'Template rendered from a caller-supplied string', 'high', 94, re.compile('ejs\\.render\\s*\\(\\s*(?:req|body|data|string)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Rendering a caller-supplied template string is code execution in the template engine.', 'Render fixed templates; treat input as data values.'),
    ('py-zipfile-extractall', 'Zip archives extracted without member validation', 'high', 22, re.compile('extractall\\s*\\('), ('.py',), 'extractall trusts entry names; ../ members escape the destination on older runtimes and symlinks broadly.', 'Validate each member path resolves inside the target; reject absolute/link entries.'),
    ('py-tarfile-extractall', 'Tar archives extracted without member validation', 'high', 22, re.compile('(?:tarfile|TarFile)[^\\n]{0,80}extractall\\s*\\('), ('.py',), 'Tar members can carry ../ paths, absolute paths and links that write outside the target.', 'Use the filter= parameter (PEP 706) or validate members manually.'),
    ('java-zip-slip', 'Zip entries joined to disk without path checks', 'high', 22, re.compile('ZipEntry|ZipInputStream'), ('.java',), 'Writing entries by name without canonical-path checks is the classic Zip Slip.', 'Canonicalise target and require it to stay under the extraction root.'),
    ('py-path-traversal-join', 'User path joined into a filesystem path', 'high', 22, re.compile('os\\.path\\.join\\s*\\([^)]*(?:request|args\\[|params)'), ('.py',), 'join() with caller text containing ../ escapes the intended directory.', 'Resolve and require containment under the base directory.'),
    ('py-regex-user-pattern', 'Caller-supplied regex compiled and run', 'medium', 1333, re.compile('re\\.(?:compile|search|match|fullmatch|findall)\\s*\\(\\s*(?:request|pattern\\s*=|user)'), ('.py',), 'A supplied pattern can be catastrophic-backtracking bait against your own worker.', 'Compile fixed patterns; cap input length; use timeouts where available.'),
    ('js-regexp-user-pattern', 'RegExp built from caller text', 'medium', 1333, re.compile('new RegExp\\s*\\(\\s*(?:req\\.|params|query|body)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'new RegExp(userText) enables ReDoS and pattern injection.', 'Use fixed patterns; validate/sanitise supplied patterns.'),
])

# Wave 19: forty-eight additional Shield rules (subprocess/urlopen debug flags,
# ORM/SQL template sinks, token handling, Go/Java/PHP/Ruby sinks, container and
# CI misconfiguration, and more live-secret shapes). Same tuple shape as above.
_W19_JS = ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs')
RULES.extend([
    ('py-popen-shell-true', 'Popen launched with shell=True', 'critical', 78, re.compile('Popen\\s*\\([^)]*shell\\s*=\\s*True'), ('.py',), 'shell=True routes the command through the shell, so metacharacters in any value become syntax, not data.', 'Pass an argv list with shell=False and validate arguments.'),
    ('py-urllib-user-url', 'urllib fetches a caller-supplied URL', 'high', 918, re.compile('urlopen\\s*\\([^)]*(?:request\\.|args\\[|url\\s*=)'), ('.py',), 'Fetching a URL taken from the caller is SSRF: internal metadata services and admin endpoints become reachable.', 'Allowlist hosts/schemes, block private ranges, and do not fetch caller URLs directly.'),
    ('py-flask-run-debug', 'Dev server started with debug mode on', 'high', 489, re.compile('\\.run\\s*\\([^)]*debug\\s*=\\s*True'), ('.py',), 'The Werkzeug debugger exposes an interactive console and automatic reloads — remote code execution if it ships.', 'Run a production WSGI server; keep debug strictly for local development.'),
    ('py-django-debug-true', 'Django DEBUG left switched on', 'medium', 489, re.compile('(?m)^[ \\t]*DEBUG\\s*=\\s*True'), ('.py',), 'DEBUG=True renders stack traces and settings on error pages, leaking internals to any visitor.', 'Set DEBUG=False in production and rely on ALLOWED_HOSTS.'),
    ('py-sqlalchemy-text-interp', 'SQLAlchemy text() built by interpolation', 'critical', 89, re.compile('text\\(\\s*(?:f["\']|["\'][^"\']*(?:\\+|\\.format\\(|%))'), ('.py',), 'text() with an interpolated string concatenates values into SQL instead of binding them.', 'Use text() with named bind parameters and pass values separately.'),
    ('py-httpx-verify-false', 'httpx called with certificate verification off', 'high', 295, re.compile('httpx\\.(?:Client|AsyncClient|get|post|request)\\s*\\([^)]*verify\\s*=\\s*False'), ('.py',), 'verify=False accepts any certificate, so a man-in-the-middle can impersonate the endpoint.', 'Keep verification on and install the proper CA bundle.'),
    ('py-shelve-open', 'shelve stores pickled objects', 'high', 502, re.compile('shelve\\.open\\s*\\('), ('.py',), 'shelve persists values with pickle; reading a tampered shelf back reconstructs arbitrary objects.', 'Store plain data (JSON/sqlite) and never unpickle files you do not fully trust.'),
    ('py-tempfile-mktemp', 'Insecure tempfile.mktemp() path prediction', 'medium', 377, re.compile('tempfile\\.mktemp\\s*\\('), ('.py',), 'mktemp only names a path; an attacker can pre-create it (often as a symlink) between naming and use.', 'Use NamedTemporaryFile or mkstemp, which create the file atomically.'),
    ('py-random-token-value', 'Security token generated with the random module', 'high', 338, re.compile('(?:token|secret|otp|pin)\\w*\\s*=\\s*random\\.'), ('.py',), 'The random module is predictable: its stream can be reconstructed from observed outputs.', 'Use secrets.token_urlsafe / secrets.choice for anything security-shaped.'),
    ('py-open-user-path', 'open() called on caller-controlled path text', 'high', 22, re.compile('open\\s*\\(\\s*(?:request\\.|args\\[|params|user)'), ('.py',), 'Opening a path built from caller text invites traversal outside the intended directory.', 'Resolve the path and require it to stay under the base directory.'),
    ('py-request-files-save', 'Uploaded file saved under a caller-chosen name', 'high', 434, re.compile('(?:request\\.files|uploaded\\w*)[^;\\n]{0,60}\\.save\\s*\\('), ('.py',), 'Saving an upload with its supplied name/location risks overwrite and path traversal.', 'Generate your own filename, store outside the web root, and validate content.'),
    ('py-django-secret-key-literal', 'Django SECRET_KEY written as a literal', 'high', 798, re.compile('SECRET_KEY\\s*=\\s*["\'][^"\']{8,}["\']'), ('.py',), 'A committed SECRET_KEY lets anyone forge sessions and signed tokens for this deployment.', 'Load SECRET_KEY from the environment/secret store and rotate the committed value.'),
    ('js-exec-template-shell', 'exec() runs a template-literal command', 'critical', 78, re.compile('exec\\s*\\(\\s*`'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A template literal handed to exec is parsed by a shell with interpolations as syntax.', 'Use execFile/spawn with an argv array; never build shell strings.'),
    ('js-spawn-shell-true', 'spawn configured with shell:true', 'high', 78, re.compile('spawn\\s*\\([^)]*shell\\s*:\\s*true'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'shell:true routes the command through /bin/sh -c, so metacharacters in arguments execute.', 'Drop shell:true and pass an argv array to a fixed program.'),
    ('js-pug-compile-user', 'Pug template compiled from caller text', 'high', 94, re.compile('pug\\.compile\\s*\\(\\s*(?:req|body|input|data)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Compiling caller-supplied template source is code execution by design.', 'Compile only fixed templates from your own files; pass data as locals.'),
    ('js-handlebars-compile-user', 'Handlebars template compiled from caller text', 'high', 94, re.compile('Handlebars\\.compile\\s*\\(\\s*(?:req|body|input|data)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A caller-chosen Handlebars template can escape the intended context and run logic you never wrote.', 'Precompile fixed templates server-side; treat input strictly as data.'),
    ('js-execfile-shell-true', 'execFile configured with shell:true', 'high', 78, re.compile('execFile\\s*\\([^)]*shell\\s*:\\s*true'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'shell:true routes the command through a shell even with execFile, so metacharacters in arguments execute.', 'Drop shell:true and pass an argv array to a fixed program.'),
    ('js-sequelize-query-template', 'sequelize.query runs a template literal', 'critical', 89, re.compile('sequelize\\.query\\s*\\(\\s*`'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A template literal passed to sequelize.query concatenates interpolations into SQL text.', 'Use replacements/bind parameters, or the model query API.'),
    ('js-session-secret-short', 'Short hardcoded session secret', 'medium', 798, re.compile('(?:session|cookieSession)\\s*\\([^)]*secret\\s*:\\s*["\'][^"\']{1,15}["\']'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A short committed session secret can be brute-forced offline, after which cookies are forgeable.', 'Use a long random secret from the environment and rotate it.'),
    ('js-cors-wildcard-credentials', 'Wildcard CORS origin combined with credentials', 'high', 942, re.compile('(?:origin\\s*:\\s*["\']\\*["\'][^}]{0,80}credentials\\s*:\\s*true|credentials\\s*:\\s*true[^}]{0,80}origin\\s*:\\s*["\']\\*["\'])'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Reflecting any origin while allowing credentials lets any site read authenticated responses.', 'Allowlist your own origins when credentials are involved.'),
    ('js-postmessage-star-origin', 'postMessage sent with a wildcard target origin', 'medium', 862, re.compile("postMessage\\s*\\([^)]*,\\s*[\"']\\*[\"']\\s*\\)"), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'postMessage with a wildcard targetOrigin delivers the payload to whatever window ends up holding the reference.', 'Name the exact expected origin as the targetOrigin.'),
    ('js-redirect-user-url', 'Redirect target taken from the request', 'high', 601, re.compile('\\.redirect\\s*\\(\\s*(?:req\\.|nextUrl|next_url|returnUrl|return_url)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Redirecting to a caller-supplied URL turns login and logout flows into phishing trampolines.', 'Allowlist same-site relative paths only.'),
    ('js-math-random-token', 'Token generated with Math.random', 'high', 338, re.compile('(?:token|secret|otp|sessionId|session_id)\\w*\\s*=\\s*Math\\.random\\s*\\('), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Math.random is predictable; generated tokens can be reconstructed by an attacker.', 'Use crypto.randomBytes / crypto.randomUUID for tokens.'),
    ('js-outerhtml-user', 'outerHTML assigned from caller data', 'high', 79, re.compile('\\w+\\.outerHTML\\s*=\\s*(?:req\\.|input|data|user)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Assigning unescaped data to outerHTML parses it as markup — stored/reflected XSS.', 'Set textContent, or sanitise then assign via a vetted sanitizer.'),
    ('go-exec-sh-c', 'Go spawns a shell with -c', 'critical', 78, re.compile('exec\\.Command\\s*\\(\\s*"(?:sh|bash|/bin/sh|/bin/bash)"\\s*,\\s*"-c"'), ('.go',), 'exec.Command("sh", "-c", ...) hands the string to a shell; any interpolation becomes syntax.', 'Run the program directly with an argv slice; no intervening shell.'),
    ('go-listen-no-timeouts', 'HTTP server started without timeouts', 'medium', 400, re.compile('http\\.ListenAndServe\\s*\\('), ('.go',), 'ListenAndServe uses a zero-value Server with no read/write timeouts — slowloris holds connections open indefinitely.', 'Use an http.Server with ReadHeaderTimeout/ReadTimeout/WriteTimeout set.'),
    ('go-sprintf-sql', 'SQL text built with fmt.Sprintf', 'high', 89, re.compile('(?i)Sprintf\\s*\\([^)]*(?:select|insert into|update |delete from)'), ('.go',), 'Sprintf-built SQL concatenates values into the statement instead of binding them.', 'Pass values as query arguments with placeholders.'),
    ('java-runtime-exec-concat', 'Runtime.exec fed a concatenated string', 'critical', 78, re.compile('\\.exec\\s*\\([^)]*\\+'), ('.java',), 'exec(String) tokenises naively and runs through a shell on some platforms; concatenated input becomes commands.', 'Use ProcessBuilder with an argument list; never build command strings.'),
    ('java-objectinputstream', 'Java deserialisation via ObjectInputStream', 'critical', 502, re.compile('new\\s+ObjectInputStream\\s*\\('), ('.java',), 'readObject on untrusted streams reconstructs arbitrary gadget chains — the classic Java deserialisation RCE.', 'Never deserialise untrusted data; use JSON/data formats with explicit mapping.'),
    ('php-file-get-contents-userurl', 'file_get_contents() fetches a caller URL', 'high', 918, re.compile('file_get_contents\\s*\\(\\s*(?:\\$_GET|\\$_POST|\\$_REQUEST|\\$url\\b)'), ('.php',), 'file_get_contents on a caller URL is SSRF, including cloud metadata endpoints.', 'Allowlist hosts and schemes; block private/reserved ranges.'),
    ('php-include-superglobal-path', 'include/require with superglobal input', 'critical', 98, re.compile('(?:include|require)(?:_once)?\\s*\\(?\\s*(?:\\$_GET|\\$_POST|\\$_REQUEST|\\$_COOKIE|\\$_FILES)'), ('.php',), 'Including a caller-chosen path is local/remote file inclusion — code execution.', 'Include fixed paths only; map user choices through an allowlist.'),
    ('rb-uri-open-userurl', 'Ruby open() fetches a caller-supplied URL', 'high', 918, re.compile('(?:URI\\.open|open)\\s*\\(\\s*(?:params|request|cgi\\[)'), ('.rb',), 'URI.open on caller text fetches arbitrary URLs (SSRF) and, with Kernel#open, local files.', 'Parse and allowlist the URL; block private ranges before fetching.'),
    ('dockerfile-latest-base', "Docker base image uses the 'latest' tag", 'medium', 1355, re.compile('(?m)^FROM\\s+[^\\s:]+:latest\\b'), None, "FROM ...:latest rebuilds differently tomorrow than today — unreproducible and unaudited.", 'Pin an exact version (and digest) for every base image.'),
    ('dockerfile-root-user', 'Docker image runs as root by default', 'medium', 269, re.compile('(?m)^USER\\s+(?:root|0)\\s*$'), None, 'Without a USER directive the container process is root; a breakout or app bug lands with full privileges.', 'Create an unprivileged user and add USER <name> before CMD.'),
    ('gha-unpinned-branch-action', 'GitHub Action pinned to a moving branch', 'medium', 1355, re.compile('uses:\\s*[\\w./-]+@(?:master|main|latest|HEAD)\\b'), ('.yml', '.yaml'), 'Branch-pinned actions let whoever pushes to that branch run code in your CI with your secrets.', 'Pin actions to a full commit SHA (optionally with a version comment).'),
    ('gitlab-image-latest', "GitLab CI image uses the 'latest' tag", 'low', 1355, re.compile('image:\\s*[^\\s]+:latest\\b'), ('.yml', '.yaml'), 'A floating image tag means any build can silently change under you.', 'Pin the CI image to an exact version or digest.'),
    ('kube-privileged-container', 'Kubernetes container runs privileged', 'high', 269, re.compile('privileged\\s*:\\s*true'), ('.yaml', '.yml', '.json'), 'privileged:true hands the container host-level device and capability access — node escape territory.', 'Run unprivileged with explicit capabilities dropped (allowPrivilegeEscalation: false).'),
    ('kube-hostnetwork-true', 'Kubernetes pod shares the host network', 'medium', 284, re.compile('hostNetwork\\s*:\\s*true'), ('.yaml', '.yml', '.json'), 'hostNetwork puts the pod on the node network namespace, exposing node-local services.', 'Drop hostNetwork unless the workload truly is a node agent.'),
    ('tf-open-cidr-ingress', 'Terraform opens 0.0.0.0/0 in security rules', 'high', 284, re.compile('cidr_blocks\\s*=\\s*\\[[^\\]]*["\']0\\.0\\.0\\.0/0["\']'), ('.tf',), 'A world-open CIDR on a security group makes the resource reachable from anywhere.', 'Scope CIDRs to the networks that actually need access.'),
    ('tf-public-read-acl', 'Terraform grants public-read ACL', 'high', 284, re.compile('acl\\s*=\\s*["\']public-read["\']'), ('.tf',), 'public-read makes bucket objects world-readable regardless of bucket policy intentions.', 'Use a bucket policy with explicit principals; keep ACLs private.'),
    ('generic-slack-token', 'Slack token committed to source', 'critical', 798, re.compile('xox[bpras]-[0-9A-Za-z-]{10,}'), None, 'A Slack token in source gives anyone here API access to the workspace as that identity.', 'Revoke the token and load it from a secret store.'),
    ('generic-github-token', 'GitHub token committed to source', 'critical', 798, re.compile('gh[pousr]_[A-Za-z0-9]{30,}'), None, 'A GitHub token in source grants repo/API access until it is revoked.', 'Revoke it, use fine-grained short-lived tokens, and keep them in a secret store.'),
    ('generic-sendgrid-key', 'SendGrid API key committed to source', 'high', 798, re.compile('SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}'), None, 'A SendGrid key in source lets anyone send mail as you (and burn quota).', 'Rotate the key and inject it from the environment.'),
    ('generic-db-connection-string', 'Database connection string with password in source', 'high', 798, re.compile('(?:mysql|postgres(?:ql)?|mongodb(?:\\+srv)?)://[^/\\s:]+:[^@\\s]+@'), None, 'A credential-bearing connection string in source is a ready-made database login.', 'Build the DSN from environment variables; rotate the exposed password.'),
    ('py-cryptography-ecb', 'AES used in ECB mode', 'high', 327, re.compile('modes\\.ECB\\s*\\('), ('.py',), 'ECB encrypts identical plaintext blocks identically, leaking structure (the classic ECB penguin).', 'Use an authenticated mode such as GCM, or CBC with a random IV plus HMAC.'),
    ('go-md5-sum', 'MD5 used in Go code', 'medium', 327, re.compile('md5\\.(?:Sum|New)\\s*\\('), ('.go',), 'MD5 is collision-broken; wherever it protects passwords, tokens or signatures it is the wrong tool.', 'Use SHA-256+ for data and argon2/bcrypt for passwords.'),
    ('js-bcrypt-low-rounds', 'bcrypt cost factor below 10', 'medium', 916, re.compile('bcrypt\\.(?:genSaltSync|genSalt|hashSync|hash)\\s*\\(\\s*[0-9]\\b'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A single-digit bcrypt cost is fast enough to brute-force at scale.', 'Use a cost of 12+ (and a slow KDF) for password hashing.'),
    ('generic-default-admin-creds', 'Default admin credentials in code/config', 'high', 798, re.compile('(?i)\\b(?:admin|root|administrator)\\b\\s*[:=]\\s*["\'](?:admin|password|passwd|letmein|changeme)["\']'), None, 'Vendor/default admin passwords are tried by bots within minutes of deployment.', 'Force a unique secret at first boot and disable default accounts.'),
])

# Wave 21: forty more Shield rules (exec/file sinks with caller input, template
# and JWT misuse, Go/Java/PHP/Ruby sinks, Kubernetes/CI/Terraform hardening,
# and more committed-secret shapes). Same tuple shape as above.
_W21_JS = ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs')
RULES.extend([
    ('py-os-exec-userinput', 'os.exec family fed caller input', 'critical', 78, re.compile('os\\.exec[lvp]*\\s*\\([^)]*(?:request\\.|args\\[|input)'), ('.py',), 'os.exec replaces the process with a caller-chosen program; input reaching it is arbitrary code execution.', 'Exec a fixed program with an argv list; never pass caller text as the command.'),
    ('py-shutil-rmtree-user', 'shutil.rmtree on a caller-controlled path', 'high', 73, re.compile('shutil\\.rmtree\\s*\\(\\s*(?:request\\.|args\\[|[^)]*\\bpath\\b)'), ('.py',), 'rmtree() on caller text deletes whatever the path resolves to — including outside your tree.', 'Resolve and require containment under your base directory before deleting.'),
    ('py-glob-user-path', 'glob pattern built from caller input', 'medium', 22, re.compile('glob\\.glob\\s*\\(\\s*(?:request\\.|args\\[)'), ('.py',), 'A caller-supplied glob pattern enumerates arbitrary filesystem paths.', 'Build patterns from fixed components; treat caller values as data, not patterns.'),
    ('py-executescript-user', 'executescript() runs caller SQL text', 'high', 89, re.compile('executescript\\s*\\([^)]*(?:request\\.|args\\[|input)'), ('.py',), 'executescript() runs a whole SQL script; caller text inside it is unrestricted SQL.', 'Run fixed statements with bound parameters only.'),
    ('py-compile-user-source', 'compile() applied to caller source text', 'high', 94, re.compile('(?<![\\w.])compile\\s*\\([^)]*(?:request\\.|args\\[|input)'), ('.py',), 'compile() turns caller text into code objects — the first step of eval-class execution.', 'Parse data with literal parsers; compile only your own fixed source.'),
    ('py-import-user-module', '__import__ of a caller-chosen module', 'high', 94, re.compile('__import__\\s*\\(\\s*(?:request\\.|args\\[|input)'), ('.py',), 'Importing a caller-named module loads and runs arbitrary installed code.', 'Dispatch through a fixed allowlist mapping names to your own imports.'),
    ('py-pandas-read-pickle', 'pandas read_pickle on stored data', 'high', 502, re.compile('read_pickle\\s*\\('), ('.py',), 'read_pickle unpickles: a tampered file executes arbitrary code on load.', 'Store dataframes as parquet/CSV/JSON, never pickle, for anything untrusted.'),
    ('py-requests-no-timeout', 'requests call without a timeout', 'medium', 400, re.compile('requests\\.(?:get|post|put|patch|request)\\s*\\((?![^)]*timeout\\s*=)[^)]*\\)'), ('.py',), 'Without timeout=, a hung upstream hangs your worker forever (slowloris on your own threads).', 'Always pass timeout=(connect, read) to outbound requests.'),
    ('js-fs-readfile-user', 'fs.readFile on a caller-controlled path', 'high', 22, re.compile('readFile\\s*\\(\\s*(?:req\\.|path\\.join\\s*\\([^)]*(?:req\\.|params|query))'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Reading a caller-named path serves files outside your intended directory.', 'Resolve against an allowlisted base directory and reject escapes.'),
    ('js-fs-unlink-user', 'fs.unlink/rm on a caller-controlled path', 'medium', 73, re.compile('(?:unlink|rm)\\s*\\(\\s*(?:req\\.|params|path\\.join\\s*\\([^)]*req\\.)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Deleting a caller-named path removes arbitrary files the server can reach.', 'Own the path server-side; validate containment before unlink/rm.'),
    ('js-sendfile-user', 'res.sendFile with a caller path', 'high', 22, re.compile('sendFile\\s*\\(\\s*(?:req\\.|params|query)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'sendFile on caller text serves any readable file by absolute or relative path.', 'Map ids to fixed files server-side; check containment under your public root.'),
    ('js-settimeout-string-user', 'setTimeout/setInterval fed caller code text', 'medium', 95, re.compile('set(?:Timeout|Interval)\\s*\\(\\s*(?:req\\.|body|input)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'String form of setTimeout is eval: caller text becomes scheduled code.', 'Always pass a function reference, never a string.'),
    ('js-ws-server-no-verify', 'WebSocket server without origin verification', 'medium', 1385, re.compile('WebSocketServer\\s*\\(\\s*\\{(?![^}]*verifyClient)[^}]*\\}'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'Without verifyClient, any website can open a socket to your server (CSWSH) with ambient browser credentials.', 'Add verifyClient to check Origin and authenticate the upgrade request.'),
    ('js-mongo-collection-user', 'Mongo collection chosen by caller input', 'high', 89, re.compile('collection\\s*\\(\\s*(?:req\\.|params|query)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'A caller-named collection reaches data sets your handlers never intended to expose.', 'Fix collection names in code; map caller ids through an allowlist.'),
    ('js-jwt-sign-none', 'JWT signed with algorithm none', 'critical', 347, re.compile('jwt\\.sign\\s*\\([^)]*algorithm\\s*:\\s*["\']none["\']'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), "Signing with alg 'none' produces unsigned tokens anyone can forge.", 'Sign with HS256/RS256 and a real secret; reject none at verify time too.'),
    ('js-handlebars-noescape', 'Handlebars compiled with noEscape', 'high', 79, re.compile('noEscape\\s*:\\s*true'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'noEscape disables HTML escaping so {{value}} renders raw markup — stored XSS by configuration.', 'Remove noEscape; escape output by default and sanitise rich text explicitly.'),
    ('go-io-copy-body-unlimited', 'io.Copy drains a request body without a limit', 'medium', 400, re.compile('io\\.Copy\\s*\\([^,]+,\\s*[^)]*(?:Body|Request)'), ('.go',), 'An unbounded io.Copy from a request body lets one upload fill your disk/memory (body-size DoS).', 'Wrap the body in io.LimitReader (or http.MaxBytesReader) before copying.'),
    ('go-template-html-user', 'template.HTML wraps a dynamic string', 'high', 79, re.compile('template\\.HTML\\s*\\('), ('.go',), 'template.HTML marks a string as pre-sanitised markup; if it carries user data, html/template will not escape it.', 'Pass strings as data and let context-aware escaping handle them.'),
    ('go-exec-command-user', 'exec.Command program taken from input', 'high', 78, re.compile('exec\\.Command\\s*\\(\\s*(?:req\\.|input|user\\w*)'), ('.go',), 'Running a caller-named program is remote code execution by design.', 'Hard-code the program; pass caller values as arguments only.'),
    ('go-mathrand-token', 'Security-shaped value from math/rand', 'medium', 338, re.compile('(?:token|secret|session)\\w*\\s*:?=\\s*rand\\.'), ('.go',), 'math/rand is a predictablePRNG; tokens drawn from it can be reconstructed.', 'Use crypto/rand for tokens, keys and session ids.'),
    ('java-scriptengine-eval', 'ScriptEngine.eval() executes script text', 'critical', 94, re.compile('\\.eval\\s*\\(\\s*(?:new\\s+FileReader|req|input|code)'), ('.java',), 'ScriptEngine.eval runs script source; on caller text it is direct code execution.', 'Remove scripting engines from request paths; use fixed dispatch logic.'),
    ('java-defineclass-dynamic', 'defineClass loads bytecode at runtime', 'high', 94, re.compile('defineClass\\s*\\('), ('.java',), 'defineClass instantiates bytecode supplied at runtime — whoever supplies bytes owns the JVM.', 'Load only your own application classes; never define classes from data.'),
    ('java-secretkeyspec-literal', 'SecretKeySpec built from a string literal', 'high', 798, re.compile('SecretKeySpec\\s*\\(\\s*["\']'), ('.java',), 'A hard-coded key string in source is a published key.', 'Load keys from a KMS/secret store; rotate the exposed literal.'),
    ('php-parse-str-superglobal', 'parse_str() on superglobal input', 'high', 926, re.compile('parse_str\\s*\\(\\s*(?:\\$_GET|\\$_POST|\\$_REQUEST)'), ('.php',), 'parse_str() without a result array writes variables into local scope — overwriting your own variables with caller values.', 'Always parse into an explicit array and pick fields yourself.'),
    ('php-extract-superglobal', 'extract() on superglobal input', 'high', 1004, re.compile('extract\\s*\\(\\s*(?:\\$_GET|\\$_POST|\\$_REQUEST|\\$_COOKIE)'), ('.php',), 'extract() imports caller keys as variables, overwriting locals (including security flags).', 'Never extract request data; read fields explicitly.'),
    ('php-file-put-userpath', 'file_put_contents() to a caller path', 'high', 73, re.compile('file_put_contents\\s*\\(\\s*(?:\\$_GET|\\$_POST|\\$_REQUEST)'), ('.php',), 'Writing to a caller-named path overwrites arbitrary files (webshell planting included).', 'Generate storage paths server-side under a fixed directory.'),
    ('rb-system-userinput', 'system() called with caller input', 'high', 78, re.compile('system\\s*\\(\\s*(?:params|request)'), ('.rb',), 'system() with caller text runs shell commands built from that text.', 'Exec a fixed program with an argv array (system(*array)).'),
    ('rb-redirect-params', 'redirect_to a caller-supplied target', 'medium', 601, re.compile('redirect_to\\s+(?:params|request)'), ('.rb',), 'Redirecting to a caller URL turns your domain into a phishing trampoline.', 'Allowlist same-site relative targets only.'),
    ('kube-automount-sa-token', 'Pod automounts its service-account token', 'low', 269, re.compile('automountServiceAccountToken\\s*:\\s*true'), ('.yaml', '.yml', '.json'), 'Mounting the SA token into every pod lets a compromised pod call the Kubernetes API with its identity.', 'Set automountServiceAccountToken: false unless the pod calls the API.'),
    ('docker-apk-add-cache', 'apk add without --no-cache', 'medium', 1355, re.compile('apk\\s+add\\s+(?!--no-cache)'), None, 'apk add without --no-cache leaves the package index layer in the image and installs unpinned versions.', 'Use apk add --no-cache and pin versions.'),
    ('w21-gha-permissions-write-all', 'GitHub Actions token granted write-all', 'high', 285, re.compile('permissions\\s*:\\s*write-all'), ('.yml', '.yaml'), 'write-all hands the workflow token write access to the whole repository.', 'Scope permissions per job to the minimum (contents: read by default).'),
    ('w21-gha-pull-request-target', 'Workflow triggers on pull_request_target', 'medium', 829, re.compile('pull_request_target'), ('.yml', '.yaml'), 'pull_request_target runs with base-repo secrets in a privileged context; checking out PR code there is RCE.', 'Never checkout/execute PR code under pull_request_target; split privileged steps.'),
    ('tf-ebs-unencrypted', 'Terraform resource with encryption disabled', 'medium', 311, re.compile('encrypted\\s*=\\s*false'), ('.tf',), 'encrypted = false stores data unencrypted at rest.', 'Set encrypted = true (with a managed KMS key) for volumes and snapshots.'),
    ('w21-env-example-real-secret', 'Real-looking secret in an example env file', 'high', 798, re.compile('(?i)(?:secret|api[_-]?key|password|token)\\s*=\\s*["\']?[A-Za-z0-9_\\-]{12,}'), ('.example',), 'Example files get committed and shared; a real-shaped value in one is a leaked credential.', 'Use obvious placeholders like changeme/example; keep real values in a secret store.'),
    ('generic-npm-token', 'npm access token committed to source', 'critical', 798, re.compile('npm_[A-Za-z0-9]{36}'), None, 'An npm token in source publishes packages as you until revoked.', 'Revoke it and use short-lived provenance/OIDC publishing.'),
    ('generic-pypi-token', 'PyPI API token committed to source', 'high', 798, re.compile('pypi-[A-Za-z0-9_-]{50,}'), None, 'A PyPI token in source can upload malicious releases under your project name.', 'Revoke the token; prefer trusted publishing (OIDC) for releases.'),
    ('generic-azure-storage-key', 'Azure storage account key in source', 'high', 798, re.compile('AccountKey=[A-Za-z0-9+/=_-]{40,}'), None, 'An Azure storage key in source grants full data-plane access to the account.', 'Rotate the key and access storage via managed identity/short-lived SAS.'),
    ('generic-sshpass-password', 'sshpass with a password on the command line', 'high', 798, re.compile('sshpass\\s+-p\\s+["\']?[^\\s"\']+'), None, 'sshpass -p exposes the password in the process list and in shell history/scripts.', 'Use key-based auth (ssh -i) or a secret agent; never inline passwords.'),
    ('js-express-trust-proxy', 'Express trust proxy enabled', 'medium', 285, re.compile('trust\\s+proxy[^;\\n]{0,40}true'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'trust proxy makes Express believe X-Forwarded-For from anyone, spoofing IPs behind rate limits and audit logs.', 'Only trust proxy when behind a known proxy, and enumerate its hops.'),
    ('js-express-cors-default-open', 'Express CORS enabled with defaults', 'medium', 942, re.compile('(?:app|router)\\.use\\(\\s*cors\\(\\s*\\)\\s*\\)'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'cors() with defaults reflects any origin — fine for public APIs, data-leaking for credentialed/internal ones.', 'Configure explicit origins, especially when credentials are involved.'),
])

# Wave 21 (gap closure from the deliberate-loophole run): shapes the existing
# rules missed — variable-form urlopen, literal ../ opens, random.choice
# token building, HMAC-SHA1, == on fetched secrets, getoutput, SQL text
# concatenation assigned before execution, and credential dicts.
RULES.extend([
    ('py-urlopen-variable-url', 'urllib urlopen() called on a variable URL', 'high', 918, re.compile(r'urlopen\s*\(\s*[a-z_]*?(?:url|uri|target|endpoint|link)\w*\s*[,)]'), ('.py',), 'Fetching a URL held in a variable is SSRF unless the value was allowlist-validated first.', 'Validate against an allowlist of hosts before urlopen; never fetch caller-supplied URLs.'),
    ('py-open-dotdot-literal', 'open() with a literal ../ path', 'medium', 22, re.compile(r'open\s*\(\s*["\'][^"\']*\.\./'), ('.py',), 'A hard-coded ../ path reaches outside the directory the code appears to work in — and invites edits that widen it.', 'Anchor paths under one base directory and resolve before opening.'),
    ('py-random-choice-token', 'Token built char-by-char with random.choice', 'high', 338, re.compile(r'join\s*\(\s*random\.choice\s*\('), ('.py',), 'random.choice uses the predictable Mersenne Twister PRNG — tokens built this way can be reconstructed.', 'Use secrets.choice / secrets.token_urlsafe for tokens and codes.'),
    ('py-hmac-sha1', 'HMAC instantiated with SHA1', 'medium', 347, re.compile(r'hmac\.new\s*\([^)]*sha1'), ('.py',), 'HMAC-SHA1 is not broken today, but SHA1 is deprecated everywhere else; new MACs should not choose it.', 'Use HMAC-SHA256 (or BLAKE2-based MACs) for new signatures.'),
    ('py-secret-eq-fetchcompare', 'Secret compared with == after a request fetch', 'high', 347, re.compile(r'(?:\.get\(\s*["\'][^"\']*(?:sig|token|secret|password|api[_-]?key)[^"\']*["\']\s*\)\s*==|==\s*\w*(?:sig|token|secret|password)\w*)'), ('.py',), '== on secrets short-circuits per character, leaking the value through timing.', 'Compare secrets with hmac.compare_digest (constant-time).'),
    ('py-subprocess-getoutput', 'subprocess.getoutput/getstatusoutput (shell helpers)', 'high', 78, re.compile(r'subprocess\.get(?:status)?output\s*\('), ('.py',), 'getoutput() always runs through a shell — no argv-list safety is possible.', 'Use subprocess.run with an argv list and shell=False.'),
    ('py-sql-text-concat', 'SQL text built by string concatenation', 'high', 89, re.compile(r'(?i)["\']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\n]*["\']\s*\+'), ('.py',), 'Concatenating SQL text lets values rewrite the query structure — classic SQL injection, even before execute().', 'Use parameterised queries (%s / ?) with bound values.'),
    ('generic-credential-dict', 'Hard-coded credential pair in a dict literal', 'high', 798, re.compile(r'["\'](?:admin|root|superuser|password)["\']\s*:\s*["\'][^"\']+["\']'), None, 'A username:password pair written in source is a published credential.', 'Load credentials from a secret store/env and hash stored passwords with bcrypt/scrypt/argon2.'),
])

# Wave 22: gap rules — shapes verified absent from the 488-rule catalogue
# (Django ALLOWED_HOSTS, XML fromstring on request bodies, variable-mediated
# path joins, .format() SQL, secret logging, RDS/ IAM Terraform exposure,
# compose plaintext DB passwords, branch/major-only CI pins done right,
# PHP include/create_function, ERB on user input, Slack webhook URLs,
# C buffer functions, COPY .env into images, unpinned k8s :latest images,
# client-side Supabase service-role keys, predictable dotnet Random).
RULES.extend([
    ('py-django-allowed-hosts-star', 'Django ALLOWED_HOSTS accepts any host', 'high', 20, re.compile(r'ALLOWED_HOSTS\s*=\s*\[[^\]]*["\']\*["\']'), ('.py',), 'ALLOWED_HOSTS = ["*"] disables Django Host-header validation, enabling cache poisoning and password-reset poisoning.', 'List your real hostnames explicitly.'),
    ('py-et-fromstring-request', 'XML parsed from a request body with ElementTree', 'low', 611, re.compile(r'(?:ET|ElementTree)\.fromstring\s*\(\s*request\.'), ('.py',), 'Parsing raw request XML is only safe by accident of defaults; entity-expansion (“billion laughs”) and parser swaps are classic regressions. defusedxml lxml is the hardened path.', 'Parse untrusted XML with defusedxml, or validate against a schema first.'),
    ('py-open-pathjoin-var', 'open() on a path joined from a variable', 'medium', 22, re.compile(r'open\s*\(\s*(?:os\.path\.join|Path\s*\()\s*\([^)]*,\s*[a-z_][\w.]*\s*\)'), ('.py',), 'A variable joined into a path and opened can escape the intended directory when the variable carries ../ or an absolute path.', 'Resolve the result and require it to stay under your base directory (Path.resolve().is_relative_to(base)).'),
    ('py-sql-format-execute', 'execute() called on a .format()-built string', 'high', 89, re.compile(r'execute\s*\([^)]*\.format\s*\('), ('.py',), 'str.format() splicing values into SQL text is injection even though it looks cleaner than concatenation.', 'Use bound parameters (%s / ?) — never build SQL text from values.'),
    ('py-log-secret-print', 'Secret-looking value printed or logged', 'medium', 532, re.compile(r'(?:print|log(?:ger)?\.(?:info|debug|warning|error|exception))\s*\([^)]*\b(?:password|passwd|secret|token|api[_-]?key)\b'), ('.py',), 'Secrets written to logs/stdout end up in log files, CI output and shipped diagnostics — a copy of the credential in every aggregator.', 'Log identifiers and lengths, never the secret value itself.'),
    ('tf-rds-publicly-accessible', 'RDS instance publicly accessible', 'high', 200, re.compile(r'publicly_accessible\s*=\s*true'), ('.tf',), 'publicly_accessible = true gives the database a public endpoint reachable from the internet.', 'Keep databases private (no public IP); reach them from inside the VPC only.'),
    ('tf-iam-wildcard-action', 'IAM policy grants every action ("*")', 'high', 284, re.compile(r'(?i)(?:actions?|Action)\s*[:=]\s*(\[\s*)?["\']\*["\']'), ('.tf', '.json'), 'Action "*" is a master key: any compromised workload holding it can do anything in the account.', 'Scope actions to the specific services and verbs the workload needs.'),
    ('docker-compose-plaintext-db-password', 'Database password hard-coded in a compose file', 'medium', 798, re.compile(r'(?:MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD|MONGODB_PASSWORD|DB_PASSWORD)\s*[:=]\s*["\']?[^\s"\']+'), ('.yml', '.yaml'), 'Compose files are committed and shared; a plaintext DB password in one is a published credential (and the DB port is usually bound nearby).', 'Inject passwords from the environment/secret store; never commit them.'),
    ('w22-gha-major-pin', 'GitHub Action pinned only to a major-version tag', 'low', 1355, re.compile(r'uses:\s*[\w.-]+/[\w.-]+@v\d+(?=[ \t]*(?:#.*)?(?:\n|$))'), ('.yml', '.yaml'), 'A major-version tag (@v4) is mutable: the action owner can silently change what your CI runs tomorrow. Branch pins are worse; SHA pins are the fix.', 'Pin actions to a full commit SHA (with the version as a comment).'),
    ('php-include-superglobal', 'PHP include/require of superglobal input', 'critical', 98, re.compile(r'include(?:_once)?\s*\(?\s*\$_|require(?:_once)?\s*\(?\s*\$_'), ('.php',), 'Including a file named by the request is local file inclusion → remote code execution with one parameter.', 'Include only fixed paths from your own code; never from request data.'),
    ('rb-erb-user-input', 'ERB template built from caller input', 'high', 94, re.compile(r'ERB\.new\s*\([^)]*(?:params|request)'), ('.rb',), 'ERB.new() compiles the string as Ruby; caller text inside it executes as code in your process.', 'Render templates from fixed strings; pass caller values as data bindings only.'),
    ('generic-slack-webhook-url', 'Slack webhook URL committed to source', 'high', 798, re.compile(r'hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+'), None, 'A webhook URL in source lets anyone spam/post to your Slack channels and exfiltrate through them until rotated.', 'Keep webhook URLs in secrets/env and rotate this one.'),
    ('c-unsafe-buffer-funcs', 'Unbounded C string functions (strcpy/sprintf/gets…)', 'medium', 120, re.compile(r'\b(?:strcpy|strcat|sprintf|vsprintf|gets|alloca)\s*\('), ('.c', '.cpp', '.cc', '.cxx', '.h', '.hpp'), 'These functions write without length checks; overflow of a stack/heap buffer is the classic C memory-corruption primitive.', 'Use the _s variants (strcpy_s, snprintf) or length-checked APIs, and ban gets outright.'),
    ('docker-copy-env', 'Dockerfile copies an .env file into the image', 'medium', 200, re.compile(r'(?m)^(?:COPY|ADD)\s+[^\n]*\.env\b(?![^\n]*(?:example|sample|template))'), None, 'COPY .env bakes your secrets into an image layer that anyone with the image can extract — .dockerignore does not help once copied.', 'Inject configuration at runtime (env/secrets); keep .env out of the build context entirely.'),
    ('kube-image-latest-tag', 'Container image pinned to :latest', 'low', 1355, re.compile(r'image:\s*\S+:latest\b'), ('.yaml', '.yml'), ':latest is a moving target: deploys become non-reproducible and a bad push rolls out silently to the whole cluster.', 'Pin images to an immutable tag or digest.'),
    ('js-supabase-service-key-client', 'Supabase service-role key used in client code', 'high', 798, re.compile(r'createClient\s*\([^)]*service_role|SUPABASE_SERVICE(?:_ROLE)?_KEY\s*[:=]'), ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'), 'The service-role key bypasses Row Level Security entirely; in browser/bundled code it is public to every visitor.', 'Use the anon key client-side with RLS policies; keep service-role only on your server.'),
    ('dotnet-random-token', 'Security-shaped value drawn from System.Random', 'medium', 338, re.compile(r'(?i)(?:token|secret|session|password)\w*\s*=.*new\s+Random\s*\('), ('.cs',), 'System.Random is a predictable PRNG (seeded from the clock in older runtimes); tokens drawn from it can be reconstructed.', 'Use RandomNumberGenerator for tokens, keys and codes.'),
])


# Wave 23: Go http.Dir on a non-literal root (every other stack's static-root
# analogue already has a rule; Go's was missing).
RULES.append(
    ('go-http-dir-userroot', 'http.Dir serves a variable-chosen root', 'high', 22,
     re.compile(r'''http\.Dir\s*\(\s*(?!["'])[a-zA-Z_]'''), ('.go',),
     'http.Dir(root) serves every file under root; when root comes from a variable or request value, arbitrary directories become web-readable.',
     'Fix the served root in code and map requests to files under it explicitly (http.FileServerFS with a fixed FS).'))

# Wave 24: eight verified-absent Shield shapes (Flask-WTF CSRF off, Django
# CORS allow-all, aiohttp ssl=False, credentialed DB URIs, JPA native-query
# concatenation, PDO exec of a variable, Rails interpolated SQL, EF
# FromSqlRaw interpolation).
RULES.extend([
    ('py-wtf-csrf-off', 'Flask-WTF CSRF protection switched off', 'high', 352, re.compile(r'WTF_CSRF_ENABLED\s*=\s*False'), ('.py',), 'Disabling Flask-WTF CSRF globally unprotects every form in the app from cross-site request forgery.', 'Leave WTF_CSRF_ENABLED on; exempt single endpoints explicitly only where a token header is checked instead.'),
    ('py-django-cors-allow-all', 'Django CORS allows every origin', 'medium', 942, re.compile(r'CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True'), ('.py',), 'CORS_ALLOW_ALL_ORIGINS lets any website call your API from a browser with the visitor\u2019s ambient credentials where cookies are involved.', 'Allowlist the origins that should call the API.'),
    ('py-aiohttp-ssl-off', 'aiohttp TLS verification disabled', 'high', 295, re.compile(r'TCPConnector\s*\([^)]*ssl\s*=\s*False'), ('.py',), 'ssl=False on the aiohttp connector disables certificate verification for every request through it — a silent MITM window.', 'Remove ssl=False; fix the trust store if a private CA is involved.'),
    ('generic-db-uri-password', 'Database connection URI with embedded password', 'medium', 798, re.compile(r'(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:\'"]+:[^/\s@\'"]+@'), None, 'A credentialed connection URI in source is a published database password — including in docs and examples that get copied into real config.', 'Load URIs from the environment/secret store; rotate any password that was ever committed.'),
    ('java-jpa-native-concat', 'JPA native query built by concatenation', 'high', 89, re.compile(r'createNativeQuery\s*\([^)]*\+'), ('.java',), 'A native SQL string with + spliced values is injectable SQL, bypassing every ORM safeguard.', 'Use createNativeQuery with setParameter() bind variables only.'),
    ('php-pdo-exec-var', 'PDO exec/query called with a variable', 'medium', 89, re.compile(r'(?:->exec|->query)\s*\(\s*\$'), ('.php',), 'PDO exec()/query() with a variable runs whatever string the variable holds — and PDO::query cannot bind parameters, so this pattern is injection-prone by construction.', 'Use prepared statements (prepare + execute with bindings) for anything containing external values.'),
    ('rb-ar-interp-sql', 'ActiveRecord query string interpolates Ruby', 'high', 89, re.compile(r'(?:\.where|\.order|find_by_sql|\.having)\s*\(?\s*["\'][^"\']*#\{'), ('.rb',), 'A double-quoted SQL fragment with #{…} splices Ruby values straight into the query text — classic SQL injection.', 'Use bind parameters: where("col = ?", value) and sanitized order clauses.'),
    ('cs-ef-fromsqlraw-interp', 'EF Core raw SQL built by interpolation', 'high', 89, re.compile(r'FromSqlRaw\s*\(\s*\$["\']|FromSql\s*\(\s*\$["\']'), ('.cs',), 'FromSqlRaw with an interpolated ($) string concatenates values into SQL instead of binding them.', 'Use FromSqlInterpolated (which parameterizes) or explicit SqlParameter values.'),
])
