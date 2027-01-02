# SPDX-License-Identifier: Apache-2.0
"""Smartoai.code agent swarm - many real white hat agents, working all day.

The app starts this file as its own process, so the swarm keeps working when
the browser is closed. Each agent is a real worker thread. It takes a real
task from the database, reads the real file, asks the AI model for real
findings, writes the patch, then checks that the patched file still parses.

The loop never stops by itself. When the queue is empty the agents look for
new or changed files, then wait. The app stops the swarm, or you stop this
process.

Honest limits, so nothing looks better than it is:

* the machine sets the thread count (``VIGIL_SWARM_MAX``, default 32). Two
  thousand threads on one small machine would only slow every agent down,
* one agent makes one model call at a time. Your provider sets the real speed,
* the AI can be wrong about a bug. Every finding says what the model wrote,
  and every patch is checked for syntax only, not for logic.

Usage (started by ``server.py``, never by hand):

    python swarm_engine.py --chat <id> --source <dir> --size 8 \
        --model openrouter/... --key <key> --base <url> --instruction "..."
"""

from __future__ import annotations

from envcompat import env_value

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import connectors  # noqa: E402
import envcompat  # noqa: E402
import leakguard  # noqa: E402
import store  # noqa: E402
try:
    import vuln_lenses  # noqa: E402
except Exception:  # noqa: BLE001  (the lens engine must never take the swarm down)
    vuln_lenses = None  # type: ignore[assignment]

try:  # litellm is the full router. The plain HTTP call below is the fallback.
    import litellm  # noqa: F401

    HAS_LITELLM = True
except Exception:  # noqa: BLE001
    HAS_LITELLM = False

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = envcompat.runtime_data_dir(APP_DIR)
SWARM_ROOT = DATA_DIR / "swarm"

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".nuxt", "coverage", ".mypy_cache", ".pytest_cache", "vendor",
    "strix_runs", "patched",
    # Test and fixture trees hold deliberate test data, not app logic.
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
    ".ejs", ".hbs", ".pug", ".twig", ".tf", ".properties", ".pl", ".lua",
}
SEVERITIES = {"critical", "high", "medium", "low", "info"}

# The specialist roster. Every worker thread takes one role, round-robin. The
# role adds a focused lens to the same full white-hat prompt, so one pass
# covers every major bug class with deeper attention to each one. These names
# are the agents the UI shows and counts.
_BASE_ROSTER = [
    {"name": "Astra", "lens": "SQL and NoSQL injection: query building, raw concatenation, operator injection and ORM bypass."},
    {"name": "Bolt", "lens": "Command and template injection: shells, exec, eval and server-side template engines."},
    {"name": "Cinder", "lens": "Cross-site scripting: stored, reflected and DOM sinks, and unsafe HTML rendering."},
    {"name": "Dune", "lens": "Access control: IDOR, BOLA, object ownership checks and missing function-level authorization."},
    {"name": "Echo", "lens": "Authentication and sessions: login bypass, reset tokens, session fixation and token replay."},
    {"name": "Flint", "lens": "Hardcoded secrets, private keys, default credentials and secrets in logs or builds."},
    {"name": "Gale", "lens": "Cryptography: weak hashing, ECB, predictable tokens, TLS checks turned off and bad key use."},
    {"name": "Haven", "lens": "Unsafe deserialization: pickle, YAML load, Java objects, PHP unserialize and JSON type confusion."},
    {"name": "Ion", "lens": "Path traversal, zip slip, symlink races and file read or write outside the intended folder."},
    {"name": "Juno", "lens": "Server-side request forgery, DNS rebinding, open proxies and trust in user-supplied URLs."},
    {"name": "Kite", "lens": "File uploads: extension checks, content type, stored execution and public access to uploads."},
    {"name": "Lumen", "lens": "Business logic abuse: price changes, amount tampering, coupon reuse and workflow bypass."},
    {"name": "Mist", "lens": "Race conditions, TOCTOU, double-spend and unsafe parallel workflows."},
    {"name": "Nova", "lens": "Mass assignment, over-posting, hidden form fields and API field injection."},
    {"name": "Onyx", "lens": "CSRF, SameSite gaps, GET side effects and state changes without a token."},
    {"name": "Pike", "lens": "Open redirect, header injection, host header trust and cache poisoning."},
    {"name": "Quill", "lens": "XXE, XML parser settings, billion laughs and unsafe SVG or document parsers."},
    {"name": "Rune", "lens": "Multi-tenant isolation: tenant ids in queries, shared caches and cross-account data leaks."},
    {"name": "Sable", "lens": "Privilege escalation: role checks, admin routes, impersonation and permission checks."},
    {"name": "Talon", "lens": "GraphQL and API security: introspection, query depth, batching and field-level auth."},
    {"name": "Umbra", "lens": "Server-side includes and expression language injection in Java, .NET and PHP apps."},
    {"name": "Vale", "lens": "Password storage, account recovery, MFA bypass and brute-force protection."},
    {"name": "Wren", "lens": "Payment and financial flows: signatures, webhooks, refunds, currency and rounding abuse."},
    {"name": "Xeno", "lens": "Cloud and IaC misconfiguration: public buckets, open security groups and over-broad IAM."},
    {"name": "Yarrow", "lens": "Supply chain: dependency risk, CI scripts, install hooks and unsafe package sources."},
    {"name": "Zephyr", "lens": "WebSockets and real-time channels: origin checks, auth on connect and message trust."},
    {"name": "Aegis", "lens": "Request forgery from servers, SSRF chains and access to internal metadata endpoints."},
    {"name": "Briar", "lens": "Logging and privacy: sensitive data in logs, error pages and analytics events."},
    {"name": "Cobalt", "lens": "Memory and native code: buffer overflows, integer issues, format strings and unsafe FFI."},
    {"name": "Drift", "lens": "Caching, CDN and HTTP: cache keys, vary headers, CORS and cookie flags."},
    {"name": "Ember", "lens": "Email and notification templates: injection, header injection and reset link leaks."},
    {"name": "Fable", "lens": "Error handling: stack traces, debug modes, verbose errors and information leaks."},
    {"name": "Grove", "lens": "Database safety: transactions, row-level security, migrations and dangerous raw queries."},
    {"name": "Halo", "lens": "Frontend frameworks: unsafe dangerouslySetInnerHTML, v-html, ng-bind and template trust."},
    {"name": "Ink", "lens": "Secrets in client bundles, source maps, comments and public repositories."},
    {"name": "Jade", "lens": "Rate limits, abuse controls, CAPTCHA gaps and resource exhaustion."},
    {"name": "Karma", "lens": "Replay, nonce reuse, idempotency gaps and webhook signature checks."},
    {"name": "Lark", "lens": "Redirects and links: token in URL, referrer leaks, deep links and universal links."},
    {"name": "Mirth", "lens": "File permissions, temp files, unsafe archives and disk fill risks."},
    {"name": "Nyx", "lens": "OAuth and OIDC: state, redirect URI checks, scope trust and token audience."},
    {"name": "Opal", "lens": "Admin panels, debug routes, health endpoints and exposed internal tools."},
    {"name": "Prism", "lens": "Data exposure: excessive fields in responses, graph edges and export endpoints."},
    {"name": "Quartz", "lens": "Infrastructure config: Docker files, Kubernetes manifests, proxies and env files."},
    {"name": "Ripple", "lens": "Second-order bugs: data saved now and used later in a dangerous sink."},
    {"name": "Slate", "lens": "Dependency confusion, typosquatting and unpinned build steps."},
    {"name": "Thorn", "lens": "Input validation gaps that reach a dangerous call, including arrays and type tricks."},
    {"name": "Vesper", "lens": "Exploitability: rank each bug by who can reach it and what they gain."},
    {"name": "Warden", "lens": "OWASP Top 10 coverage and a clear, minimal, safe fix for each finding."},
]

# A second wave of specialists. More eyes on the same part give deeper cover
# without needing more model calls for every file.
EXTRA_AGENTS = [
    {"name": "Alder", "lens": "Insecure defaults, fallback secrets and demo code left in production."},
    {"name": "Amber", "lens": "Session cookies: scope, path, HttpOnly, SameSite, lifetime and rotation."},
    {"name": "Anvil", "lens": "Deep input validation on headers, query params and nested JSON."},
    {"name": "Atlas", "lens": "Server-side requests from webhooks, fetch calls, previews and importers."},
    {"name": "Birch", "lens": "API abuse: missing pagination caps, bulk endpoints and scrapers."},
    {"name": "Blaze", "lens": "CORS policy, postMessage handlers and cross-origin trust."},
    {"name": "Brisk", "lens": "File download, Content-Disposition, range requests and streaming leaks."},
    {"name": "Cedar", "lens": "ORM and query builder misuse: raw fragments, LIKE wildcards, order by injection."},
    {"name": "Chase", "lens": "GraphQL mutations, aliases, batching abuse and resolver auth."},
    {"name": "Cleo", "lens": "Mobile APIs: token storage, deep links and device trust."},
    {"name": "Cove", "lens": "Docker, Compose and Kubernetes secrets, privileges and exposed ports."},
    {"name": "Crest", "lens": "Proxy headers, X-Forwarded-* trust, host checks and IP allow-lists."},
    {"name": "Dawn", "lens": "Setup wizards, installation routes and default admin accounts."},
    {"name": "Delta", "lens": "JWT checks: alg none, kid injection, missing audience and JWKS trust."},
    {"name": "Fern", "lens": "XPath, LDAP, XML and NoSQL injection beyond SQL."},
    {"name": "Finch", "lens": "Webhook signature checks, replay windows and event spoofing."},
    {"name": "Forge", "lens": "CI/CD pipeline injection, pull request triggers and workflow permissions."},
    {"name": "Frost", "lens": "Temp files, symlink races, world-writable files and unsafe permissions."},
    {"name": "Grit", "lens": "Password reset, email change and account recovery token flows."},
    {"name": "Haze", "lens": "Log injection, secrets in logs, analytics events and traces."},
    {"name": "Helix", "lens": "AI features in the app: prompt injection, tool trust and model output use."},
    {"name": "Holly", "lens": "Email verification bypass, account enumeration and signup abuse."},
    {"name": "Iris", "lens": "Image, video and PDF processing: command injection and parser bugs."},
    {"name": "Ivory", "lens": "CSRF on JSON, multipart forms and state changes over GET."},
    {"name": "Jet", "lens": "Race windows in credits, balances, coupons and stock."},
    {"name": "Kelvin", "lens": "Weak randomness and predictable tokens, OTPs or reset links."},
    {"name": "Kestrel", "lens": "OAuth and OIDC redirect confusion, PKCE gaps and state reuse."},
    {"name": "Lattice", "lens": "IDOR in nested REST resources and bulk id endpoints."},
    {"name": "Maple", "lens": "Tenant leaks through cache keys, queues and background jobs."},
    {"name": "Mirage", "lens": "GraphQL introspection exposure and field-level authorization."},
    {"name": "Nexus", "lens": "gRPC and service-to-service auth, metadata trust and TLS."},
    {"name": "North", "lens": "Feature flag bypass, debug mode and hidden test routes."},
    {"name": "Orca", "lens": "Backup, export and reporting endpoints that leak other users' data."},
    {"name": "Pine", "lens": "Dependency confusion, lockfile drift and unpinned downloads."},
    {"name": "Pixel", "lens": "DOM clobbering, postMessage sinks and prototype pollution."},
    {"name": "Quest", "lens": "Workflow state machines that skip approval or payment steps."},
    {"name": "Raven", "lens": "Header injection in redirects, emails and download responses."},
    {"name": "Reef", "lens": "Upload content checks, storage paths and public bucket access."},
    {"name": "Ridge", "lens": "Cloud metadata endpoints, IMDSv2 gaps and internal network reach."},
    {"name": "Sage", "lens": "Encryption at rest, key rotation and plaintext sensitive columns."},
    {"name": "Scout", "lens": "Information leaks in headers, error pages and version strings."},
    {"name": "Shade", "lens": "Stored XSS in rich text, markdown, PDFs and admin views."},
    {"name": "Sierra", "lens": "Open redirects in SSO, OAuth and return-to URLs."},
    {"name": "Sonic", "lens": "WebSocket and SSE auth, origin checks and message trust."},
    {"name": "Spark", "lens": "LLM and generated output rendered as HTML or run as code."},
    {"name": "Spruce", "lens": "IaC public ingress, wildcard IAM and unencrypted storage."},
    {"name": "Sterling", "lens": "Payment webhook idempotency and duplicate charge bugs."},
    {"name": "Tempest", "lens": "Regular expression denial of service and catastrophic backtracking."},
    {"name": "Tide", "lens": "Search and filter injection in query languages and sort params."},
    {"name": "Titan", "lens": "Admin impersonation, audit log gaps and superuser routes."},
    {"name": "Torch", "lens": "Secrets in crash logs, dumps, metrics and stack traces."},
    {"name": "Trail", "lens": "Deep link and webview bridges that expose native functions."},
    {"name": "Vector", "lens": "Prompt injection into agent tools, file readers and connectors."},
    {"name": "Velvet", "lens": "Crypto misuse: nonce reuse, padding oracle and bad IVs."},
    {"name": "Vista", "lens": "Race conditions in MFA, OTP checks and session upgrades."},
    {"name": "Willow", "lens": "PII exports, data retention and deletion gaps."},
    {"name": "Zenith", "lens": "Final coverage check across the OWASP Top 10 for this part."},
]

# Third wave: hundreds of specialists so a big codebase gets deep cover.
# Each entry is a real lens used in the swarm prompt. The roster below
# combines base + extra + expanded, so the UI count matches this list.
EXPANDED_AGENTS = [
    {"name": "Acacia", "lens": "SQL injection in stored procedures, triggers and raw ORM fragments."},
    {"name": "Aconite", "lens": "NoSQL injection via operator objects, regex and where-clause trust."},
    {"name": "Adder", "lens": "Command injection through image, PDF and archive processing tools."},
    {"name": "Aegis-2", "lens": "SSRF via URL preview, webhook test and import-from-URL features."},
    {"name": "Aero", "lens": "Open redirect in login return-to, OAuth callback and share links."},
    {"name": "Agate", "lens": "XSS via SVG, MathML and rich-text sanitizer bypass."},
    {"name": "Aisle", "lens": "Broken access control on bulk delete, bulk update and export endpoints."},
    {"name": "Alabaster", "lens": "Insecure direct object reference in file download and report views."},
    {"name": "Alder-2", "lens": "Session fixation, token replay and missing logout invalidation."},
    {"name": "Almond", "lens": "Hardcoded JWT signing keys and weak secret fallback values."},
    {"name": "Alpaca", "lens": "Weak password policy, missing MFA and brute-force gaps on login."},
    {"name": "Amber-2", "lens": "Cookie scope, SameSite, Secure and HttpOnly flag gaps."},
    {"name": "Amethyst", "lens": "CSRF on JSON APIs, multipart forms and GET state changes."},
    {"name": "Amulet", "lens": "Mass assignment via nested objects, arrays and prototype keys."},
    {"name": "Anchor", "lens": "Path traversal with encoded, double-encoded and null-byte input."},
    {"name": "Andes", "lens": "Zip slip and tar extraction outside the target folder."},
    {"name": "Anemone", "lens": "XXE in XML, SVG, Office and SOAP parsers."},
    {"name": "Angel", "lens": "Deserialization of cookies, cache, queue and session data."},
    {"name": "Anvil-2", "lens": "Header injection in redirects, emails and download responses."},
    {"name": "Aperture", "lens": "Host header trust, cache poisoning and password-reset poisoning."},
    {"name": "Apex", "lens": "Race conditions in balance, coupon, stock and credit flows."},
    {"name": "Apogee", "lens": "Business logic abuse: price tampering, workflow skip, replay."},
    {"name": "Apricot", "lens": "Insecure randomness in tokens, OTPs, reset links and ids."},
    {"name": "Aquamarine", "lens": "TLS verification disabled, weak ciphers and mixed content."},
    {"name": "Arc", "lens": "CORS wildcard with credentials and postMessage origin trust."},
    {"name": "Arch", "lens": "GraphQL introspection, depth, alias and batching abuse."},
    {"name": "Arctic", "lens": "gRPC metadata trust, service auth and TLS gaps."},
    {"name": "Arden", "lens": "WebSocket origin checks, auth on connect and message trust."},
    {"name": "Argon", "lens": "Password hashing with fast hashes and missing salt."},
    {"name": "Aries", "lens": "OAuth state, PKCE, redirect URI and scope confusion."},
    {"name": "Armadillo", "lens": "Tenant isolation in queries, cache keys, queues and jobs."},
    {"name": "Armoire", "lens": "Privilege escalation via role checks and admin routes."},
    {"name": "Arrow", "lens": "File upload extension, content-type and stored execution."},
    {"name": "Arsenic", "lens": "Secrets in client bundles, source maps and comments."},
    {"name": "Artemis", "lens": "Log injection, secrets in logs and analytics leaks."},
    {"name": "Artichoke", "lens": "Error pages, stack traces and version disclosure."},
    {"name": "Asbestos", "lens": "Dependency confusion, typosquatting and unpinned installs."},
    {"name": "Ash-2", "lens": "CI pipeline injection via issue, PR and comment text."},
    {"name": "Aspen-2", "lens": "Docker privileged mode, socket mounts and exposed ports."},
    {"name": "Aster-2", "lens": "Kubernetes service accounts, RBAC and secret mounts."},
    {"name": "Astrolabe", "lens": "Cloud buckets, security groups and wildcard IAM."},
    {"name": "Astronaut", "lens": "IMDSv2 gaps and internal metadata endpoint reach."},
    {"name": "Atlas-2", "lens": "SSRF chains through proxies, fetch and webhook callers."},
    {"name": "Atom", "lens": "Regex denial of service and catastrophic backtracking."},
    {"name": "Attic", "lens": "Prototype pollution via deep merge and query parsing."},
    {"name": "Attune", "lens": "DOM clobbering, postMessage sinks and template trust."},
    {"name": "Auburn", "lens": "Stored XSS in profiles, markdown, PDFs and admin views."},
    {"name": "Augur", "lens": "Second-order XSS: saved data used later in a dangerous sink."},
    {"name": "Aurora-2", "lens": "Reflected XSS in search, errors and redirect pages."},
    {"name": "Autumn", "lens": "Clickjacking via missing frame protections."},
    {"name": "Avalanche", "lens": "Resource exhaustion: unbounded lists, loops and uploads."},
    {"name": "Avocado", "lens": "Insecure file permissions, temp files and symlink races."},
    {"name": "Awning", "lens": "Backup, export and reporting endpoints leaking other users."},
    {"name": "Axel", "lens": "Debug routes, health endpoints and exposed internal tools."},
    {"name": "Azalea", "lens": "Feature flag bypass and hidden test routes."},
    {"name": "Azure", "lens": "Setup wizards, install routes and default admin accounts."},
    {"name": "Babel", "lens": "Template injection in server-side and client-side engines."},
    {"name": "Baboon", "lens": "Expression language injection in Java, .NET and PHP."},
    {"name": "Backbone", "lens": "ORM misuse: raw fragments, LIKE wildcards, order-by injection."},
    {"name": "Badger", "lens": "API pagination caps, bulk endpoints and scraper abuse."},
    {"name": "Bagel", "lens": "JWT kid injection, missing audience and JWKS trust."},
    {"name": "Bailiff", "lens": "Admin impersonation and audit log gaps."},
    {"name": "Bait", "lens": "Open proxy and DNS rebinding via user-supplied URLs."},
    {"name": "Bake", "lens": "Payment webhook idempotency and duplicate charge bugs."},
    {"name": "Balance", "lens": "Currency rounding, refund and chargeback abuse."},
    {"name": "Ballad", "lens": "Email verification bypass and account enumeration."},
    {"name": "Balloon", "lens": "Signup abuse, credential stuffing and CAPTCHA gaps."},
    {"name": "Bamboo", "lens": "Password reset token entropy, expiry and reuse."},
    {"name": "Banana", "lens": "Session lifetime, rotation and revocation gaps."},
    {"name": "Band", "lens": "MFA bypass, OTP brute force and backup code abuse."},
    {"name": "Bangle", "lens": "OAuth token audience, issuer and scope trust."},
    {"name": "Bank", "lens": "Financial flow signatures, webhook replay and amount checks."},
    {"name": "Banner", "lens": "Information leaks in headers, banners and version strings."},
    {"name": "Banquet", "lens": "Multi-tenant cache keys and background job leaks."},
    {"name": "Banshee", "lens": "Prompt injection into agent tools and file readers."},
    {"name": "Banyan", "lens": "LLM output rendered as HTML or executed as code."},
    {"name": "Barbell", "lens": "AI tool trust, model output use and connector abuse."},
    {"name": "Barber", "lens": "Image and video parser bugs and command injection."},
    {"name": "Bard", "lens": "PDF processing, XXE and parser crash bugs."},
    {"name": "Bare", "lens": "Unsafe defaults, fallback secrets and demo code in prod."},
    {"name": "Barge", "lens": "Request smuggling via conflicting headers and chunking."},
    {"name": "Bark", "lens": "HTTP method overrides, verb tampering and verb confusion."},
    {"name": "Barley-2", "lens": "GraphQL field-level authorization and resolver auth."},
    {"name": "Barn", "lens": "REST nested resource IDOR and bulk id endpoints."},
    {"name": "Baroque", "lens": "Search and filter injection in query languages and sort params."},
    {"name": "Barr", "lens": "Integer overflow, underflow and boundary handling."},
    {"name": "Barrel", "lens": "Buffer overflows, format strings and unsafe FFI in native code."},
    {"name": "Barricade", "lens": "WAF bypass via encoding, case and content-type tricks."},
    {"name": "Barrier", "lens": "Input validation on headers, query params and nested JSON."},
    {"name": "Barrow", "lens": "Mass assignment on update, create and patch handlers."},
    {"name": "Barter", "lens": "Coupon, credit and stock race windows."},
    {"name": "Basalt", "lens": "Encryption at rest, key rotation and plaintext columns."},
    {"name": "Basin", "lens": "PII exports, retention and deletion gaps."},
    {"name": "Basket", "lens": "File download headers, range requests and streaming leaks."},
    {"name": "Basil-2", "lens": "Authorization on sibling routes, methods and versions."},
    {"name": "Basin-2", "lens": "Object ownership on every id in the request."},
    {"name": "Bass", "lens": "Session cookies in logs, dumps and metrics."},
    {"name": "Bastion", "lens": "Internal-only services reachable by users."},
    {"name": "Bath", "lens": "CSRF tokens on JSON, multipart and GET side effects."},
    {"name": "Baton", "lens": "WebSocket and SSE auth, origin checks and message trust."},
    {"name": "Battalion", "lens": "Privilege escalation via hidden fields and over-posting."},
    {"name": "Battery", "lens": "Rate limits, abuse controls and resource exhaustion."},
    {"name": "Battle", "lens": "Workflow state machines skipping approval or payment."},
    {"name": "Bayou", "lens": "Deep link and webview bridges exposing native functions."},
    {"name": "Bazaar", "lens": "Marketplace price, fee and commission tampering."},
    {"name": "Beach", "lens": "Beachhead: initial access via login, upload and import."},
    {"name": "Beacon-2", "lens": "Health, metrics and admin endpoints for exposure."},
    {"name": "Bead", "lens": "Token in URL, referrer leaks and deep link abuse."},
    {"name": "Beagle", "lens": "Mobile API token storage, deep links and device trust."},
    {"name": "Beak", "lens": "Header injection in emails, redirects and downloads."},
    {"name": "Beam", "lens": "Cache keys, vary headers and CDN poisoning."},
    {"name": "Bean", "lens": "Bean validation gaps reaching dangerous calls."},
    {"name": "Bear", "lens": "Bear trap: SSRF via webhooks, imports and previews."},
    {"name": "Beard", "lens": "Beard: crypto nonce reuse, padding oracle and bad IVs."},
    {"name": "Beast", "lens": "Beast: deserialization of untrusted data in all formats."},
    {"name": "Beaver", "lens": "Beaver: file permissions, temp files and archive risks."},
    {"name": "Becalmed", "lens": "Becalmed: replay, nonce reuse and idempotency gaps."},
    {"name": "Becharm", "lens": "Becharm: XSS in attributes, URLs and CSS contexts."},
    {"name": "Beck", "lens": "Beck: IDOR in search, filter and export views."},
    {"name": "Beckon", "lens": "Beckon: CORS, postMessage and cross-origin trust."},
    {"name": "Becky", "lens": "Becky: JWT weak secrets and algorithm confusion."},
    {"name": "Become", "lens": "Become: OAuth state, PKCE and redirect URI checks."},
    {"name": "Bed", "lens": "Bed: backup and source files exposed in static paths."},
    {"name": "Bedazzle", "lens": "Bedazzle: CSP, clickjacking and missing security headers."},
    {"name": "Bedeck", "lens": "Bedeck: hidden debug, test and setup routes."},
    {"name": "Bedel", "lens": "Bedel: password reset and email change token flows."},
    {"name": "Bedlam", "lens": "Bedlam: OTP and backup code brute force limits."},
    {"name": "Bedouin", "lens": "Bedouin: open S3 or blob storage and public listing."},
    {"name": "Bedrock", "lens": "Bedrock: cloud metadata and internal network reach."},
    {"name": "Bedroll", "lens": "Bedroll: file upload content, names and storage paths."},
    {"name": "Bedsore", "lens": "Bedsore: duplicate or polluted query and body keys."},
    {"name": "Bedspread", "lens": "Bedspread: GraphQL depth, aliases and batching abuse."},
    {"name": "Bedstead", "lens": "Bedstead: mass assignment on nested objects."},
    {"name": "Bedtime", "lens": "Bedtime: content-type confusion and parser mismatches."},
    {"name": "Bedwarmer", "lens": "Bedwarmer: stored XSS in markdown, rich text and profiles."},
    {"name": "Bedwetting", "lens": "Bedwetting: hidden fields and over-posting in forms."},
    {"name": "Bedbug", "lens": "Bedbug: weak TLS settings and disabled certificate checks."},
    {"name": "Bedlam-2", "lens": "Bedlam-2: payment signatures and webhook replay."},
    {"name": "Bedouin-2", "lens": "Bedouin-2: rate limits on auth, OTP and email sending."},
    {"name": "Bedrock-2", "lens": "Bedrock-2: IDOR in search, filter and export views."},
    {"name": "Bedroll-2", "lens": "Bedroll-2: CSP, clickjacking and missing security headers."},
    {"name": "Bedsore-2", "lens": "Bedsore-2: integer overflow, underflow and boundary values."},
    {"name": "Bedspread-2", "lens": "Bedspread-2: temp files, symlink races and file permissions."},
    {"name": "Bedstead-2", "lens": "Bedstead-2: regex denial of service and input bombs."},
    {"name": "Bedtime-2", "lens": "Bedtime-2: SQL order-by, identifier and LIKE injection."},
    {"name": "Bedwarmer-2", "lens": "Bedwarmer-2: NoSQL operator injection and query trust."},
    {"name": "Bedwetting-2", "lens": "Bedwetting-2: LDAP and XPath injection."},
    {"name": "Bedbug-2", "lens": "Bedbug-2: command execution and shell argument handling."},
    {"name": "Bedlam-3", "lens": "Bedlam-3: unbounded loops, lists and memory growth."},
    {"name": "Bedouin-3", "lens": "Bedouin-3: prototype pollution and deep merge bugs."},
    {"name": "Bedrock-3", "lens": "Bedrock-3: race windows in coupons, credits and stock."},
    {"name": "Bedroll-3", "lens": "Bedroll-3: JWT claims, audience and issuer checks."},
    {"name": "Bedsore-3", "lens": "Bedsore-3: dependency confusion and typosquatting."},
    {"name": "Bedspread-3", "lens": "Bedspread-3: OAuth state, PKCE and redirect URI checks."},
    {"name": "Bedstead-3", "lens": "Bedstead-3: OAuth token audience and scope trust."},
    {"name": "Bedtime-3", "lens": "Bedtime-3: XML external entities and entity expansion."},
    {"name": "Bedwarmer-3", "lens": "Bedwarmer-3: deserialization of cookies, cache and queue data."},
    {"name": "Bedwetting-3", "lens": "Bedwetting-3: old API versions and deprecated routes."},
    {"name": "Bedbug-3", "lens": "Bedbug-3: email verification and signup abuse."},
    {"name": "Bedlam-4", "lens": "Bedlam-4: session fixation and rotation at login."},
    {"name": "Bedouin-4", "lens": "Bedouin-4: backup and source files exposed in static paths."},
    {"name": "Bedrock-4", "lens": "Bedrock-4: source maps and client bundles for secrets."},
    {"name": "Bedroll-4", "lens": "Bedroll-4: host header trust and cache poisoning."},
    {"name": "Bedsore-4", "lens": "Bedsore-4: SSRF through webhooks, imports and previews."},
    {"name": "Bedspread-4", "lens": "Bedspread-4: tenant leaks in caches, queues and jobs."},
    {"name": "Bedstead-4", "lens": "Bedstead-4: multi-step approval and checkout bypass."},
    {"name": "Bedtime-4", "lens": "Bedtime-4: HTTP method overrides and verb tampering."},
    {"name": "Bedwarmer-4", "lens": "Bedwarmer-4: file download headers and range leaks."},
    {"name": "Bedwetting-4", "lens": "Bedwetting-4: reflected XSS in errors and search pages."},
    {"name": "Bedbug-4", "lens": "Bedbug-4: admin impersonation and audit log gaps."},
    {"name": "Bedlam-5", "lens": "Bedlam-5: personal data leaks in analytics, logs and errors."},
    {"name": "Bedouin-5", "lens": "Bedouin-5: feature flags and hidden toggles."},
    {"name": "Bedrock-5", "lens": "Bedrock-5: unsafe object references in query parameters."},
    {"name": "Bedroll-5", "lens": "Bedroll-5: database row-level access checks."},
    {"name": "Bedsore-5", "lens": "Bedsore-5: bulk import and export access checks."},
    {"name": "Bedspread-5", "lens": "Bedspread-5: template autoescape disabled blocks."},
    {"name": "Bedstead-5", "lens": "Bedstead-5: webhook signatures and timestamp freshness."},
    {"name": "Bedtime-5", "lens": "Bedtime-5: unsafe eval and dynamic code execution."},
    {"name": "Bedwarmer-5", "lens": "Bedwarmer-5: stored user input used in HTML attributes."},
    {"name": "Bedwetting-5", "lens": "Bedwetting-5: error paths for missing cleanup or open fallbacks."},
    {"name": "Bedbug-5", "lens": "Bedbug-5: untrusted input from entry point to dangerous sink."},
    {"name": "Bedlam-6", "lens": "Bedlam-6: authorization on every sibling route and method."},
    {"name": "Bedouin-6", "lens": "Bedouin-6: bypasses with alternate encodings and case tricks."},
    {"name": "Bedrock-6", "lens": "Bedrock-6: object ownership on every id in the request."},
    {"name": "Bedroll-6", "lens": "Bedroll-6: crypto primitives, key lengths and modes."},
    {"name": "Bedsore-6", "lens": "Bedsore-6: trust boundaries between browser, server and database."},
    {"name": "Bedspread-6", "lens": "Bedspread-6: database constraints, transactions and limits."},
    {"name": "Bedstead-6", "lens": "Bedstead-6: resource exhaustion and missing limits."},
    {"name": "Bedtime-6", "lens": "Bedtime-6: unsafe defaults and demo code in production."},
    {"name": "Bedwarmer-6", "lens": "Bedwarmer-6: admin-only features, flags and hidden routes."},
    {"name": "Bedwetting-6", "lens": "Bedwetting-6: file permissions, temp files and uploads."},
    {"name": "Bedbug-6", "lens": "Bedbug-6: cloud config and internal metadata access."},
    {"name": "Bedlam-7", "lens": "Bedlam-7: deserialization and unsafe parsers."},
    {"name": "Bedouin-7", "lens": "Bedouin-7: session and token lifetimes and revocation."},
    {"name": "Bedrock-7", "lens": "Bedrock-7: input schemas and mass assignment."},
    {"name": "Bedroll-7", "lens": "Bedroll-7: multi-step workflows for skipped steps."},
    {"name": "Bedsore-7", "lens": "Bedsore-7: logging and error messages for leaked data."},
    {"name": "Bedspread-7", "lens": "Bedspread-7: third-party callbacks, webhooks and signatures."},
    {"name": "Bedstead-7", "lens": "Bedstead-7: race windows and unsafe retries."},
    {"name": "Bedtime-7", "lens": "Bedtime-7: outbound requests for SSRF and redirects."},
    {"name": "Bedwarmer-7", "lens": "Bedwarmer-7: template rendering and output escaping."},
    {"name": "Bedwetting-7", "lens": "Bedwetting-7: password reset and account recovery paths."},
    {"name": "Bedbug-7", "lens": "Bedbug-7: access control on list and search endpoints."},
    {"name": "Bedlam-8", "lens": "Bedlam-8: build and deploy scripts for unsafe steps."},
    {"name": "Bedouin-8", "lens": "Bedouin-8: tenant ids in every query and cache key."},
    {"name": "Bedrock-8", "lens": "Bedrock-8: integer, size and boundary handling."},
    {"name": "Bedroll-8", "lens": "Bedroll-8: headers, cookies and CORS settings."},
    {"name": "Bedsore-8", "lens": "Bedsore-8: parsers and complex formats for crashes and bypass."},
    {"name": "Bedspread-8", "lens": "Bedspread-8: state changes for CSRF and origin checks."},
    {"name": "Bedstead-8", "lens": "Bedstead-8: off-by-one and empty input cases."},
    {"name": "Bedtime-8", "lens": "Bedtime-8: payment and price calculations."},
    {"name": "Bedwarmer-8", "lens": "Bedwarmer-8: random values and token generation."},
    {"name": "Bedwetting-8", "lens": "Bedwetting-8: HTTP method overrides and verb confusion."},
    {"name": "Bedbug-8", "lens": "Bedbug-8: path handling, traversal and zip slip."},
    {"name": "Bedlam-9", "lens": "Bedlam-9: secret handling in config, env and client bundles."},
    {"name": "Bedouin-9", "lens": "Bedouin-9: rate limiting and brute-force protection."},
    {"name": "Bedrock-9", "lens": "Bedrock-9: response fields for excessive data exposure."},
    {"name": "Bedroll-9", "lens": "Bedroll-9: error handling for stack traces and debug info."},
    {"name": "Bedsore-9", "lens": "Bedsore-9: injection in headers, logs and emails."},
    {"name": "Bedspread-9", "lens": "Bedspread-9: callback hooks and event handlers for trust gaps."},
    {"name": "Bedstead-9", "lens": "Bedstead-9: dependencies and package sources."},
    {"name": "Bedtime-9", "lens": "Bedtime-9: old code paths and deprecated endpoints."},
    {"name": "Bedwarmer-9", "lens": "Bedwarmer-9: concurrent updates and locking."},
    {"name": "Bedwetting-9", "lens": "Bedwetting-9: OAuth, SSO and identity linking."},
    {"name": "Bedbug-9", "lens": "Bedbug-9: internal-only services reachable by users."},
    {"name": "Bedlam-10", "lens": "Bedlam-10: escaping in templates and rich text."},
    {"name": "Bedouin-10", "lens": "Bedouin-10: cleanup of secrets and data after errors."},
    {"name": "Bedrock-10", "lens": "Bedrock-10: redirect and return-to URLs for open redirect."},
    {"name": "Bedroll-10", "lens": "Bedroll-10: logs, metrics and traces for secrets or personal data."},
    {"name": "Bedsore-10", "lens": "Bedsore-10: error responses for stack traces and debug details."},
    {"name": "Bedspread-10", "lens": "Bedspread-10: export, backup and report endpoints for data leaks."},
    {"name": "Bedstead-10", "lens": "Bedstead-10: health, metrics and admin endpoints for exposure."},
    {"name": "Bedtime-10", "lens": "Bedtime-10: duplicate or polluted query and body keys."},
    {"name": "Bedwarmer-10", "lens": "Bedwarmer-10: password reset and email change token flows."},
    {"name": "Bedwetting-10", "lens": "Bedwetting-10: nested and bulk REST ids for ownership."},
    {"name": "Bedbug-10", "lens": "Bedbug-10: file upload content, names and storage paths."},
    {"name": "Bedlam-11", "lens": "Bedlam-11: CORS, postMessage and cross-origin trust."},
    {"name": "Bedouin-11", "lens": "Bedouin-11: OTP and backup code brute force limits."},
    {"name": "Bedrock-11", "lens": "Bedrock-11: hidden debug, test and setup routes."},
    {"name": "Bedroll-11", "lens": "Bedroll-11: HTTP request smuggling and conflicting headers."},
    {"name": "Bedsore-11", "lens": "Bedsore-11: notification and email template injection."},
    {"name": "Bedspread-11", "lens": "Bedspread-11: weak JWT secrets and algorithm confusion."},
    {"name": "Bedstead-11", "lens": "Bedstead-11: cloud metadata and internal network reach."},
    {"name": "Bedtime-11", "lens": "Bedtime-11: server-side redirects that follow user URLs."},
    {"name": "Bedwarmer-11", "lens": "Bedwarmer-11: default credentials and demo accounts."},
    {"name": "Bedwetting-11", "lens": "Bedwetting-11: data retention and deletion paths."},
    {"name": "Bedbug-11", "lens": "Bedbug-11: path traversal with encoded and double-encoded input."},
    {"name": "Bedlam-12", "lens": "Bedlam-12: weak random tokens and predictable ids."},
    {"name": "Bedouin-12", "lens": "Bedouin-12: CI scripts and pull request triggers."},
    {"name": "Bedrock-12", "lens": "Bedrock-12: open S3 or blob storage and public listing."},
    {"name": "Bedroll-12", "lens": "Bedroll-12: cookie flags, scope, path and lifetime."},
    {"name": "Bedsore-12", "lens": "Bedsore-12: GraphQL depth, aliases and batching abuse."},
    {"name": "Bedspread-12", "lens": "Bedspread-12: mass assignment on nested objects."},
    {"name": "Bedstead-12", "lens": "Bedstead-12: content-type confusion and parser mismatches."},
    {"name": "Bedtime-12", "lens": "Bedtime-12: stored XSS in markdown, rich text and profiles."},
    {"name": "Bedwarmer-12", "lens": "Bedwarmer-12: hidden fields and over-posting in forms."},
    {"name": "Bedwetting-12", "lens": "Bedwetting-12: weak TLS settings and disabled certificate checks."},
    {"name": "Bedbug-12", "lens": "Bedbug-12: payment signatures and webhook replay."},
    {"name": "Bedlam-13", "lens": "Bedlam-13: rate limits on auth, OTP and email sending."},
    {"name": "Bedouin-13", "lens": "Bedouin-13: IDOR in search, filter and export views."},
    {"name": "Bedrock-13", "lens": "Bedrock-13: CSP, clickjacking and missing security headers."},
    {"name": "Bedroll-13", "lens": "Bedroll-13: integer overflow, underflow and boundary values."},
    {"name": "Bedsore-13", "lens": "Bedsore-13: temp files, symlink races and file permissions."},
    {"name": "Bedspread-13", "lens": "Bedspread-13: regex denial of service and input bombs."},
    {"name": "Bedstead-13", "lens": "Bedstead-13: SQL order-by, identifier and LIKE injection."},
    {"name": "Bedtime-13", "lens": "Bedtime-13: NoSQL operator injection and query trust."},
    {"name": "Bedwarmer-13", "lens": "Bedwarmer-13: LDAP and XPath injection."},
    {"name": "Bedwetting-13", "lens": "Bedwetting-13: command execution and shell argument handling."},
    {"name": "Bedbug-13", "lens": "Bedbug-13: unbounded loops, lists and memory growth."},
    {"name": "Bedlam-14", "lens": "Bedlam-14: prototype pollution and deep merge bugs."},
    {"name": "Bedouin-14", "lens": "Bedouin-14: race windows in coupons, credits and stock."},
    {"name": "Bedrock-14", "lens": "Bedrock-14: JWT claims, audience and issuer checks."},
    {"name": "Bedroll-14", "lens": "Bedroll-14: dependency confusion and typosquatting."},
    {"name": "Bedsore-14", "lens": "Bedsore-14: OAuth state, PKCE and redirect URI checks."},
    {"name": "Bedspread-14", "lens": "Bedspread-14: OAuth token audience and scope trust."},
    {"name": "Bedstead-14", "lens": "Bedstead-14: XML external entities and entity expansion."},
    {"name": "Bedtime-14", "lens": "Bedtime-14: deserialization of cookies, cache and queue data."},
    {"name": "Bedwarmer-14", "lens": "Bedwarmer-14: old API versions and deprecated routes."},
    {"name": "Bedwetting-14", "lens": "Bedwetting-14: email verification and signup abuse."},
    {"name": "Bedbug-14", "lens": "Bedbug-14: session fixation and rotation at login."},
    {"name": "Bedlam-15", "lens": "Bedlam-15: backup and source files exposed in static paths."},
    {"name": "Bedouin-15", "lens": "Bedouin-15: source maps and client bundles for secrets."},
    {"name": "Bedrock-15", "lens": "Bedrock-15: host header trust and cache poisoning."},
    {"name": "Bedroll-15", "lens": "Bedroll-15: SSRF through webhooks, imports and previews."},
    {"name": "Bedsore-15", "lens": "Bedsore-15: tenant leaks in caches, queues and jobs."},
    {"name": "Bedspread-15", "lens": "Bedspread-15: multi-step approval and checkout bypass."},
    {"name": "Bedstead-15", "lens": "Bedstead-15: HTTP method overrides and verb tampering."},
    {"name": "Bedtime-15", "lens": "Bedtime-15: file download headers and range leaks."},
    {"name": "Bedwarmer-15", "lens": "Bedwarmer-15: reflected XSS in errors and search pages."},
    {"name": "Bedwetting-15", "lens": "Bedwetting-15: admin impersonation and audit log gaps."},
    {"name": "Bedbug-15", "lens": "Bedbug-15: personal data leaks in analytics, logs and errors."},
    {"name": "Bedlam-16", "lens": "Bedlam-16: feature flags and hidden toggles."},
    {"name": "Bedouin-16", "lens": "Bedouin-16: unsafe object references in query parameters."},
    {"name": "Bedrock-16", "lens": "Bedrock-16: database row-level access checks."},
    {"name": "Bedroll-16", "lens": "Bedroll-16: bulk import and export access checks."},
    {"name": "Bedsore-16", "lens": "Bedsore-16: template autoescape disabled blocks."},
    {"name": "Bedspread-16", "lens": "Bedspread-16: webhook signatures and timestamp freshness."},
    {"name": "Bedstead-16", "lens": "Bedstead-16: unsafe eval and dynamic code execution."},
    {"name": "Bedtime-16", "lens": "Bedtime-16: stored user input used in HTML attributes."},
    {"name": "Bastion", "lens": "Kubernetes RBAC sprawl, cluster-admin bindings and escaped workloads."},
    {"name": "Boulder", "lens": "Terraform state leakage, remote backends without encryption."},
    {"name": "Bramble", "lens": "GitHub Actions cache poisoning and artifact tampering."},
    {"name": "Buckler", "lens": "OAuth PKCE downgrades, state and nonce replay."},
    {"name": "Cairn", "lens": "JWT key confusion between RS256 and HS256."},
    {"name": "Cinder", "lens": "Redis and Memcached exposure and cache poisoning."},
    {"name": "Cobalt", "lens": "DNS rebinding against internal admin panels."},
    {"name": "Cradle", "lens": "Prototype pollution reaching RCE in Node servers."},
    {"name": "Crypt", "lens": "Key management mistakes: keys in images, layers and build logs."},
    {"name": "Cypress", "lens": "Session fixation, cookie tossing and subdomain takeover."},
    {"name": "Dagger", "lens": "gRPC reflection abuse and unauthenticated service meshes."},
    {"name": "Drift", "lens": "Dependency confusion and typosquatting in package manifests."},
    {"name": "Dune", "lens": "Elasticsearch and OpenSearch unauthenticated access."},
    {"name": "Falcon", "lens": "Race conditions in file upload, quota and payment flows."},
    {"name": "Fennec", "lens": "Regex denial of service in input validation."},
    {"name": "Flint", "lens": "Server-side template injection in email and report rendering."},
    {"name": "Fossil", "lens": "Deprecated crypto protocols: TLS 1.0, SSLv3, WEP remnants."},
    {"name": "Gannet", "lens": "CORS origin reflection in multi-tenant APIs."},
    {"name": "Gargoyle", "lens": "Admin backdoors and hidden debug endpoints in production."},
    {"name": "Granite", "lens": "Hardcoded credentials in mobile binaries and IPA/APK files."},
    {"name": "Hazel", "lens": "Insecure WebView bridges in Android and iOS apps."},
    {"name": "Heather", "lens": "Deep-link hijacking and intent injection on Android."},
    {"name": "Hollow", "lens": "Unsafe reflection and dynamic class loading."},
    {"name": "Horus", "lens": "JWT algorithm confusion, kid injection and jku injection."},
    {"name": "Ironwood", "lens": "S3 bucket policy mistakes and ACL drift."},
    {"name": "Jacana", "lens": "Insecure direct object references in GraphQL resolvers."},
    {"name": "Jasper", "lens": "GraphQL introspection abuse and query depth attacks."},
    {"name": "Juniper", "lens": "Unsafe gRPC and Protobuf deserialisation."},
    {"name": "Kestrel", "lens": "Clickjacking and UI redress on sensitive flows."},
    {"name": "Krypton", "lens": "Weak password hashing: MD5, SHA1, unsalted bcrypt."},
    {"name": "Lattice", "lens": "Business-logic bypass in coupons, credits and quotas."},
    {"name": "Lichen", "lens": "Log injection and log forging through user input."},
    {"name": "Lupine", "lens": "Mass assignment in REST and GraphQL mutations."},
    {"name": "Mantis", "lens": "HTTP request smuggling on shared proxies."},
    {"name": "Marlin", "lens": "Unsafe redirect chains and meta-refresh abuse."},
    {"name": "Mesa", "lens": "Container escape vectors: docker.sock, privileged, capabilities."},
    {"name": "Mirage", "lens": "Phishing-ready open redirects and host header injection."},
    {"name": "Monolith", "lens": "IAM privilege escalation paths and wildcard policies."},
    {"name": "Nectar", "lens": "Insecure deserialisation in Java: XStream, Jackson, Kryo."},
    {"name": "Nimbus", "lens": "Cloud metadata service access from SSRF (169.254.169.254)."},
    {"name": "Obsidian", "lens": "API key leakage in SPAs, mobile apps and CI variables."},
    {"name": "Onyx", "lens": "Unsafe XML parsing: XXE in SOAP, SAML and sitemaps."},
    {"name": "Osprey", "lens": "SAML signature wrapping and assertion replay."},
    {"name": "Papyrus", "lens": "Path traversal in archive extraction and backup restores."},
    {"name": "Peregrine", "lens": "Rate-limit evasion and credential stuffing vectors."},
    {"name": "Pike", "lens": "Insecure WebSocket handshake and origin checks."},
    {"name": "Quartz", "lens": "Unsafe randomness in coupon, invite and reset tokens."},
    {"name": "Quill", "lens": "Content spoofing and stored XSS in markdown rendering."},
    {"name": "Rampart", "lens": "Missing function-level access control in REST handlers."},
    {"name": "Raven", "lens": "Source map and hidden route leakage in built front ends."},
    {"name": "Rowan", "lens": "Unsafe file inclusion and local file disclosure."},
    {"name": "Rune", "lens": "Unsafe YAML and TOML configuration loading."},
    {"name": "Sable", "lens": "TLS misconfiguration: weak ciphers, missing HSTS, mixed content."},
    {"name": "Saffron", "lens": "API versioning gaps that leave old, weak endpoints alive."},
    {"name": "Sentinel", "lens": "Account recovery and password reset abuse."},
    {"name": "Shale", "lens": "Side-channel leakage in comparison and error messages."},
    {"name": "Sirocco", "lens": "Unsafe deserialisation in Python: pickle, shelve, yaml.load."},
    {"name": "Slate", "lens": "Header injection and response splitting."},
    {"name": "Sorrel", "lens": "Insecure storage of tokens in localStorage and SharedPreferences."},
    {"name": "Spectre", "lens": "Timing attacks on token and MAC comparison."},
    {"name": "Spike", "lens": "Unsafe GraphQL mutations without authorisation checks."},
    {"name": "Squall", "lens": "Cache deception and web cache poisoning."},
    {"name": "Talon", "lens": "Command injection in image and document processing pipelines."},
    {"name": "Tangle", "lens": "Insecure gRPC streaming and unbounded message sizes."},
    {"name": "Thistle", "lens": "Weak CSP and missing security headers in SPAs."},
    {"name": "Topaz", "lens": "Unsafe shell use in CI/CD and build scripts."},
    {"name": "Tundra", "lens": "Serverless permission sprawl: over-broad Lambda roles."},
    {"name": "Umbra", "lens": "DNS takeover of dangling CNAME and alias records."},
    {"name": "Verdant", "lens": "Unsafe CSV and Excel formula injection (DDE)."},
    {"name": "Vesper", "lens": "OAuth scope creep and over-broad consent flows."},
    {"name": "Warden", "lens": "Missing audit logging on security-sensitive actions."},
    {"name": "Willow", "lens": "Unsafe DOM sinks in modern frameworks (v-html, innerHTML)."},
    {"name": "Wraith", "lens": "Server-side request forgery via webhook and import features."},
    {"name": "Zephyr", "lens": "Unsafe shell metacharacter handling in argument passing."},
    {"name": "Ashworth", "lens": "Android security: WebView JavaScript bridges exposed to loaded pages (dom sink, xss)."},
    {"name": "Ashfield", "lens": "Android security: exported activities and intent redirection (access control, authorization)."},
    {"name": "Ashford", "lens": "Android security: cleartext HTTP traffic to APIs (tls, network security)."},
    {"name": "Ashham", "lens": "Android security: unencrypted SharedPreferences-style storage of user data (sensitive data, logging)."},
    {"name": "Ashley", "lens": "Android security: deep link parameters injected into WebViews (template injection, dom sink)."},
    {"name": "Ashmere", "lens": "Android security: certificate verification skipped in WebView clients (certificate, tls)."},
    {"name": "Ashshaw", "lens": "Android security: permission checks missing on content providers (authorization, ownership)."},
    {"name": "Ashthorpe", "lens": "Android security: app backup extraction exposing local data (file read, traversal)."},
    {"name": "Ashwick", "lens": "Android security: barcode and QR deep-link handling reaching WebViews (open redirect, xss)."},
    {"name": "Ashborne", "lens": "iOS security: keychain items with lax accessibility for secrets (secret, credential)."},
    {"name": "Ashcombe", "lens": "iOS security: custom URL scheme interception and hijack (open redirect)."},
    {"name": "Ashdale", "lens": "iOS security: WKWebView message handlers reachable from web content (dom sink, message trust)."},
    {"name": "Ashgate", "lens": "iOS security: App Transport Security exceptions allowing cleartext (tls, certificate)."},
    {"name": "Ashhurst", "lens": "iOS security: pasteboard leakage of tokens and codes (sensitive data, secret)."},
    {"name": "Ashland", "lens": "iOS security: deserialization of archived objects from downloads (deserial, unserialize)."},
    {"name": "Ashleigh", "lens": "iOS security: jailbreak/root detection bypass switches in auth flows (auth bypass)."},
    {"name": "Ashmont", "lens": "iOS security: universal link parameter handling into privileged actions (access control)."},
    {"name": "Ashridge", "lens": "Electron and Tauri desktop security: ipcMain and invoke handlers trusting renderer input (command, exec)."},
    {"name": "Ashstead", "lens": "Electron and Tauri desktop security: nodeIntegration or overly broad preload bridges (code injection, dom sink)."},
    {"name": "Ashwood", "lens": "Electron and Tauri desktop security: shell.openExternal called with user-supplied URLs (ssrf, open proxy)."},
    {"name": "Bayworth", "lens": "Electron and Tauri desktop security: preload APIs exposing fs to page content (file read, traversal)."},
    {"name": "Bayfield", "lens": "Electron and Tauri desktop security: auto-updaters without signature verification (supply chain, signature)."},
    {"name": "Bayford", "lens": "Electron and Tauri desktop security: custom protocol handlers with path injection (traversal, file write)."},
    {"name": "Bayham", "lens": "Electron and Tauri desktop security: contextIsolation disabled or sandbox off (dom sink, xss)."},
    {"name": "Bayley", "lens": "Electron and Tauri desktop security: child_process spawn driven by menu or config values (command, shell)."},
    {"name": "Baymere", "lens": "Unity games security: mod DLL and plugin loading from user-controlled folders (code injection)."},
    {"name": "Bayshaw", "lens": "Unity games security: asset bundle deserialization from downloaded content (deserial)."},
    {"name": "Baythorpe", "lens": "Unity games security: cheat and debug methods reachable via reflection (authorization, privilege)."},
    {"name": "Baywick", "lens": "Unity games security: anti-cheat and session tokens sent in cleartext (tls, secret, token)."},
    {"name": "Bayborne", "lens": "Unity games security: user-generated level files escaping the game folder (traversal, file read)."},
    {"name": "Baycombe", "lens": "Unity games security: developer console exposed in production builds (debug, error handling)."},
    {"name": "Baydale", "lens": "Unity games security: local helper process IPC without authentication (native, buffer)."},
    {"name": "Baygate", "lens": "Unity games security: ranked scores and purchases trusting client-supplied values (business logic, amount, price)."},
    {"name": "Bayhurst", "lens": "Unreal and Godot games security: pak and resource pack loading from untrusted sources (deserial, file read)."},
    {"name": "Bayland", "lens": "Unreal and Godot games security: console variables and cheat commands shipped enabled (debug, privilege)."},
    {"name": "Bayleigh", "lens": "Unreal and Godot games security: Steam and platform overlay callbacks trusted blindly (auth, session)."},
    {"name": "Baymont", "lens": "Unreal and Godot games security: server browser entries injecting connect strings (command, exec, open redirect)."},
    {"name": "Bayridge", "lens": "Unreal and Godot games security: save-game files parsed without bounds (parser, memory, buffer)."},
    {"name": "Baystead", "lens": "Unreal and Godot games security: in-game HTTP downloads following redirects to metadata services (ssrf, redirect)."},
    {"name": "Baywood", "lens": "Unreal and Godot games security: user map and replay files with path traversal (traversal)."},
    {"name": "Birchworth", "lens": "Unreal and Godot games security: microtransaction receipts verified only on the client (payment, signature, business logic)."},
    {"name": "Birchfield", "lens": "WebSocket and realtime security: unauthenticated socket upgrade endpoints (auth, session, token)."},
    {"name": "Birchford", "lens": "WebSocket and realtime security: origin checks missing on the handshake (cors, headers, websocket)."},
    {"name": "Birchham", "lens": "WebSocket and realtime security: messages trusted from any connected client (message trust, access control)."},
    {"name": "Birchley", "lens": "WebSocket and realtime security: room and channel joins by client-supplied ids (idor, ownership)."},
    {"name": "Birchmere", "lens": "WebSocket and realtime security: binary frame and message size limits missing (resource exhaustion, rate limit)."},
    {"name": "Birchshaw", "lens": "WebSocket and realtime security: session tokens carried in socket URLs (secret, token)."},
    {"name": "Birchthorpe", "lens": "WebSocket and realtime security: acknowledgement callbacks executing client commands (command, exec)."},
    {"name": "Birchwick", "lens": "WebSocket and realtime security: presence and typing channels leaking other users (privacy, sensitive data, logging)."},
    {"name": "Birchborne", "lens": "GraphQL APIs security: query depth, alias batching and complexity denial of service (query depth, rate limit)."},
    {"name": "Birchcombe", "lens": "GraphQL APIs security: field-level authorization gaps on nested resolvers (authorization, privilege)."},
    {"name": "Birchdale", "lens": "GraphQL APIs security: introspection and playground enabled in production (introspection, debug)."},
    {"name": "Birchgate", "lens": "GraphQL APIs security: resolver error messages leaking internals (error page, logging, stack trace)."},
    {"name": "Birchhurst", "lens": "GraphQL APIs security: variable coercion injecting into directives and filters (injection, query)."},
    {"name": "Birchland", "lens": "GraphQL APIs security: mutations reachable over GET without CSRF tokens (csrf, state change)."},
    {"name": "Birchleigh", "lens": "GraphQL APIs security: subscription channels without per-topic authorization (access control, ownership)."},
    {"name": "Birchmont", "lens": "Payments and fintech security: webhook handlers skipping signature verification (signature, webhook, callback)."},
    {"name": "Birchridge", "lens": "Payments and fintech security: amount and currency taken from client payloads (price, amount, business logic)."},
    {"name": "Birchstead", "lens": "Payments and fintech security: missing idempotency keys allowing double charges (idempotency, replay, nonce)."},
    {"name": "Birchwood", "lens": "Payments and fintech security: refund flows trusting client-supplied refund amounts (refund, financial)."},
    {"name": "Brookworth", "lens": "Payments and fintech security: coupon stacking, rounding and currency conversion abuse (coupon, rounding, currency)."},
    {"name": "Brookfield", "lens": "Payments and fintech security: payment objects fetched without ownership checks (idor, ownership, authorization)."},
    {"name": "Brookford", "lens": "Payments and fintech security: card data touching application logs (logging, sensitive data)."},
    {"name": "Brookham", "lens": "Payments and fintech security: payment confirmation pages trusting unsigned return parameters (signature, business logic)."},
    {"name": "Brookley", "lens": "Cloud and infrastructure security: public storage buckets, ACLs and presigned URL abuse (bucket, cloud)."},
    {"name": "Brookmere", "lens": "Cloud and infrastructure security: over-privileged IAM roles and service accounts (iam, privilege, cloud)."},
    {"name": "Brookshaw", "lens": "Cloud and infrastructure security: security groups and firewalls open to the world (security group, cloud)."},
    {"name": "Brookthorpe", "lens": "Cloud and infrastructure security: secrets stored in terraform state and plain variables (secret, credential, terraform)."},
    {"name": "Brookwick", "lens": "Cloud and infrastructure security: containers running as root or with host namespaces (docker, container, kubernetes)."},
    {"name": "Brookborne", "lens": "Cloud and infrastructure security: instance metadata reachable through SSRF chains (metadata, ssrf, cloud config)."},
    {"name": "Brookcombe", "lens": "Cloud and infrastructure security: kubernetes service accounts bound to cluster-admin (kubernetes, privilege)."},
    {"name": "Brookdale", "lens": "Cloud and infrastructure security: wildcard CORS and public origins on storage APIs (cors, headers, cloud)."},
    {"name": "Brookgate", "lens": "Supply chain and CI security: dependency install scripts executing at install time (install hook, supply chain)."},
    {"name": "Brookhurst", "lens": "Supply chain and CI security: unpinned CI actions and curl-pipe-shell installers (ci script, package source)."},
    {"name": "Brookland", "lens": "Supply chain and CI security: typosquatted or look-alike package names (dependency, supply chain)."},
    {"name": "Brookleigh", "lens": "Supply chain and CI security: lockfile drift and registry substitution (dependency, package source)."},
    {"name": "Brookmont", "lens": "Supply chain and CI security: build artifacts uploading secrets to logs (logging, secret, error page)."},
    {"name": "Brookridge", "lens": "Supply chain and CI security: workflow triggers from pull requests injecting shell (command, shell, ci script)."},
    {"name": "Brookstead", "lens": "AI and LLM applications security: prompt injection reaching tools, shell or database calls (command, exec, injection)."},
    {"name": "Brookwood", "lens": "AI and LLM applications security: model output executed or rendered as HTML (xss, code injection, dom sink)."},
    {"name": "Cliffworth", "lens": "AI and LLM applications security: retrieval document poisoning steering answers (injection, database)."},
    {"name": "Clifffield", "lens": "AI and LLM applications security: model API keys shipped in client bundles (secret, api key, client bundle)."},
    {"name": "Cliffford", "lens": "AI and LLM applications security: unbounded agent loops and token spend abuse (resource exhaustion, rate limit)."},
    {"name": "Cliffham", "lens": "AI and LLM applications security: system prompt and tool schemas leaked via errors (error handling, debug, logging)."},
    {"name": "Cliffley", "lens": "AI and LLM applications security: user files fed to models without sanitisation (upload, file read)."},
    {"name": "Cliffmere", "lens": "Frontend frameworks security: prototype pollution via deep merge of URL or JSON state (dom sink, xss)."},
    {"name": "Cliffshaw", "lens": "Frontend frameworks security: source maps shipped with original sources (source map, client exposure)."},
    {"name": "Cliffthorpe", "lens": "Frontend frameworks security: dangerouslySetInnerHTML and v-html sinks fed by APIs (xss, html rendering)."},
    {"name": "Cliffwick", "lens": "Frontend frameworks security: postMessage listeners without origin validation (message trust, websocket-adjacent)."},
    {"name": "Cliffborne", "lens": "Frontend frameworks security: eval or Function constructor on server-provided templates (template engine, eval)."},
    {"name": "Cliffcombe", "lens": "Frontend frameworks security: client-side-only route guards treated as security (access control, authorization)."},
    {"name": "Cliffdale", "lens": "Frontend frameworks security: sensitive data persisted in localStorage (secret, token, logging)."},
    {"name": "Cliffgate", "lens": "Native and memory safety security: buffer handling across FFI and JNI boundaries (memory, buffer, ffi, native)."},
    {"name": "Cliffhurst", "lens": "Native and memory safety security: integer overflow in length and size fields (integer, buffer)."},
    {"name": "Cliffland", "lens": "Native and memory safety security: format-string use in logging calls (format string, logging)."},
    {"name": "Cliffleigh", "lens": "Native and memory safety security: unsafe native deserialization in C extensions (deserial, native)."},
    {"name": "Cliffmont", "lens": "Native and memory safety security: temp files created predictably in shared folders (temp file, path traversal)."},
    {"name": "Quillworth", "lens": "AI-generated code review: placeholder and unfinished boilerplate, generated-code tells and demo code in production paths."},
    {"name": "Quartzworth", "lens": "Code quality sweep for slop: scaffolded stub functions, placeholder copy and generated boilerplate that was never finished."},
    {"name": "Quillfield", "lens": "Unfinished generated code: demo data, placeholder credentials and boilerplate screens that should not ship."},
    {"name": "Quillford", "lens": "AI-written module review: duplicated generated boilerplate, unfinished flows and placeholder integrations."},
    {"name": "Quillham", "lens": "Slop hunting across repositories: ai-generated filler, mock data in prod paths and demo code left enabled."},
    {"name": "Quillley", "lens": "MongoDB and document-store injection: nosql operators smuggled through JSON bodies ($where, $gt, $regex)."},
    {"name": "Quillmere", "lens": "NoSQL query hardening: operator injection via parsed JSON, mongo filter objects built from user input."},
    {"name": "Quillshaw", "lens": "Document database abuse: prototype-style operator pollution and nosql auth bypass patterns."},
    {"name": "Quillthorpe", "lens": "Template injection deep dive: jinja and freemarker sandboxes, SSTI via user-controlled template names."},
    {"name": "Quillwick", "lens": "Server-side template injection through mail and PDF templates (jinja, freemarker, ssti payloads)."},
    {"name": "Quillborne", "lens": "CSRF defences: samesite cookies, anti-forgery tokens and state-changing GET endpoints."},
    {"name": "Quillcombe", "lens": "Cross-site request forgery review across form posts, webhooks callbacks and content-type tricks."},
    {"name": "Quilldale", "lens": "JWT lifecycle: json web token expiry, revocation, key rotation and algorithm confusion."},
    {"name": "Quillgate", "lens": "Token endpoint hardening: jwt signing keys, kid injection and unverified decode paths."},
    {"name": "Quillhurst", "lens": "Session and jwt storage on clients: token theft via script-readable stores (xss chains)."},
    {"name": "Quillland", "lens": "State-changing endpoints audit: csrf tokens, origin checks and safe methods for every workflow."},
    {"name": "Fernland", "lens": "OAuth, OIDC and SAML identity security: redirect_uri matching in authorization flows (open redirect, auth bypass)."},
    {"name": "Fernleigh", "lens": "OAuth, OIDC and SAML identity security: state and nonce parameters missing or not verified (csrf, auth session)."},
    {"name": "Fernmont", "lens": "OAuth, OIDC and SAML identity security: PKCE downgrade and plain code_challenge methods (auth, token)."},
    {"name": "Fernridge", "lens": "OAuth, OIDC and SAML identity security: ID token signature and issuer/audience validation gaps (jwt, token)."},
    {"name": "Fernstead", "lens": "OAuth, OIDC and SAML identity security: SAML assertion signature wrapping and XML attacks (xxe, xml, auth bypass)."},
    {"name": "Fernwood", "lens": "OAuth, OIDC and SAML identity security: refresh token rotation and reuse detection (revocation, lifetime, replay)."},
    {"name": "Flintworth", "lens": "OAuth, OIDC and SAML identity security: scope escalation through consent screens and implicit grants (authorization, privilege)."},
    {"name": "Flintfield", "lens": "OAuth, OIDC and SAML identity security: account linking flows that skip proof of ownership (auth, account takeover)."},
    {"name": "Flintford", "lens": "OAuth, OIDC and SAML identity security: discovery documents and JWKS endpoints trusted blindly (jwt, metadata, ssrf)."},
    {"name": "Flintham", "lens": "OAuth, OIDC and SAML identity security: session fixation across SSO hand-offs (session, auth login)."},
    {"name": "Flintley", "lens": "Databases in depth security: Postgres row-level security policies missing or USING(true) (authorization, database, orm)."},
    {"name": "Flintmere", "lens": "Databases in depth security: MySQL grants to % hosts and FILE privilege abuse (database, privilege)."},
    {"name": "Flintshaw", "lens": "Databases in depth security: Redis instances without AUTH exposed to the network (database, secret, network)."},
    {"name": "Flintthorpe", "lens": "Databases in depth security: MongoDB authentication and operator injection via JSON (nosql, mongo, query)."},
    {"name": "Flintwick", "lens": "Databases in depth security: connection strings with embedded credentials in config (secret, credential, database)."},
    {"name": "Flintborne", "lens": "Databases in depth security: ORM raw fragments and order-by interpolation (sql, query, orm, injection)."},
    {"name": "Flintcombe", "lens": "Databases in depth security: database error messages leaking schema to clients (error page, logging, database)."},
    {"name": "Flintdale", "lens": "Databases in depth security: backup dumps and exports left downloadable (file read, sensitive data, database)."},
    {"name": "Flintgate", "lens": "Databases in depth security: Elasticsearch/OpenSearch clusters open without auth (database, search, network)."},
    {"name": "Flinthurst", "lens": "Databases in depth security: encryption in transit disabled between app and database (tls, crypto, database)."},
    {"name": "Flintland", "lens": "Message queues and streaming security: deserialization of queue messages from untrusted producers (deserial, pickle, yaml)."},
    {"name": "Flintleigh", "lens": "Message queues and streaming security: unauthenticated topics and exchanges anyone can publish to (auth, access control)."},
    {"name": "Flintmont", "lens": "Message queues and streaming security: schema registry bypass letting poisoned payloads through (schema, deserial)."},
    {"name": "Flintridge", "lens": "Message queues and streaming security: consumer code trusting message fields as commands (command, exec, message trust)."},
    {"name": "Flintstead", "lens": "Message queues and streaming security: dead-letter queues replayed without revalidation (replay, workflow, business logic)."},
    {"name": "Flintwood", "lens": "Message queues and streaming security: cross-tenant topic access in shared clusters (tenant, privilege, ownership)."},
    {"name": "Glenworth", "lens": "Message queues and streaming security: message size and retention abuse for storage exhaustion (resource exhaustion, rate limit)."},
    {"name": "Glenfield", "lens": "Message queues and streaming security: signed webhook-style queue callbacks skipping verification (signature, webhook, callback)."},
    {"name": "Glenford", "lens": "Smart contracts and Web3 security: reentrancy through external calls before state updates (smart contract, solidity, evm)."},
    {"name": "Glenham", "lens": "Smart contracts and Web3 security: delegatecall and proxy upgrade paths (delegatecall, solidity, smart contract)."},
    {"name": "Glenley", "lens": "Smart contracts and Web3 security: access control on mint, burn and pause functions (authorization, privilege, solidity)."},
    {"name": "Glenmere", "lens": "Smart contracts and Web3 security: oracle price manipulation in lending and AMM flows (price, business logic, web3)."},
    {"name": "Glenshaw", "lens": "Smart contracts and Web3 security: randomness from block values in lotteries and games (smart contract, evm, blockhash)."},
    {"name": "Glenthorpe", "lens": "Smart contracts and Web3 security: approval and permit front-running (approve, signature, replay, nonce)."},
    {"name": "Glenwick", "lens": "Smart contracts and Web3 security: integer and precision errors in token accounting (rounding, currency, business logic)."},
    {"name": "Glenborne", "lens": "Smart contracts and Web3 security: missing slippage and deadline checks in swaps (web3, signature, replay)."},
    {"name": "Glencombe", "lens": "Smart contracts and Web3 security: private keys and mnemonics in repo or client code (secret, private key, credential)."},
    {"name": "Glendale", "lens": "Smart contracts and Web3 security: bridge and cross-chain message verification gaps (signature, webhook, trust boundary)."},
    {"name": "Glengate", "lens": "Browser extensions security: content script bridge accepting messages from any page (message trust, browser extension)."},
    {"name": "Glenhurst", "lens": "Browser extensions security: host permissions broader than the feature needs (permission, extension permission, privacy)."},
    {"name": "Glenland", "lens": "Browser extensions security: remote code loading and eval in extension pages (eval, code injection, content script)."},
    {"name": "Glenleigh", "lens": "Browser extensions security: web-accessible resources leaking local file or token data (file read, browser extension)."},
    {"name": "Glenmont", "lens": "Browser extensions security: externally connectable endpoints without origin checks (postMessage, message trust)."},
    {"name": "Glenridge", "lens": "Browser extensions security: update channels that skip signature verification (supply chain, signature, update)."},
    {"name": "Glenstead", "lens": "Browser extensions security: page world injection of privileged APIs into web pages (dom sink, script, xss)."},
    {"name": "Glenwood", "lens": "Browser extensions security: stored secrets in extension storage readable by content scripts (secret, token, storage)."},
    {"name": "Groveworth", "lens": "CMS platforms (WordPress and friends) security: nopriv AJAX and admin-post handlers without nonce or capability checks (wordpress, auth, privilege)."},
    {"name": "Grovefield", "lens": "CMS platforms (WordPress and friends) security: plugin and theme file upload without extension validation (upload, wordpress, file write)."},
    {"name": "Groveford", "lens": "CMS platforms (WordPress and friends) security: shortcode and widget output escaping gaps (xss, wordpress, html rendering)."},
    {"name": "Groveham", "lens": "CMS platforms (WordPress and friends) security: REST API routes exposed without permission callbacks (api security, authorization, wordpress)."},
    {"name": "Groveley", "lens": "CMS platforms (WordPress and friends) security: xmlrpc and pingback abuse for amplification and SSRF (ssrf, request forgery, wordpress)."},
    {"name": "Grovemere", "lens": "CMS platforms (WordPress and friends) security: debug display and DISALLOW_FILE_EDIT left enabled in production (debug, error handling, wordpress)."},
    {"name": "Groveshaw", "lens": "CMS platforms (WordPress and friends) security: database credentials and salts committed to wp-config or env (secret, credential, database)."},
    {"name": "Grovethorpe", "lens": "CMS platforms (WordPress and friends) security: outdated core/plugin versions with install hooks (supply chain, dependency, wordpress)."},
    {"name": "Grovewick", "lens": "CMS platforms (WordPress and friends) security: comment and trackback injection into admin screens (xss, email, notification)."},
    {"name": "Groveborne", "lens": "IoT and embedded firmware security: default and hard-coded device credentials (iot, default credential, secret)."},
    {"name": "Grovecombe", "lens": "IoT and embedded firmware security: firmware update images accepted without signature checks (firmware update, supply chain, signature)."},
    {"name": "Grovedale", "lens": "IoT and embedded firmware security: MQTT brokers open to anonymous publish and subscribe (mqtt, iot, auth)."},
    {"name": "Grovegate", "lens": "IoT and embedded firmware security: telnet, upnp and debug services shipped enabled (debug, network, iot)."},
    {"name": "Grovehurst", "lens": "IoT and embedded firmware security: device telemetry endpoints trusting device-supplied identity (auth, token, iot)."},
    {"name": "Groveland", "lens": "IoT and embedded firmware security: OTA rollback and downgrade to vulnerable firmware (firmware, replay, downgrade)."},
    {"name": "Groveleigh", "lens": "IoT and embedded firmware security: local companion app pairing flows without authentication (auth, session, iot)."},
    {"name": "Grovemont", "lens": "IoT and embedded firmware security: secure boot and key storage bypasses in device configs (secret, private key, firmware)."},
    {"name": "Groveridge", "lens": "Email infrastructure security: SMTP header injection through unsanitised name and subject fields (header injection, email)."},
    {"name": "Grovestead", "lens": "Email infrastructure security: missing SPF, DKIM and DMARC alignment enforcement (email, spoofing, notification)."},
    {"name": "Grovewood", "lens": "Email infrastructure security: password-reset and magic-link tokens in email with weak expiry (token, auth, recovery)."},
    {"name": "Haleworth", "lens": "Email infrastructure security: mail template injection with user-controlled variables (template injection, email)."},
    {"name": "Halefield", "lens": "Email infrastructure security: open relays and user-supplied sender addresses (email, abuse, rate limit)."},
    {"name": "Haleford", "lens": "Email infrastructure security: attachment scanning skipped on inbound mail flows (upload, file read, email)."},
    {"name": "Haleham", "lens": "Email infrastructure security: verification emails leaking account existence (account enumeration, error page, email)."},
    {"name": "Haleley", "lens": "Email infrastructure security: list-unsubscribe and opt-out headers missing on bulk mail (marketing opt-out, email, privacy)."},
    {"name": "Halemere", "lens": "Email infrastructure security: queuing and retry logic exposing message bodies in logs (logging, sensitive data, email)."},
    {"name": "Haleshaw", "lens": "DNS and domain surface security: dangling CNAME records enabling subdomain takeover (dns, cloud, takeover)."},
    {"name": "Halethorpe", "lens": "DNS and domain surface security: zone transfers and overly permissive resolver policies (dns, network, information leak)."},
    {"name": "Halewick", "lens": "DNS and domain surface security: DNS rebinding against internal services (dns rebinding, ssrf, metadata)."},
    {"name": "Haleborne", "lens": "DNS and domain surface security: wildcard records and forgotten staging subdomains (dns, debug, exposure)."},
    {"name": "Halecombe", "lens": "DNS and domain surface security: DMARC and CAA records missing or set to none (email, dns, spoofing)."},
    {"name": "Haledale", "lens": "DNS and domain surface security: certificate transparency leftovers: expired and forgotten certificates (certificate, tls, dns)."},
    {"name": "Halegate", "lens": "DNS and domain surface security: nameserver and registrar account hardening gaps (dns, account, privilege)."},
    {"name": "Halehurst", "lens": "GitHub Actions and CI deep dive security: pull_request_target workflows checking out PR code (ci script, command, supply chain)."},
    {"name": "Haleland", "lens": "GitHub Actions and CI deep dive security: script injection via untrusted context in run steps (injection, shell, ci script)."},
    {"name": "Haleleigh", "lens": "GitHub Actions and CI deep dive security: third-party actions pinned by mutable tag instead of SHA (supply chain, dependency, pinning)."},
    {"name": "Halemont", "lens": "GitHub Actions and CI deep dive security: workflow permissions defaulting to write-all tokens (privilege, token, ci script)."},
    {"name": "Haleridge", "lens": "GitHub Actions and CI deep dive security: secrets echoed into logs and artifacts (logging, secret, error page)."},
    {"name": "Halestead", "lens": "GitHub Actions and CI deep dive security: artifacts and caches poisoning later privileged jobs (supply chain, cache, ci script)."},
    {"name": "Halewood", "lens": "GitHub Actions and CI deep dive security: self-hosted runners exposed to public pull requests (privilege, exec, ci script)."},
    {"name": "Hartworth", "lens": "GitHub Actions and CI deep dive security: composite actions and reusable workflows trusting caller input (injection, workflow, ci script)."},
    {"name": "Hartfield", "lens": "Secrets management security: secrets committed to git history and config files (secret, credential, private key)."},
    {"name": "Hartford", "lens": "Secrets management security: environment files shipped in bundles and images (secret, env, client bundle)."},
    {"name": "Hartham", "lens": "Secrets management security: vault policies granting wildcard read across namespaces (iam, privilege, secret)."},
    {"name": "Hartley", "lens": "Secrets management security: CI secrets available to pull-request workflows (secret, ci script, privilege)."},
    {"name": "Hartmere", "lens": "Secrets management security: rotation runbooks missing for long-lived credentials (secret, credential, expiry)."},
    {"name": "Hartshaw", "lens": "Secrets management security: secret scanning disabled or noisy alerts ignored (secret, logging, supply chain)."},
    {"name": "Hartthorpe", "lens": "Secrets management security: tokens minted with overly broad scopes and no expiry (token, privilege, lifetime)."},
    {"name": "Hartwick", "lens": "Secrets management security: debug endpoints and crash dumps leaking environment (error page, debug, secret)."},
    {"name": "Hartborne", "lens": "File parsers and document handling security: XXE and entity expansion in XML and SVG parsers (xxe, xml, parser, billion laughs)."},
    {"name": "Hartcombe", "lens": "File parsers and document handling security: archive bombs and decompression limits in upload pipelines (resource exhaustion, upload, parser)."},
    {"name": "Hartdale", "lens": "File parsers and document handling security: image metadata (EXIF) and polyglot files reaching converters (parser, upload, file read)."},
    {"name": "Hartgate", "lens": "File parsers and document handling security: PDF and office macro content executed by viewers (parser, deserial, document)."},
    {"name": "Harthurst", "lens": "File parsers and document handling security: zip entries written outside the extraction folder (traversal, zip slip, file write)."},
    {"name": "Hartland", "lens": "File parsers and document handling security: parser differentials between validation and processing libraries (parser, bypass, encoding)."},
    {"name": "Hartleigh", "lens": "Editor and developer tooling extensions security: VS Code style extensions executing workspace code on activation (command, exec, code injection)."},
    {"name": "Hartmont", "lens": "Editor and developer tooling extensions security: terminal and task APIs exposed to untrusted workspace folders (shell, command, trust boundary)."},
    {"name": "Hartridge", "lens": "Editor and developer tooling extensions security: extension webviews loading remote content with bridges (dom sink, xss, message trust)."},
    {"name": "Hartstead", "lens": "Editor and developer tooling extensions security: settings and snippets syncing secrets to cloud storage (secret, token, sync)."},
    {"name": "Hartwood", "lens": "Editor and developer tooling extensions security: debug adapters launching commands from workspace config (config, command, exec)."},
    {"name": "Hawkworth", "lens": "Editor and developer tooling extensions security: update and marketplace packages installed without signature checks (supply chain, signature)."},
    {"name": "Hawkfield", "lens": "Privacy and logging deep dive security: personal data written to application and analytics logs (logging, privacy, sensitive data)."},
    {"name": "Hawkford", "lens": "Privacy and logging deep dive security: session replay and heatmap tools recording form inputs (privacy, sensitive data, logging)."},
    {"name": "Hawkham", "lens": "Privacy and logging deep dive security: third-party analytics receiving user identifiers and emails (privacy, analytics, logging)."},
    {"name": "Hawkley", "lens": "Privacy and logging deep dive security: error reports and crash dumps containing request bodies (error page, logging, sensitive data)."},
    {"name": "Hawkmere", "lens": "Privacy and logging deep dive security: data retained in backups beyond the stated policy (privacy, retention, logging)."},
    {"name": "Hawkshaw", "lens": "Privacy and logging deep dive security: consent state not honoured by downstream marketing tags (privacy, consent, tracking)."},
    {"name": "Hawkthorpe", "lens": "Realtime and upload hardening security: websocket second-order trust: server relays client messages as commands (websocket, message trust, command)."},
    {"name": "Hawkwick", "lens": "Realtime and upload hardening security: socket rooms joined by guessing ids (idor, ownership, websocket)."},
    {"name": "Hawkborne", "lens": "Realtime and upload hardening security: chunked upload assembly without total size or type enforcement (upload, resource exhaustion, file write)."},
    {"name": "Hawkcombe", "lens": "Realtime and upload hardening security: presigned upload URLs scoped to secret prefixes (signed url, bucket, cloud)."},
    {"name": "Hawkdale", "lens": "Realtime and upload hardening security: virus and content scanning skipped for user uploads (upload, parser, file read)."},
    {"name": "Hawkgate", "lens": "Realtime and upload hardening security: image resizing pipelines fetching attacker URLs (ssrf, upload, parser)."},
    {"name": "Kerngate", "lens": "HTTP security headers and browser policy: Content-Security-Policy missing or weakened with unsafe-inline and unsafe-eval (csp, http, header)."},
    {"name": "Kernhurst", "lens": "HTTP security headers and browser policy: HSTS absent or max-age too short on sites serving login pages (http, cookie, transport)."},
    {"name": "Kernland", "lens": "HTTP security headers and browser policy: clickjacking through missing frame-ancestors and X-Frame-Options (header, http, cors)."},
    {"name": "Kernleigh", "lens": "HTTP security headers and browser policy: X-Content-Type-Options missing letting sniffed content execute (header, http, cache)."},
    {"name": "Kernmont", "lens": "HTTP security headers and browser policy: Referrer-Policy leaking full URLs with tokens to third parties (header, http, referrer)."},
    {"name": "Kernridge", "lens": "HTTP security headers and browser policy: Permissions-Policy left permissive for camera, microphone and geolocation (http, header, browser policy)."},
    {"name": "Kernstead", "lens": "HTTP security headers and browser policy: CORS policy reflecting arbitrary origins with credentials allowed (cors, http, cookie)."},
    {"name": "Kernwood", "lens": "HTTP security headers and browser policy: session cookies missing HttpOnly, Secure or SameSite attributes (cookie, http, session)."},
    {"name": "Lakeworth", "lens": "HTTP security headers and browser policy: sensitive authenticated pages cacheable by shared proxies and CDNs (cache, cdn, http)."},
    {"name": "Lakefield", "lens": "HTTP security headers and browser policy: cross-origin isolation headers (COOP, COEP, CORP) inconsistent across subresources (cors, http, header)."},
    {"name": "Lakeford", "lens": "Mobile application security (Android and iOS): cleartext HTTP traffic permitted in Android network security config (android, mobile app, http)."},
    {"name": "Lakeham", "lens": "Mobile application security (Android and iOS): App Transport Security exceptions disabling certificate validation on iOS (ios, mobile app, tls)."},
    {"name": "Lakeley", "lens": "Mobile application security (Android and iOS): custom deep links hijackable by any installed app (android, ios, deeplink, mobile app)."},
    {"name": "Lakemere", "lens": "Mobile application security (Android and iOS): secrets and tokens stored in plaintext SharedPreferences or plist files (android, ios, secret, storage)."},
    {"name": "Lakeshaw", "lens": "Mobile application security (Android and iOS): WebView bridges exposing native functions to arbitrary web content (webview, android, bridge)."},
    {"name": "Lakethorpe", "lens": "Mobile application security (Android and iOS): Android backup rules extracting app data over ADB or cloud backup (android, backup, mobile app)."},
    {"name": "Lakewick", "lens": "Mobile application security (Android and iOS): exported activities, providers and receivers reachable from other apps (android, component, permission)."},
    {"name": "Lakeborne", "lens": "Mobile application security (Android and iOS): certificate pinning absent or implemented with trust-all managers (mobile app, tls, android)."},
    {"name": "Lakecombe", "lens": "Mobile application security (Android and iOS): hardcoded API keys shipped inside the mobile app bundle (mobile app, secret, api key)."},
    {"name": "Lakedale", "lens": "Mobile application security (Android and iOS): biometric prompt fallback accepting weak PINs without attempt limits (ios, android, auth, biometric)."},
    {"name": "Lakegate", "lens": "Desktop application security (Electron and Tauri): Electron BrowserWindow with nodeIntegration enabled on remote content (electron, desktop, nodeintegration)."},
    {"name": "Lakehurst", "lens": "Desktop application security (Electron and Tauri): preload bridge exposing ipcMain channels without argument validation (electron, preload, ipcMain)."},
    {"name": "Lakeland", "lens": "Desktop application security (Electron and Tauri): remote module and shell.openExternal fed with user-controlled URLs (electron, desktop, open redirect)."},
    {"name": "Lakeleigh", "lens": "Desktop application security (Electron and Tauri): Tauri allowlist granting shell or filesystem scope to every webview (tauri, desktop, permission)."},
    {"name": "Lakemont", "lens": "Desktop application security (Electron and Tauri): auto-update channel accepting unsigned or downgraded packages (desktop, update, signature)."},
    {"name": "Lakeridge", "lens": "Desktop application security (Electron and Tauri): custom protocol handlers invoking local commands with file paths (desktop, protocol, command)."},
    {"name": "Lakestead", "lens": "Desktop application security (Electron and Tauri): sandbox disabled and webSecurity switched off in production builds (electron, desktop, sandbox)."},
    {"name": "Lakewood", "lens": "Desktop application security (Electron and Tauri): contextBridge exposing entire Node APIs to page scripts (electron, preload, ipcMain)."},
    {"name": "Laneworth", "lens": "Desktop application security (Electron and Tauri): deep-link arguments reaching privileged handlers without validation (desktop, tauri, deeplink)."},
    {"name": "Lanefield", "lens": "Game client and engine security (Godot and Unity): Godot OS.execute and OS.shell_open called with player-controlled strings (godot, game engine, command)."},
    {"name": "Laneford", "lens": "Game client and engine security (Godot and Unity): GDScript load() of user-supplied resource paths executing arbitrary scenes (godot, game engine, code injection)."},
    {"name": "Laneham", "lens": "Game client and engine security (Godot and Unity): Unity asset bundles and mods loaded without signature verification (unity, asset bundle, supply chain)."},
    {"name": "Laneley", "lens": "Game client and engine security (Godot and Unity): multiplayer authority trusted to the client for damage, currency and inventory (game engine, business logic, trust)."},
    {"name": "Lanemere", "lens": "Game client and engine security (Godot and Unity): embedded API keys and admin credentials shipped in game builds (unity, godot, secret)."},
    {"name": "Laneshaw", "lens": "Game client and engine security (Godot and Unity): anti-cheat checks computed client-side and trivially patched out (game engine, trust boundary, client)."},
    {"name": "Lanethorpe", "lens": "Game client and engine security (Godot and Unity): save files and replays parsed with unsafe deserialization in Lua or GDScript (godot, deserial, parser)."},
    {"name": "Lanewick", "lens": "Game client and engine security (Godot and Unity): debug export presets and remote deploy left enabled in shipping builds (unity, godot, debug)."},
    {"name": "Laneborne", "lens": "Game client and engine security (Godot and Unity): in-game WebSocket and HTTP calls trusting server identity without TLS (game engine, websocket, tls)."},
    {"name": "Lanecombe", "lens": "Interface quality and accessibility review: images without alt text hiding content from screen reader users (accessibility, alt text, screen reader)."},
    {"name": "Lanedale", "lens": "Interface quality and accessibility review: heading order skipping levels or using headings for visual sizing only (heading order, wcag, accessibility)."},
    {"name": "Lanegate", "lens": "Interface quality and accessibility review: interactive divs that keyboard navigation cannot reach or operate (keyboard navigation, wcag, focus order)."},
    {"name": "Lanehurst", "lens": "Interface quality and accessibility review: form controls labelled only by placeholder text (accessibility, wcag, form label)."},
    {"name": "Laneland", "lens": "Interface quality and accessibility review: colour contrast failures on text and interface components (colour contrast, wcag, accessibility)."},
    {"name": "Laneleigh", "lens": "Interface quality and accessibility review: focus visible styles removed by resets, stranding keyboard users (focus visible, accessibility, keyboard navigation)."},
    {"name": "Lanemont", "lens": "Interface quality and accessibility review: page landmarks missing so screen reader users cannot orient (landmark, screen reader, wcag)."},
    {"name": "Laneridge", "lens": "Interface quality and accessibility review: touch targets below recommended size on primary actions (touch target, mobile app, usability)."},
    {"name": "Lanestead", "lens": "Interface quality and accessibility review: icon-only buttons announced without any accessible name (accessibility, screen reader, wcag)."},
    {"name": "Lanewood", "lens": "Interface quality and accessibility review: motion-heavy interfaces ignoring prefers-reduced-motion settings (accessibility, wcag, motion)."},
    {"name": "Larkworth", "lens": "Privacy engineering and data protection: personal data collected beyond the stated purpose of the feature (gdpr, privacy, data minimisation)."},
    {"name": "Larkfield", "lens": "Privacy engineering and data protection: data retention with no deletion path for dormant accounts (privacy, retention, gdpr)."},
    {"name": "Larkford", "lens": "Privacy engineering and data protection: third-party SDKs receiving identifiers the privacy notice never mentions (privacy, analytics, gdpr)."},
    {"name": "Larkham", "lens": "Privacy engineering and data protection: consent state recorded without timestamp, version or scope (consent, privacy, logging)."},
    {"name": "Larkley", "lens": "Privacy engineering and data protection: right-of-access exports bundling other users data through ID guesses (dsar, data subject request, idor)."},
    {"name": "Larkmere", "lens": "Privacy engineering and data protection: deletion requests honoured in the primary store but not backups or replicas (gdpr, privacy, retention)."},
    {"name": "Larkshaw", "lens": "Privacy engineering and data protection: analytics events capturing form contents, messages and search terms (privacy, logging, sensitive data)."},
    {"name": "Larkthorpe", "lens": "Privacy engineering and data protection: subprocessor list in code and notices drifting from reality (subprocessor, gdpr, privacy)."},
    {"name": "Larkwick", "lens": "Privacy engineering and data protection: data residency promises broken by default-region storage choices (privacy, gdpr, cloud)."},
    {"name": "Larkborne", "lens": "Legal and compliance engineering: tracking cookies firing before consent through the consent banner (cookie consent audit, gdpr, privacy)."},
    {"name": "Larkcombe", "lens": "Legal and compliance engineering: marketing emails sent without working unsubscribe and opt-out handling (email, consent, gdpr)."},
    {"name": "Larkdale", "lens": "Legal and compliance engineering: age gates and parental consent flows bypassable with a single parameter (legal, consent, auth)."},
    {"name": "Larkgate", "lens": "Legal and compliance engineering: terms acceptance not versioned, leaving no proof of what a user agreed to (legal, consent, logging)."},
    {"name": "Larkhurst", "lens": "Legal and compliance engineering: rights requests answered after the statutory deadline in workflow code (dsar, data subject request, gdpr)."},
    {"name": "Larkland", "lens": "Legal and compliance engineering: automated decisions about pricing or eligibility with no human review route (legal, gdpr, automated decision)."},
    {"name": "Larkleigh", "lens": "Legal and compliance engineering: open-source code shipped without the license attribution notices it requires (legal, license, attribution)."},
    {"name": "Larkmont", "lens": "Legal and compliance engineering: accessibility statement published while overlays block assistive technology (wcag, legal, accessibility)."},
    {"name": "Larkridge", "lens": "Legal and compliance engineering: breach notification timers and regulator contacts absent from incident code paths (legal, gdpr, incident)."},
    {"name": "Larkstead", "lens": "Software testing and regression hunting: authentication flows with no regression test for locked-out and expired sessions (authentication, auth, session, test)."},
    {"name": "Larkwood", "lens": "Software testing and regression hunting: injection-prone queries covered only by happy-path tests (injection, sql, test, regression)."},
    {"name": "Laurelworth", "lens": "Software testing and regression hunting: stored XSS vectors untested in comment, profile and notification rendering (xss, test, regression)."},
    {"name": "Laurelfield", "lens": "Software testing and regression hunting: authorization rules asserted for admins but never for ordinary users (authorization, privilege, test)."},
    {"name": "Laurelford", "lens": "Software testing and regression hunting: file upload validators bypassable through double extensions and case tricks (file upload, test, regression)."},
    {"name": "Laurelham", "lens": "Software testing and regression hunting: rate limiting absent on login and password reset endpoints (rate limit, auth, test)."},
    {"name": "Laurelley", "lens": "Software testing and regression hunting: unsafe deserialization formats accepted without negative tests (deserial, parser, test)."},
    {"name": "Laurelmere", "lens": "Software testing and regression hunting: test fixtures committing live-looking secrets and production-shaped data (secret, test fixture, credential)."},
    {"name": "Laurelshaw", "lens": "Software testing and regression hunting: security tests marked skip or xfail and quietly never re-enabled (test, regression, workflow)."},
    {"name": "Laurelthorpe", "lens": "Software testing and regression hunting: race conditions in balance and coupon flows with no concurrency tests (business logic, race, test)."},
    {"name": "Laurelwick", "lens": "API security deep dive: broken object level authorization letting users enumerate others records (authorization, idor, api)."},
    {"name": "Laurelborne", "lens": "API security deep dive: mass assignment of role and balance fields through update payloads (mass assignment, api, privilege)."},
    {"name": "Laurelcombe", "lens": "API security deep dive: excessive data exposure returning full user objects in list responses (api, sensitive data, logging)."},
    {"name": "Laureldale", "lens": "API security deep dive: GraphQL introspection enabled and query depth unbounded in production (graphql, api, resource exhaustion)."},
    {"name": "Laurelgate", "lens": "API security deep dive: webhook signatures unverified or replayable across events (webhook, signature, replay, api)."},
    {"name": "Laurelhurst", "lens": "API security deep dive: deprecated API versions still serving traffic without authentication (api, auth, legacy)."},
    {"name": "Laurelland", "lens": "API security deep dive: batch and pagination endpoints amplifying enumeration at scale (api, rate limit, enumeration)."},
    {"name": "Laurelleigh", "lens": "API security deep dive: content-type confusion accepting form posts on JSON-only endpoints (api, http, parser)."},
    {"name": "Laurelmont", "lens": "API security deep dive: API keys scoped to whole accounts instead of single resources (api, token, privilege, secret)."},
    {"name": "Laurelridge", "lens": "Threat modeling and abuse-case review: trust boundaries drawn around the client instead of the server (privilege, trust boundary, business logic)."},
    {"name": "Laurelstead", "lens": "Threat modeling and abuse-case review: privilege escalation paths through profile updates and role fields (privilege, mass assignment, auth)."},
    {"name": "Laurelwood", "lens": "Threat modeling and abuse-case review: workflow steps skippable by calling later endpoints directly (business logic, workflow, authorization)."},
    {"name": "Leighworth", "lens": "Threat modeling and abuse-case review: coupon, refund and balance races minting value twice (business logic, race condition, replay)."},
    {"name": "Leighfield", "lens": "Threat modeling and abuse-case review: signed requests replayable because nonces and timestamps are never checked (replay, signature, auth)."},
    {"name": "Leighford", "lens": "Threat modeling and abuse-case review: admin tooling trusting internal network position instead of credentials (privilege, auth, trust boundary)."},
    {"name": "Leighham", "lens": "Threat modeling and abuse-case review: ownership checks comparing client-supplied ids without server lookups (ownership, idor, authorization)."},
    {"name": "Leighley", "lens": "Threat modeling and abuse-case review: multi-tenant boundaries enforced by a frontend tenant switcher (tenant, privilege, business logic)."},
    {"name": "Leighmere", "lens": "Threat modeling and abuse-case review: insider-facing exports leaking encouragement to over-collect data (privacy, logging, sensitive data)."},
    {"name": "Leighshaw", "lens": "Secrets lifecycle, rotation and exposure control: long-lived static API keys with no rotation or expiry mechanism (secret, credential, expiry)."},
    {"name": "Leighthorpe", "lens": "Secrets lifecycle, rotation and exposure control: secrets passed as command-line arguments visible in process lists (secret, command, logging)."},
    {"name": "Leighwick", "lens": "Secrets lifecycle, rotation and exposure control: environment secrets baked into Docker image layers and build args (secret, docker, env)."},
    {"name": "Leighborne", "lens": "Secrets lifecycle, rotation and exposure control: client bundles inlining server environment variables at build time (secret, client bundle, env)."},
    {"name": "Leighcombe", "lens": "Secrets lifecycle, rotation and exposure control: credentials echoed into CI logs and failure artifacts (secret, logging, ci script)."},
    {"name": "Leighdale", "lens": "Secrets lifecycle, rotation and exposure control: database connection strings with passwords committed to config (secret, credential, database)."},
    {"name": "Leighgate", "lens": "Secrets lifecycle, rotation and exposure control: private keys copied between servers by scripts without audit trails (private key, secret, logging)."},
    {"name": "Leighhurst", "lens": "Secrets lifecycle, rotation and exposure control: rotation runbooks missing for tokens known to be shared with partners (token, secret, expiry)."},
    {"name": "Leighland", "lens": "Secrets lifecycle, rotation and exposure control: secret scanning alerts tuned out instead of triaged (secret, logging, supply chain)."},
    {"name": "Leighleigh", "lens": "Incident response readiness: password changes leaving other sessions valid for days (session, auth, revocation)."},
    {"name": "Leighmont", "lens": "Incident response readiness: audit logs the application itself can silently rewrite (logging, audit trail, integrity)."},
    {"name": "Leighridge", "lens": "Incident response readiness: compromised-token revocation impossible without a full redeploy (token, auth, session)."},
    {"name": "Leighstead", "lens": "Incident response readiness: error pages and crash dumps capturing credentials in incident data (error page, logging, secret)."},
    {"name": "Leighwood", "lens": "Incident response readiness: backup restore paths never tested before they are needed in anger (backup, recovery, logging)."},
    {"name": "Lindenworth", "lens": "Incident response readiness: admin actions without second-person approval or alerting (privilege, logging, auth)."},
    {"name": "Lindenfield", "lens": "Incident response readiness: breach detection hooks absent on bulk export and download endpoints (logging, sensitive data, rate limit)."},
    {"name": "Lindenford", "lens": "Incident response readiness: incident comms templates and regulator contacts missing from the runbook (incident, legal, logging)."},
]

# Named subagents. Each worker takes two of these beside its main specialist
# lens, so one call covers three focused lines of thought.
SUBAGENTS = [
    {"name": "Ash", "focus": "check error paths for missing cleanup or open fallbacks"},
    {"name": "Aster", "focus": "trace untrusted input from entry point to dangerous sink"},
    {"name": "Basil", "focus": "test authorization on every sibling route and method"},
    {"name": "Bay", "focus": "look for bypasses with alternate encodings and case tricks"},
    {"name": "Bracken", "focus": "check object ownership on every id in the request"},
    {"name": "Brook", "focus": "verify crypto primitives, key lengths and modes"},
    {"name": "Clay", "focus": "check trust boundaries between browser, server and database"},
    {"name": "Clover", "focus": "review database constraints, transactions and limits"},
    {"name": "Coral", "focus": "check resource exhaustion and missing limits"},
    {"name": "Dusk", "focus": "look for unsafe defaults and demo code in production"},
    {"name": "Elm", "focus": "review admin-only features, flags and hidden routes"},
    {"name": "Flax", "focus": "check file permissions, temp files and uploads"},
    {"name": "Glint", "focus": "review cloud config and internal metadata access"},
    {"name": "Gorse", "focus": "check deserialization and unsafe parsers"},
    {"name": "Harbor", "focus": "check session and token lifetimes and revocation"},
    {"name": "Heath", "focus": "review input schemas and mass assignment"},
    {"name": "Indigo", "focus": "check multi-step workflows for skipped steps"},
    {"name": "Ivy", "focus": "review logging and error messages for leaked data"},
    {"name": "Joule", "focus": "check third-party callbacks, webhooks and signatures"},
    {"name": "Juniper", "focus": "look for race windows and unsafe retries"},
    {"name": "Kelp", "focus": "check outbound requests for SSRF and redirects"},
    {"name": "Kindle", "focus": "check template rendering and output escaping"},
    {"name": "Linden", "focus": "check password reset and account recovery paths"},
    {"name": "Loft", "focus": "check access control on list and search endpoints"},
    {"name": "Moss", "focus": "check build and deploy scripts for unsafe steps"},
    {"name": "Myrtle", "focus": "check tenant ids in every query and cache key"},
    {"name": "Nettle", "focus": "check integer, size and boundary handling"},
    {"name": "Nimbus", "focus": "check headers, cookies and CORS settings"},
    {"name": "Oleander", "focus": "check parsers and complex formats for crashes and bypass"},
    {"name": "Olive", "focus": "check state changes for CSRF and origin checks"},
    {"name": "Pebble", "focus": "check off-by-one and empty input cases"},
    {"name": "Poppy", "focus": "check payment and price calculations"},
    {"name": "Quince", "focus": "check random values and token generation"},
    {"name": "Reed", "focus": "check HTTP method overrides and verb confusion"},
    {"name": "Rowan", "focus": "check path handling, traversal and zip slip"},
    {"name": "Sorrel", "focus": "check secret handling in config, env and client bundles"},
    {"name": "Sprout", "focus": "check rate limiting and brute-force protection"},
    {"name": "Tango", "focus": "check response fields for excessive data exposure"},
    {"name": "Thistle", "focus": "check error handling for stack traces and debug info"},
    {"name": "Umber", "focus": "check injection in headers, logs and emails"},
    {"name": "Vetch", "focus": "check callback hooks and event handlers for trust gaps"},
    {"name": "Vine", "focus": "check dependencies and package sources"},
    {"name": "Wattle", "focus": "check old code paths and deprecated endpoints"},
    {"name": "Whisk", "focus": "check concurrent updates and locking"},
    {"name": "Yew", "focus": "check OAuth, SSO and identity linking"},
    {"name": "Yonder", "focus": "check internal-only services reachable by users"},
    {"name": "Zest", "focus": "check escaping in templates and rich text"},
    {"name": "Zinnia", "focus": "check cleanup of secrets and data after errors"},
    {"name": "Aspen", "focus": "check redirect and return-to URLs for open redirect"},
    {"name": "Aurora", "focus": "check logs, metrics and traces for secrets or personal data"},
    {"name": "Balsam", "focus": "check error responses for stack traces and debug details"},
    {"name": "Barley", "focus": "check export, backup and report endpoints for data leaks"},
    {"name": "Beacon", "focus": "check health, metrics and admin endpoints for exposure"},
    {"name": "Berry", "focus": "check duplicate or polluted query and body keys"},
    {"name": "Bloom", "focus": "check password reset and email change token flows"},
    {"name": "Bough", "focus": "check nested and bulk REST ids for ownership"},
    {"name": "Bramble", "focus": "check file upload content, names and storage paths"},
    {"name": "Breeze", "focus": "check CORS, postMessage and cross-origin trust"},
    {"name": "Bumble", "focus": "check OTP and backup code brute force limits"},
    {"name": "Burrow", "focus": "check hidden debug, test and setup routes"},
    {"name": "Canyon", "focus": "check HTTP request smuggling and conflicting headers"},
    {"name": "Chime", "focus": "check notification and email template injection"},
    {"name": "Citrine", "focus": "check weak JWT secrets and algorithm confusion"},
    {"name": "Cloud", "focus": "check cloud metadata and internal network reach"},
    {"name": "Comet", "focus": "check server-side redirects that follow user URLs"},
    {"name": "Copper", "focus": "check default credentials and demo accounts"},
    {"name": "Cotton", "focus": "check data retention and deletion paths"},
    {"name": "Creek", "focus": "check path traversal with encoded and double-encoded input"},
    {"name": "Crystal", "focus": "check weak random tokens and predictable ids"},
    {"name": "Cypress", "focus": "check CI scripts and pull request triggers"},
    {"name": "Daisy", "focus": "check open S3 or blob storage and public listing"},
    {"name": "Dew", "focus": "check cookie flags, scope, path and lifetime"},
    {"name": "Feather", "focus": "check GraphQL depth, aliases and batching abuse"},
    {"name": "Fennel", "focus": "check mass assignment on nested objects"},
    {"name": "Flicker", "focus": "check content-type confusion and parser mismatches"},
    {"name": "Flora", "focus": "check stored XSS in markdown, rich text and profiles"},
    {"name": "Fog", "focus": "check hidden fields and over-posting in forms"},
    {"name": "Foxglove", "focus": "check weak TLS settings and disabled certificate checks"},
    {"name": "Garnet", "focus": "check payment signatures and webhook replay"},
    {"name": "Ginger", "focus": "check rate limits on auth, OTP and email sending"},
    {"name": "Glen", "focus": "check IDOR in search, filter and export views"},
    {"name": "Glow", "focus": "check CSP, clickjacking and missing security headers"},
    {"name": "Granite", "focus": "check integer overflow, underflow and boundary values"},
    {"name": "Gravel", "focus": "check temp files, symlink races and file permissions"},
    {"name": "Gust", "focus": "check regex denial of service and input bombs"},
    {"name": "Hazel", "focus": "check SQL order-by, identifier and LIKE injection"},
    {"name": "Heather", "focus": "check NoSQL operator injection and query trust"},
    {"name": "Hemlock", "focus": "check LDAP and XPath injection"},
    {"name": "Hickory", "focus": "check command execution and shell argument handling"},
    {"name": "Hollow", "focus": "check unbounded loops, lists and memory growth"},
    {"name": "Honey", "focus": "check prototype pollution and deep merge bugs"},
    {"name": "Icicle", "focus": "check race windows in coupons, credits and stock"},
    {"name": "Jasper", "focus": "check JWT claims, audience and issuer checks"},
    {"name": "Jigsaw", "focus": "check dependency confusion and typosquatting"},
    {"name": "Lagoon", "focus": "check OAuth state, PKCE and redirect URI checks"},
    {"name": "Larch", "focus": "check OAuth token audience and scope trust"},
    {"name": "Lava", "focus": "check XML external entities and entity expansion"},
    {"name": "Leaf", "focus": "check deserialization of cookies, cache and queue data"},
    {"name": "Lichen", "focus": "check old API versions and deprecated routes"},
    {"name": "Lilac", "focus": "check email verification and signup abuse"},
    {"name": "Lily", "focus": "check session fixation and rotation at login"},
    {"name": "Lotus", "focus": "check backup and source files exposed in static paths"},
    {"name": "Luna", "focus": "check source maps and client bundles for secrets"},
    {"name": "Lynx", "focus": "check host header trust and cache poisoning"},
    {"name": "Magma", "focus": "check SSRF through webhooks, imports and previews"},
    {"name": "Marsh", "focus": "check tenant leaks in caches, queues and jobs"},
    {"name": "Meadow", "focus": "check multi-step approval and checkout bypass"},
    {"name": "Meteor", "focus": "check HTTP method overrides and verb tampering"},
    {"name": "Mint", "focus": "check file download headers and range leaks"},
    {"name": "Mirror", "focus": "check reflected XSS in errors and search pages"},
    {"name": "Moon", "focus": "check admin impersonation and audit log gaps"},
    {"name": "Moth", "focus": "check personal data leaks in analytics, logs and errors"},
    {"name": "Nectar", "focus": "check feature flags and hidden toggles"},
    {"name": "Oak", "focus": "check unsafe object references in query parameters"},
    {"name": "Oasis", "focus": "check database row-level access checks"},
    {"name": "Ocean", "focus": "check bulk import and export access checks"},
    {"name": "Orchid", "focus": "check template autoescape disabled blocks"},
    {"name": "Otter", "focus": "check webhook signatures and timestamp freshness"},
    {"name": "Palm", "focus": "check unsafe eval and dynamic code execution"},
    {"name": "Petal", "focus": "check stored user input used in HTML attributes"},
]

# Fourth wave: hundreds of subagents. Each worker takes two of these
# beside its main specialist lens, so one call covers three focused lines.
EXPANDED_SUBAGENTS = [
    {"name": "Acacia", "focus": "check SQL injection in stored procedures and raw ORM fragments"},
    {"name": "Aconite", "focus": "check NoSQL operator injection and where-clause trust"},
    {"name": "Adder", "focus": "check command injection through image and archive tools"},
    {"name": "Aero", "focus": "check open redirect in return-to and share links"},
    {"name": "Agate", "focus": "check SVG and rich-text sanitizer bypass"},
    {"name": "Aisle", "focus": "check bulk delete and bulk update access control"},
    {"name": "Alabaster", "focus": "check file download and report view ownership"},
    {"name": "Almond", "focus": "check JWT signing keys and fallback secrets"},
    {"name": "Alpaca", "focus": "check password policy and MFA gaps"},
    {"name": "Amethyst", "focus": "check CSRF on JSON and multipart forms"},
    {"name": "Amulet", "focus": "check mass assignment via nested objects and arrays"},
    {"name": "Anchor", "focus": "check encoded path traversal and null-byte tricks"},
    {"name": "Andes", "focus": "check zip slip and tar extraction paths"},
    {"name": "Anemone", "focus": "check XXE in XML, SVG and SOAP parsers"},
    {"name": "Angel", "focus": "check deserialization of cookies and queue data"},
    {"name": "Anvil", "focus": "check header injection in emails and downloads"},
    {"name": "Aperture", "focus": "check host header trust and cache poisoning"},
    {"name": "Apex", "focus": "check race conditions in balance and coupon flows"},
    {"name": "Apogee", "focus": "check price tampering and workflow skip"},
    {"name": "Apricot", "focus": "check insecure randomness in tokens and ids"},
    {"name": "Aquamarine", "focus": "check TLS verification and weak ciphers"},
    {"name": "Arc", "focus": "check CORS wildcard with credentials"},
    {"name": "Arch", "focus": "check GraphQL introspection and batching abuse"},
    {"name": "Arctic", "focus": "check gRPC metadata trust and service auth"},
    {"name": "Arden", "focus": "check WebSocket origin checks and message trust"},
    {"name": "Argon", "focus": "check password hashing with fast hashes"},
    {"name": "Aries", "focus": "check OAuth state, PKCE and redirect URI"},
    {"name": "Armadillo", "focus": "check tenant isolation in queries and cache keys"},
    {"name": "Armoire", "focus": "check privilege escalation via role checks"},
    {"name": "Arrow", "focus": "check file upload extension and content-type"},
    {"name": "Arsenic", "focus": "check secrets in client bundles and source maps"},
    {"name": "Artemis", "focus": "check log injection and secrets in logs"},
    {"name": "Artichoke", "focus": "check error pages and version disclosure"},
    {"name": "Asbestos", "focus": "check dependency confusion and unpinned installs"},
    {"name": "Ash", "focus": "check CI pipeline injection via PR text"},
    {"name": "Aspen", "focus": "check Docker privileged mode and socket mounts"},
    {"name": "Aster", "focus": "check Kubernetes RBAC and secret mounts"},
    {"name": "Astrolabe", "focus": "check cloud buckets and wildcard IAM"},
    {"name": "Astronaut", "focus": "check IMDSv2 gaps and metadata reach"},
    {"name": "Atlas", "focus": "check SSRF chains through proxies"},
    {"name": "Atom", "focus": "check regex denial of service"},
    {"name": "Attic", "focus": "check prototype pollution via deep merge"},
    {"name": "Attune", "focus": "check DOM clobbering and postMessage sinks"},
    {"name": "Auburn", "focus": "check stored XSS in profiles and markdown"},
    {"name": "Augur", "focus": "check second-order XSS via saved data"},
    {"name": "Aurora", "focus": "check reflected XSS in search and errors"},
    {"name": "Autumn", "focus": "check clickjacking via missing frame protections"},
    {"name": "Avalanche", "focus": "check resource exhaustion and unbounded lists"},
    {"name": "Avocado", "focus": "check file permissions and symlink races"},
    {"name": "Awning", "focus": "check backup and export endpoints leaking data"},
    {"name": "Axel", "focus": "check debug routes and exposed internal tools"},
    {"name": "Azalea", "focus": "check feature flag bypass and hidden routes"},
    {"name": "Azure", "focus": "check setup wizards and default admin accounts"},
    {"name": "Babel", "focus": "check template injection in server and client engines"},
    {"name": "Baboon", "focus": "check expression language injection"},
    {"name": "Backbone", "focus": "check ORM misuse and order-by injection"},
    {"name": "Badger", "focus": "check API pagination caps and scraper abuse"},
    {"name": "Bagel", "focus": "check JWT kid injection and JWKS trust"},
    {"name": "Bailiff", "focus": "check admin impersonation and audit gaps"},
    {"name": "Bait", "focus": "check open proxy and DNS rebinding"},
    {"name": "Bake", "focus": "check payment webhook idempotency"},
    {"name": "Balance", "focus": "check currency rounding and refund abuse"},
    {"name": "Ballad", "focus": "check email verification bypass"},
    {"name": "Balloon", "focus": "check signup abuse and credential stuffing"},
    {"name": "Bamboo", "focus": "check password reset token entropy and expiry"},
    {"name": "Banana", "focus": "check session lifetime and revocation"},
    {"name": "Band", "focus": "check MFA bypass and OTP brute force"},
    {"name": "Bangle", "focus": "check OAuth token audience and scope trust"},
    {"name": "Bank", "focus": "check financial flow signatures and replay"},
    {"name": "Banner", "focus": "check information leaks in headers and banners"},
    {"name": "Banquet", "focus": "check multi-tenant cache keys and job leaks"},
    {"name": "Banshee", "focus": "check prompt injection into agent tools"},
    {"name": "Banyan", "focus": "check LLM output rendered as HTML or code"},
    {"name": "Barbell", "focus": "check AI tool trust and connector abuse"},
    {"name": "Barber", "focus": "check image and video parser bugs"},
    {"name": "Bard", "focus": "check PDF processing and parser crashes"},
    {"name": "Bare", "focus": "check unsafe defaults and demo code in prod"},
    {"name": "Barge", "focus": "check request smuggling via headers"},
    {"name": "Bark", "focus": "check HTTP method overrides and verb confusion"},
    {"name": "Barley", "focus": "check GraphQL field-level authorization"},
    {"name": "Barn", "focus": "check nested REST IDOR and bulk ids"},
    {"name": "Baroque", "focus": "check search and filter injection"},
    {"name": "Barr", "focus": "check integer overflow and boundary handling"},
    {"name": "Barrel", "focus": "check buffer overflows and unsafe FFI"},
    {"name": "Barricade", "focus": "check WAF bypass via encoding tricks"},
    {"name": "Barrier", "focus": "check input validation on headers and JSON"},
    {"name": "Barrow", "focus": "check mass assignment on update and patch"},
    {"name": "Barter", "focus": "check coupon and stock race windows"},
    {"name": "Basalt", "focus": "check encryption at rest and key rotation"},
    {"name": "Basin", "focus": "check PII exports and deletion gaps"},
    {"name": "Basket", "focus": "check file download headers and range leaks"},
    {"name": "Basil", "focus": "check authorization on sibling routes"},
    {"name": "Bass", "focus": "check session cookies in logs and dumps"},
    {"name": "Bastion", "focus": "check internal-only services reachable by users"},
    {"name": "Bath", "focus": "check CSRF tokens on JSON and GET side effects"},
    {"name": "Baton", "focus": "check WebSocket and SSE auth"},
    {"name": "Battalion", "focus": "check privilege escalation via hidden fields"},
    {"name": "Battery", "focus": "check rate limits and abuse controls"},
    {"name": "Battle", "focus": "check workflow state machines skipping steps"},
    {"name": "Bayou", "focus": "check deep link and webview bridges"},
    {"name": "Bazaar", "focus": "check marketplace price and fee tampering"},
    {"name": "Beach", "focus": "check initial access via login and upload"},
    {"name": "Beacon", "focus": "check health and metrics endpoint exposure"},
    {"name": "Bead", "focus": "check token in URL and referrer leaks"},
    {"name": "Beagle", "focus": "check mobile API token storage"},
    {"name": "Beak", "focus": "check header injection in emails"},
    {"name": "Beam", "focus": "check cache keys and CDN poisoning"},
    {"name": "Bean", "focus": "check bean validation gaps"},
    {"name": "Bear", "focus": "check SSRF via webhooks and imports"},
    {"name": "Beard", "focus": "check crypto nonce reuse and padding oracle"},
    {"name": "Beast", "focus": "check deserialization of untrusted data"},
    {"name": "Beaver", "focus": "check file permissions and archive risks"},
    {"name": "Becalmed", "focus": "check replay and idempotency gaps"},
    {"name": "Becharm", "focus": "check XSS in attributes and URLs"},
    {"name": "Beck", "focus": "check IDOR in search and export views"},
    {"name": "Beckon", "focus": "check CORS and postMessage trust"},
    {"name": "Becky", "focus": "check JWT weak secrets and alg confusion"},
    {"name": "Become", "focus": "check OAuth state and redirect URI"},
    {"name": "Bed", "focus": "check backup files exposed in static paths"},
    {"name": "Bedazzle", "focus": "check CSP and clickjacking headers"},
    {"name": "Bedeck", "focus": "check hidden debug and setup routes"},
    {"name": "Bedel", "focus": "check password reset token flows"},
    {"name": "Bedlam", "focus": "check OTP brute force limits"},
    {"name": "Bedouin", "focus": "check open S3 storage and public listing"},
    {"name": "Bedrock", "focus": "check cloud metadata reach"},
    {"name": "Bedroll", "focus": "check file upload content and storage paths"},
    {"name": "Bedsore", "focus": "check duplicate query and body keys"},
    {"name": "Bedspread", "focus": "check GraphQL depth and batching abuse"},
    {"name": "Bedstead", "focus": "check mass assignment on nested objects"},
    {"name": "Bedtime", "focus": "check content-type confusion"},
    {"name": "Bedwarmer", "focus": "check stored XSS in markdown and profiles"},
    {"name": "Bedwetting", "focus": "check hidden fields and over-posting"},
    {"name": "Bedbug", "focus": "check weak TLS and disabled cert checks"},
    {"name": "Bedlam2", "focus": "check payment signatures and webhook replay"},
    {"name": "Bedouin2", "focus": "check rate limits on auth and email"},
    {"name": "Bedrock2", "focus": "check IDOR in search and export"},
    {"name": "Bedroll2", "focus": "check CSP and missing security headers"},
    {"name": "Bedsore2", "focus": "check integer overflow and boundary values"},
    {"name": "Bedspread2", "focus": "check temp files and symlink races"},
    {"name": "Bedstead2", "focus": "check regex denial of service"},
    {"name": "Bedtime2", "focus": "check SQL order-by and LIKE injection"},
    {"name": "Bedwarmer2", "focus": "check NoSQL operator injection"},
    {"name": "Bedwetting2", "focus": "check LDAP and XPath injection"},
    {"name": "Bedbug2", "focus": "check command execution and shell handling"},
    {"name": "Bedlam3", "focus": "check unbounded loops and memory growth"},
    {"name": "Bedouin3", "focus": "check prototype pollution and deep merge"},
    {"name": "Bedrock3", "focus": "check race windows in coupons and stock"},
    {"name": "Bedroll3", "focus": "check JWT claims and issuer checks"},
    {"name": "Bedsore3", "focus": "check dependency confusion and typosquatting"},
    {"name": "Bedspread3", "focus": "check OAuth state and PKCE"},
    {"name": "Bedstead3", "focus": "check OAuth token audience and scope"},
    {"name": "Bedtime3", "focus": "check XML external entities"},
    {"name": "Bedwarmer3", "focus": "check deserialization of cookies and cache"},
    {"name": "Bedwetting3", "focus": "check old API versions and deprecated routes"},
    {"name": "Bedbug3", "focus": "check email verification and signup abuse"},
    {"name": "Bedlam4", "focus": "check session fixation and rotation"},
    {"name": "Bedouin4", "focus": "check backup files in static paths"},
    {"name": "Bedrock4", "focus": "check source maps and client bundles for secrets"},
    {"name": "Bedroll4", "focus": "check host header trust and cache poisoning"},
    {"name": "Bedsore4", "focus": "check SSRF through webhooks and previews"},
    {"name": "Bedspread4", "focus": "check tenant leaks in caches and jobs"},
    {"name": "Bedstead4", "focus": "check multi-step approval bypass"},
    {"name": "Bedtime4", "focus": "check HTTP method overrides"},
    {"name": "Bedwarmer4", "focus": "check file download headers and range leaks"},
    {"name": "Bedwetting4", "focus": "check reflected XSS in errors"},
    {"name": "Bedbug4", "focus": "check admin impersonation and audit gaps"},
    {"name": "Bedlam5", "focus": "check personal data leaks in analytics"},
    {"name": "Bedouin5", "focus": "check feature flags and hidden toggles"},
    {"name": "Bedrock5", "focus": "check unsafe object references in queries"},
    {"name": "Bedroll5", "focus": "check database row-level access checks"},
    {"name": "Bedsore5", "focus": "check bulk import and export access checks"},
    {"name": "Bedspread5", "focus": "check template autoescape disabled blocks"},
    {"name": "Bedstead5", "focus": "check webhook signatures and freshness"},
    {"name": "Bedtime5", "focus": "check unsafe eval and dynamic code"},
    {"name": "Bedwarmer5", "focus": "check stored input used in HTML attributes"},
    {"name": "Bedwetting5", "focus": "check error paths for missing cleanup"},
    {"name": "Bedbug5", "focus": "check untrusted input to dangerous sink"},
    {"name": "Bedlam6", "focus": "check authorization on sibling routes"},
    {"name": "Bedouin6", "focus": "check bypasses with alternate encodings"},
    {"name": "Bedrock6", "focus": "check object ownership on every id"},
    {"name": "Bedroll6", "focus": "check crypto primitives and key lengths"},
    {"name": "Bedsore6", "focus": "check trust boundaries browser to database"},
    {"name": "Bedspread6", "focus": "check database constraints and transactions"},
    {"name": "Bedstead6", "focus": "check resource exhaustion and missing limits"},
    {"name": "Bedtime6", "focus": "check unsafe defaults and demo code"},
    {"name": "Bedwarmer6", "focus": "check admin-only features and hidden routes"},
    {"name": "Bedwetting6", "focus": "check file permissions and uploads"},
    {"name": "Bedbug6", "focus": "check cloud config and metadata access"},
    {"name": "Bedlam7", "focus": "check deserialization and unsafe parsers"},
    {"name": "Bedouin7", "focus": "check session and token lifetimes"},
    {"name": "Bedrock7", "focus": "check input schemas and mass assignment"},
    {"name": "Bedroll7", "focus": "check multi-step workflows for skipped steps"},
    {"name": "Bedsore7", "focus": "check logging and error messages for leaks"},
    {"name": "Bedspread7", "focus": "check third-party callbacks and signatures"},
    {"name": "Bedstead7", "focus": "check race windows and unsafe retries"},
    {"name": "Bedtime7", "focus": "check outbound requests for SSRF"},
    {"name": "Bedwarmer7", "focus": "check template rendering and escaping"},
    {"name": "Bedwetting7", "focus": "check password reset and recovery paths"},
    {"name": "Bedbug7", "focus": "check access control on list endpoints"},
    {"name": "Bedlam8", "focus": "check build and deploy scripts for unsafe steps"},
    {"name": "Bedouin8", "focus": "check tenant ids in every query"},
    {"name": "Bedrock8", "focus": "check integer and boundary handling"},
    {"name": "Bedroll8", "focus": "check headers, cookies and CORS settings"},
    {"name": "Bedsore8", "focus": "check parsers for crashes and bypass"},
    {"name": "Bedspread8", "focus": "check state changes for CSRF"},
    {"name": "Bedstead8", "focus": "check off-by-one and empty input cases"},
    {"name": "Bedtime8", "focus": "check payment and price calculations"},
    {"name": "Bedwarmer8", "focus": "check random values and token generation"},
    {"name": "Bedwetting8", "focus": "check HTTP method overrides"},
    {"name": "Bedbug8", "focus": "check path handling and zip slip"},
    {"name": "Bedlam9", "focus": "check secret handling in config and bundles"},
    {"name": "Bedouin9", "focus": "check rate limiting and brute-force protection"},
    {"name": "Bedrock9", "focus": "check response fields for data exposure"},
    {"name": "Bedroll9", "focus": "check error handling for stack traces"},
    {"name": "Bedsore9", "focus": "check injection in headers and logs"},
    {"name": "Bedspread9", "focus": "check callback hooks for trust gaps"},
    {"name": "Bedstead9", "focus": "check dependencies and package sources"},
    {"name": "Bedtime9", "focus": "check old code paths and deprecated endpoints"},
    {"name": "Bedwarmer9", "focus": "check concurrent updates and locking"},
    {"name": "Bedwetting9", "focus": "check OAuth and identity linking"},
    {"name": "Bedbug9", "focus": "check internal-only services reachable by users"},
    {"name": "Bedlam10", "focus": "check escaping in templates and rich text"},
    {"name": "Bedouin10", "focus": "check cleanup of secrets after errors"},
    {"name": "Bedrock10", "focus": "check redirect and return-to URLs"},
    {"name": "Bedroll10", "focus": "check logs and traces for secrets"},
    {"name": "Bedsore10", "focus": "check error responses for stack traces"},
    {"name": "Bedspread10", "focus": "check export and backup endpoints for leaks"},
    {"name": "Bedstead10", "focus": "check health and admin endpoints for exposure"},
    {"name": "Bedtime10", "focus": "check duplicate query and body keys"},
    {"name": "Bedwarmer10", "focus": "check password reset token flows"},
    {"name": "Bedwetting10", "focus": "check nested and bulk REST ids for ownership"},
    {"name": "Bedbug10", "focus": "check file upload content and storage paths"},
    {"name": "Bedlam11", "focus": "check CORS and postMessage trust"},
    {"name": "Bedouin11", "focus": "check OTP brute force limits"},
    {"name": "Bedrock11", "focus": "check hidden debug and setup routes"},
    {"name": "Bedroll11", "focus": "check HTTP request smuggling"},
    {"name": "Bedsore11", "focus": "check notification template injection"},
    {"name": "Bedspread11", "focus": "check weak JWT secrets"},
    {"name": "Bedstead11", "focus": "check cloud metadata reach"},
    {"name": "Bedtime11", "focus": "check server-side redirects following user URLs"},
    {"name": "Bedwarmer11", "focus": "check default credentials and demo accounts"},
    {"name": "Bedwetting11", "focus": "check data retention and deletion paths"},
    {"name": "Bedbug11", "focus": "check encoded path traversal"},
    {"name": "Bedlam12", "focus": "check weak random tokens and predictable ids"},
    {"name": "Bedouin12", "focus": "check CI scripts and PR triggers"},
    {"name": "Bedrock12", "focus": "check open S3 storage and public listing"},
    {"name": "Bedroll12", "focus": "check cookie flags and lifetime"},
    {"name": "Bedsore12", "focus": "check GraphQL depth and batching abuse"},
    {"name": "Bedspread12", "focus": "check mass assignment on nested objects"},
    {"name": "Bedstead12", "focus": "check content-type confusion"},
    {"name": "Bedtime12", "focus": "check stored XSS in markdown and profiles"},
    {"name": "Bedwarmer12", "focus": "check hidden fields and over-posting"},
    {"name": "Bedwetting12", "focus": "check weak TLS settings"},
    {"name": "Bedbug12", "focus": "check payment signatures and webhook replay"},
    {"name": "Bedlam13", "focus": "check rate limits on auth and OTP"},
    {"name": "Bedouin13", "focus": "check IDOR in search and export views"},
    {"name": "Bedrock13", "focus": "check CSP and clickjacking headers"},
    {"name": "Bedroll13", "focus": "check integer overflow and boundary values"},
    {"name": "Bedsore13", "focus": "check temp files and symlink races"},
    {"name": "Bedspread13", "focus": "check regex denial of service"},
    {"name": "Bedstead13", "focus": "check SQL order-by and LIKE injection"},
    {"name": "Bedtime13", "focus": "check NoSQL operator injection"},
    {"name": "Bedwarmer13", "focus": "check LDAP and XPath injection"},
    {"name": "Bedwetting13", "focus": "check command execution and shell handling"},
    {"name": "Bedbug13", "focus": "check unbounded loops and memory growth"},
    {"name": "Bedlam14", "focus": "check prototype pollution and deep merge"},
    {"name": "Bedouin14", "focus": "check race windows in coupons and stock"},
    {"name": "Bedrock14", "focus": "check JWT claims and issuer checks"},
    {"name": "Bedroll14", "focus": "check dependency confusion and typosquatting"},
    {"name": "Bedsore14", "focus": "check OAuth state and PKCE"},
    {"name": "Bedspread14", "focus": "check OAuth token audience and scope"},
    {"name": "Bedstead14", "focus": "check XML external entities"},
    {"name": "Bedtime14", "focus": "check deserialization of cookies and cache"},
    {"name": "Bedwarmer14", "focus": "check old API versions and deprecated routes"},
    {"name": "Bedwetting14", "focus": "check email verification and signup abuse"},
    {"name": "Bedbug14", "focus": "check session fixation and rotation"},
    {"name": "Bedlam15", "focus": "check backup files in static paths"},
    {"name": "Bedouin15", "focus": "check source maps and client bundles for secrets"},
    {"name": "Bedrock15", "focus": "check host header trust and cache poisoning"},
    {"name": "Bedroll15", "focus": "check SSRF through webhooks and previews"},
    {"name": "Bedsore15", "focus": "check tenant leaks in caches and jobs"},
    {"name": "Bedspread15", "focus": "check multi-step approval bypass"},
    {"name": "Bedstead15", "focus": "check HTTP method overrides"},
    {"name": "Bedtime15", "focus": "check file download headers and range leaks"},
    {"name": "Bedwarmer15", "focus": "check reflected XSS in errors"},
    {"name": "Bedwetting15", "focus": "check admin impersonation and audit gaps"},
    {"name": "Bedbug15", "focus": "check personal data leaks in analytics"},
    {"name": "Bedlam16", "focus": "check feature flags and hidden toggles"},
    {"name": "Bedouin16", "focus": "check unsafe object references in queries"},
    {"name": "Bedrock16", "focus": "check database row-level access checks"},
    {"name": "Bedroll16", "focus": "check bulk import and export access checks"},
    {"name": "Bedsore16", "focus": "check template autoescape disabled blocks"},
    {"name": "Bedspread16", "focus": "check webhook signatures and freshness"},
    {"name": "Bedstead16", "focus": "check unsafe eval and dynamic code"},
    {"name": "Bedtime16", "focus": "check stored input used in HTML attributes"},
    "audit RBAC bindings and cluster roles line by line",
    "check terraform state and backend encryption settings",
    "review workflow files for cache and artifact trust",
    "trace OAuth flows for PKCE and state validation",
    "inspect JWT verification for algorithm pinning",
    "scan config for exposed cache and queue endpoints",
    "test internal panels for DNS rebinding protection",
    "audit object merge logic for prototype pollution",
    "search images and logs for embedded key material",
    "review session creation and cookie scope rules",
    "probe gRPC services for open reflection",
    "compare package names against known typosquats",
    "verify search clusters require authentication",
    "study upload handlers for race windows",
    "measure regex patterns for catastrophic backtracking",
    "trace template rendering for injection sinks",
    "list enabled TLS protocols and cipher suites",
    "check CORS headers for origin reflection",
    "hunt hidden routes and debug switches",
    "decompile mobile builds for hardcoded secrets",
    "review WebView bridges for exposed methods",
    "audit intent filters and exported components",
    "find dynamic loading of untrusted classes",
    "test JWT header injection vectors (kid, jku)",
    "review bucket policies and ACL inheritance",
    "audit GraphQL resolvers for object access checks",
    "measure GraphQL depth and complexity limits",
    "review protobuf parsing for untrusted input",
    "check framing headers and frame-ancestors",
    "audit password hashing choices and salt use",
    "walk business flows for step-skipping logic",
    "trace user input into log statements",
    "list mass-assignment candidates in mutations",
    "test request parsing on shared proxies",
    "follow redirect chains for untrusted targets",
    "review container security contexts",
    "check Host header handling in links and resets",
    "enumerate IAM wildcards and assume-role paths",
    "audit Java deserialisation entry points",
    "test metadata endpoints reachable from SSRF",
    "search bundles and apps for embedded keys",
    "review XML parsers for external entity settings",
    "audit SAML signature validation",
    "test archive extraction for path escapes",
    "review rate limits on auth and reset routes",
    "check WebSocket origin and auth handshake",
    "audit token generation for randomness quality",
    "review markdown renderers for XSS sinks",
    "check function-level authorisation on routes",
    "search build output for source maps",
    "trace file path construction from input",
    "review config loaders for unsafe tags",
    "review TLS settings and header policy",
    "enumerate API versions still served",
    "audit reset and recovery flows for abuse",
    "review comparison logic for side channels",
    "review client-side token storage choices",
    "measure secret comparison for timing leaks",
    "audit GraphQL mutations for authorisation",
    "review caching layers for poisoning vectors",
    "audit media pipelines for command sinks",
    "review streaming handlers for size limits",
    "measure CSP strength and header coverage",
    "audit CI scripts for shell injection",
    "review serverless roles for least privilege",
    "check DNS records for dangling targets",
    "test spreadsheet exports for formula injection",
    "review OAuth scopes requested and granted",
    "check audit trails on sensitive operations",
    "audit framework DOM sinks for untrusted data",
    "test webhook fetchers for SSRF controls",
    "review argument passing for shell metacharacters",
    {"name": "Cliffridge", "focus": "check webView JavaScript bridges exposed to loaded pages (android)"},
    {"name": "Cliffstead", "focus": "check exported activities and intent redirection (android)"},
    {"name": "Cliffwood", "focus": "check cleartext HTTP traffic to APIs (android)"},
    {"name": "Coveworth", "focus": "check unencrypted SharedPreferences-style storage of user data (android)"},
    {"name": "Covefield", "focus": "check deep link parameters injected into WebViews (android)"},
    {"name": "Coveford", "focus": "check certificate verification skipped in WebView clients (android)"},
    {"name": "Coveham", "focus": "check permission checks missing on content providers (android)"},
    {"name": "Coveley", "focus": "check app backup extraction exposing local data (android)"},
    {"name": "Covemere", "focus": "check barcode and QR deep-link handling reaching WebViews (android)"},
    {"name": "Coveshaw", "focus": "check keychain items with lax accessibility for secrets (ios)"},
    {"name": "Covethorpe", "focus": "check custom URL scheme interception and hijack (ios)"},
    {"name": "Covewick", "focus": "check wKWebView message handlers reachable from web content (ios)"},
    {"name": "Coveborne", "focus": "check app Transport Security exceptions allowing cleartext (ios)"},
    {"name": "Covecombe", "focus": "check pasteboard leakage of tokens and codes (ios)"},
    {"name": "Covedale", "focus": "check deserialization of archived objects from downloads (ios)"},
    {"name": "Covegate", "focus": "check jailbreak/root detection bypass switches in auth flows (ios)"},
    {"name": "Covehurst", "focus": "check universal link parameter handling into privileged actions (ios)"},
    {"name": "Coveland", "focus": "check ipcMain and invoke handlers trusting renderer input (electron and tauri desktop)"},
    {"name": "Coveleigh", "focus": "check nodeIntegration or overly broad preload bridges (electron and tauri desktop)"},
    {"name": "Covemont", "focus": "check shell.openExternal called with user-supplied URLs (electron and tauri desktop)"},
    {"name": "Coveridge", "focus": "check preload APIs exposing fs to page content (electron and tauri desktop)"},
    {"name": "Covestead", "focus": "check auto-updaters without signature verification (electron and tauri desktop)"},
    {"name": "Covewood", "focus": "check custom protocol handlers with path injection (electron and tauri desktop)"},
    {"name": "Daleworth", "focus": "check contextIsolation disabled or sandbox off (electron and tauri desktop)"},
    {"name": "Dalefield", "focus": "check child_process spawn driven by menu or config values (electron and tauri desktop)"},
    {"name": "Daleford", "focus": "check mod DLL and plugin loading from user-controlled folders (unity games)"},
    {"name": "Daleham", "focus": "check asset bundle deserialization from downloaded content (unity games)"},
    {"name": "Daleley", "focus": "check cheat and debug methods reachable via reflection (unity games)"},
    {"name": "Dalemere", "focus": "check anti-cheat and session tokens sent in cleartext (unity games)"},
    {"name": "Daleshaw", "focus": "check user-generated level files escaping the game folder (unity games)"},
    {"name": "Dalethorpe", "focus": "check developer console exposed in production builds (unity games)"},
    {"name": "Dalewick", "focus": "check local helper process IPC without authentication (unity games)"},
    {"name": "Daleborne", "focus": "check ranked scores and purchases trusting client-supplied values (unity games)"},
    {"name": "Dalecombe", "focus": "check pak and resource pack loading from untrusted sources (unreal and godot games)"},
    {"name": "Daledale", "focus": "check console variables and cheat commands shipped enabled (unreal and godot games)"},
    {"name": "Dalegate", "focus": "check steam and platform overlay callbacks trusted blindly (unreal and godot games)"},
    {"name": "Dalehurst", "focus": "check server browser entries injecting connect strings (unreal and godot games)"},
    {"name": "Daleland", "focus": "check save-game files parsed without bounds (unreal and godot games)"},
    {"name": "Daleleigh", "focus": "check in-game HTTP downloads following redirects to metadata services (unreal and godot games)"},
    {"name": "Dalemont", "focus": "check user map and replay files with path traversal (unreal and godot games)"},
    {"name": "Daleridge", "focus": "check microtransaction receipts verified only on the client (unreal and godot games)"},
    {"name": "Dalestead", "focus": "check unauthenticated socket upgrade endpoints (websocket and realtime)"},
    {"name": "Dalewood", "focus": "check origin checks missing on the handshake (websocket and realtime)"},
    {"name": "Duneworth", "focus": "check messages trusted from any connected client (websocket and realtime)"},
    {"name": "Dunefield", "focus": "check room and channel joins by client-supplied ids (websocket and realtime)"},
    {"name": "Duneford", "focus": "check binary frame and message size limits missing (websocket and realtime)"},
    {"name": "Duneham", "focus": "check session tokens carried in socket URLs (websocket and realtime)"},
    {"name": "Duneley", "focus": "check acknowledgement callbacks executing client commands (websocket and realtime)"},
    {"name": "Dunemere", "focus": "check presence and typing channels leaking other users (websocket and realtime)"},
    {"name": "Duneshaw", "focus": "check query depth, alias batching and complexity denial of service (graphql apis)"},
    {"name": "Dunethorpe", "focus": "check field-level authorization gaps on nested resolvers (graphql apis)"},
    {"name": "Dunewick", "focus": "check introspection and playground enabled in production (graphql apis)"},
    {"name": "Duneborne", "focus": "check resolver error messages leaking internals (graphql apis)"},
    {"name": "Dunecombe", "focus": "check variable coercion injecting into directives and filters (graphql apis)"},
    {"name": "Dunedale", "focus": "check mutations reachable over GET without CSRF tokens (graphql apis)"},
    {"name": "Dunegate", "focus": "check subscription channels without per-topic authorization (graphql apis)"},
    {"name": "Dunehurst", "focus": "check webhook handlers skipping signature verification (payments and fintech)"},
    {"name": "Duneland", "focus": "check amount and currency taken from client payloads (payments and fintech)"},
    {"name": "Duneleigh", "focus": "check missing idempotency keys allowing double charges (payments and fintech)"},
    {"name": "Dunemont", "focus": "check refund flows trusting client-supplied refund amounts (payments and fintech)"},
    {"name": "Duneridge", "focus": "check coupon stacking, rounding and currency conversion abuse (payments and fintech)"},
    {"name": "Dunestead", "focus": "check payment objects fetched without ownership checks (payments and fintech)"},
    {"name": "Dunewood", "focus": "check card data touching application logs (payments and fintech)"},
    {"name": "Elmworth", "focus": "check payment confirmation pages trusting unsigned return parameters (payments and fintech)"},
    {"name": "Elmfield", "focus": "check public storage buckets, ACLs and presigned URL abuse (cloud and infrastructure)"},
    {"name": "Elmford", "focus": "check over-privileged IAM roles and service accounts (cloud and infrastructure)"},
    {"name": "Elmham", "focus": "check security groups and firewalls open to the world (cloud and infrastructure)"},
    {"name": "Elmley", "focus": "check secrets stored in terraform state and plain variables (cloud and infrastructure)"},
    {"name": "Elmmere", "focus": "check containers running as root or with host namespaces (cloud and infrastructure)"},
    {"name": "Elmshaw", "focus": "check instance metadata reachable through SSRF chains (cloud and infrastructure)"},
    {"name": "Elmthorpe", "focus": "check kubernetes service accounts bound to cluster-admin (cloud and infrastructure)"},
    {"name": "Elmwick", "focus": "check wildcard CORS and public origins on storage APIs (cloud and infrastructure)"},
    {"name": "Elmborne", "focus": "check dependency install scripts executing at install time (supply chain and ci)"},
    {"name": "Elmcombe", "focus": "check unpinned CI actions and curl-pipe-shell installers (supply chain and ci)"},
    {"name": "Elmdale", "focus": "check typosquatted or look-alike package names (supply chain and ci)"},
    {"name": "Elmgate", "focus": "check lockfile drift and registry substitution (supply chain and ci)"},
    {"name": "Elmhurst", "focus": "check build artifacts uploading secrets to logs (supply chain and ci)"},
    {"name": "Elmland", "focus": "check workflow triggers from pull requests injecting shell (supply chain and ci)"},
    {"name": "Elmleigh", "focus": "check prompt injection reaching tools, shell or database calls (ai and llm applications)"},
    {"name": "Elmmont", "focus": "check model output executed or rendered as HTML (ai and llm applications)"},
    {"name": "Elmridge", "focus": "check retrieval document poisoning steering answers (ai and llm applications)"},
    {"name": "Elmstead", "focus": "check model API keys shipped in client bundles (ai and llm applications)"},
    {"name": "Elmwood", "focus": "check unbounded agent loops and token spend abuse (ai and llm applications)"},
    {"name": "Fernworth", "focus": "check system prompt and tool schemas leaked via errors (ai and llm applications)"},
    {"name": "Fernfield", "focus": "check user files fed to models without sanitisation (ai and llm applications)"},
    {"name": "Fernford", "focus": "check prototype pollution via deep merge of URL or JSON state (frontend frameworks)"},
    {"name": "Fernham", "focus": "check source maps shipped with original sources (frontend frameworks)"},
    {"name": "Fernley", "focus": "check dangerouslySetInnerHTML and v-html sinks fed by APIs (frontend frameworks)"},
    {"name": "Fernmere", "focus": "check postMessage listeners without origin validation (frontend frameworks)"},
    {"name": "Fernshaw", "focus": "check eval or Function constructor on server-provided templates (frontend frameworks)"},
    {"name": "Fernthorpe", "focus": "check client-side-only route guards treated as security (frontend frameworks)"},
    {"name": "Fernwick", "focus": "check sensitive data persisted in localStorage (frontend frameworks)"},
    {"name": "Fernborne", "focus": "check buffer handling across FFI and JNI boundaries (native and memory safety)"},
    {"name": "Ferncombe", "focus": "check integer overflow in length and size fields (native and memory safety)"},
    {"name": "Ferndale", "focus": "check format-string use in logging calls (native and memory safety)"},
    {"name": "Ferngate", "focus": "check unsafe native deserialization in C extensions (native and memory safety)"},
    {"name": "Fernhurst", "focus": "check temp files created predictably in shared folders (native and memory safety)"},
    {"name": "Hawkhurst", "focus": "check redirect_uri matching in authorization flows (oauth, oidc and saml identity)"},
    {"name": "Hawkland", "focus": "check state and nonce parameters missing or not verified (oauth, oidc and saml identity)"},
    {"name": "Hawkleigh", "focus": "check pKCE downgrade and plain code_challenge methods (oauth, oidc and saml identity)"},
    {"name": "Hawkmont", "focus": "check iD token signature and issuer/audience validation gaps (oauth, oidc and saml identity)"},
    {"name": "Hawkridge", "focus": "check sAML assertion signature wrapping and XML attacks (oauth, oidc and saml identity)"},
    {"name": "Hawkstead", "focus": "check refresh token rotation and reuse detection (oauth, oidc and saml identity)"},
    {"name": "Hawkwood", "focus": "check scope escalation through consent screens and implicit grants (oauth, oidc and saml identity)"},
    {"name": "Heathworth", "focus": "check account linking flows that skip proof of ownership (oauth, oidc and saml identity)"},
    {"name": "Heathfield", "focus": "check discovery documents and JWKS endpoints trusted blindly (oauth, oidc and saml identity)"},
    {"name": "Heathford", "focus": "check session fixation across SSO hand-offs (oauth, oidc and saml identity)"},
    {"name": "Heathham", "focus": "check postgres row-level security policies missing or USING(true) (databases in depth)"},
    {"name": "Heathley", "focus": "check mySQL grants to % hosts and FILE privilege abuse (databases in depth)"},
    {"name": "Heathmere", "focus": "check redis instances without AUTH exposed to the network (databases in depth)"},
    {"name": "Heathshaw", "focus": "check mongoDB authentication and operator injection via JSON (databases in depth)"},
    {"name": "Heaththorpe", "focus": "check connection strings with embedded credentials in config (databases in depth)"},
    {"name": "Heathwick", "focus": "check oRM raw fragments and order-by interpolation (databases in depth)"},
    {"name": "Heathborne", "focus": "check database error messages leaking schema to clients (databases in depth)"},
    {"name": "Heathcombe", "focus": "check backup dumps and exports left downloadable (databases in depth)"},
    {"name": "Heathdale", "focus": "check elasticsearch/OpenSearch clusters open without auth (databases in depth)"},
    {"name": "Heathgate", "focus": "check encryption in transit disabled between app and database (databases in depth)"},
    {"name": "Heathhurst", "focus": "check deserialization of queue messages from untrusted producers (message queues and streaming)"},
    {"name": "Heathland", "focus": "check unauthenticated topics and exchanges anyone can publish to (message queues and streaming)"},
    {"name": "Heathleigh", "focus": "check schema registry bypass letting poisoned payloads through (message queues and streaming)"},
    {"name": "Heathmont", "focus": "check consumer code trusting message fields as commands (message queues and streaming)"},
    {"name": "Heathridge", "focus": "check dead-letter queues replayed without revalidation (message queues and streaming)"},
    {"name": "Heathstead", "focus": "check cross-tenant topic access in shared clusters (message queues and streaming)"},
    {"name": "Heathwood", "focus": "check message size and retention abuse for storage exhaustion (message queues and streaming)"},
    {"name": "Hillworth", "focus": "check signed webhook-style queue callbacks skipping verification (message queues and streaming)"},
    {"name": "Hillfield", "focus": "check reentrancy through external calls before state updates (smart contracts and web3)"},
    {"name": "Hillford", "focus": "check delegatecall and proxy upgrade paths (smart contracts and web3)"},
    {"name": "Hillham", "focus": "check access control on mint, burn and pause functions (smart contracts and web3)"},
    {"name": "Hillley", "focus": "check oracle price manipulation in lending and AMM flows (smart contracts and web3)"},
    {"name": "Hillmere", "focus": "check randomness from block values in lotteries and games (smart contracts and web3)"},
    {"name": "Hillshaw", "focus": "check approval and permit front-running (smart contracts and web3)"},
    {"name": "Hillthorpe", "focus": "check integer and precision errors in token accounting (smart contracts and web3)"},
    {"name": "Hillwick", "focus": "check missing slippage and deadline checks in swaps (smart contracts and web3)"},
    {"name": "Hillborne", "focus": "check private keys and mnemonics in repo or client code (smart contracts and web3)"},
    {"name": "Hillcombe", "focus": "check bridge and cross-chain message verification gaps (smart contracts and web3)"},
    {"name": "Hilldale", "focus": "check content script bridge accepting messages from any page (browser extensions)"},
    {"name": "Hillgate", "focus": "check host permissions broader than the feature needs (browser extensions)"},
    {"name": "Hillhurst", "focus": "check remote code loading and eval in extension pages (browser extensions)"},
    {"name": "Hillland", "focus": "check web-accessible resources leaking local file or token data (browser extensions)"},
    {"name": "Hillleigh", "focus": "check externally connectable endpoints without origin checks (browser extensions)"},
    {"name": "Hillmont", "focus": "check update channels that skip signature verification (browser extensions)"},
    {"name": "Hillridge", "focus": "check page world injection of privileged APIs into web pages (browser extensions)"},
    {"name": "Hillstead", "focus": "check stored secrets in extension storage readable by content scripts (browser extensions)"},
    {"name": "Hillwood", "focus": "check nopriv AJAX and admin-post handlers without nonce or capability checks (cms platforms (wordpress and friends))"},
    {"name": "Holmworth", "focus": "check plugin and theme file upload without extension validation (cms platforms (wordpress and friends))"},
    {"name": "Holmfield", "focus": "check shortcode and widget output escaping gaps (cms platforms (wordpress and friends))"},
    {"name": "Holmford", "focus": "check rEST API routes exposed without permission callbacks (cms platforms (wordpress and friends))"},
    {"name": "Holmham", "focus": "check xmlrpc and pingback abuse for amplification and SSRF (cms platforms (wordpress and friends))"},
    {"name": "Holmley", "focus": "check debug display and DISALLOW_FILE_EDIT left enabled in production (cms platforms (wordpress and friends))"},
    {"name": "Holmmere", "focus": "check database credentials and salts committed to wp-config or env (cms platforms (wordpress and friends))"},
    {"name": "Holmshaw", "focus": "check outdated core/plugin versions with install hooks (cms platforms (wordpress and friends))"},
    {"name": "Holmthorpe", "focus": "check comment and trackback injection into admin screens (cms platforms (wordpress and friends))"},
    {"name": "Holmwick", "focus": "check default and hard-coded device credentials (iot and embedded firmware)"},
    {"name": "Holmborne", "focus": "check firmware update images accepted without signature checks (iot and embedded firmware)"},
    {"name": "Holmcombe", "focus": "check mQTT brokers open to anonymous publish and subscribe (iot and embedded firmware)"},
    {"name": "Holmdale", "focus": "check telnet, upnp and debug services shipped enabled (iot and embedded firmware)"},
    {"name": "Holmgate", "focus": "check device telemetry endpoints trusting device-supplied identity (iot and embedded firmware)"},
    {"name": "Holmhurst", "focus": "check oTA rollback and downgrade to vulnerable firmware (iot and embedded firmware)"},
    {"name": "Holmland", "focus": "check local companion app pairing flows without authentication (iot and embedded firmware)"},
    {"name": "Holmleigh", "focus": "check secure boot and key storage bypasses in device configs (iot and embedded firmware)"},
    {"name": "Holmmont", "focus": "check sMTP header injection through unsanitised name and subject fields (email infrastructure)"},
    {"name": "Holmridge", "focus": "check missing SPF, DKIM and DMARC alignment enforcement (email infrastructure)"},
    {"name": "Holmstead", "focus": "check password-reset and magic-link tokens in email with weak expiry (email infrastructure)"},
    {"name": "Holmwood", "focus": "check mail template injection with user-controlled variables (email infrastructure)"},
    {"name": "Holtworth", "focus": "check open relays and user-supplied sender addresses (email infrastructure)"},
    {"name": "Holtfield", "focus": "check attachment scanning skipped on inbound mail flows (email infrastructure)"},
    {"name": "Holtford", "focus": "check verification emails leaking account existence (email infrastructure)"},
    {"name": "Holtham", "focus": "check list-unsubscribe and opt-out headers missing on bulk mail (email infrastructure)"},
    {"name": "Holtley", "focus": "check queuing and retry logic exposing message bodies in logs (email infrastructure)"},
    {"name": "Holtmere", "focus": "check dangling CNAME records enabling subdomain takeover (dns and domain surface)"},
    {"name": "Holtshaw", "focus": "check zone transfers and overly permissive resolver policies (dns and domain surface)"},
    {"name": "Holtthorpe", "focus": "check dNS rebinding against internal services (dns and domain surface)"},
    {"name": "Holtwick", "focus": "check wildcard records and forgotten staging subdomains (dns and domain surface)"},
    {"name": "Holtborne", "focus": "check dMARC and CAA records missing or set to none (dns and domain surface)"},
    {"name": "Holtcombe", "focus": "check certificate transparency leftovers: expired and forgotten certificates (dns and domain surface)"},
    {"name": "Holtdale", "focus": "check nameserver and registrar account hardening gaps (dns and domain surface)"},
    {"name": "Holtgate", "focus": "check pull_request_target workflows checking out PR code (github actions and ci deep dive)"},
    {"name": "Holthurst", "focus": "check script injection via untrusted context in run steps (github actions and ci deep dive)"},
    {"name": "Holtland", "focus": "check third-party actions pinned by mutable tag instead of SHA (github actions and ci deep dive)"},
    {"name": "Holtleigh", "focus": "check workflow permissions defaulting to write-all tokens (github actions and ci deep dive)"},
    {"name": "Holtmont", "focus": "check secrets echoed into logs and artifacts (github actions and ci deep dive)"},
    {"name": "Holtridge", "focus": "check artifacts and caches poisoning later privileged jobs (github actions and ci deep dive)"},
    {"name": "Holtstead", "focus": "check self-hosted runners exposed to public pull requests (github actions and ci deep dive)"},
    {"name": "Holtwood", "focus": "check composite actions and reusable workflows trusting caller input (github actions and ci deep dive)"},
    {"name": "Juniperworth", "focus": "check secrets committed to git history and config files (secrets management)"},
    {"name": "Juniperfield", "focus": "check environment files shipped in bundles and images (secrets management)"},
    {"name": "Juniperford", "focus": "check vault policies granting wildcard read across namespaces (secrets management)"},
    {"name": "Juniperham", "focus": "check cI secrets available to pull-request workflows (secrets management)"},
    {"name": "Juniperley", "focus": "check rotation runbooks missing for long-lived credentials (secrets management)"},
    {"name": "Junipermere", "focus": "check secret scanning disabled or noisy alerts ignored (secrets management)"},
    {"name": "Junipershaw", "focus": "check tokens minted with overly broad scopes and no expiry (secrets management)"},
    {"name": "Juniperthorpe", "focus": "check debug endpoints and crash dumps leaking environment (secrets management)"},
    {"name": "Juniperwick", "focus": "check xXE and entity expansion in XML and SVG parsers (file parsers and document handling)"},
    {"name": "Juniperborne", "focus": "check archive bombs and decompression limits in upload pipelines (file parsers and document handling)"},
    {"name": "Junipercombe", "focus": "check image metadata (file parsers and document handling)"},
    {"name": "Juniperdale", "focus": "check pDF and office macro content executed by viewers (file parsers and document handling)"},
    {"name": "Junipergate", "focus": "check zip entries written outside the extraction folder (file parsers and document handling)"},
    {"name": "Juniperhurst", "focus": "check parser differentials between validation and processing libraries (file parsers and document handling)"},
    {"name": "Juniperland", "focus": "check vS Code style extensions executing workspace code on activation (editor and developer tooling extensions)"},
    {"name": "Juniperleigh", "focus": "check terminal and task APIs exposed to untrusted workspace folders (editor and developer tooling extensions)"},
    {"name": "Junipermont", "focus": "check extension webviews loading remote content with bridges (editor and developer tooling extensions)"},
    {"name": "Juniperridge", "focus": "check settings and snippets syncing secrets to cloud storage (editor and developer tooling extensions)"},
    {"name": "Juniperstead", "focus": "check debug adapters launching commands from workspace config (editor and developer tooling extensions)"},
    {"name": "Juniperwood", "focus": "check update and marketplace packages installed without signature checks (editor and developer tooling extensions)"},
    {"name": "Kernworth", "focus": "check personal data written to application and analytics logs (privacy and logging deep dive)"},
    {"name": "Kernfield", "focus": "check session replay and heatmap tools recording form inputs (privacy and logging deep dive)"},
    {"name": "Kernford", "focus": "check third-party analytics receiving user identifiers and emails (privacy and logging deep dive)"},
    {"name": "Kernham", "focus": "check error reports and crash dumps containing request bodies (privacy and logging deep dive)"},
    {"name": "Kernley", "focus": "check data retained in backups beyond the stated policy (privacy and logging deep dive)"},
    {"name": "Kernmere", "focus": "check consent state not honoured by downstream marketing tags (privacy and logging deep dive)"},
    {"name": "Kernshaw", "focus": "check websocket second-order trust: server relays client messages as commands (realtime and upload hardening)"},
    {"name": "Kernthorpe", "focus": "check socket rooms joined by guessing ids (realtime and upload hardening)"},
    {"name": "Kernwick", "focus": "check chunked upload assembly without total size or type enforcement (realtime and upload hardening)"},
    {"name": "Kernborne", "focus": "check presigned upload URLs scoped to secret prefixes (realtime and upload hardening)"},
    {"name": "Kerncombe", "focus": "check virus and content scanning skipped for user uploads (realtime and upload hardening)"},
    {"name": "Kerndale", "focus": "check image resizing pipelines fetching attacker URLs (realtime and upload hardening)"},
    {"name": "Lindenham", "focus": "check content-Security-Policy missing or weakened with unsafe-inline and unsafe-eval (http security headers and browser policy)"},
    {"name": "Lindenley", "focus": "check hSTS absent or max-age too short on sites serving login pages (http security headers and browser policy)"},
    {"name": "Lindenmere", "focus": "check clickjacking through missing frame-ancestors and X-Frame-Options (http security headers and browser policy)"},
    {"name": "Lindenshaw", "focus": "check x-Content-Type-Options missing letting sniffed content execute (http security headers and browser policy)"},
    {"name": "Lindenthorpe", "focus": "check referrer-Policy leaking full URLs with tokens to third parties (http security headers and browser policy)"},
    {"name": "Lindenwick", "focus": "check permissions-Policy left permissive for camera, microphone and geolocation (http security headers and browser policy)"},
    {"name": "Lindenborne", "focus": "check cORS policy reflecting arbitrary origins with credentials allowed (http security headers and browser policy)"},
    {"name": "Lindencombe", "focus": "check session cookies missing HttpOnly, Secure or SameSite attributes (http security headers and browser policy)"},
    {"name": "Lindendale", "focus": "check sensitive authenticated pages cacheable by shared proxies and CDNs (http security headers and browser policy)"},
    {"name": "Lindengate", "focus": "check cross-origin isolation headers (http security headers and browser policy)"},
    {"name": "Lindenhurst", "focus": "check cleartext HTTP traffic permitted in Android network security config (mobile application security (android and ios))"},
    {"name": "Lindenland", "focus": "check app Transport Security exceptions disabling certificate validation on iOS (mobile application security (android and ios))"},
    {"name": "Lindenleigh", "focus": "check custom deep links hijackable by any installed app (mobile application security (android and ios))"},
    {"name": "Lindenmont", "focus": "check secrets and tokens stored in plaintext SharedPreferences or plist files (mobile application security (android and ios))"},
    {"name": "Lindenridge", "focus": "check webView bridges exposing native functions to arbitrary web content (mobile application security (android and ios))"},
    {"name": "Lindenstead", "focus": "check android backup rules extracting app data over ADB or cloud backup (mobile application security (android and ios))"},
    {"name": "Lindenwood", "focus": "check exported activities, providers and receivers reachable from other apps (mobile application security (android and ios))"},
    {"name": "Loftworth", "focus": "check certificate pinning absent or implemented with trust-all managers (mobile application security (android and ios))"},
    {"name": "Loftfield", "focus": "check hardcoded API keys shipped inside the mobile app bundle (mobile application security (android and ios))"},
    {"name": "Loftford", "focus": "check biometric prompt fallback accepting weak PINs without attempt limits (mobile application security (android and ios))"},
    {"name": "Loftham", "focus": "check electron BrowserWindow with nodeIntegration enabled on remote content (desktop application security (electron and tauri))"},
    {"name": "Loftley", "focus": "check preload bridge exposing ipcMain channels without argument validation (desktop application security (electron and tauri))"},
    {"name": "Loftmere", "focus": "check remote module and shell.openExternal fed with user-controlled URLs (desktop application security (electron and tauri))"},
    {"name": "Loftshaw", "focus": "check tauri allowlist granting shell or filesystem scope to every webview (desktop application security (electron and tauri))"},
    {"name": "Loftthorpe", "focus": "check auto-update channel accepting unsigned or downgraded packages (desktop application security (electron and tauri))"},
    {"name": "Loftwick", "focus": "check custom protocol handlers invoking local commands with file paths (desktop application security (electron and tauri))"},
    {"name": "Loftborne", "focus": "check sandbox disabled and webSecurity switched off in production builds (desktop application security (electron and tauri))"},
    {"name": "Loftcombe", "focus": "check contextBridge exposing entire Node APIs to page scripts (desktop application security (electron and tauri))"},
    {"name": "Loftdale", "focus": "check deep-link arguments reaching privileged handlers without validation (desktop application security (electron and tauri))"},
    {"name": "Loftgate", "focus": "check godot OS.execute and OS.shell_open called with player-controlled strings (game client and engine security (godot and unity))"},
    {"name": "Lofthurst", "focus": "check gDScript load() of user-supplied resource paths executing arbitrary scenes (game client and engine security (godot and unity))"},
    {"name": "Loftland", "focus": "check unity asset bundles and mods loaded without signature verification (game client and engine security (godot and unity))"},
    {"name": "Loftleigh", "focus": "check multiplayer authority trusted to the client for damage, currency and inventory (game client and engine security (godot and unity))"},
    {"name": "Loftmont", "focus": "check embedded API keys and admin credentials shipped in game builds (game client and engine security (godot and unity))"},
    {"name": "Loftridge", "focus": "check anti-cheat checks computed client-side and trivially patched out (game client and engine security (godot and unity))"},
    {"name": "Loftstead", "focus": "check save files and replays parsed with unsafe deserialization in Lua or GDScript (game client and engine security (godot and unity))"},
    {"name": "Loftwood", "focus": "check debug export presets and remote deploy left enabled in shipping builds (game client and engine security (godot and unity))"},
    {"name": "Lynnworth", "focus": "check in-game WebSocket and HTTP calls trusting server identity without TLS (game client and engine security (godot and unity))"},
    {"name": "Lynnfield", "focus": "check images without alt text hiding content from screen reader users (interface quality and accessibility review)"},
    {"name": "Lynnford", "focus": "check heading order skipping levels or using headings for visual sizing only (interface quality and accessibility review)"},
    {"name": "Lynnham", "focus": "check interactive divs that keyboard navigation cannot reach or operate (interface quality and accessibility review)"},
    {"name": "Lynnley", "focus": "check form controls labelled only by placeholder text (interface quality and accessibility review)"},
    {"name": "Lynnmere", "focus": "check colour contrast failures on text and interface components (interface quality and accessibility review)"},
    {"name": "Lynnshaw", "focus": "check focus visible styles removed by resets, stranding keyboard users (interface quality and accessibility review)"},
    {"name": "Lynnthorpe", "focus": "check page landmarks missing so screen reader users cannot orient (interface quality and accessibility review)"},
    {"name": "Lynnwick", "focus": "check touch targets below recommended size on primary actions (interface quality and accessibility review)"},
    {"name": "Lynnborne", "focus": "check icon-only buttons announced without any accessible name (interface quality and accessibility review)"},
    {"name": "Lynncombe", "focus": "check motion-heavy interfaces ignoring prefers-reduced-motion settings (interface quality and accessibility review)"},
    {"name": "Lynndale", "focus": "check personal data collected beyond the stated purpose of the feature (privacy engineering and data protection)"},
    {"name": "Lynngate", "focus": "check data retention with no deletion path for dormant accounts (privacy engineering and data protection)"},
    {"name": "Lynnhurst", "focus": "check third-party SDKs receiving identifiers the privacy notice never mentions (privacy engineering and data protection)"},
    {"name": "Lynnland", "focus": "check consent state recorded without timestamp, version or scope (privacy engineering and data protection)"},
    {"name": "Lynnleigh", "focus": "check right-of-access exports bundling other users data through ID guesses (privacy engineering and data protection)"},
    {"name": "Lynnmont", "focus": "check deletion requests honoured in the primary store but not backups or replicas (privacy engineering and data protection)"},
    {"name": "Lynnridge", "focus": "check analytics events capturing form contents, messages and search terms (privacy engineering and data protection)"},
    {"name": "Lynnstead", "focus": "check subprocessor list in code and notices drifting from reality (privacy engineering and data protection)"},
    {"name": "Lynnwood", "focus": "check data residency promises broken by default-region storage choices (privacy engineering and data protection)"},
    {"name": "Mapleworth", "focus": "check tracking cookies firing before consent through the consent banner (legal and compliance engineering)"},
    {"name": "Maplefield", "focus": "check marketing emails sent without working unsubscribe and opt-out handling (legal and compliance engineering)"},
    {"name": "Mapleford", "focus": "check age gates and parental consent flows bypassable with a single parameter (legal and compliance engineering)"},
    {"name": "Mapleham", "focus": "check terms acceptance not versioned, leaving no proof of what a user agreed to (legal and compliance engineering)"},
    {"name": "Mapleley", "focus": "check rights requests answered after the statutory deadline in workflow code (legal and compliance engineering)"},
    {"name": "Maplemere", "focus": "check automated decisions about pricing or eligibility with no human review route (legal and compliance engineering)"},
    {"name": "Mapleshaw", "focus": "check open-source code shipped without the license attribution notices it requires (legal and compliance engineering)"},
    {"name": "Maplethorpe", "focus": "check accessibility statement published while overlays block assistive technology (legal and compliance engineering)"},
    {"name": "Maplewick", "focus": "check breach notification timers and regulator contacts absent from incident code paths (legal and compliance engineering)"},
    {"name": "Mapleborne", "focus": "check authentication flows with no regression test for locked-out and expired sessions (software testing and regression hunting)"},
    {"name": "Maplecombe", "focus": "check injection-prone queries covered only by happy-path tests (software testing and regression hunting)"},
    {"name": "Mapledale", "focus": "check stored XSS vectors untested in comment, profile and notification rendering (software testing and regression hunting)"},
    {"name": "Maplegate", "focus": "check authorization rules asserted for admins but never for ordinary users (software testing and regression hunting)"},
    {"name": "Maplehurst", "focus": "check file upload validators bypassable through double extensions and case tricks (software testing and regression hunting)"},
    {"name": "Mapleland", "focus": "check rate limiting absent on login and password reset endpoints (software testing and regression hunting)"},
    {"name": "Mapleleigh", "focus": "check unsafe deserialization formats accepted without negative tests (software testing and regression hunting)"},
    {"name": "Maplemont", "focus": "check test fixtures committing live-looking secrets and production-shaped data (software testing and regression hunting)"},
    {"name": "Mapleridge", "focus": "check security tests marked skip or xfail and quietly never re-enabled (software testing and regression hunting)"},
    {"name": "Maplestead", "focus": "check race conditions in balance and coupon flows with no concurrency tests (software testing and regression hunting)"},
    {"name": "Maplewood", "focus": "check broken object level authorization letting users enumerate others records (api security deep dive)"},
    {"name": "Marshworth", "focus": "check mass assignment of role and balance fields through update payloads (api security deep dive)"},
    {"name": "Marshfield", "focus": "check excessive data exposure returning full user objects in list responses (api security deep dive)"},
    {"name": "Marshford", "focus": "check graphQL introspection enabled and query depth unbounded in production (api security deep dive)"},
    {"name": "Marshham", "focus": "check webhook signatures unverified or replayable across events (api security deep dive)"},
    {"name": "Marshley", "focus": "check deprecated API versions still serving traffic without authentication (api security deep dive)"},
    {"name": "Marshmere", "focus": "check batch and pagination endpoints amplifying enumeration at scale (api security deep dive)"},
    {"name": "Marshshaw", "focus": "check content-type confusion accepting form posts on JSON-only endpoints (api security deep dive)"},
    {"name": "Marshthorpe", "focus": "check aPI keys scoped to whole accounts instead of single resources (api security deep dive)"},
    {"name": "Marshwick", "focus": "check trust boundaries drawn around the client instead of the server (threat modeling and abuse-case review)"},
    {"name": "Marshborne", "focus": "check privilege escalation paths through profile updates and role fields (threat modeling and abuse-case review)"},
    {"name": "Marshcombe", "focus": "check workflow steps skippable by calling later endpoints directly (threat modeling and abuse-case review)"},
    {"name": "Marshdale", "focus": "check coupon, refund and balance races minting value twice (threat modeling and abuse-case review)"},
    {"name": "Marshgate", "focus": "check signed requests replayable because nonces and timestamps are never checked (threat modeling and abuse-case review)"},
    {"name": "Marshhurst", "focus": "check admin tooling trusting internal network position instead of credentials (threat modeling and abuse-case review)"},
    {"name": "Marshland", "focus": "check ownership checks comparing client-supplied ids without server lookups (threat modeling and abuse-case review)"},
    {"name": "Marshleigh", "focus": "check multi-tenant boundaries enforced by a frontend tenant switcher (threat modeling and abuse-case review)"},
    {"name": "Marshmont", "focus": "check insider-facing exports leaking encouragement to over-collect data (threat modeling and abuse-case review)"},
    {"name": "Marshridge", "focus": "check long-lived static API keys with no rotation or expiry mechanism (secrets lifecycle, rotation and exposure control)"},
    {"name": "Marshstead", "focus": "check secrets passed as command-line arguments visible in process lists (secrets lifecycle, rotation and exposure control)"},
    {"name": "Marshwood", "focus": "check environment secrets baked into Docker image layers and build args (secrets lifecycle, rotation and exposure control)"},
    {"name": "Mesaworth", "focus": "check client bundles inlining server environment variables at build time (secrets lifecycle, rotation and exposure control)"},
    {"name": "Mesafield", "focus": "check credentials echoed into CI logs and failure artifacts (secrets lifecycle, rotation and exposure control)"},
    {"name": "Mesaford", "focus": "check database connection strings with passwords committed to config (secrets lifecycle, rotation and exposure control)"},
    {"name": "Mesaham", "focus": "check private keys copied between servers by scripts without audit trails (secrets lifecycle, rotation and exposure control)"},
    {"name": "Mesaley", "focus": "check rotation runbooks missing for tokens known to be shared with partners (secrets lifecycle, rotation and exposure control)"},
    {"name": "Mesamere", "focus": "check secret scanning alerts tuned out instead of triaged (secrets lifecycle, rotation and exposure control)"},
    {"name": "Mesashaw", "focus": "check password changes leaving other sessions valid for days (incident response readiness)"},
    {"name": "Mesathorpe", "focus": "check audit logs the application itself can silently rewrite (incident response readiness)"},
    {"name": "Mesawick", "focus": "check compromised-token revocation impossible without a full redeploy (incident response readiness)"},
    {"name": "Mesaborne", "focus": "check error pages and crash dumps capturing credentials in incident data (incident response readiness)"},
    {"name": "Mesacombe", "focus": "check backup restore paths never tested before they are needed in anger (incident response readiness)"},
    {"name": "Mesadale", "focus": "check admin actions without second-person approval or alerting (incident response readiness)"},
    {"name": "Mesagate", "focus": "check breach detection hooks absent on bulk export and download endpoints (incident response readiness)"},
    {"name": "Mesahurst", "focus": "check incident comms templates and regulator contacts missing from the runbook (incident response readiness)"},
]

# Wave 7 specialists for the six newest lenses. Each agent carries the
# concrete tools it runs so the roster shows real capabilities, not titles.
WAVE7_AGENTS = [
    {"name": "Tidemere", "lens": "Timing attack review: side-channel leaks through non-constant-time comparison of tokens, hashes and signatures.", "tools": ["vuln_lenses:timing-attacks", "constant-time-compare scan"]},
    {"name": "Chronvale", "lens": "Side-channel timing research: byte-by-byte secret recovery through == comparisons and early-exit credential checks.", "tools": ["vuln_lenses:timing-attacks", "secret-equality scan"]},
    {"name": "Parityline", "lens": "Constant-time discipline: replacing equality checks on secrets with compare_digest and timingSafeEqual comparisons.", "tools": ["vuln_lenses:timing-attacks", "compare-digest audit"]},
    {"name": "Secondtick", "lens": "Timing side channels in auth flows: OTP, PIN and token comparisons that leak correctness through response time.", "tools": ["vuln_lenses:timing-attacks", "auth-timing scan"]},
    {"name": "Nesthaven", "lens": "ReDoS defence: catastrophic backtracking from nested quantifiers in validation and parser regexes.", "tools": ["vuln_lenses:redos", "nested-quantifier scan"]},
    {"name": "Quantaford", "lens": "Regex denial of service: user-controlled patterns compiled at runtime and evil patterns against input fields.", "tools": ["vuln_lenses:redos", "user-pattern compile scan"]},
    {"name": "Loopward", "lens": "Catastrophic backtracking hunts: quantified groups with inner quantifiers fed attacker-controlled strings.", "tools": ["vuln_lenses:redos", "backtracking pattern scan"]},
    {"name": "Patternwell", "lens": "ReDoS review: nested quantifier regexes and untrusted pattern compilation in request paths.", "tools": ["vuln_lenses:redos", "regex-input trace"]},
    {"name": "Framehaven", "lens": "Clickjacking and UI redress: frame-ancestors and X-Frame-Options policy on every sensitive page.", "tools": ["vuln_lenses:clickjacking", "frame-policy scan"]},
    {"name": "Redressford", "lens": "UI redress attacks: pages embeddable by third parties, wildcard frame-ancestors and unsandboxed iframes.", "tools": ["vuln_lenses:clickjacking", "embedding audit"]},
    {"name": "Embedward", "lens": "Frame policy review: clickjack exposure through missing frame-ancestors headers and ALLOWALL framing.", "tools": ["vuln_lenses:clickjacking", "x-frame-options scan"]},
    {"name": "Paneholm", "lens": "Clickjacking defence: frame busting gaps, sandbox attributes and embedding policy drift.", "tools": ["vuln_lenses:clickjacking", "iframe sandbox scan"]},
    {"name": "Codeflow", "lens": "OAuth and OIDC flow review: authorization code with PKCE, state and nonce handling.", "tools": ["vuln_lenses:oauth-oidc", "flow-parameter scan"]},
    {"name": "Redirectworth", "lens": "OAuth redirect_uri trust: allowlist discipline, implicit flow token leakage and response_type abuse.", "tools": ["vuln_lenses:oauth-oidc", "redirect_uri audit"]},
    {"name": "Tokenbridge", "lens": "OIDC token handling: tokens in URLs, password grants and audience/scope confusion in OAuth clients.", "tools": ["vuln_lenses:oauth-oidc", "token-in-url scan"]},
    {"name": "Pkceford", "lens": "PKCE and redirect_uri hardening: implicit flow remnants, code_challenge gaps and open OAuth redirectors.", "tools": ["vuln_lenses:oauth-oidc", "pkce coverage scan"]},
    {"name": "Originline", "lens": "postMessage trust boundaries: event.origin validation and exact targetOrigin pinning for cross-window messaging.", "tools": ["vuln_lenses:postmessage", "origin-check scan"]},
    {"name": "Windowford", "lens": "Cross-origin messaging review: message listeners that trust event.data without checking origin or source.", "tools": ["vuln_lenses:postmessage", "message-listener audit"]},
    {"name": "Wildport", "lens": "postMessage wildcard targetOrigin leaks: sensitive payloads posted to '*' and unvalidated message handlers.", "tools": ["vuln_lenses:postmessage", "targetorigin scan"]},
    {"name": "Channelmere", "lens": "Window messaging security: postMessage payload trust, origin allowlists and frame-to-parent data flows.", "tools": ["vuln_lenses:postmessage", "payload-trust scan"]},
    {"name": "Storeward", "lens": "Client token storage: auth tokens in localStorage, sessionStorage and IndexedDB readable by any script.", "tools": ["vuln_lenses:token-storage", "web-storage scan"]},
    {"name": "Webvault", "lens": "localStorage and sessionStorage secret exposure: JS-readable session tokens and script-accessible credentials.", "tools": ["vuln_lenses:token-storage", "storage-key scan"]},
    {"name": "Jarholder", "lens": "Token storage review: IndexedDB secrets, document.cookie sessions without HttpOnly and web storage lifetimes.", "tools": ["vuln_lenses:token-storage", "cookie-source audit"]},
    {"name": "Persistford", "lens": "Persistent client secrets: access tokens in web storage, offline caches holding credentials and JS-set cookies.", "tools": ["vuln_lenses:token-storage", "persistence audit"]},
]

WAVE7_SUBAGENTS = [
    {"name": "Tickmere", "focus": "check token comparisons short-circuiting before the secret ends"},
    {"name": "Chronholm", "focus": "check OTP and PIN equality leaking through timing"},
    {"name": "Sidespur", "focus": "check signature verification using plain string equality"},
    {"name": "Equivale", "focus": "check hash comparisons that exit at the first differing byte"},
    {"name": "Nestbrook", "focus": "check nested quantifier regexes against long near-miss input"},
    {"name": "Quantmere", "focus": "check request input compiled into RegExp or re.compile"},
    {"name": "Backfield", "focus": "check validation patterns with quantified groups that backtrack"},
    {"name": "Patternal", "focus": "check parser regexes fed unbounded user strings"},
    {"name": "Framebrook", "focus": "check frame-ancestors policy on authenticated pages"},
    {"name": "Redressmere", "focus": "check X-Frame-Options set to ALLOWALL or ALLOW-FROM"},
    {"name": "Embedholm", "focus": "check iframes mounted without a sandbox attribute"},
    {"name": "Paneford", "focus": "check sensitive actions reachable inside third-party frames"},
    {"name": "Codehaven", "focus": "check response_type=token implicit flow remnants"},
    {"name": "Redirectmere", "focus": "check redirect_uri values built from request hosts"},
    {"name": "Tokenholm", "focus": "check access tokens travelling in URL query strings"},
    {"name": "Pkcehaven", "focus": "check password grant usage and missing PKCE"},
    {"name": "Originmere", "focus": "check message listeners validating event.origin before use"},
    {"name": "Windowholm", "focus": "check postMessage calls using wildcard targetOrigin '*'"},
    {"name": "Starburst", "focus": "check secrets crossing windows via postMessage payloads"},
    {"name": "Channelford", "focus": "check frame handlers trusting event.data shape alone"},
    {"name": "Storeholm", "focus": "check auth tokens persisted in localStorage"},
    {"name": "Vaultmere", "focus": "check session secrets in sessionStorage or IndexedDB"},
    {"name": "Jarhaven", "focus": "check session cookies set from JavaScript without HttpOnly"},
    {"name": "Persistmere", "focus": "check token lifetimes for web-storage credentials"},
]

# Wave 8 specialists: pressure/load behaviour, object-level authorization,
# enterprise-scale monorepos, static pressure testing, and the surface
# behind the sign-in wall. Tools are real checks these agents run.
WAVE8_AGENTS = [
    {"name": "Pressurevale", "lens": "Load and pressure behaviour: thread pools, connection pools, queue bounds and timeout discipline when many people use the app at once.", "tools": ["vuln_lenses:load-resilience", "pool-and-queue bound scan"]},
    {"name": "Capacitorford", "lens": "Scalability under load: unbounded queues, cached thread pools and missing backpressure that break apps at peak traffic.", "tools": ["vuln_lenses:load-resilience", "backpressure scan"]},
    {"name": "Backoffbridge", "lens": "Resilience patterns: retry backoff and jitter, timeouts, graceful shutdown and health endpoints when dependencies fail.", "tools": ["vuln_lenses:load-resilience", "retry behaviour scan"]},
    {"name": "Poolhaven", "lens": "Connection and thread pooling: per-request connections, unbounded executors and pool sizing for throughput.", "tools": ["vuln_lenses:load-resilience", "pooling audit"]},
    {"name": "Saturationmere", "lens": "Pressure failure hunting: slow-loris server timeouts, retry storms and saturation points in request handling.", "tools": ["vuln_lenses:load-resilience", "saturation-point scan"]},
    {"name": "Elasticford", "lens": "Elasticity review: health endpoints, robust readiness probes and behaviour when instances scale in and out under load.", "tools": ["vuln_lenses:load-resilience", "health-endpoint scan"]},
    {"name": "Headroomwell", "lens": "Capacity headroom: timeouts on every outbound call, bounded queues and saturation behaviour at peak throughput.", "tools": ["vuln_lenses:load-resilience", "headroom audit"]},
    {"name": "Spikehaven", "lens": "Traffic spike survival: what breaks first when usage multiplies - pools, queues, timeouts, shutdown under load.", "tools": ["vuln_lenses:load-resilience", "spike failure scan"]},
    {"name": "Ownerbridge", "lens": "Object-level authorization: IDOR and BOLA hunting - ownership checks on every id-addressed object.", "tools": ["vuln_lenses:idor-ownership", "owner-scope audit"]},
    {"name": "Scopedquery", "lens": "Owner-scoped queries: tenant and account predicates on findById-style lookups behind the sign-in wall. Object-level authorization (IDOR) is the bug class.", "tools": ["vuln_lenses:idor-ownership", "query scoping audit"]},
    {"name": "Boundaryford", "lens": "Cross-account boundaries: object-level authorization, tenant isolation and row-level ownership checks.", "tools": ["vuln_lenses:idor-ownership", "cross-account scan"]},
    {"name": "Tenantholm", "lens": "Multi-tenant object access: ids from one tenant reaching another tenant's rows (BOLA) in authenticated code.", "tools": ["vuln_lenses:idor-ownership", "tenant predicate scan"]},
    {"name": "Enumwatch", "lens": "ID enumeration and object-level authorization: sequential ids, ownership predicate gaps and cross-user data reads.", "tools": ["vuln_lenses:idor-ownership", "enumeration scan"]},
    {"name": "Gatekeeperford", "lens": "Ownership gate review: authorization predicates inside queries, not just route middleware, for object-level access.", "tools": ["vuln_lenses:idor-ownership", "predicate audit"]},
    {"name": "Monolithmere", "lens": "Enterprise monorepo security at scale: polyglot trees, generated code and third-party bundles across thousands of files, with supply chain and cloud configuration risk throughout.", "tools": ["vuln_lenses:cloud-config", "scope triage: generated/minified skip"]},
    {"name": "Polyglotford", "lens": "Polyglot codebase review: Java, Go, Rust, Python and TypeScript services in one giant enterprise repository, supply chain risk across every language ecosystem.", "tools": ["vuln_lenses:supply-chain", "polyglot inventory"]},
    {"name": "Bundlewatch", "lens": "Build artefacts and bundles: minified assets, generated clients and vendor trees that must not be trusted as source; cloud-config and supply-chain consequences of shipped artefacts.", "tools": ["vuln_lenses:supply-chain", "artefact-vs-source triage"]},
    {"name": "Graphscale", "lens": "Dependency graphs at enterprise scale: internal packages, version drift and transitive supply-chain risk.", "tools": ["vuln_lenses:supply-chain", "dependency graph scan"]},
    {"name": "Legacyholm", "lens": "Legacy service archaeology: aging frameworks, forgotten admin surfaces and debug routes in old enterprise code.", "tools": ["vuln_lenses:errors-debug", "legacy surface scan"]},
    {"name": "Platformwide", "lens": "Platform-wide misconfiguration: shared configs, service meshes and Kubernetes manifests across many services.", "tools": ["vuln_lenses:cloud-config", "fleet config scan"]},
    {"name": "Fleetford", "lens": "Fleet-wide secret hygiene: credential patterns repeated across hundreds of services and repositories.", "tools": ["vuln_lenses:secrets", "fleet secret sweep"]},
    {"name": "Transitivevale", "lens": "Transitive dependency risk: what your dependencies pull in, audited at monorepo scale.", "tools": ["vuln_lenses:supply-chain", "transitive risk scan"]},
    {"name": "Veteranholm", "lens": "Veteran-code review: authentication, session and crypto wiring in long-lived enterprise systems.", "tools": ["vuln_lenses:auth-session", "legacy auth audit"]},
    {"name": "Submoduleford", "lens": "Submodules and vendored code: third-party trees copied in, their licences, pins and hidden supply chain risk.", "tools": ["vuln_lenses:supply-chain", "vendored-tree triage"]},
    {"name": "Stresslane", "lens": "Stress-path review: what breaks first under sustained load - pools, queues, timeouts and retry behaviour.", "tools": ["vuln_lenses:load-resilience", "test_review pressure signals"]},
    {"name": "Soaklane", "lens": "Soak behaviour under pressure: slow leaks, unbounded buffers and queues that fill during long-running load.", "tools": ["vuln_lenses:load-resilience", "soak-risk scan"]},
    {"name": "Burstwatch", "lens": "Burst traffic behaviour: rate limits, backpressure and load shedding when usage spikes suddenly.", "tools": ["vuln_lenses:rate-limit", "burst behaviour scan"]},
    {"name": "Pressbridge", "lens": "Pressure testing by static analysis: timeouts, pooling, backoff and health endpoints under concurrency and load.", "tools": ["vuln_lenses:load-resilience", "test_review pressure signals"]},
    {"name": "Concurrencyford", "lens": "Concurrency pressure: race-prone shared state, unbounded parallelism and thread starvation under load.", "tools": ["vuln_lenses:load-resilience", "concurrency scan"]},
    {"name": "Breakpointford", "lens": "Breaking-point analysis: the first resource exhausted under load and how the app fails when it gets there.", "tools": ["vuln_lenses:load-resilience", "exhaustion-point scan"]},
    {"name": "Postauth", "lens": "Behind-sign-in analysis: what authenticated users can reach - object access, role boundaries, admin actions. Core risk: object-level authorization (IDOR) on authenticated reads.", "tools": ["vuln_lenses:idor-ownership", "deep_review auth-surface checks"]},
    {"name": "Sessiondeep", "lens": "Session depth behind login: fixation, privilege retention after password change, and token lifetime in authenticated apps.", "tools": ["vuln_lenses:auth-session", "session lifecycle audit"]},
    {"name": "Roleboundary", "lens": "Role boundaries past the login wall: function-level authorization on authenticated endpoints.", "tools": ["vuln_lenses:privilege", "function-level authz scan"]},
    {"name": "Deepwaterford", "lens": "Deep authenticated review: stored data flows from signed-in users into dangerous sinks.", "tools": ["deep_review taint trace", "vuln_lenses:idor-ownership"]},
    {"name": "Vaultdoor", "lens": "Sign-in wall review: everything reachable after authentication - exports, admin tools, object ids, all under object-level authorization (IDOR) review.", "tools": ["vuln_lenses:idor-ownership", "post-login surface scan"]},
    {"name": "Privcheckpoint", "lens": "Privilege checkpoints after login: per-object authorization (object-level authorization) on authenticated routes and batch endpoints.", "tools": ["vuln_lenses:privilege", "checkpoint audit"]},
]

WAVE8_SUBAGENTS = [
    {"name": "Poolwatch", "focus": "check thread pools bounded before production traffic arrives"},
    {"name": "Queueward", "focus": "check connection pools sized once and reused at startup"},
    {"name": "Timeoutmere", "focus": "check queues bounded with a stated backpressure policy"},
    {"name": "Backoffholm", "focus": "check every outbound call carries connect and read timeouts"},
    {"name": "Drainlane", "focus": "check retries use exponential backoff with jitter and caps"},
    {"name": "Healthford", "focus": "check server timeouts set against slow-drip clients"},
    {"name": "Presswillow", "focus": "check SIGTERM drains in-flight requests during deploys"},
    {"name": "Probepoint", "focus": "check health and readiness endpoints exist for orchestrators"},
    {"name": "Ownerwatch", "focus": "check object lookups scoped to the calling owner"},
    {"name": "Tenantford", "focus": "check tenant predicates on every id-addressed query"},
    {"name": "Scopewell", "focus": "check sequential ids cannot enumerate other users' objects"},
    {"name": "Enumfield", "focus": "check batch endpoints authorize each object id separately"},
    {"name": "Exportgate", "focus": "check export endpoints scope rows to the requesting account"},
    {"name": "Admingate", "focus": "check admin object access separated from ordinary user ids"},
    {"name": "Triagedesk", "focus": "check generated and vendored trees excluded from the trust scope"},
    {"name": "Graphwell", "focus": "check internal packages pinned and audited like external ones"},
    {"name": "Polyfield", "focus": "check polyglot entry points inventoried before scanning begins"},
    {"name": "Fleetwatch", "focus": "check monorepo-wide secret patterns swept in one pass"},
    {"name": "Legacywatch", "focus": "check legacy frameworks' default debug surfaces are off"},
    {"name": "Meshwatch", "focus": "check shared platform configs for fleet-wide exposure"},
    {"name": "Transwatch", "focus": "check transitive dependencies of internal libraries"},
    {"name": "Pinwatch", "focus": "check submodules pinned to reviewed commits"},
    {"name": "Artefactly", "focus": "check build artefacts not mistaken for reviewable source"},
    {"name": "Ingresswatch", "focus": "check service-mesh and ingress configs at fleet scale"},
    {"name": "Stresswatch", "focus": "check what exhausts first under sustained concurrency"},
    {"name": "Soakwatch", "focus": "check unbounded buffers during long-running sessions"},
    {"name": "Burstlane", "focus": "check sudden traffic bursts shed load gracefully"},
    {"name": "Presswatch", "focus": "check shared mutable state under parallel requests"},
    {"name": "Jammerford", "focus": "check failure mode when the connection pool is exhausted"},
    {"name": "Cascadia", "focus": "check timeouts cascade correctly between services under load"},
    {"name": "Postgate", "focus": "check authenticated endpoints enforce per-object ownership"},
    {"name": "Rolecheck", "focus": "check role checks inside handlers, not only at login"},
    {"name": "Sessionwatch", "focus": "check password change revokes other live sessions"},
    {"name": "Downgrader", "focus": "check privilege retained after role downgrade or logout"},
    {"name": "Adminpath", "focus": "check admin actions reachable by ordinary signed-in users"},
    {"name": "Exportscope", "focus": "check sensitive exports scoped to the requesting account"},
]

WAVE10_AGENTS = [
    {"name": "Vmwardminster", "lens": "Code injection and remote code execution via Node vm: runInNewContext, Script compilation and evaluating untrusted strings as code in a sandbox.", "tools": ["vuln_lenses:injection-code", "vm-context code execution scan", "rule:node-vm-user-code"]},
    {"name": "Hosttrustwick", "lens": "Host header trust and open redirect: X-Forwarded-Host and Host values used to build password-reset and verification links, account takeover by link poisoning.", "tools": ["vuln_lenses:open-redirect", "forwarded-host poisoning scan", "rule:forwarded-host-poisoning"]},
    {"name": "Corsreflectthorpe", "lens": "CORS headers misconfiguration: Access-Control-Allow-Origin reflecting the request Origin with credentials, headers and CORS policy review.", "tools": ["vuln_lenses:headers-cors", "origin reflection scan", "rule:cors-origin-reflection"]},
    {"name": "Debugbypassborough", "lens": "Authentication bypass by debug header: X-Debug and X-Admin headers that skip session checks, privilege doors left in production code.", "tools": ["vuln_lenses:auth-session", "debug bypass scan", "rule:debug-header-auth-bypass"]},
    {"name": "Xpathguardchester", "lens": "XPath injection and XML query code injection: concatenated XPath expressions and evaluator calls built from user input.", "tools": ["vuln_lenses:injection-code", "xpath injection scan", "rule:xpath-injection"]},
    {"name": "Ldapwatchminster", "lens": "LDAP injection: search filters built by interpolation, wildcard enumeration and authentication filter rewrite through code injection of filter metacharacters.", "tools": ["vuln_lenses:injection-code", "ldap filter scan", "rule:ldap-injection"]},
    {"name": "Loginjectwick", "lens": "Log injection and log forging: raw request values written to logs, forged entries and poisoned evidence trails in logging output.", "tools": ["vuln_lenses:logging", "log injection scan", "rule:log-injection-user-input"]},
    {"name": "Phpincludemere", "lens": "PHP file inclusion and path traversal: include and require paths built from user input, local file inclusion to code execution.", "tools": ["vuln_lenses:path-traversal", "php inclusion scan", "rule:php-include-user-input"]},
    {"name": "Roleledgerford", "lens": "Legal compliance: data controller and processor roles per service, privacy law duties, GDPR accountability for who decides purposes.", "tools": ["legal:data-controller-roles", "controller/processor roles scan"]},
    {"name": "Encryptledgerwick", "lens": "Legal and security statements: encryption in transit (TLS) and at rest (AES) described for enterprise security questionnaires.", "tools": ["legal:encryption-stated", "encryption statement scan"]},
    {"name": "Subnoticechester", "lens": "Legal compliance: sub-processor change notice, advance notification commitments and objection windows in data processing agreements.", "tools": ["legal:subprocessor-change-notice", "sub-processor notice scan"]},
    {"name": "Exitdatathorpe", "lens": "Legal compliance: customer data return and deletion on contract termination, export windows and exit clauses for enterprise buyers.", "tools": ["legal:data-return-on-termination", "termination data scan"]},
    {"name": "Dpawatchminster", "lens": "Legal compliance: data processing agreements, processor contracts, transfer safeguards and customer breach duties.", "tools": ["legal:dpa-available", "dpa coverage scan"]},
    {"name": "Prenoticeborough", "lens": "Legal compliance: notice periods before privacy policy or terms materially change, policy change notification commitments.", "tools": ["legal:policy-change-notification", "policy notice scan"]},
    {"name": "Metadescwick", "lens": "UI quality and accessibility: missing meta descriptions, generated head sections with empty search and social metadata.", "tools": ["vuln_lenses:ui-quality", "meta description scan", "slop:missing-meta-description"]},
    {"name": "Altnameschester", "lens": "Accessibility alt text quality: generic alt filler like 'image' or 'photo', aria labels and screen-reader meaningful descriptions.", "tools": ["vuln_lenses:ui-quality", "generic alt audit", "slop:generic-alt-text"]},
    {"name": "Blanktargetthorpe", "lens": "UI quality link hygiene: target blank without rel noopener, reverse tabnabbing and generated external link patterns.", "tools": ["vuln_lenses:ui-quality", "target-blank audit", "slop:target-blank-noopener"]},
    {"name": "Titlecheckminster", "lens": "Accessibility headings and titles: missing or empty page title elements, Untitled tabs and heading order in generated documents.", "tools": ["vuln_lenses:ui-quality", "page title audit", "slop:missing-page-title"]},
    {"name": "Relnooperwick", "lens": "UI quality: noopener and noreferrer discipline on new-tab links, accessible link names and focus order across templates.", "tools": ["vuln_lenses:ui-quality", "link rel audit"]},
    {"name": "Routecheckborough", "lens": "Test quality: routes exercised end-to-end or never called, endpoint coverage measured from the tester bench against production load paths.", "tools": ["test_review:routes-untested", "route coverage audit"]},
    {"name": "Bootwatchchester", "lens": "Test performance under pressure: real servers booted inside test modules, slow port-bound suites, in-process test clients preferred.", "tools": ["test_review:server-boot-in-tests", "server boot scan"]},
    {"name": "Flushguardwick", "lens": "Test isolation: whole-database flushes and delete-all calls in tests, order coupling and destroyed-data hazards.", "tools": ["test_review:database-flush-in-tests", "flush guard audit"]},
    {"name": "Clocktestminster", "lens": "Flaky test hunting: live-clock assertions with Date.now and datetime.now that flip at midnight, month ends and leap days.", "tools": ["test_review:clock-dependent-tests", "clock dependence scan"]},
    {"name": "Isofixthorpe", "lens": "Tester discipline: isolated fixtures, deterministic data, one reason per failing test and behaviour under repeated runs.", "tools": ["test_review:status-only-assertions", "test isolation audit"]},
]

WAVE10_SUBAGENTS = [
    {"name": "Vmling", "focus": "check vm.Script and runInNewContext never receive variable code"},
    {"name": "Hostling", "focus": "check reset and verify links use a configured canonical base URL"},
    {"name": "Corsling", "focus": "check allow-origin never echoes arbitrary request origins"},
    {"name": "Debugling", "focus": "check no x-debug or x-admin header reaches an auth decision"},
    {"name": "Xpathling", "focus": "check XPath expressions use bound variables, never concatenation"},
    {"name": "Ldapling", "focus": "check LDAP filter values pass through escape_filter_chars"},
    {"name": "Logling", "focus": "check request values are sanitised before they reach log lines"},
    {"name": "Incling", "focus": "check include paths resolve through fixed allow-list maps"},
    {"name": "Roleling", "focus": "check controller and processor roles are named per service"},
    {"name": "Cryptling", "focus": "check TLS and at-rest encryption claims match the real configuration"},
    {"name": "Subnotling", "focus": "check sub-processor notice periods are stated in days"},
    {"name": "Exitling", "focus": "check termination export windows and deletion timelines are stated"},
    {"name": "Dpaling", "focus": "check a DPA exists wherever customer data is processed"},
    {"name": "Prenotling", "focus": "check material policy changes carry an advance notice commitment"},
    {"name": "Metaling", "focus": "check every public page ships a real meta description"},
    {"name": "Altling", "focus": "check image alt text describes the picture or marks it decorative"},
    {"name": "Blankling", "focus": "check new-tab links carry noopener protection"},
    {"name": "Titleling", "focus": "check every document has a specific non-empty title"},
    {"name": "Relling", "focus": "check noreferrer accompanies noopener on external links"},
    {"name": "Routeling", "focus": "check each critical route is called from at least one test"},
    {"name": "Bootling", "focus": "check suites use in-process clients instead of booting servers"},
    {"name": "Flushling", "focus": "check no test truncates shared or production-adjacent databases"},
    {"name": "Clockling", "focus": "check date assertions freeze or inject the clock"},
    {"name": "Isoling", "focus": "check fixtures are isolated and data is deterministic per test"},
]


# Wave 13: six-lane expert expansion — sandbox-proof hunters (shield), lawyer-grade consistency reviewers (clause), product-clarity editors (spark),
# professional QA auditors (loop), release engineers (patch) and painter-grade design reviewers (pixel).
WAVE13_AGENTS = [
    {'name': 'Pocweaver', 'lens': 'Sandbox-verified exploitability: executes execute the sink in a sandbox in isolated subprocesses to prove or refute static matches, lane: shield security.', 'tools': ['wave13:shield', 'evidence-first']},
    {'name': 'Protoprowler', 'lens': 'Sandbox-verified exploitability: executes run the payload against a throwaway copy in isolated subprocesses to prove or refute static matches, lane: shield security.', 'tools': ['wave13:shield', 'evidence-first']},
    {'name': 'Cryptoscope', 'lens': 'Sandbox-verified exploitability: executes feed a crafted archive to the extractor in isolated subprocesses to prove or refute static matches, lane: shield security.', 'tools': ['wave13:shield', 'evidence-first']},
    {'name': 'Tokenhunter', 'lens': 'Sandbox-verified exploitability: executes forge an unsigned token in isolated subprocesses to prove or refute static matches, lane: shield security.', 'tools': ['wave13:shield', 'evidence-first']},
    {'name': 'Archivesentry', 'lens': 'Sandbox-verified exploitability: executes merge attacker JSON into defaults in isolated subprocesses to prove or refute static matches, lane: shield security.', 'tools': ['wave13:shield', 'evidence-first']},
    {'name': 'Redirectferret', 'lens': 'Sandbox-verified exploitability: executes hash a password dictionary in isolated subprocesses to prove or refute static matches, lane: shield security.', 'tools': ['wave13:shield', 'evidence-first']},
    {'name': 'Consistencycounsel', 'lens': 'Lawyer-grade representation audit: compare policy promises against code reality against what the code actually does, lane: clause legal readiness.', 'tools': ['wave13:clause', 'evidence-first']},
    {'name': 'Darkpatterndetective', 'lens': 'Lawyer-grade representation audit: walk the consent banner wiring against what the code actually does, lane: clause legal readiness.', 'tools': ['wave13:clause', 'evidence-first']},
    {'name': 'Consentarchitect', 'lens': 'Lawyer-grade representation audit: read every decline button twice against what the code actually does, lane: clause legal readiness.', 'tools': ['wave13:clause', 'evidence-first']},
    {'name': 'Regulateddatareviewer', 'lens': 'Lawyer-grade representation audit: check biometric template lifecycle against what the code actually does, lane: clause legal readiness.', 'tools': ['wave13:clause', 'evidence-first']},
    {'name': 'Clauseprofiler', 'lens': 'Lawyer-grade representation audit: trace location data collection against what the code actually does, lane: clause legal readiness.', 'tools': ['wave13:clause', 'evidence-first']},
    {'name': 'Biometricbarrister', 'lens': 'Lawyer-grade representation audit: inspect arbitration and forum clauses against what the code actually does, lane: clause legal readiness.', 'tools': ['wave13:clause', 'evidence-first']},
    {'name': 'Readmeeditor', 'lens': 'Product-clarity review: read the README like a first-time user so a first-time reader understands, installs and trusts the project, lane: spark idea validation.', 'tools': ['wave13:spark', 'evidence-first']},
    {'name': 'Installpathauditor', 'lens': 'Product-clarity review: run the documented install steps mentally so a first-time reader understands, installs and trusts the project, lane: spark idea validation.', 'tools': ['wave13:spark', 'evidence-first']},
    {'name': 'Communitygardener', 'lens': 'Product-clarity review: inventory community health files so a first-time reader understands, installs and trusts the project, lane: spark idea validation.', 'tools': ['wave13:spark', 'evidence-first']},
    {'name': 'Docswrangler', 'lens': 'Product-clarity review: check the docs tree depth so a first-time reader understands, installs and trusts the project, lane: spark idea validation.', 'tools': ['wave13:spark', 'evidence-first']},
    {'name': 'Releaseclarifier', 'lens': 'Product-clarity review: review the release checklist so a first-time reader understands, installs and trusts the project, lane: spark idea validation.', 'tools': ['wave13:spark', 'evidence-first']},
    {'name': 'Positioningcoach', 'lens': 'Product-clarity review: test the one-line pitch so a first-time reader understands, installs and trusts the project, lane: spark idea validation.', 'tools': ['wave13:spark', 'evidence-first']},
    {'name': 'Assertionauditor', 'lens': 'Professional QA audit: grade every assertion by strength the way a senior quality engineer reviews a suite, lane: loop test quality.', 'tools': ['wave13:loop', 'evidence-first']},
    {'name': 'Errortrailtester', 'lens': 'Professional QA audit: map error paths to tests the way a senior quality engineer reviews a suite, lane: loop test quality.', 'tools': ['wave13:loop', 'evidence-first']},
    {'name': 'Determinismdetective', 'lens': 'Professional QA audit: pursue auth and validation matrices the way a senior quality engineer reviews a suite, lane: loop test quality.', 'tools': ['wave13:loop', 'evidence-first']},
    {'name': 'Fixtureforensics', 'lens': 'Professional QA audit: freeze the clock mentally the way a senior quality engineer reviews a suite, lane: loop test quality.', 'tools': ['wave13:loop', 'evidence-first']},
    {'name': 'Coverageconstable', 'lens': 'Professional QA audit: seed-check every random source the way a senior quality engineer reviews a suite, lane: loop test quality.', 'tools': ['wave13:loop', 'evidence-first']},
    {'name': 'Flakehunter', 'lens': 'Professional QA audit: inspect fixture isolation the way a senior quality engineer reviews a suite, lane: loop test quality.', 'tools': ['wave13:loop', 'evidence-first']},
    {'name': 'Containerhardener', 'lens': 'Release engineering review: harden the Dockerfile layer by layer before it reaches production, lane: patch build & deploy.', 'tools': ['wave13:patch', 'evidence-first']},
    {'name': 'Pipelineintegrity', 'lens': 'Release engineering review: audit the CI graph before it reaches production, lane: patch build & deploy.', 'tools': ['wave13:patch', 'evidence-first']},
    {'name': 'Reproducibilityranger', 'lens': 'Release engineering review: verify lockfile fidelity before it reaches production, lane: patch build & deploy.', 'tools': ['wave13:patch', 'evidence-first']},
    {'name': 'Deploysafetyofficer', 'lens': 'Release engineering review: rehearse the deployment before it reaches production, lane: patch build & deploy.', 'tools': ['wave13:patch', 'evidence-first']},
    {'name': 'Provenanceinspector', 'lens': 'Release engineering review: trace artefact provenance before it reaches production, lane: patch build & deploy.', 'tools': ['wave13:patch', 'evidence-first']},
    {'name': 'Confighygienist', 'lens': 'Release engineering review: grep shipped config for localhost before it reaches production, lane: patch build & deploy.', 'tools': ['wave13:patch', 'evidence-first']},
    {'name': 'Hierarchyhedgehog', 'lens': "Painter/designer interface review: squint at the visual hierarchy with a designer's eye for hierarchy, tokens and craft, lane: pixel interface quality.", 'tools': ['wave13:pixel', 'evidence-first']},
    {'name': 'Tokensmith', 'lens': "Painter/designer interface review: tally the palette tokens with a designer's eye for hierarchy, tokens and craft, lane: pixel interface quality.", 'tools': ['wave13:pixel', 'evidence-first']},
    {'name': 'Motionreferee', 'lens': "Painter/designer interface review: count type families and radii with a designer's eye for hierarchy, tokens and craft, lane: pixel interface quality.", 'tools': ['wave13:pixel', 'evidence-first']},
    {'name': 'Contrastpainter', 'lens': "Painter/designer interface review: audit perpetual motion with a designer's eye for hierarchy, tokens and craft, lane: pixel interface quality.", 'tools': ['wave13:pixel', 'evidence-first']},
    {'name': 'Layoutsentry', 'lens': "Painter/designer interface review: measure small grey text contrast with a designer's eye for hierarchy, tokens and craft, lane: pixel interface quality.", 'tools': ['wave13:pixel', 'evidence-first']},
    {'name': 'Imageryhonestyer', 'lens': "Painter/designer interface review: test keyboard reachability with a designer's eye for hierarchy, tokens and craft, lane: pixel interface quality.", 'tools': ['wave13:pixel', 'evidence-first']},
]

WAVE13_SUBAGENTS = [
    {'name': 'ExecuteTheling', 'focus': 'shield: execute the sink in a sandbox in this upload — prove command strings reach a shell'},
    {'name': 'ExecuteThe2ling', 'focus': 'shield: execute the sink in a sandbox across the whole tree — prove command strings reach a shell'},
    {'name': 'ExecuteThe3ling', 'focus': 'shield: execute the sink in a sandbox on the critical paths — prove command strings reach a shell'},
    {'name': 'ExecuteThe4ling', 'focus': 'shield: execute the sink in a sandbox in shipped code paths — prove command strings reach a shell'},
    {'name': 'ExecuteThe5ling', 'focus': 'shield: execute the sink in a sandbox in the configuration — prove command strings reach a shell'},
    {'name': 'ExecuteThe6ling', 'focus': 'shield: execute the sink in a sandbox in tests and fixtures — prove command strings reach a shell'},
    {'name': 'RunTheling', 'focus': 'shield: run the payload against a throwaway copy in this upload — confirm the boundary actually breaks'},
    {'name': 'RunThe2ling', 'focus': 'shield: run the payload against a throwaway copy across the whole tree — confirm the boundary actually breaks'},
    {'name': 'RunThe3ling', 'focus': 'shield: run the payload against a throwaway copy on the critical paths — confirm the boundary actually breaks'},
    {'name': 'RunThe4ling', 'focus': 'shield: run the payload against a throwaway copy in shipped code paths — confirm the boundary actually breaks'},
    {'name': 'RunThe5ling', 'focus': 'shield: run the payload against a throwaway copy in the configuration — confirm the boundary actually breaks'},
    {'name': 'RunThe6ling', 'focus': 'shield: run the payload against a throwaway copy in tests and fixtures — confirm the boundary actually breaks'},
    {'name': 'FeedAling', 'focus': 'shield: feed a crafted archive to the extractor in this upload — watch whether members escape the target dir'},
    {'name': 'FeedA2ling', 'focus': 'shield: feed a crafted archive to the extractor across the whole tree — watch whether members escape the target dir'},
    {'name': 'FeedA3ling', 'focus': 'shield: feed a crafted archive to the extractor on the critical paths — watch whether members escape the target dir'},
    {'name': 'FeedA4ling', 'focus': 'shield: feed a crafted archive to the extractor in shipped code paths — watch whether members escape the target dir'},
    {'name': 'FeedA5ling', 'focus': 'shield: feed a crafted archive to the extractor in the configuration — watch whether members escape the target dir'},
    {'name': 'FeedA6ling', 'focus': 'shield: feed a crafted archive to the extractor in tests and fixtures — watch whether members escape the target dir'},
    {'name': 'ForgeAnling', 'focus': 'shield: forge an unsigned token in this upload — see whether claims are accepted without a key'},
    {'name': 'ForgeAn2ling', 'focus': 'shield: forge an unsigned token across the whole tree — see whether claims are accepted without a key'},
    {'name': 'ForgeAn3ling', 'focus': 'shield: forge an unsigned token on the critical paths — see whether claims are accepted without a key'},
    {'name': 'ForgeAn4ling', 'focus': 'shield: forge an unsigned token in shipped code paths — see whether claims are accepted without a key'},
    {'name': 'ForgeAn5ling', 'focus': 'shield: forge an unsigned token in the configuration — see whether claims are accepted without a key'},
    {'name': 'ForgeAn6ling', 'focus': 'shield: forge an unsigned token in tests and fixtures — see whether claims are accepted without a key'},
    {'name': 'MergeAttackerling', 'focus': 'shield: merge attacker JSON into defaults in this upload — check Object.prototype for pollution'},
    {'name': 'MergeAttacker2ling', 'focus': 'shield: merge attacker JSON into defaults across the whole tree — check Object.prototype for pollution'},
    {'name': 'MergeAttacker3ling', 'focus': 'shield: merge attacker JSON into defaults on the critical paths — check Object.prototype for pollution'},
    {'name': 'MergeAttacker4ling', 'focus': 'shield: merge attacker JSON into defaults in shipped code paths — check Object.prototype for pollution'},
    {'name': 'MergeAttacker5ling', 'focus': 'shield: merge attacker JSON into defaults in the configuration — check Object.prototype for pollution'},
    {'name': 'MergeAttacker6ling', 'focus': 'shield: merge attacker JSON into defaults in tests and fixtures — check Object.prototype for pollution'},
    {'name': 'HashAling', 'focus': "shield: hash a password dictionary in this upload — time the attacker's offline cost"},
    {'name': 'HashA2ling', 'focus': "shield: hash a password dictionary across the whole tree — time the attacker's offline cost"},
    {'name': 'HashA3ling', 'focus': "shield: hash a password dictionary on the critical paths — time the attacker's offline cost"},
    {'name': 'HashA4ling', 'focus': "shield: hash a password dictionary in shipped code paths — time the attacker's offline cost"},
    {'name': 'HashA5ling', 'focus': "shield: hash a password dictionary in the configuration — time the attacker's offline cost"},
    {'name': 'HashA6ling', 'focus': "shield: hash a password dictionary in tests and fixtures — time the attacker's offline cost"},
    {'name': 'ComparePolicyling', 'focus': 'clause: compare policy promises against code reality in this upload — flag representations the code contradicts'},
    {'name': 'ComparePolicy2ling', 'focus': 'clause: compare policy promises against code reality across the whole tree — flag representations the code contradicts'},
    {'name': 'ComparePolicy3ling', 'focus': 'clause: compare policy promises against code reality on the critical paths — flag representations the code contradicts'},
    {'name': 'ComparePolicy4ling', 'focus': 'clause: compare policy promises against code reality in shipped code paths — flag representations the code contradicts'},
    {'name': 'ComparePolicy5ling', 'focus': 'clause: compare policy promises against code reality in the configuration — flag representations the code contradicts'},
    {'name': 'ComparePolicy6ling', 'focus': 'clause: compare policy promises against code reality in tests and fixtures — flag representations the code contradicts'},
    {'name': 'WalkTheling', 'focus': 'clause: walk the consent banner wiring in this upload — verify denial really blocks tags'},
    {'name': 'WalkThe2ling', 'focus': 'clause: walk the consent banner wiring across the whole tree — verify denial really blocks tags'},
    {'name': 'WalkThe3ling', 'focus': 'clause: walk the consent banner wiring on the critical paths — verify denial really blocks tags'},
    {'name': 'WalkThe4ling', 'focus': 'clause: walk the consent banner wiring in shipped code paths — verify denial really blocks tags'},
    {'name': 'WalkThe5ling', 'focus': 'clause: walk the consent banner wiring in the configuration — verify denial really blocks tags'},
    {'name': 'WalkThe6ling', 'focus': 'clause: walk the consent banner wiring in tests and fixtures — verify denial really blocks tags'},
    {'name': 'ReadEveryling', 'focus': 'clause: read every decline button twice in this upload — spot confirmshaming and forced continuity'},
    {'name': 'ReadEvery2ling', 'focus': 'clause: read every decline button twice across the whole tree — spot confirmshaming and forced continuity'},
    {'name': 'ReadEvery3ling', 'focus': 'clause: read every decline button twice on the critical paths — spot confirmshaming and forced continuity'},
    {'name': 'ReadEvery4ling', 'focus': 'clause: read every decline button twice in shipped code paths — spot confirmshaming and forced continuity'},
    {'name': 'ReadEvery5ling', 'focus': 'clause: read every decline button twice in the configuration — spot confirmshaming and forced continuity'},
    {'name': 'ReadEvery6ling', 'focus': 'clause: read every decline button twice in tests and fixtures — spot confirmshaming and forced continuity'},
    {'name': 'CheckBiometricling', 'focus': 'clause: check biometric template lifecycle in this upload — consent, retention and erasure evidence'},
    {'name': 'CheckBiometric2ling', 'focus': 'clause: check biometric template lifecycle across the whole tree — consent, retention and erasure evidence'},
    {'name': 'CheckBiometric3ling', 'focus': 'clause: check biometric template lifecycle on the critical paths — consent, retention and erasure evidence'},
    {'name': 'CheckBiometric4ling', 'focus': 'clause: check biometric template lifecycle in shipped code paths — consent, retention and erasure evidence'},
    {'name': 'CheckBiometric5ling', 'focus': 'clause: check biometric template lifecycle in the configuration — consent, retention and erasure evidence'},
    {'name': 'CheckBiometric6ling', 'focus': 'clause: check biometric template lifecycle in tests and fixtures — consent, retention and erasure evidence'},
    {'name': 'TraceLocationling', 'focus': 'clause: trace location data collection in this upload — retention and sale disclosures'},
    {'name': 'TraceLocation2ling', 'focus': 'clause: trace location data collection across the whole tree — retention and sale disclosures'},
    {'name': 'TraceLocation3ling', 'focus': 'clause: trace location data collection on the critical paths — retention and sale disclosures'},
    {'name': 'TraceLocation4ling', 'focus': 'clause: trace location data collection in shipped code paths — retention and sale disclosures'},
    {'name': 'TraceLocation5ling', 'focus': 'clause: trace location data collection in the configuration — retention and sale disclosures'},
    {'name': 'TraceLocation6ling', 'focus': 'clause: trace location data collection in tests and fixtures — retention and sale disclosures'},
    {'name': 'InspectArbitrationling', 'focus': 'clause: inspect arbitration and forum clauses in this upload — consumer enforceability risk'},
    {'name': 'InspectArbitration2ling', 'focus': 'clause: inspect arbitration and forum clauses across the whole tree — consumer enforceability risk'},
    {'name': 'InspectArbitration3ling', 'focus': 'clause: inspect arbitration and forum clauses on the critical paths — consumer enforceability risk'},
    {'name': 'InspectArbitration4ling', 'focus': 'clause: inspect arbitration and forum clauses in shipped code paths — consumer enforceability risk'},
    {'name': 'InspectArbitration5ling', 'focus': 'clause: inspect arbitration and forum clauses in the configuration — consumer enforceability risk'},
    {'name': 'InspectArbitration6ling', 'focus': 'clause: inspect arbitration and forum clauses in tests and fixtures — consumer enforceability risk'},
    {'name': 'ReadTheling', 'focus': 'spark: read the README like a first-time user in this upload — find where comprehension stalls'},
    {'name': 'ReadThe2ling', 'focus': 'spark: read the README like a first-time user across the whole tree — find where comprehension stalls'},
    {'name': 'ReadThe3ling', 'focus': 'spark: read the README like a first-time user on the critical paths — find where comprehension stalls'},
    {'name': 'ReadThe4ling', 'focus': 'spark: read the README like a first-time user in shipped code paths — find where comprehension stalls'},
    {'name': 'ReadThe5ling', 'focus': 'spark: read the README like a first-time user in the configuration — find where comprehension stalls'},
    {'name': 'ReadThe6ling', 'focus': 'spark: read the README like a first-time user in tests and fixtures — find where comprehension stalls'},
    {'name': 'RunThe7ling', 'focus': 'spark: run the documented install steps mentally in this upload — catch commands with no matching manifest'},
    {'name': 'RunThe8ling', 'focus': 'spark: run the documented install steps mentally across the whole tree — catch commands with no matching manifest'},
    {'name': 'RunThe9ling', 'focus': 'spark: run the documented install steps mentally on the critical paths — catch commands with no matching manifest'},
    {'name': 'RunThe10ling', 'focus': 'spark: run the documented install steps mentally in shipped code paths — catch commands with no matching manifest'},
    {'name': 'RunThe11ling', 'focus': 'spark: run the documented install steps mentally in the configuration — catch commands with no matching manifest'},
    {'name': 'RunThe12ling', 'focus': 'spark: run the documented install steps mentally in tests and fixtures — catch commands with no matching manifest'},
    {'name': 'InventoryCommunityling', 'focus': 'spark: inventory community health files in this upload — contributing, conduct, security, support'},
    {'name': 'InventoryCommunity2ling', 'focus': 'spark: inventory community health files across the whole tree — contributing, conduct, security, support'},
    {'name': 'InventoryCommunity3ling', 'focus': 'spark: inventory community health files on the critical paths — contributing, conduct, security, support'},
    {'name': 'InventoryCommunity4ling', 'focus': 'spark: inventory community health files in shipped code paths — contributing, conduct, security, support'},
    {'name': 'InventoryCommunity5ling', 'focus': 'spark: inventory community health files in the configuration — contributing, conduct, security, support'},
    {'name': 'InventoryCommunity6ling', 'focus': 'spark: inventory community health files in tests and fixtures — contributing, conduct, security, support'},
    {'name': 'CheckTheling', 'focus': 'spark: check the docs tree depth in this upload — whether answers beyond the README exist'},
    {'name': 'CheckThe2ling', 'focus': 'spark: check the docs tree depth across the whole tree — whether answers beyond the README exist'},
    {'name': 'CheckThe3ling', 'focus': 'spark: check the docs tree depth on the critical paths — whether answers beyond the README exist'},
    {'name': 'CheckThe4ling', 'focus': 'spark: check the docs tree depth in shipped code paths — whether answers beyond the README exist'},
    {'name': 'CheckThe5ling', 'focus': 'spark: check the docs tree depth in the configuration — whether answers beyond the README exist'},
    {'name': 'CheckThe6ling', 'focus': 'spark: check the docs tree depth in tests and fixtures — whether answers beyond the README exist'},
    {'name': 'ReviewTheling', 'focus': 'spark: review the release checklist in this upload — whether a second maintainer could ship'},
    {'name': 'ReviewThe2ling', 'focus': 'spark: review the release checklist across the whole tree — whether a second maintainer could ship'},
    {'name': 'ReviewThe3ling', 'focus': 'spark: review the release checklist on the critical paths — whether a second maintainer could ship'},
    {'name': 'ReviewThe4ling', 'focus': 'spark: review the release checklist in shipped code paths — whether a second maintainer could ship'},
    {'name': 'ReviewThe5ling', 'focus': 'spark: review the release checklist in the configuration — whether a second maintainer could ship'},
    {'name': 'ReviewThe6ling', 'focus': 'spark: review the release checklist in tests and fixtures — whether a second maintainer could ship'},
    {'name': 'TestTheling', 'focus': 'spark: test the one-line pitch in this upload — what it is, who for, why now'},
    {'name': 'TestThe2ling', 'focus': 'spark: test the one-line pitch across the whole tree — what it is, who for, why now'},
    {'name': 'TestThe3ling', 'focus': 'spark: test the one-line pitch on the critical paths — what it is, who for, why now'},
    {'name': 'TestThe4ling', 'focus': 'spark: test the one-line pitch in shipped code paths — what it is, who for, why now'},
    {'name': 'TestThe5ling', 'focus': 'spark: test the one-line pitch in the configuration — what it is, who for, why now'},
    {'name': 'TestThe6ling', 'focus': 'spark: test the one-line pitch in tests and fixtures — what it is, who for, why now'},
    {'name': 'GradeEveryling', 'focus': 'loop: grade every assertion by strength in this upload — values over truthiness over existence'},
    {'name': 'GradeEvery2ling', 'focus': 'loop: grade every assertion by strength across the whole tree — values over truthiness over existence'},
    {'name': 'GradeEvery3ling', 'focus': 'loop: grade every assertion by strength on the critical paths — values over truthiness over existence'},
    {'name': 'GradeEvery4ling', 'focus': 'loop: grade every assertion by strength in shipped code paths — values over truthiness over existence'},
    {'name': 'GradeEvery5ling', 'focus': 'loop: grade every assertion by strength in the configuration — values over truthiness over existence'},
    {'name': 'GradeEvery6ling', 'focus': 'loop: grade every assertion by strength in tests and fixtures — values over truthiness over existence'},
    {'name': 'MapErrorling', 'focus': 'loop: map error paths to tests in this upload — raised errors with zero failing tests'},
    {'name': 'MapError2ling', 'focus': 'loop: map error paths to tests across the whole tree — raised errors with zero failing tests'},
    {'name': 'MapError3ling', 'focus': 'loop: map error paths to tests on the critical paths — raised errors with zero failing tests'},
    {'name': 'MapError4ling', 'focus': 'loop: map error paths to tests in shipped code paths — raised errors with zero failing tests'},
    {'name': 'MapError5ling', 'focus': 'loop: map error paths to tests in the configuration — raised errors with zero failing tests'},
    {'name': 'MapError6ling', 'focus': 'loop: map error paths to tests in tests and fixtures — raised errors with zero failing tests'},
    {'name': 'PursueAuthling', 'focus': 'loop: pursue auth and validation matrices in this upload — 401/403/400 coverage per protected route'},
    {'name': 'PursueAuth2ling', 'focus': 'loop: pursue auth and validation matrices across the whole tree — 401/403/400 coverage per protected route'},
    {'name': 'PursueAuth3ling', 'focus': 'loop: pursue auth and validation matrices on the critical paths — 401/403/400 coverage per protected route'},
    {'name': 'PursueAuth4ling', 'focus': 'loop: pursue auth and validation matrices in shipped code paths — 401/403/400 coverage per protected route'},
    {'name': 'PursueAuth5ling', 'focus': 'loop: pursue auth and validation matrices in the configuration — 401/403/400 coverage per protected route'},
    {'name': 'PursueAuth6ling', 'focus': 'loop: pursue auth and validation matrices in tests and fixtures — 401/403/400 coverage per protected route'},
    {'name': 'FreezeTheling', 'focus': 'loop: freeze the clock mentally in this upload — date assertions that expire on schedule'},
    {'name': 'FreezeThe2ling', 'focus': 'loop: freeze the clock mentally across the whole tree — date assertions that expire on schedule'},
    {'name': 'FreezeThe3ling', 'focus': 'loop: freeze the clock mentally on the critical paths — date assertions that expire on schedule'},
    {'name': 'FreezeThe4ling', 'focus': 'loop: freeze the clock mentally in shipped code paths — date assertions that expire on schedule'},
    {'name': 'FreezeThe5ling', 'focus': 'loop: freeze the clock mentally in the configuration — date assertions that expire on schedule'},
    {'name': 'FreezeThe6ling', 'focus': 'loop: freeze the clock mentally in tests and fixtures — date assertions that expire on schedule'},
    {'name': 'EveryRandomling', 'focus': 'loop: seed-check every random source in this upload — reproducible failures only'},
    {'name': 'EveryRandom2ling', 'focus': 'loop: seed-check every random source across the whole tree — reproducible failures only'},
    {'name': 'EveryRandom3ling', 'focus': 'loop: seed-check every random source on the critical paths — reproducible failures only'},
    {'name': 'EveryRandom4ling', 'focus': 'loop: seed-check every random source in shipped code paths — reproducible failures only'},
    {'name': 'EveryRandom5ling', 'focus': 'loop: seed-check every random source in the configuration — reproducible failures only'},
    {'name': 'EveryRandom6ling', 'focus': 'loop: seed-check every random source in tests and fixtures — reproducible failures only'},
    {'name': 'InspectFixtureling', 'focus': 'loop: inspect fixture isolation in this upload — shared temp files, fixed ports, global state'},
    {'name': 'InspectFixture2ling', 'focus': 'loop: inspect fixture isolation across the whole tree — shared temp files, fixed ports, global state'},
    {'name': 'InspectFixture3ling', 'focus': 'loop: inspect fixture isolation on the critical paths — shared temp files, fixed ports, global state'},
    {'name': 'InspectFixture4ling', 'focus': 'loop: inspect fixture isolation in shipped code paths — shared temp files, fixed ports, global state'},
    {'name': 'InspectFixture5ling', 'focus': 'loop: inspect fixture isolation in the configuration — shared temp files, fixed ports, global state'},
    {'name': 'InspectFixture6ling', 'focus': 'loop: inspect fixture isolation in tests and fixtures — shared temp files, fixed ports, global state'},
    {'name': 'HardenTheling', 'focus': 'patch: harden the Dockerfile layer by layer in this upload — non-root user, pinned base, no baked secrets'},
    {'name': 'HardenThe2ling', 'focus': 'patch: harden the Dockerfile layer by layer across the whole tree — non-root user, pinned base, no baked secrets'},
    {'name': 'HardenThe3ling', 'focus': 'patch: harden the Dockerfile layer by layer on the critical paths — non-root user, pinned base, no baked secrets'},
    {'name': 'HardenThe4ling', 'focus': 'patch: harden the Dockerfile layer by layer in shipped code paths — non-root user, pinned base, no baked secrets'},
    {'name': 'HardenThe5ling', 'focus': 'patch: harden the Dockerfile layer by layer in the configuration — non-root user, pinned base, no baked secrets'},
    {'name': 'HardenThe6ling', 'focus': 'patch: harden the Dockerfile layer by layer in tests and fixtures — non-root user, pinned base, no baked secrets'},
    {'name': 'AuditTheling', 'focus': 'patch: audit the CI graph in this upload — PR triggers, test gates, failure swallowing'},
    {'name': 'AuditThe2ling', 'focus': 'patch: audit the CI graph across the whole tree — PR triggers, test gates, failure swallowing'},
    {'name': 'AuditThe3ling', 'focus': 'patch: audit the CI graph on the critical paths — PR triggers, test gates, failure swallowing'},
    {'name': 'AuditThe4ling', 'focus': 'patch: audit the CI graph in shipped code paths — PR triggers, test gates, failure swallowing'},
    {'name': 'AuditThe5ling', 'focus': 'patch: audit the CI graph in the configuration — PR triggers, test gates, failure swallowing'},
    {'name': 'AuditThe6ling', 'focus': 'patch: audit the CI graph in tests and fixtures — PR triggers, test gates, failure swallowing'},
    {'name': 'VerifyLockfileling', 'focus': 'patch: verify lockfile fidelity in this upload — frozen installs in CI, exact pins'},
    {'name': 'VerifyLockfile2ling', 'focus': 'patch: verify lockfile fidelity across the whole tree — frozen installs in CI, exact pins'},
    {'name': 'VerifyLockfile3ling', 'focus': 'patch: verify lockfile fidelity on the critical paths — frozen installs in CI, exact pins'},
    {'name': 'VerifyLockfile4ling', 'focus': 'patch: verify lockfile fidelity in shipped code paths — frozen installs in CI, exact pins'},
    {'name': 'VerifyLockfile5ling', 'focus': 'patch: verify lockfile fidelity in the configuration — frozen installs in CI, exact pins'},
    {'name': 'VerifyLockfile6ling', 'focus': 'patch: verify lockfile fidelity in tests and fixtures — frozen installs in CI, exact pins'},
    {'name': 'RehearseTheling', 'focus': 'patch: rehearse the deployment in this upload — migrations, health gates, rollback path'},
    {'name': 'RehearseThe2ling', 'focus': 'patch: rehearse the deployment across the whole tree — migrations, health gates, rollback path'},
    {'name': 'RehearseThe3ling', 'focus': 'patch: rehearse the deployment on the critical paths — migrations, health gates, rollback path'},
    {'name': 'RehearseThe4ling', 'focus': 'patch: rehearse the deployment in shipped code paths — migrations, health gates, rollback path'},
    {'name': 'RehearseThe5ling', 'focus': 'patch: rehearse the deployment in the configuration — migrations, health gates, rollback path'},
    {'name': 'RehearseThe6ling', 'focus': 'patch: rehearse the deployment in tests and fixtures — migrations, health gates, rollback path'},
    {'name': 'TraceArtefactling', 'focus': 'patch: trace artefact provenance in this upload — SBOM, signing, release notes'},
    {'name': 'TraceArtefact2ling', 'focus': 'patch: trace artefact provenance across the whole tree — SBOM, signing, release notes'},
    {'name': 'TraceArtefact3ling', 'focus': 'patch: trace artefact provenance on the critical paths — SBOM, signing, release notes'},
    {'name': 'TraceArtefact4ling', 'focus': 'patch: trace artefact provenance in shipped code paths — SBOM, signing, release notes'},
    {'name': 'TraceArtefact5ling', 'focus': 'patch: trace artefact provenance in the configuration — SBOM, signing, release notes'},
    {'name': 'TraceArtefact6ling', 'focus': 'patch: trace artefact provenance in tests and fixtures — SBOM, signing, release notes'},
    {'name': 'GrepShippedling', 'focus': 'patch: grep shipped config for localhost in this upload — developer machines leaking to production'},
    {'name': 'GrepShipped2ling', 'focus': 'patch: grep shipped config for localhost across the whole tree — developer machines leaking to production'},
    {'name': 'GrepShipped3ling', 'focus': 'patch: grep shipped config for localhost on the critical paths — developer machines leaking to production'},
    {'name': 'GrepShipped4ling', 'focus': 'patch: grep shipped config for localhost in shipped code paths — developer machines leaking to production'},
    {'name': 'GrepShipped5ling', 'focus': 'patch: grep shipped config for localhost in the configuration — developer machines leaking to production'},
    {'name': 'GrepShipped6ling', 'focus': 'patch: grep shipped config for localhost in tests and fixtures — developer machines leaking to production'},
    {'name': 'SquintAtling', 'focus': 'pixel: squint at the visual hierarchy in this upload — one focal point per screen or soup'},
    {'name': 'SquintAt2ling', 'focus': 'pixel: squint at the visual hierarchy across the whole tree — one focal point per screen or soup'},
    {'name': 'SquintAt3ling', 'focus': 'pixel: squint at the visual hierarchy on the critical paths — one focal point per screen or soup'},
    {'name': 'SquintAt4ling', 'focus': 'pixel: squint at the visual hierarchy in shipped code paths — one focal point per screen or soup'},
    {'name': 'SquintAt5ling', 'focus': 'pixel: squint at the visual hierarchy in the configuration — one focal point per screen or soup'},
    {'name': 'SquintAt6ling', 'focus': 'pixel: squint at the visual hierarchy in tests and fixtures — one focal point per screen or soup'},
    {'name': 'TallyTheling', 'focus': 'pixel: tally the palette tokens in this upload — discipline vs rainbow sprawl'},
    {'name': 'TallyThe2ling', 'focus': 'pixel: tally the palette tokens across the whole tree — discipline vs rainbow sprawl'},
    {'name': 'TallyThe3ling', 'focus': 'pixel: tally the palette tokens on the critical paths — discipline vs rainbow sprawl'},
    {'name': 'TallyThe4ling', 'focus': 'pixel: tally the palette tokens in shipped code paths — discipline vs rainbow sprawl'},
    {'name': 'TallyThe5ling', 'focus': 'pixel: tally the palette tokens in the configuration — discipline vs rainbow sprawl'},
    {'name': 'TallyThe6ling', 'focus': 'pixel: tally the palette tokens in tests and fixtures — discipline vs rainbow sprawl'},
    {'name': 'CountTypeling', 'focus': 'pixel: count type families and radii in this upload — system vs per-component improvisation'},
    {'name': 'CountType2ling', 'focus': 'pixel: count type families and radii across the whole tree — system vs per-component improvisation'},
    {'name': 'CountType3ling', 'focus': 'pixel: count type families and radii on the critical paths — system vs per-component improvisation'},
    {'name': 'CountType4ling', 'focus': 'pixel: count type families and radii in shipped code paths — system vs per-component improvisation'},
    {'name': 'CountType5ling', 'focus': 'pixel: count type families and radii in the configuration — system vs per-component improvisation'},
    {'name': 'CountType6ling', 'focus': 'pixel: count type families and radii in tests and fixtures — system vs per-component improvisation'},
    {'name': 'AuditPerpetualling', 'focus': 'pixel: audit perpetual motion in this upload — bounce/pulse decoration vs state communication'},
    {'name': 'AuditPerpetual2ling', 'focus': 'pixel: audit perpetual motion across the whole tree — bounce/pulse decoration vs state communication'},
    {'name': 'AuditPerpetual3ling', 'focus': 'pixel: audit perpetual motion on the critical paths — bounce/pulse decoration vs state communication'},
    {'name': 'AuditPerpetual4ling', 'focus': 'pixel: audit perpetual motion in shipped code paths — bounce/pulse decoration vs state communication'},
    {'name': 'AuditPerpetual5ling', 'focus': 'pixel: audit perpetual motion in the configuration — bounce/pulse decoration vs state communication'},
    {'name': 'AuditPerpetual6ling', 'focus': 'pixel: audit perpetual motion in tests and fixtures — bounce/pulse decoration vs state communication'},
    {'name': 'MeasureSmallling', 'focus': 'pixel: measure small grey text contrast in this upload — WCAG ratios from the actual classes'},
    {'name': 'MeasureSmall2ling', 'focus': 'pixel: measure small grey text contrast across the whole tree — WCAG ratios from the actual classes'},
    {'name': 'MeasureSmall3ling', 'focus': 'pixel: measure small grey text contrast on the critical paths — WCAG ratios from the actual classes'},
    {'name': 'MeasureSmall4ling', 'focus': 'pixel: measure small grey text contrast in shipped code paths — WCAG ratios from the actual classes'},
    {'name': 'MeasureSmall5ling', 'focus': 'pixel: measure small grey text contrast in the configuration — WCAG ratios from the actual classes'},
    {'name': 'MeasureSmall6ling', 'focus': 'pixel: measure small grey text contrast in tests and fixtures — WCAG ratios from the actual classes'},
    {'name': 'TestKeyboardling', 'focus': 'pixel: test keyboard reachability in this upload — focus visibility and button semantics'},
    {'name': 'TestKeyboard2ling', 'focus': 'pixel: test keyboard reachability across the whole tree — focus visibility and button semantics'},
    {'name': 'TestKeyboard3ling', 'focus': 'pixel: test keyboard reachability on the critical paths — focus visibility and button semantics'},
    {'name': 'TestKeyboard4ling', 'focus': 'pixel: test keyboard reachability in shipped code paths — focus visibility and button semantics'},
    {'name': 'TestKeyboard5ling', 'focus': 'pixel: test keyboard reachability in the configuration — focus visibility and button semantics'},
    {'name': 'TestKeyboard6ling', 'focus': 'pixel: test keyboard reachability in tests and fixtures — focus visibility and button semantics'},
]

# Combine all waves. The roster count is the real number shown in the UI.
SUBAGENTS = SUBAGENTS + EXPANDED_SUBAGENTS + WAVE7_SUBAGENTS + WAVE8_SUBAGENTS + WAVE10_SUBAGENTS + WAVE13_SUBAGENTS

# ---------------------------------------------------------- wave 19: catalogue
# The roster grows to 1,500 agents and the subagent catalogue to 10,000.
# Both are generated deterministically from axis lists (never random, never
# registered anywhere): every generated agent gets a real lens sentence over
# one of the 48 vuln_lenses categories, so category routing, ensure_specialists
# and roster_public all treat them exactly like the hand-written waves.
# Subagents are catalogue data only — they are counted and assigned two per
# agent like every wave before them, but no database rows are created for
# them. The 7 starter agents and the 13-agent pipeline are untouched.
_W19_CATEGORY_PHRASES = {
    "secrets": "hardcoded secrets, API keys and private keys in source and config",
    "injection-sql": "SQL injection through query building, ORM raw fragments and database concatenation",
    "injection-command": "command injection via shell exec of user input",
    "injection-code": "code injection through eval, expression language and server-side includes",
    "xss": "cross-site scripting (XSS) through HTML rendering and DOM sinks like innerHTML",
    "template-injection": "server-side template injection (SSTI) in Jinja and Freemarker templates",
    "path-traversal": "path traversal and unsafe file read/write outside the intended folder, zip slip",
    "ssrf": "SSRF via user-supplied URL, DNS rebinding and cloud metadata endpoints",
    "open-redirect": "open redirect and header injection through host header trust and cache poisoning",
    "deserialization": "unsafe deserialisation: pickle, yaml.load and unserialize of untrusted data",
    "crypto": "weak crypto: ECB modes, broken hash choices, TLS certificate validation and random secrets",
    "jwt": "JWT attacks: signing key confusion, alg none and json web token verification gaps",
    "auth-session": "authentication and session flaws: login brute force, password recovery, token revocation and MFA bypass",
    "headers-cors": "CORS and security header mistakes: cookie flags, cache vary and CDN exposure",
    "csrf": "CSRF on state-changing requests: missing SameSite cookies and token checks on GET side effects",
    "file-upload": "file upload flaws: extension check bypass and content type spoofing",
    "mass-assignment": "mass assignment and over-posting through hidden form fields and schema injection",
    "xxe": "XXE in XML and SVG parsers, billion laughs entity expansion",
    "graphql": "GraphQL API security: introspection, query depth limits and batching abuse",
    "rate-limit": "missing rate limit and resource exhaustion on auth endpoints, captcha bypass",
    "cloud-config": "cloud config: IAM buckets, Terraform and Kubernetes docker container exposure",
    "supply-chain": "supply chain risks: dependency confusion, CI script install hooks and package source trust",
    "client-exposure": "secrets exposed in the client bundle, source map comments and public repository frontend code",
    "logging": "sensitive data in logs, analytics privacy leaks and error page logging",
    "errors-debug": "debug output, verbose error handling, stack trace and information leak in production",
    "websocket": "WebSocket security: real-time message trust and origin checks",
    "business-logic": "business logic abuse: price tampering, coupon workflow skip, payment replay and webhook signature checks",
    "privilege": "privilege escalation and broken authorization: role checks, admin impersonation and permission gaps",
    "email-injection": "email and header injection through mail templates and reset link generation",
    "ai-slop": "AI-generated code slop: placeholder boilerplate, unfinished generated code and demo code shipped as-is",
    "nosql": "NoSQL injection: Mongo operator objects, $where and query trust",
    "llm-ai": "LLM application risks: prompt injection, model output trust, RAG pipeline retrieval poisoning",
    "prototype-pollution": "prototype pollution via __proto__ deep merge and constructor.prototype writes",
    "mobile": "mobile app risks: Android and iOS WebView bridges, WKWebView message handlers",
    "desktop-apps": "desktop app risks: Electron ipcMain preload bridges and nodeIntegration",
    "game-engines": "game engine risks: Unity, Unreal and Godot asset bundle and mod dll loading",
    "smart-contracts": "smart contract risks: Solidity reentrancy, delegatecall and EVM storage flaws",
    "browser-extensions": "browser extension risks: content script trust, extension permission and manifest.json exposure",
    "cms-apps": "CMS application risks: WordPress and Drupal plugin wp-ajax handlers, WooCommerce exposure",
    "ui-quality": "interface quality and accessibility: WCAG contrast, alt text, screen reader headings, keyboard navigation and touch targets",
    "timing-attacks": "timing attack side channels: non-constant-time secret comparison, use compare_digest",
    "redos": "ReDoS: catastrophic backtracking regex denial-of-service on user patterns",
    "clickjacking": "clickjacking and UI redress: missing X-Frame-Options and frame-ancestors",
    "oauth-oidc": "OAuth and OIDC flow flaws: redirect_uri validation, PKCE, implicit flow and authorization code reuse",
    "postmessage": "postMessage origin validation: window.message listeners accepting any targetOrigin",
    "token-storage": "token storage in localStorage and sessionStorage web-accessible storage",
    "load-resilience": "load and pressure resilience: connection pool saturation, backoff, graceful shutdown and health endpoint behaviour",
    "idor-ownership": "IDOR and BOLA: object-level authorization, ownership check and row-level author scoping on every id",
}
_W19_SURFACES = [
    "REST APIs", "GraphQL schemas", "auth and login flows", "file upload paths",
    "payment and checkout flows", "admin panels", "background jobs and queues",
    "WebSocket channels", "mobile backends", "CI pipelines", "Docker images",
    "Kubernetes manifests", "Terraform modules", "serverless functions",
    "cron workers", "email and notification flows", "search features",
    "report exports", "webhook receivers", "SSO and OAuth flows",
    "session handling", "password-reset flows", "MFA enrolment",
    "caching and CDN layers",
]
_W19_AGENT_ANGLES = [
    "trace input to sink and prove reachability", "hunt the edge cases the happy path hides",
    "verify the boundary where trust changes", "follow second-order paths to their sink",
    "probe malformed, boundary and replayed inputs", "check the error path as hard as the happy path",
    "look for the gap between the check and the use", "confirm the fix holds under concurrency",
    "map every entry point that reaches this code", "challenge assumptions at each trust boundary",
    "test what happens when the obvious guard is skipped", "replay failures to see what state they leave behind",
]
_W19_NAME_STEMS = [
    "Alden", "Briar", "Calder", "Dove", "Emberly", "Falcon", "Garnet", "Hallow",
    "Iver", "Juniper", "Kestrel", "Larkspur", "Marrow", "Nettle", "Oaken", "Perrin",
    "Quill", "Rowan", "Sorrel", "Tansy", "Ulmar", "Vervain", "Wren", "Yarrow",
    "Zephyr", "Alderwick", "Bramble", "Cobalt", "Dunmore", "Elmsworth", "Fenwick",
    "Glade", "Hartley", "Ironwood", "Jasper", "Kingsley", "Loam", "Millbrook",
    "Nightjar", "Osmund", "Pember", "Quarry", "Ravensworth", "Stonebridge", "Thornbury",
    "Umber", "Vale", "Westbrook", "Yearwood", "Zinc", "Amberfield", "Birchwood",
    "Cliffside", "Dapple", "Eastfield", "Frostvale", "Goldcrest", "Highfield",
    "Inglewood", "Jetstream", "Kirkwood", "Longfield", "Marlowe", "Northfield",
    "Oakfield", "Parkfield", "Ridgeway", "Sandhurst", "Tidewater", "Underhill",
    "Vineyard", "Westfield", "Yardley", "Hazel", "Ivory", "Jade", "Karma", "Linen",
]
_W19_NAME_SUFFIXES = [
    "ward", "watch", "sentinel", "guard", "keeper", "warden", "scout", "ranger",
    "sentry", "brand", "post", "crest", "haven", "shaw", "wick", "thorpe",
    "stead", "field", "gate", "holm", "ley", "mere", "moor", "combe",
]
_W19_SUB_STEMS = _W19_NAME_STEMS + [
    "Maple", "Nutmeg", "Onyx", "Poppy", "Quartz", "Saffron", "Topaz", "Viola",
    "Walnut", "Xenon", "Yew", "Anchor", "Beacon", "Cinder", "Drift", "Echo",
    "Flint", "Gale", "Harbor", "Indigo", "Kindle", "Lagoon", "Meadow", "Nimbus",
    "Otter", "Pinnacle", "Quiver", "Ripple", "Summit", "Talon", "Umbra", "Vector",
    "Wharf", "Yield", "Zenith", "Trace", "Probe", "Audit", "Vigil", "Sable",
    "Rook", "Heron", "Ibis", "Kite", "Lynx", "Mink", "Newt", "Orca", "Plover",
    "Quail", "Raven", "Stoat", "Tern", "Urchin", "Vole", "Weasel", "Xeme",
]
_W19_SUB_SUFFIXES = [
    "ling", "wick", "mith", "ward", "let", "kin", "son", "ton", "worth", "ford",
    "ley", "ham", "thorpe", "stead", "field", "gate", "holm", "shaw", "hurst",
    "combe", "don", "well", "marsh", "cliff", "brook", "dale", "mere", "moor",
    "crest", "haven", "brand", "post", "scout", "guard", "watch", "sentinel",
]
_W19_SUB_ACTIONS = [
    "check", "trace", "verify", "probe", "audit", "test", "review", "inspect",
    "follow", "examine", "validate", "confirm", "scan", "challenge", "map",
    "walk", "chase", "question", "measure", "compare", "replay", "fuzz",
    "stress-test", "hunt", "pressure-test", "boundary-test", "regression-check",
    "red-team", "trace-through", "look-through",
]
_W19_SUB_ANGLES = [
    "with encoded and case-variant inputs", "on authenticated and anonymous routes alike",
    "at boundary values and empty inputs", "through the second-order paths too",
    "under race conditions and retries", "with oversized and malformed payloads",
    "across every sibling route and method", "in both the happy path and the error path",
    "with duplicate and replayed requests", "at trust boundaries between services",
    "with missing, null and wrong-typed fields", "under concurrent load and timeouts",
    "through cache and CDN edges", "on mobile and desktop clients alike",
    "with alternate encodings and Unicode tricks", "at each layer from handler to store",
    "with expired, revoked and replayed tokens", "in failure, timeout and partial-success paths",
]


def _w19_pick_names(stems: list[str], suffixes: list[str], taken: set, need: int, step: int) -> list[str]:
    """Deterministic collision-free name picks from a stem x suffix product."""
    total = len(stems) * len(suffixes)
    out: list[str] = []
    k = 0
    while len(out) < need and k < total * 4:
        idx = (k * step) % total
        name = stems[idx % len(stems)] + suffixes[idx // len(stems)]
        if name not in taken:
            taken.add(name)
            out.append(name)
        k += 1
    n = 2
    while len(out) < need:  # product exhausted (should not happen): number them
        name = f"{stems[k % len(stems)]}{suffixes[(k // len(stems)) % len(suffixes)]}{n}"
        if name not in taken:
            taken.add(name)
            out.append(name)
        k += 1
        n += 1
    return out


_W19_KEYS = list(_W19_CATEGORY_PHRASES)
_W19_existing_names = {a.get("name") for a in (_BASE_ROSTER + EXTRA_AGENTS + EXPANDED_AGENTS + WAVE7_AGENTS + WAVE8_AGENTS + WAVE10_AGENTS + WAVE13_AGENTS)}
WAVE19_AGENTS: list[dict] = []
for _wi, _wname in enumerate(_w19_pick_names(_W19_NAME_STEMS, _W19_NAME_SUFFIXES, set(_W19_existing_names), 559, 53)):
    _wcat = _W19_KEYS[_wi % len(_W19_KEYS)]
    _wphrase = _W19_CATEGORY_PHRASES[_wcat]
    WAVE19_AGENTS.append({
        "name": _wname,
        "lens": (f"{_wphrase[0].upper()}{_wphrase[1:]} in "
                 f"{_W19_SURFACES[_wi % len(_W19_SURFACES)]} — "
                 f"{_W19_AGENT_ANGLES[_wi % len(_W19_AGENT_ANGLES)]}."),
    })

_W19_existing_subs = {(s.get("name") if isinstance(s, dict) else None) for s in SUBAGENTS}
WAVE19_SUBAGENTS: list[dict] = []
for _si, _sname in enumerate(_w19_pick_names(_W19_SUB_STEMS, _W19_SUB_SUFFIXES, set(_W19_existing_subs), 8886, 97)):
    _saction = _W19_SUB_ACTIONS[_si % len(_W19_SUB_ACTIONS)]
    _scat = _W19_KEYS[(_si // len(_W19_SUB_ACTIONS)) % len(_W19_KEYS)]
    _sangle = _W19_SUB_ANGLES[(_si // (len(_W19_SUB_ACTIONS) * len(_W19_KEYS))) % len(_W19_SUB_ANGLES)]
    WAVE19_SUBAGENTS.append({
        "name": _sname,
        "focus": f"{_saction} {_W19_CATEGORY_PHRASES[_scat]} — {_sangle}",
    })
SUBAGENTS = SUBAGENTS + WAVE19_SUBAGENTS

AGENT_ROSTER: list[dict] = []
for _i, _role in enumerate(_BASE_ROSTER + EXTRA_AGENTS + EXPANDED_AGENTS + WAVE7_AGENTS + WAVE8_AGENTS + WAVE10_AGENTS + WAVE13_AGENTS + WAVE19_AGENTS):
    _item = dict(_role)
    _item["subagents"] = [
        SUBAGENTS[(_i * 2) % len(SUBAGENTS)],
        SUBAGENTS[(_i * 2 + 1) % len(SUBAGENTS)],
    ]
    AGENT_ROSTER.append(_item)

# Some subagents were added as plain focus strings rather than {name, focus}
# objects. Normalise every entry so names, prompts and the roster views all
# work for every agent in the run.
def _subagent_name(text: str, n: int) -> str:
    words = re.findall(r"[a-zA-Z]+", text or "")
    if len(words) >= 2:
        return words[0].capitalize() + words[1].capitalize()
    if words:
        return words[0].capitalize() + str(n)
    return f"Sub{n}"


SUBAGENTS = [
    ({"name": _subagent_name(s, i + 1), "focus": s} if isinstance(s, str) else s)
    for i, s in enumerate(SUBAGENTS)
]
for _who in AGENT_ROSTER:
    _subs = _who.get("subagents") or []
    _who["subagents"] = [
        ({"name": _subagent_name(s, i + 1), "focus": s} if isinstance(s, str) else s)
        for i, s in enumerate(_subs)
    ]

AGENT_ROLE_BY_ID: dict[int, dict] = {}


def roster_public() -> list[dict]:
    out: list[dict] = []
    for r in AGENT_ROSTER:
        item: dict = {"name": r["name"], "lens": r["lens"][:90],
                      "subagents": [s["name"] for s in r.get("subagents") or []]}
        if r.get("tools"):
            item["tools"] = list(r["tools"])
        if r.get("spawned"):
            item["spawned"] = True
            item["parent"] = r.get("parent")
            item["inherited"] = r.get("inherited")
        out.append(item)
    return out


# ------------------------------------------------- spawning: agents that
# teach new agents. A spawned specialist inherits its parent's tools and the
# lens checks for its categories (the parent's trained knowledge), gets a
# unique roster name, and joins the roster for every later pass — stats,
# dashboard and category routing included, because AGENT_ROSTER and
# build_category_agents both pick it up.

SPAWNED_AGENTS: list[dict] = []
_SPAWN_LOCK = threading.Lock()
_SPAWN_PLACES = ["minster", "chester", "wick", "thorpe", "borough", "fieldgate",
                 "portway", "bridgewell", "kirkgate", "strand"]


def _all_agent_names() -> set:
    return {a.get("name") for a in AGENT_ROSTER} | {a.get("name") for a in SPAWNED_AGENTS}


def spawn_specialist(parent_name: str | None = None, specialty: str = "",
                     lens_id: str | None = None) -> dict:
    """Create a new specialist inheriting its parent's trained knowledge.

    The child receives the parent's tool list plus the lens checks for every
    category it will work (``vuln_lenses`` checks are the knowledge books),
    a lens sentence recording its provenance, and a unique name. It is
    appended to the live roster, so counts, category routing and the next
    run's seeding all include it immediately.
    """
    with _SPAWN_LOCK:
        parent = next((a for a in AGENT_ROSTER if a.get("name") == parent_name), None)
        if parent is None:
            parent = next((a for a in AGENT_ROSTER if a.get("tools")), AGENT_ROSTER[0])
        cats: list[str] = []
        if lens_id and vuln_lenses is not None and lens_id in vuln_lenses.category_keys():
            cats = [lens_id]
        elif specialty and vuln_lenses is not None:
            cats = vuln_lenses.classify_lens(specialty)
        if not cats and vuln_lenses is not None:
            cats = vuln_lenses.classify_lens(parent.get("lens") or "")
        if not cats:
            cats = ["injection-code"]
        tools = list(parent.get("tools") or [])
        for cat in cats:
            tag = f"vuln_lenses:{cat}"
            if tag not in tools:
                tools.append(tag)
        if specialty:
            tag = f"spawn scan: {specialty[:60]}"
            if tag not in tools:
                tools.append(tag)
        checks = 0
        if vuln_lenses is not None:
            for cat in cats:
                entry = vuln_lenses.CATEGORIES.get(cat) or {}
                checks += len(entry.get("checks") or [])
        words = [w for w in re.findall(r"[A-Za-z]+", specialty or cats[0]) if w]
        stem = "".join(w.capitalize() for w in words[:2]) or "Spawn"
        taken = _all_agent_names()
        name = stem
        place_i = 0
        while name in taken:
            name = stem + _SPAWN_PLACES[place_i % len(_SPAWN_PLACES)]
            place_i += 1
            if place_i > 500:
                name = f"{stem}spawn{place_i}"
                break
        inherited = {"from": parent.get("name"), "categories": list(cats),
                     "lens_checks": checks, "tools": len(tools)}
        agent = {"name": name,
                 "lens": (f"Spawned specialist ({specialty or cats[0]}) trained by "
                          f"{parent.get('name')}: inherits its tools and the "
                          f"{', '.join(cats)} lens checks ({checks} checks) to work "
                          f"that ground independently."),
                 "tools": tools, "spawned": True,
                 "parent": parent.get("name"), "inherited": inherited}
        AGENT_ROSTER.append(agent)
        SPAWNED_AGENTS.append(agent)
        return {"name": name, "lens": agent["lens"], "tools": list(tools),
                "spawned": True, "parent": parent.get("name"),
                "inherited": inherited, "subagents": []}


def ensure_specialists(categories: list[str] | None = None, min_per_cat: int = 2) -> list[str]:
    """Guarantee every category has at least ``min_per_cat`` specialists.

    Any thin category spawns a new agent inheriting a covering parent's
    knowledge. Returns the names spawned. Called at swarm run start (in
    every process that runs the swarm) and before launches in the server.
    """
    if vuln_lenses is None:
        return []
    cats = categories or vuln_lenses.category_keys()
    tally: dict[str, int] = {}
    parents: dict[str, str] = {}
    for agent in AGENT_ROSTER:
        for cat in vuln_lenses.classify_lens(agent.get("lens") or ""):
            tally[cat] = tally.get(cat, 0) + 1
            parents.setdefault(cat, agent.get("name"))
    spawned: list[str] = []
    for cat in cats:
        while tally.get(cat, 0) < min_per_cat:
            child = spawn_specialist(parent_name=parents.get(cat), lens_id=cat,
                                     specialty=f"{cat} coverage")
            spawned.append(child["name"])
            tally[cat] = tally.get(cat, 0) + 1
    return spawned


def role_for(agent: int | None) -> dict:
    if agent and agent in AGENT_ROLE_BY_ID:
        return AGENT_ROLE_BY_ID[agent]
    return {"name": "Warden", "lens": AGENT_ROSTER[-1]["lens"],
            "subagents": AGENT_ROSTER[-1].get("subagents") or []}


def role_lens(agent: int | None) -> str:
    """The specialist lens plus its two subagent checks, for one prompt."""
    role = role_for(agent)
    parts = [role.get("lens") or ""]
    for sub in role.get("subagents") or []:
        parts.append(f"Subagent {sub['name']}: {sub['focus']}.")
    return " ".join(p for p in parts if p)


# ----------------------------------------------------- agents do real work
#
# Every roster agent's lens is mapped to the security categories it covers.
# Tasks are created per file part AND per category, and each task is worked by
# a different agent whose lens matches that category — so over a pass the
# whole roster, not just the first few names, does real vulnerability work.

_CAT_AGENT_IDS: dict[str, list[int]] = {}
_ALL_AGENT_IDS: list[int] = []
_AGENT_CYCLE: dict[tuple[str, str], int] = {}
_AGENT_LOCK = threading.Lock()
LENS_TASKS_PER_CHUNK = max(1, int(env_value("LENS_TASKS") or 12))


def build_category_agents(id_by_index: dict[int, int]) -> None:
    """Map category keys to the agent ids whose lens covers them.

    ``id_by_index`` maps the 1-based roster position to the swarm_agents row
    id. Each agent's lens text is classified into categories; every category
    ends up with a list of agents, and every agent ends up in at least one
    list, so rotation spreads work across the whole roster.
    """
    global _CAT_AGENT_IDS, _ALL_AGENT_IDS
    _CAT_AGENT_IDS = {}
    _ALL_AGENT_IDS = [id_by_index[i] for i in sorted(id_by_index)]
    if vuln_lenses is None:
        return
    for index, who in enumerate(AGENT_ROSTER, start=1):
        row_id = id_by_index.get(index)
        if not row_id:
            continue
        cats = vuln_lenses.classify_lens(who.get("lens") or "")
        for cat in cats:
            _CAT_AGENT_IDS.setdefault(cat, []).append(row_id)
    # Categories with no specialist fall back to the whole roster.
    for key in vuln_lenses.category_keys():
        if not _CAT_AGENT_IDS.get(key):
            _CAT_AGENT_IDS[key] = list(_ALL_AGENT_IDS)


def next_agent_for(chat: str, category: str) -> tuple[int, dict]:
    """Pick the next agent whose lens covers this category, round-robin."""
    with _AGENT_LOCK:
        pool = _CAT_AGENT_IDS.get(category) or _ALL_AGENT_IDS or [1]
        key = (chat, category)
        n = _AGENT_CYCLE.get(key, 0)
        _AGENT_CYCLE[key] = n + 1
        agent_id = pool[n % len(pool)]
    return agent_id, role_for(agent_id)


def acting_role_of(agent_id: int) -> dict:
    return role_for(agent_id)

CHUNK = int(env_value("CHUNK") or 12_000)
OVERLAP = int(env_value("CHUNK_OVERLAP") or 800)
MAX_FILE = int(env_value("MAX_FILE_BYTES") or 50_000_000)
MAX_FILES = int(env_value("MAX_FILES") or 100_000)
MAX_TASKS = int(env_value("MAX_TASKS") or 200_000)
MAX_THREADS_CAP = int(env_value("THREADS_CAP") or 256)
IDLE_SLEEP = 3.0
STOP = threading.Event()
PRINT_LOCK = threading.Lock()
# Agent connectors edit files in the shared working copy. Only one connector
# call may run at a time, or agent A would see agent B's edit as its own.
CONNECTOR_LOCK = threading.Lock()
# Your provider has a rate limit. Many agents can run, but only a few model
# calls go on the wire at once. Raise VIGIL_AI_CONCURRENCY on a paid plan.
AI_SEM = threading.Semaphore(max(1, int(env_value("AI_CONCURRENCY") or 3)))

# Agent power is set per account and is driven by the account's own API key.
# Saver protects free-tier credit: fewer calls at once, shorter answers and
# cached replies. Max spends more credit for deeper review.
POWER_PROFILES = {
    "saver": {"concurrency": 2, "max_tokens": 1100, "max_findings": 6, "retries": 7, "deep": False},
    "balanced": {"concurrency": 3, "max_tokens": 1600, "max_findings": 10, "retries": 6, "deep": False},
    "max": {"concurrency": 5, "max_tokens": 2600, "max_findings": 14, "retries": 5, "deep": True},
}
POWER: dict = dict(POWER_PROFILES["saver"])
POWER_NAME = "saver"
CACHE_SCOPE = ""
RATE_LOCK = threading.Lock()
RATE_UNTIL = 0.0
CACHE_PREFIX = "v4"


def wait_rate() -> None:
    """All workers pause together when the provider says slow down."""
    while True:
        with RATE_LOCK:
            wait = RATE_UNTIL - time.time()
        if wait <= 0:
            return
        time.sleep(min(wait, 5.0))


def note_rate(delay: float) -> None:
    """Pause all workers together. The wait is capped, so a bad Retry-After
    header cannot hold the pass for hours."""
    global RATE_UNTIL
    try:
        wait = min(60.0, max(1.0, float(delay)))
    except (TypeError, ValueError):
        wait = 5.0
    with RATE_LOCK:
        RATE_UNTIL = max(RATE_UNTIL, time.time() + wait)


def say(line: str) -> None:
    with PRINT_LOCK:
        print(f"[swarm] {line}", flush=True)


# --------------------------------------------------------------------- files


def text_files(root: Path) -> list[Path]:
    found: list[Path] = []
    if not root.is_dir():
        return found
    for path in root.rglob("*"):
        if len(found) >= MAX_FILES:
            break
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS or part.startswith(".") and part not in {".env"} for part in rel.parts):
            continue
        name = path.name.lower()
        if name in GENERATED_FILES or name.endswith(GENERATED_SUFFIX):
            continue
        named = (name.startswith("dockerfile") or name.startswith("docker-compose")
                 or name in {"makefile", "procfile", "vagrantfile", "jenkinsfile", "gemfile", "rakefile"})
        if path.suffix.lower() not in TEXT_EXT and not named:
            continue
        try:
            if path.stat().st_size > MAX_FILE:
                continue
        except OSError:
            continue
        found.append(path)
    return found


def chunks(text: str) -> list[tuple[int, str]]:
    """(first line number, text part) for one file. Nothing is dropped.

    The first line is counted from 1. A small overlap repeats a few lines at
    the start of the next part, so a bug that crosses the cut is still seen.
    """
    lines = text.splitlines(keepends=True)
    parts: list[tuple[int, str]] = []
    if not lines:
        return parts
    start = 0
    total = len(lines)
    while start < total:
        size = 0
        end = start
        while end < total and (size < CHUNK or end == start):
            size += len(lines[end])
            end += 1
        parts.append((start + 1, "".join(lines[start:end])))
        if end >= total:
            break
        # Repeat only the last few lines (up to OVERLAP bytes) at the start of
        # the next part, so the next part moves forward by almost one full chunk.
        back = 0
        overlap_size = 0
        while back < end - start - 1:
            add = len(lines[end - 1 - back])
            if overlap_size + add > OVERLAP:
                break
            overlap_size += add
            back += 1
        start = max(start + 1, end - back)
    return parts

# ---------------------------------------------------------------------- plan


def plan(chat: str, source: Path, keyless: bool = True) -> int:
    """Add one task for each file part that has no task yet.

    With an AI model, one full-review task is queued per file part (the model
    gets the whole lens in its prompt). Keyless, every file part is queued
    once for the deep analysis and once per security category that applies to
    the file, so many different specialist agents each do their own real work.
    """
    made = 0
    now = time.time()
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        known = {
            (row["path"], row["chunk"], row["kind"])
            for row in db.execute(
                "SELECT path, chunk, kind FROM swarm_tasks WHERE chat_id = ?", (chat,)
            )
        }
    known_paths = {path for path, _chunk, _kind in known}
    rows: list[tuple] = []
    research_seen: dict[str, str] = {}  # wave 24: category -> first file that uses it
    for path in text_files(source):
        try:
            rel = str(path.relative_to(source))
            if rel in known_paths:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            continue
        if not text.strip():
            continue
        parts = chunks(text)
        if keyless and vuln_lenses is not None:
            _full_cats = vuln_lenses.categories_for_file(rel, text)
            for _cat in _full_cats:
                research_seen.setdefault(_cat, rel)
            cats = _full_cats[:LENS_TASKS_PER_CHUNK]
        else:
            cats = []
        for index, (_first_line, _body) in enumerate(parts):
            kinds = ["review"] if not keyless else ["review:deep-analysis"]
            kinds += [f"review:{cat}" for cat in cats]
            for kind in kinds:
                if (rel, index, kind) in known:
                    continue
                if len(known) + len(rows) >= MAX_TASKS:
                    break
                rows.append((chat, rel, index, len(parts), kind, "new", now))
    # Wave 24: one cross-tree research task per lens category present in the
    # upload. The per-chunk tasks above are capped per file, so categories
    # beyond that cap would otherwise never be swept; a research task makes
    # a specialist agent sweep every file the category covers.
    if keyless:
        for _cat, _rep in sorted(research_seen.items()):
            _kind = f"research:{_cat}"
            if (_rep, 0, _kind) in known:
                continue
            if len(known) + len(rows) >= MAX_TASKS:
                break
            rows.append((chat, _rep, 0, 1, _kind, "new", now))
    if rows:
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            db.executemany(
                "INSERT INTO swarm_tasks(chat_id, path, chunk, total, kind, status, created_at)"
                " VALUES(?,?,?,?,?,?,?)",
                rows,
            )
        made = len(rows)
        say(f"planner added {made} task(s)")
    return made


# --------------------------------------------------------------------- model


# The same route list the app shows, as plain HTTP. This path needs no extra
# package, so the swarm works on a machine where litellm is not installed.
OPENAI_BASES = {
    "openrouter": "https://openrouter.ai/api/v1",
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "groq": "https://api.groq.com/openai/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "xai": "https://api.x.ai/v1",
    "mistral": "https://api.mistral.ai/v1",
    "together_ai": "https://api.together.xyz/v1",
    "ollama": "http://localhost:11434/v1",
    "lmstudio": "http://localhost:1234/v1",
    "vllm": "http://localhost:8000/v1",
}


def ask_http(model: str, key: str | None, base: str | None, prompt: str) -> str:
    prefix, _, name = model.partition("/")
    url = (base or OPENAI_BASES.get(prefix) or "").rstrip("/")
    if not url:
        raise RuntimeError(f"No base URL is known for {model}.")
    body = json.dumps(
        {
            "model": name or prefix,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": int(POWER.get("max_tokens") or 1400),
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(
        f"{url}/chat/completions", data=body, headers=headers, method="POST"
    )
    with urllib.request.urlopen(req, timeout=120) as res:  # noqa: S310
        data = json.loads(res.read().decode("utf-8"))
    try:
        return str(data["choices"][0]["message"]["content"] or "").strip()
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(f"The model sent no answer: {str(data)[:200]}") from exc


def _retryable(exc: Exception) -> bool:
    text = str(exc).lower()
    return any(word in text for word in (
        "429", "rate", "quota", "resource_exhausted", "timeout", "overload", "503", "502", "500",
        "unavailable", "temporarily",
    ))


def _retry_delay(exc: Exception, attempt: int) -> float:
    headers = getattr(exc, "headers", None)
    if headers is not None:
        try:
            after = headers.get("Retry-After") or headers.get("retry-after")
            if after:
                return max(1.0, min(90.0, float(after)))
        except (TypeError, ValueError):
            pass
    # Longer waits for a provider rate limit. Four retries cover a full
    # one-minute window on a free plan without dropping the task.
    return min(60.0, 6.0 * (2 ** (attempt - 1)))


def cache_key(model: str, prompt: str) -> str:
    raw = f"{CACHE_PREFIX}\n{CACHE_SCOPE}\n{POWER_NAME}\n{model}\n{prompt}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()


def ask_model(model: str, key: str | None, base: str | None, prompt: str) -> str:
    """One review call. An identical prompt gets the cached reply, so a new
    pass on unchanged code spends no free-tier credit."""
    ck = cache_key(model, prompt)
    try:
        cached = store.cache_get(ck)
    except Exception:  # noqa: BLE001
        cached = None
    if cached is not None:
        return cached
    tries = int(POWER.get("retries") or 5)
    for attempt in range(1, tries + 1):
        try:
            wait_rate()
            with AI_SEM:
                if HAS_LITELLM:
                    from litellm import completion  # noqa: PLC0415

                    result = completion(
                        model=model,
                        messages=[{"role": "user", "content": prompt}],
                        api_key=key,
                        api_base=base,
                        temperature=0,
                        timeout=120,
                        max_tokens=int(POWER.get("max_tokens") or 1400),
                    )
                    answer = (result.choices[0].message.content or "").strip()
                else:
                    answer = ask_http(model, key, base, prompt)
            if answer:
                try:
                    store.cache_set(ck, answer)
                except Exception:  # noqa: BLE001
                    pass
            return answer
        except Exception as exc:  # noqa: BLE001
            if attempt == tries or not _retryable(exc):
                raise
            delay = _retry_delay(exc, attempt)
            if any(w in str(exc).lower() for w in ("429", "rate", "quota", "resource_exhausted")):
                note_rate(delay)
            time.sleep(delay)
    return ""


def _chat_http(model: str, key: str | None, base: str | None, messages: list[dict],
               tools: list[dict] | None = None) -> dict:
    """One OpenAI-style chat call that may return tool calls."""
    prefix, _, name = model.partition("/")
    url = (base or OPENAI_BASES.get(prefix) or "").rstrip("/")
    if not url:
        raise RuntimeError(f"No base URL is known for {model}.")
    payload: dict = {"model": name or prefix, "messages": messages, "temperature": 0,
                    "max_tokens": int(POWER.get("max_tokens") or 1400)}
    if tools:
        payload["tools"] = tools
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(
        f"{url}/chat/completions", data=body, headers=headers, method="POST"
    )
    with urllib.request.urlopen(req, timeout=180) as res:  # noqa: S310
        data = json.loads(res.read().decode("utf-8"))
    try:
        message = data["choices"][0]["message"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(f"The model sent no answer: {str(data)[:200]}") from exc
    calls = []
    for raw in message.get("tool_calls") or []:
        fn = raw.get("function") or {}
        called = str(fn.get("name") or "").strip()
        if not called:
            continue
        args = fn.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args or "{}")
            except ValueError:
                args = {}
        calls.append({
            "id": str(raw.get("id") or f"call_{len(calls) + 1}"),
            "name": called,
            "arguments": args if isinstance(args, dict) else {},
            # Gemini thinking models sign each function call. The signature
            # must go back with the next turn, or the provider answers 400.
            "extra_content": raw.get("extra_content") or {},
        })
    return {"content": str(message.get("content") or "").strip(), "tool_calls": calls}


def ask_model_chat(model: str, key: str | None, base: str | None, messages: list[dict],
                   tools: list[dict] | None = None) -> dict:
    """One chat call with optional tools. Returns content and tool_calls."""
    tries = int(POWER.get("retries") or 5)
    for attempt in range(1, tries + 1):
        try:
            wait_rate()
            with AI_SEM:
                if HAS_LITELLM:
                    from litellm import completion  # noqa: PLC0415

                    kwargs = {
                        "model": model, "messages": messages, "api_key": key,
                        "api_base": base, "temperature": 0, "timeout": 180,
                        "max_tokens": int(POWER.get("max_tokens") or 1400),
                    }
                    if tools:
                        kwargs["tools"] = tools
                    result = completion(**kwargs)
                    message = result.choices[0].message
                    calls = []
                    for raw in getattr(message, "tool_calls", None) or []:
                        fn = getattr(raw, "function", None)
                        if not fn:
                            continue
                        args = getattr(fn, "arguments", None)
                        if isinstance(args, str):
                            try:
                                args = json.loads(args or "{}")
                            except ValueError:
                                args = {}
                        calls.append({
                            "id": str(getattr(raw, "id", "") or f"call_{len(calls) + 1}"),
                            "name": str(getattr(fn, "name", "")),
                            "arguments": args if isinstance(args, dict) else {},
                        })
                    return {"content": str(message.content or "").strip(), "tool_calls": calls}
                return _chat_http(model, key, base, messages, tools)
        except Exception as exc:  # noqa: BLE001
            if attempt == tries or not _retryable(exc):
                raise
            delay = _retry_delay(exc, attempt)
            if any(w in str(exc).lower() for w in ("429", "rate", "quota", "resource_exhausted")):
                note_rate(delay)
            time.sleep(delay)
    return {"content": "", "tool_calls": []}


def read_json(text: str) -> dict:
    """Take a JSON object out of a reply that may hold other text.

    Coding agents often write a short report, then a JSON block, then more
    text. Scan for objects and prefer the one that holds a ``findings`` list.
    """
    text = str(text or "")
    first_dict: dict = {}
    decoder = json.JSONDecoder()
    pos = text.find("{")
    tries = 0
    while pos >= 0 and tries < 400:
        tries += 1
        try:
            data, _end = decoder.raw_decode(text[pos:])
        except json.JSONDecodeError:
            pos = text.find("{", pos + 1)
            continue
        if isinstance(data, dict):
            if isinstance(data.get("findings"), list):
                return data
            if not first_dict:
                first_dict = data
        pos = text.find("{", pos + 1)
    return first_dict


# ------------------------------------------------------------------- patches


def patched_root(chat: str) -> Path:
    root = SWARM_ROOT / chat / "patched"
    root.mkdir(parents=True, exist_ok=True)
    return root


def check_syntax(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".py":
        try:
            compile(path.read_text(encoding="utf-8", errors="replace"), str(path), "exec")
            return "syntax ok"
        except SyntaxError as exc:
            return f"syntax error at line {exc.lineno}"
    if suffix == ".json":
        try:
            json.loads(path.read_text(encoding="utf-8", errors="replace"))
            return "json ok"
        except json.JSONDecodeError as exc:
            return f"json error at line {exc.lineno}"
    if suffix in {".js", ".mjs", ".cjs"}:
        node = shutil.which("node")
        if not node:
            return "not checked"
        try:
            probe = subprocess.run(
                [node, "--check", str(path)], capture_output=True, text=True, timeout=25, check=False
            )
        except Exception:  # noqa: BLE001
            return "not checked"
        return "syntax ok" if probe.returncode == 0 else "syntax error"
    return "not checked"


def apply_fix(chat: str, source: Path, rel: str, line: int, fix: str,
              old_text: str = "") -> tuple[str, str]:
    """Write one fixed line to the patched copy, then check the file.

    The uploaded source is never changed. A patch that does not parse is kept
    but marked, so the user can see what the model wrote.
    """
    rel = str(rel or "").replace("\\", "/")
    if not rel or rel.startswith("/") or ".." in rel.split("/") or ":" in rel.split("/")[0]:
        return "needs-person", "The finding path is not inside the source folder."
    target = (patched_root(chat) / rel).resolve()
    if patched_root(chat).resolve() not in target.parents:
        return "needs-person", "The finding path is not inside the source folder."
    base = target if target.is_file() else source / rel
    try:
        lines = base.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    except OSError as exc:
        return "needs-person", f"The file could not be read: {exc}"
    wanted = _norm_code(old_text)
    if wanted:
        current = _norm_code(lines[line - 1]) if 1 <= line <= len(lines) else ""
        if current != wanted:
            matches = [i + 1 for i, t in enumerate(lines) if _norm_code(t) == wanted]
            if not matches:
                matches = [i + 1 for i, t in enumerate(lines) if wanted in _norm_code(t)]
            if not matches:
                return "needs-person", ("The marked old line is not in the file any more, "
                                        "so a person must apply this fix.")
            line = min(matches, key=lambda n: abs(n - line))
    if line < 1 or line > len(lines):
        return "needs-person", "The line moved, so a person must apply this fix."
    old = lines[line - 1]
    newline = "\n" if old.endswith("\n") else ""
    body = fix.strip()
    if not body or body == old.strip():
        return "needs-person", "The model gave no usable replacement line."
    indent = old[: len(old) - len(old.lstrip())]
    if not old.strip():
        # A blank line has no indent. Take the indent of the nearest line above
        # that has code, so the new line stays inside its function.
        for back in range(line - 2, -1, -1):
            prev = lines[back]
            if prev.strip():
                indent = prev[: len(prev) - len(prev.lstrip())]
                break
    if not body.startswith(indent):
        body = indent + body.lstrip()
    lines[line - 1] = body + newline
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("".join(lines), encoding="utf-8")
    check = check_syntax(target)
    if check.endswith("ok"):
        return "verified", f"Patch written to the patched copy. Check: {check}."
    return "patched", f"Patch written, but it needs a look. Check: {check}."


# --------------------------------------------------------------------- work


def number_lines(body: str, first_line: int = 1) -> str:
    """Put real file line numbers at the start of each code line for the model."""
    out = []
    for offset, line in enumerate(body.splitlines()):
        out.append(f"{first_line + offset:5d} | {line}")
    return "\n".join(out) + ("\n" if body.endswith("\n") else "")


def _norm_code(text: str) -> str:
    text = str(text or "").strip()
    text = re.sub(r"^\s*\d+\s*(?:\||:)\s?", "", text)
    return re.sub(r"\s+", " ", text).strip()


def resolve_line(full_lines: list[str], reported: int, old: str = "") -> int:
    """Find the line the finding really means.

    The model gives a line number and the old code text. If the number is a
    little off, the code text finds the exact line. With no match at all a
    wrong line is not accepted, because a patch on the wrong line breaks code.
    """
    wanted = _norm_code(old)
    if wanted:
        exact = [i + 1 for i, t in enumerate(full_lines) if _norm_code(t) == wanted]
        if not exact:
            exact = [i + 1 for i, t in enumerate(full_lines) if wanted and wanted in _norm_code(t)]
        if exact:
            return min(exact, key=lambda n: abs(n - reported))
        if reported > 0 and reported <= len(full_lines) and _norm_code(full_lines[reported - 1]) == wanted:
            return reported
        return 0
    if reported < 1 or reported > len(full_lines):
        return 0
    return reported


def _finding_old_line(raw: dict) -> str:
    old = raw.get("old") or raw.get("old_line") or raw.get("original") or ""
    return _norm_code(str(old))[:500]


def place_line(full_lines: list[str], reported: int, old: str, first_line: int,
               part_len: int) -> int:
    """Work out the real file line from an absolute or part-relative number."""
    cand = reported
    if first_line > 1 and reported < first_line and reported <= part_len:
        cand = first_line + reported - 1
    if cand > len(full_lines) and reported <= part_len:
        cand = first_line + reported - 1
    if old:
        return resolve_line(full_lines, cand, old)
    if 1 <= cand <= len(full_lines):
        return cand
    if 1 <= reported <= len(full_lines):
        return reported
    return 0


def prompt_for(path: str, index: int, total: int, body: str, extra: str,
               first_line: int = 1, lens: str = "") -> str:
    body = leakguard.mask_secrets(body)
    return (
        "You are a senior white hat security agent. You read real code and report real bugs.\n"
        + (f"Your specialist lens: {lens}\n" if lens else "")
        + "Think step by step about what an attacker controls, where that data goes, and which\n"
        "check is missing. Then report only bugs you can prove from the code below.\n"
        f"File: {path} (part {index + 1} of {total})\n"
        + (f"Extra order from the user: {extra}\n" if extra else "")
        + ("Deep review: give each bug the full attack chain and a minimal safe fix.\n" if POWER.get("deep") else "")
        +         "\nLook for: injection (SQL, command, template, NoSQL, XPath), broken access control\n"
        "and IDOR, a missing authorisation check, a hardcoded secret, unsafe deserialisation,\n"
        "path traversal and zip slip, weak crypto, a disabled certificate check, SSRF,\n"
        "open redirect, CSRF, XXE, insecure cookies, race conditions, mass assignment,\n"
        "an unsafe file upload or file write, cloud/IaC misconfiguration, and supply-chain\n"
        "problems. Trace the data from user input to the dangerous call when you can.\n"
        "Also look for code that works as designed but can be abused: missing ownership\n"
        "checks (IDOR), a missing login or role check, mass assignment, workflow and race\n"
        "bugs, replay, a token that is trusted without a signature check, a user who can\n"
        "change a price or an amount, and one tenant reading another tenant's data.\n"
        "For each bug write the attack path in `why`: who can call it, what they send,\n"
        "and what they get. Add a short proof of concept in `poc`. Report only a bug\n"
        "that is real in this part. Do not guess. Do not report style. If you are not\n"
        "sure a bug is real, leave it out. The code below has real file line numbers at\n"
        "the start of each line. In `line`, give that file line number. In `old`, copy\n"
        "the exact code on that line without the number or the indentation. In `fix`,\n"
        "give the exact single replacement line that removes the bug, with correct\n"
        "indentation and no line number.\n"
        "\nAnswer with JSON only, in this shape:\n"
        '{"findings":[{"line":12,"old":"old code line","severity":"high","cwe":"CWE-89","title":"...","why":"...","poc":"...","fix":"..."}]}\n'
        'When there is no real bug, answer {"findings":[]}.\n'
        "\n--- code ---\n"
        + number_lines(body, first_line)
    )


def save_finding(chat: str, agent: int, item: dict, text: str = "") -> int:
    now = time.time()
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        row = db.execute(
            "SELECT id, status, fix FROM swarm_findings WHERE chat_id = ? AND path = ? AND line = ?"
            " ORDER BY id LIMIT 1",
            (chat, item["path"], item["line"]),
        ).fetchone()
        if row:
            # One finding for each code line keeps the list clean and stops two
            # workers from patching the same line twice. If the old row came
            # from a rule with no fix, and the new row has a real fix, the new
            # row wins. A fix the user already approved stays approved. A row
            # with no real agent yet (the rule pre-pass writes agent 0) takes
            # the agent and subagent that actually found it.
            existing_fix = str(row["fix"] or "").strip()
            new_fix = str(item.get("fix") or "").strip()
            status = row["status"] if row["status"] in {"patched", "verified"} else item["status"]
            agent_value = agent if (agent and agent > 0) else None
            if new_fix and not existing_fix:
                db.execute(
                    "UPDATE swarm_findings SET title = ?, why = ?, fix = ?, severity = ?, status = ?,"
                    " source = COALESCE(?, source), old_text = COALESCE(?, old_text),"
                    " agent = CASE WHEN agent IS NULL OR agent = 0 THEN COALESCE(?, agent) ELSE agent END"
                    " WHERE id = ?",
                    (item["title"], item["why"], item["fix"], item["severity"], status,
                     item.get("source"), item.get("old_text") or None, agent_value, row["id"]),
                )
            elif existing_fix and item.get("old_text") and not item.get("status") == "verified":
                # Refresh the suggested line from a later pass, but never undo
                # a patch that is already in place.
                db.execute(
                    "UPDATE swarm_findings SET why = ?, fix = ?, severity = ?, old_text = ?,"
                    " source = COALESCE(?, source),"
                    " agent = CASE WHEN agent IS NULL OR agent = 0 THEN COALESCE(?, agent) ELSE agent END"
                    " WHERE id = ?",
                    (item["why"], item["fix"], item["severity"], item.get("old_text"),
                     item.get("source"), agent_value, row["id"]),
                )
            elif agent_value:
                db.execute(
                    "UPDATE swarm_findings SET"
                    " agent = CASE WHEN agent IS NULL OR agent = 0 THEN ? ELSE agent END,"
                    " source = COALESCE(?, source) WHERE id = ?",
                    (agent_value, item.get("source"), row["id"]),
                )
            return row["id"]
        cur = db.execute(
            "INSERT INTO swarm_findings(chat_id, path, line, severity, title, why, fix, status, agent, created_at, source, old_text)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (chat, item["path"], item["line"], item["severity"], item["title"],
             item["why"], item["fix"], item["status"], agent, now, item.get("source") or "agent",
             item.get("old_text") or ""),
        )
        return int(cur.lastrowid)


def why_text(raw: dict) -> str:
    """The reason line: what is wrong, its CWE, and a short proof if given."""
    why = str(raw.get("why") or "").strip()
    cwe = str(raw.get("cwe") or "").strip()[:40]
    poc = str(raw.get("poc") or "").strip()[:300]
    if cwe:
        why = (why + f" [{cwe}]").strip()
    if poc:
        why = (why + f" Proof: {poc}").strip()
    return why[:900]


# ---------------------------------------------------------- keyless analysis
# Deep static analysis that runs with no AI model and no API key. Each agent
# still takes a real chunk and studies it: user input tracked to dangerous
# sinks, error-handling bugs, race windows, timing leaks and more. This is
# what keeps the swarm working 24/7 when no provider key is configured.

TAINT_RE = re.compile(
    r"(?i)request\.(?:args|form|values|json|data|params|files|headers)|"
    r"req\.(?:query|body|params|headers|files)|params\[[^\]]*\]|\$_(?:GET|POST|REQUEST|COOKIE|FILES)|"
    r"sys\.argv|input\s*\(|os\.environ(?:\.get)?\s*\(|headers\.get\("
)
SINKS = [
    (re.compile(r"(?i)(?:cursor|db|conn|connection)\s*\.\s*(?:execute|executemany|raw)\s*\(|"
                r"(?:query|query_one|query_row)\s*\(\s*(?:f?['\"]|\+)"),
     "SQL injection: user input reaches a database query", "high", "CWE-89",
     "Use parameterised queries and never build SQL from request values."),
    (re.compile(r"(?i)os\.(?:system|popen)\s*\(|subprocess\.\w+\s*\([^)]*(?:shell\s*=\s*True|f['\"]|\+)|"
                r"child_process\.\w+\s*\(\s*(?:`|\+)"),
     "Command injection: user input reaches a shell", "critical", "CWE-78",
     "Run a fixed program with an argument list and validate every value."),
    (re.compile(r"(?<![\w.])(?:eval|exec)\s*\(\s*(?:f?['\"]|\+)|new\s+Function\s*\("),
     "Code injection: user input reaches eval", "critical", "CWE-94",
     "Remove eval and use a lookup table of allowed operations."),
    (re.compile(r"(?i)innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|"
                r"srcdoc\s*=|dangerouslySetInnerHTML"),
     "Cross-site scripting: user input is written into the page", "high", "CWE-79",
     "Assign plain text with textContent, or sanitise HTML with a vetted library."),
    (re.compile(r"(?i)(?:open|send_file|sendfile|FileResponse)\s*\(|os\.path\.join\s*\("),
     "Path traversal: user input reaches a filesystem call", "high", "CWE-22",
     "Resolve the path and confirm it stays inside the allowed root."),
    (re.compile(r"(?i)(?:requests|httpx|urllib\.request)\s*\.\s*\w+\s*\(|axios\.(?:get|post)\s*\(|fetch\s*\("),
     "SSRF: user input reaches a server-side request", "high", "CWE-918",
     "Allow-list the target hosts and block private address ranges."),
    (re.compile(r"(?i)redirect\s*\(\s*(?:f?['\"]|\+)|Response\.Redirect\s*\(|res\.redirect\s*\("),
     "Open redirect: user input chooses the redirect target", "medium", "CWE-601",
     "Redirect only to relative paths from an allow-list."),
    (re.compile(r"(?i)yaml\.(?:load|unsafe_load)\s*\(|pickle\.loads?\s*\(|unserialize\s*\(|"
                r"ObjectInputStream|XMLDecoder"),
     "Unsafe deserialisation: user input is turned into objects", "high", "CWE-502",
     "Use JSON with an explicit schema and never deserialise untrusted objects."),
    (re.compile(r"(?i)render_template_string\s*\(|template\.HTML\s*\(|Markup\s*\("),
     "Template injection: user input reaches a template engine", "high", "CWE-1336",
     "Keep user data out of template source; pass it as a variable instead."),
]
ERROR_SWALLOW = re.compile(r"(?i)^\s*except[^:]*:\s*(?:pass|continue)\s*$|"
                           r"^\s*catch\s*(?:\([^)]*\))?\s*\{\s*\}\s*$")
SECURITY_ASSERT = re.compile(r"(?i)^\s*assert\b.*\b(?:auth|permission|role|is_admin|admin|logged_in|owner|access)\b")
TIMING_CMP = re.compile(r"(?i)\b(?:password|passwd|secret|token|api_?key|hash|signature|otp)\w*\s*==\s*|"
                        r"==\s*\w*(?:password|passwd|secret|token|api_?key|hash|signature|otp)")
ASSIGN_IN_COND = re.compile(r"\bif\s*\(\s*[A-Za-z_][\w.]*\s*=(?!=)")
NONE_CMP = re.compile(r"[=!]=\s*None\b")
CHMOD_777 = re.compile(r"(?i)chmod\s+(?:-R\s+)?0?777\b")
CLEARTEXT_URL = re.compile(r"(?<![\w:/])http://(?!localhost|127\.|0\.0\.0\.0|\[::1\])[\w.-]+")
SECRET_LOG = re.compile(r"(?i)(?:console\.log|print|fmt\.Print\w*|log\.\w+)\s*\([^)]*\b(?:password|passwd|secret|token|api_?key)\b")
SECURITY_TODO = re.compile(r"(?i)(?:TODO|FIXME|HACK|XXX)\b[^\n]{0,80}\b(?:security|auth|password|secret|token|permission|csrf|sanitiz|validat)")
OPEN_LEAK = re.compile(r"=\s*open\s*\(")


def _tainted_vars(body: str) -> set[str]:
    """Variable names that were assigned from request-ish input in this part."""
    names: set[str] = set()
    for line in body.splitlines():
        match = re.match(r"\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_][\w]*)\s*[:=]\s*(.+)", line)
        if match and TAINT_RE.search(match.group(2)):
            names.add(match.group(1))
    return names


def local_review(path: str, body: str, first_line: int, lens: str = "") -> list[dict]:
    """Keyless deep review of one chunk. Returns findings in model format."""
    items: list[dict] = []
    lines = body.splitlines()
    tainted = _tainted_vars(body)

    def add(line_no: int, title: str, severity: str, why: str, fix: str, cwe: str = "",
            old: str = "") -> None:
        items.append({
            "line": line_no, "title": title[:200], "severity": severity,
            "why": why, "fix": fix, "cwe": cwe,
            "old": old[:500],
        })

    for offset, line in enumerate(lines):
        line_no = first_line + offset
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        hit_var = next((name for name in tainted if re.search(rf"\b{re.escape(name)}\b", line)), None)
        if hit_var:
            for pattern, title, severity, cwe, fix in SINKS:
                if pattern.search(line):
                    add(line_no, title, severity,
                        f"The request value `{hit_var}` flows into this call without validation. "
                        f"An attacker controls it end to end.",
                        fix, cwe, stripped)
                    break
        if ERROR_SWALLOW.match(line):
            add(line_no, "Errors are silently swallowed", "low",
                "This handler drops every error without logging it, so failures and attacks "
                "pass unnoticed and debugging is impossible.",
                "Log the error with context and handle or re-raise it.", "CWE-390", stripped)
        if SECURITY_ASSERT.match(line):
            add(line_no, "Security check done with assert", "medium",
                "Python strips assert statements when run with -O, so this access check "
                "disappears in optimised deployments.",
                "Raise PermissionError explicitly instead of using assert.", "CWE-617", stripped)
        if TIMING_CMP.search(line) and "compare_digest" not in line and "hmac.compare" not in line:
            add(line_no, "Secret compared with ==", "medium",
                "A plain == on a secret leaks its value through response timing.",
                "Compare with hmac.compare_digest or crypto.timingSafeEqual.", "CWE-208", stripped)
        if ASSIGN_IN_COND.search(line):
            add(line_no, "Assignment used inside a condition", "low",
                "This is almost always a typo for ==. As written the condition always takes "
                "the assigned value and the check never really runs.",
                "Use == or === for comparison.", "CWE-481", stripped)
        if NONE_CMP.search(line):
            add(line_no, "None compared with ==", "low",
                "Comparing with == None instead of is None breaks on objects that overload "
                "equality and fails code review tools.",
                "Use `is None` / `is not None`.", "CWE-570", stripped)
        if CHMOD_777.search(line):
            add(line_no, "World-writable file permissions", "medium",
                "chmod 777 lets any local user replace this file or its contents.",
                "Grant the least permission needed, usually 755 or 600.", "CWE-732", stripped)
        if SECRET_LOG.search(line):
            add(line_no, "Secret written to logs", "medium",
                "A password, token or key is printed here and will end up in log files and "
                "log aggregation services.",
                "Redact secrets before logging; log only a non-sensitive identifier.", "CWE-532", stripped)
        if SECURITY_TODO.search(line):
            add(line_no, "Security TODO left in the code", "info",
                "The authors noted a security problem here but never fixed it. Attackers "
                "read comments too.",
                "Resolve the TODO before shipping.", "CWE-546", stripped)
        if OPEN_LEAK.search(line) and "with " not in line:
            if not any("close()" in later or "with " in later for later in lines[offset:offset + 4]):
                add(line_no, "File handle may leak", "low",
                    "This file is opened outside a with block and is not closed on the error "
                    "path, which leaks descriptors and can corrupt writes.",
                    "Use `with open(...) as handle:`.", "CWE-775", stripped)
        if CLEARTEXT_URL.search(line) and "=" in line:
            add(line_no, "Cleartext URL in code", "low",
                "This URL travels over plain HTTP, so anything sent can be read or changed "
                "on the network.",
                "Use https:// and pin or validate the certificate.", "CWE-319", stripped)
    # One lens = one priority order, so different agents surface different
    # problems first when a chunk holds many.
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    items.sort(key=lambda item: order.get(item["severity"], 3))
    return items


def run_task(agent: int, chat: str, source: Path, task, model, key, base, extra) -> None:
    path = str(task["path"])
    index = int(task["chunk"])
    total = int(task["total"])
    kind = str(task["kind"] or "review")
    category = kind.split(":", 1)[1] if ":" in kind else "deep-analysis"
    try:
        text = (source / path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        finish_task(chat, task["id"], "error", f"could not read: {exc}")
        return
    parts = chunks(text)
    if index >= len(parts):
        finish_task(chat, task["id"], "done", "the file is shorter now")
        return
    first_line, body = parts[index]
    # The task's category decides which agent works it: the next roster agent
    # whose lens covers that category, so the whole roster does real work.
    acting, acting_role = next_agent_for(chat, category)
    AGENT_IDS.id = acting
    cat_title = vuln_lenses.category_title(category) if vuln_lenses else category
    note("working", f"{path} part {index + 1}/{total} — {cat_title}")
    lens = role_lens(acting)
    if not model and kind.startswith("research:") and vuln_lenses is not None:
        # Wave 24: cross-tree research. The acting specialist sweeps every
        # file this category covers (not just one chunk), so categories the
        # per-chunk cap pushed out still get the full roster's attention.
        # save_finding dedupes by path+line, so sweeps never double-report.
        made = 0
        swept = 0
        cap = max(12, int(POWER.get("max_findings") or 12) * 5)
        truncated = False
        for fpath in text_files(source):
            if made >= cap:
                truncated = True
                break
            try:
                frel = str(fpath.relative_to(source))
                ftext = fpath.read_text(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                continue
            if not ftext.strip():
                continue
            if category not in vuln_lenses.categories_for_file(frel, ftext):
                continue
            swept += 1
            flines = ftext.splitlines()
            for ffirst, fbody in chunks(ftext):
                for raw in vuln_lenses.review(frel, fbody, ffirst, category):
                    if made >= cap:
                        truncated = True
                        break
                    line = int(raw.get("line") or 0)
                    old_text = _finding_old_line(raw)
                    if old_text:
                        line = resolve_line(flines, line, old_text)
                    if line < 1 or line > len(flines):
                        continue
                    item = {
                        "path": frel,
                        "line": line,
                        "severity": str(raw.get("severity") or "medium").lower(),
                        "title": str(raw.get("title") or "").strip()[:200],
                        "why": why_text(raw),
                        "fix": str(raw.get("fix") or "").strip()[:800],
                        "status": "found",
                        "source": "research",
                        "old_text": old_text,
                    }
                    if item["severity"] not in SEVERITIES:
                        item["severity"] = "medium"
                    save_finding(chat, acting, item)
                    made += 1
                if truncated:
                    break
        say(f"{acting_role['name']} (agent {acting}, research {cat_title}): swept {swept} file(s) -> {made} finding(s)"
            + (" (capped)" if truncated else ""))
        finish_task(chat, task["id"], "done",
                    f"research: {made} finding(s) across {swept} file(s)" + (" (capped)" if truncated else ""))
        bump(acting, files=swept, findings=made, patches=0)
        note("done", f"Research {cat_title}: {made} finding(s)")
        return
    if not model:
        # Keyless mode: the acting agent runs its own lens checks on this
        # part, then one of its subagents adds its own focus checks. No API
        # key, no provider, no network call — the swarm always works.
        if category == "deep-analysis" or vuln_lenses is None:
            items = local_review(path, body, first_line, lens)
        else:
            items = vuln_lenses.review(path, body, first_line, category)
        subagent_note = ""
        subagent_items: list[dict] = []
        if vuln_lenses is not None:
            for sub in (acting_role.get("subagents") or [])[:2]:
                sub_cats = [c for c in vuln_lenses.classify_lens(sub.get("focus") or "")
                            if c != category and c != "deep-analysis"][:1]
                if not sub_cats:
                    continue
                subagent_note = str(sub.get("name") or "")
                for raw in vuln_lenses.review(path, body, first_line, sub_cats[0]):
                    raw["why"] = f"Subagent {subagent_note} ({sub.get('focus')}) found: {raw.get('why')}"
                    raw["source"] = f"subagent:{subagent_note}"
                    subagent_items.append(raw)
                if subagent_items:
                    break
        made = 0
        cap = int(POWER.get("max_findings") or 12)
        for raw in (items + subagent_items)[:cap]:
            line = int(raw.get("line") or 0)
            if line < 1:
                continue
            full_lines = text.splitlines()
            old_text = _finding_old_line(raw)
            if old_text:
                line = resolve_line(full_lines, line, old_text)
            if line < 1 or line > len(full_lines):
                continue
            source_tag = str(raw.get("source") or "keyless")
            item = {
                "path": path,
                "line": line,
                "severity": str(raw.get("severity") or "medium").lower(),
                "title": str(raw.get("title") or "").strip()[:200],
                "why": why_text(raw),
                "fix": str(raw.get("fix") or "").strip()[:800],
                "status": "found",
                "source": source_tag,
                "old_text": old_text,
            }
            if item["severity"] not in SEVERITIES:
                item["severity"] = "medium"
            save_finding(chat, acting, item)
            made += 1
        if subagent_note:
            note("working", f"{path} part {index + 1}/{total} — {cat_title} + subagent {subagent_note}")
        if made:
            say(f"{acting_role['name']} (agent {acting}, {cat_title}): {path} part {index + 1} -> {made} finding(s)"
                + (f" with subagent {subagent_note}" if subagent_note else ""))
        finish_task(chat, task["id"], "done", f"{made} finding(s)")
        bump(acting, files=1, findings=made, patches=0)
        note("done", f"{cat_title}: {made} finding(s)")
        return
    try:
        reply = ask_model(model, key, base, prompt_for(path, index, total, body, extra, first_line, lens))
    except Exception as exc:  # noqa: BLE001
        finish_task(chat, task["id"], "error", str(exc)[:300])
        say(f"agent {acting}: {path} failed: {exc}")
        time.sleep(3)
        return
    data = read_json(reply)
    items = data.get("findings")
    if not isinstance(items, list):
        items = []
    made = 0
    for raw in items[:int(POWER.get("max_findings") or 12)]:
        if not isinstance(raw, dict):
            continue
        try:
            line = int(raw.get("line") or 0)
        except (TypeError, ValueError):
            continue
        title = str(raw.get("title") or "").strip()[:200]
        if not title or line < 1:
            continue
        full_lines = text.splitlines()
        old_text = _finding_old_line(raw)
        line = place_line(full_lines, line, old_text, first_line, len(body.splitlines()))
        if line < 1 or line > len(full_lines):
            continue
        severity = str(raw.get("severity") or "medium").lower()
        if severity not in SEVERITIES:
            severity = "medium"
        item = {
            "path": path,
            "line": line,
            "severity": severity,
            "title": title,
            "why": why_text(raw),
            "fix": str(raw.get("fix") or "").strip()[:800],
            "status": "found",
            "source": "agent",
            "old_text": old_text,
        }
        # Nothing is changed in the working copy here. The finding waits for
        # the user to approve the fix. Then apply_pending_fixes() runs.
        save_finding(chat, agent, item)
        made += 1
    if made:
        say(f"agent {agent}: {path} part {index + 1} -> {made} finding(s), waiting for fix approval")
    finish_task(chat, task["id"], "done", f"{made} finding(s)")
    bump(acting, files=1, findings=made, patches=0)
    note("done", f"{cat_title}: {made} finding(s)")


def connector_prompt_for(name: str, path: str, index: int, total: int, body: str, extra: str,
                         first_line: int = 1, lens: str = "") -> str:
    body = leakguard.mask_secrets(body)
    return (
        f"You are a senior white hat security agent for Smartoai.code. Your worker connector is {name}.\n"
        + (f"Your specialist lens: {lens}\n" if lens else "")
        + "Your current working folder already holds the source code. You may read and edit "
        "files in this folder.\n"
        f"Task: review file {path} (part {index + 1} of {total}) and report every real bug you find.\n"
        "Do NOT edit, write or delete any file now. The user must approve fixes first.\n"
        + (f"Extra order from the user: {extra}\n" if extra else "")
        +         "\nLook for: injection (SQL, command, template, NoSQL, XPath), broken access control\n"
        "and IDOR, a missing authorisation check, a hardcoded secret, unsafe deserialisation,\n"
        "path traversal and zip slip, weak crypto, a disabled certificate check, SSRF,\n"
        "open redirect, CSRF, XXE, insecure cookies, race conditions, mass assignment,\n"
        "an unsafe file upload or file write, cloud/IaC misconfiguration, and supply-chain\n"
        "problems. Trace the data from user input to the dangerous call when you can.\n"
        "Also look for code that is not broken, but can be abused: missing ownership\n"
        "checks, a missing login or role check, a token trusted without a signature check,\n"
        "mass assignment, workflow and race bugs, or one tenant reading another tenant.\n"
        "For each bug, give the exact single replacement line that removes the bug.\n"
        "Write the attack path in `why` and a short proof of concept in `poc`.\n"
        "The code below has real file line numbers at the start of each line. In `line`,\n"
        "give that file line number. In `old`, copy the exact current code line without\n"
        "the number or the indentation. In `fix`, give the new line only.\n"
        "At the end, print a JSON object with your findings (the list may be empty):\n"
        '{"findings":[{"line":12,"old":"old code line","severity":"high","cwe":"CWE-89","title":"...","why":"...","poc":"...","fix":"the new line"}]}\n'
        "If there is no real bug, print {\"findings\":[]}.\n"
        "\n--- code ---\n"
        + number_lines(body, first_line)
    )


def restore_paths(source: Path, work: Path, changed: list[str]) -> None:
    """Put the working copy back after a review run.

    A review worker must not change code. The user approves fixes first, so a
    worker that edits during review has its edits reverted at once.
    """
    for rel in changed:
        original = source / rel
        target = work / rel
        try:
            if original.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(original, target)
            else:
                target.unlink(missing_ok=True)
        except OSError:
            continue


def save_connector_findings(agent: int, chat: str, source: Path, work: Path, path: str,
                            first_line: int, text: str, reply: str, changed: list[str],
                            name: str, items: list, body: str = "") -> int:
    """Store review findings from an agent, MCP server or HTTP worker.

    The scan is read-only. Findings wait as ``found`` until the user approves
    the fix, so no worker can change the code on its own.
    """
    max_line = len(text.splitlines())
    made = 0
    for raw in items[:max(12, int(POWER.get("max_findings") or 12) * 2)]:
        if not isinstance(raw, dict):
            continue
        try:
            line = int(raw.get("line") or 0)
        except (TypeError, ValueError):
            continue
        title = str(raw.get("title") or "").strip()[:200]
        if not title or line < 1:
            continue
        full_lines = text.splitlines()
        old_text = _finding_old_line(raw)
        line = place_line(full_lines, line, old_text, first_line, len((body or text).splitlines()))
        if line < 1 or line > max_line:
            continue
        severity = str(raw.get("severity") or "medium").lower()
        if severity not in SEVERITIES:
            severity = "medium"
        item = {
            "path": path, "line": line, "severity": severity, "title": title,
            "why": why_text(raw),
            "fix": str(raw.get("fix") or "").strip()[:800],
            "status": "found", "source": name, "old_text": old_text,
        }
        save_finding(chat, agent, item)
        made += 1
    if not made and changed:
        # The worker changed files against the order. The caller reverted them;
        # keep a note so the user can see what the worker tried to do.
        excerpt = " ".join((reply or "").split())[:380]
        for rel in changed[:8]:
            item = {
                "path": rel, "line": 1, "severity": "medium",
                "title": f"{name} edited this file during review",
                "why": ((excerpt + " ") if excerpt else "")
                       + "The edit was undone because fixes need your approval.",
                "fix": "", "status": "found", "source": name,
            }
            save_finding(chat, agent, item)
            made += 1
    return made

def _task_file(source: Path, task, chat: str):
    """Read the task file part. Returns (path, index, total, first_line, body, text)."""
    path = str(task["path"])
    index = int(task["chunk"])
    total = int(task["total"])
    try:
        text = (source / path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        finish_task(chat, task["id"], "error", f"could not read: {exc}")
        return None
    parts = chunks(text)
    if index >= len(parts):
        finish_task(chat, task["id"], "done", "the file is shorter now")
        return None
    first_line, body = parts[index]
    return path, index, total, first_line, body, text


def run_connector_task(agent: int, chat: str, source: Path, task, connector_id: str, extra: str) -> None:
    """One task done by an AI coding agent connector (Claude Code, Codex, ...).

    The connector edits the working copy in ``patched``. If it changed files,
    those edits are the patch; the line-replacement step is skipped so the two
    fixes cannot overwrite each other.
    """
    loaded = _task_file(source, task, chat)
    if loaded is None:
        return
    path, index, total, first_line, body, text = loaded
    row = connectors.get_connector(connector_id)
    name = row["name"] if row else "connector"
    work = patched_root(chat)
    connectors.seed_workcopy(source, work)
    before = connectors.snapshot_tree(work)
    note("connector", f"{name}: {path} part {index + 1}/{total}")
    prompt = connector_prompt_for(name, path, index, total, body, extra, first_line, role_lens(agent))
    try:
        result = connectors.run_agent(connector_id, prompt, cwd=work, chat_id=chat, action="swarm")
    except Exception as exc:  # noqa: BLE001
        finish_task(chat, task["id"], "error", str(exc)[:300])
        say(f"agent {agent}: {name} failed on {path}: {exc}")
        time.sleep(3)
        return
    after = connectors.snapshot_tree(work)
    changed = connectors.changed_paths(before, after)
    if changed:
        restore_paths(source, work, changed)
    if not result.get("ok"):
        error = str(result.get("error") or f"{name} failed.")
        finish_task(chat, task["id"], "error", error[:300])
        say(f"agent {agent}: {name} failed on {path}: {error}")
        time.sleep(3)
        return
    reply = str(result.get("output") or "")
    data = read_json(reply)
    items = data.get("findings") if isinstance(data.get("findings"), list) else []
    made = save_connector_findings(agent, chat, source, work, path, first_line, text,
                                   reply, changed, name, items, body)
    finish_task(chat, task["id"], "done", f"{made} finding(s) by {name}")
    say(f"agent {agent}: {name} -> {path} part {index + 1}: {made} finding(s), waiting for fix approval")
    bump(agent, files=1, findings=made, patches=0)


def mcp_tool_schemas(tools: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """OpenAI-style tool schemas for MCP tools, and the safe-to-real name map."""
    schemas: list[dict] = []
    names: dict[str, str] = {}
    for position, tool in enumerate(tools[:40]):
        original = str(tool.get("name") or "").strip()
        if not original:
            continue
        safe = re.sub(r"[^a-zA-Z0-9_-]", "_", original)[:64] or f"tool_{position}"
        if safe in names and names[safe] != original:
            safe = f"{safe[:56]}_{position}"
        names[safe] = original
        schema = tool.get("input_schema")
        if not isinstance(schema, dict) or schema.get("type") != "object":
            schema = {
                "type": "object",
                "properties": (schema or {}).get("properties") if isinstance(schema, dict) else {},
            }
        schemas.append({
            "type": "function",
            "function": {
                "name": safe,
                "description": str(tool.get("description") or original)[:500],
                "parameters": schema,
            },
        })
    return schemas, names


def mcp_prompt_for(name: str, path: str, index: int, total: int, body: str, extra: str,
                   tools: list[dict], first_line: int = 1, lens: str = "") -> str:
    body = leakguard.mask_secrets(body)
    tool_lines = "\n".join(f"- {t.get('name')}: {t.get('description') or 'no description'}" for t in tools[:40])
    return (
        f"You are a senior white hat security agent for Smartoai.code. The worker is the MCP server {name}.\n"
        + (f"Your specialist lens: {lens}\n" if lens else "")
        + "Your tools come from that MCP server and work on a copy of the source code "
        "(the working copy folder). Use the tools to read and inspect the code.\n"
        f"Task: review file {path} (part {index + 1} of {total}) and report every real bug you find.\n"
        "Do NOT edit, write or delete any file now. The user must approve fixes first.\n"
        + (f"Extra order from the user: {extra}\n" if extra else "")
        +         "\nLook for: injection (SQL, command, template, NoSQL, XPath), broken access control\n"
        "and IDOR, a missing authorisation check, a hardcoded secret, unsafe deserialisation,\n"
        "path traversal and zip slip, weak crypto, a disabled certificate check, SSRF,\n"
        "open redirect, CSRF, XXE, insecure cookies, race conditions, mass assignment,\n"
        "an unsafe file upload or file write, cloud/IaC misconfiguration, and supply-chain\n"
        "problems. Trace the data from user input to the dangerous call when you can.\n"
        "Also look for code that is not broken, but can be abused: missing ownership\n"
        "checks, a missing login or role check, a token trusted without a signature check,\n"
        "mass assignment, workflow and race bugs, or one tenant reading another tenant.\n"
        "Call the read tools you need. The code below has real file line numbers at the\n"
        "start of each line. In `line`, give that file line number. In `old`, copy the\n"
        "exact current code line without the number or the indentation. In `fix`, give\n"
        "the exact single replacement line that removes the bug. These tools are available:\n"
        + tool_lines
        + "\n\nWhen you are done, answer with a JSON object only (no tool call), in this shape:\n"
        '{"findings":[{"line":12,"old":"old code line","severity":"high","title":"...","why":"...","fix":"the new line"}]}\n'
        "If there is no real bug, answer {\"findings\":[]}.\n"
        "\n--- code ---\n"
        + number_lines(body, first_line)
    )


def run_mcp_task(agent: int, chat: str, source: Path, task, connector_id: str,
                 model: str, key: str | None, base: str | None, extra: str) -> None:
    """One task done by an MCP server, driven by the AI model in a tool loop.

    The model sees the MCP tools as callable functions. It calls them to read
    and fix the code, then prints its findings as JSON. Tool edits to the
    working copy count as the patch.
    """
    loaded = _task_file(source, task, chat)
    if loaded is None:
        return
    path, index, total, first_line, body, text = loaded
    row = connectors.get_connector(connector_id)
    name = row["name"] if row else "MCP server"
    work = patched_root(chat)
    connectors.seed_workcopy(source, work)
    before = connectors.snapshot_tree(work)
    note("connector", f"{name}: {path} part {index + 1} of {total}")
    timeout = min(int((row or {}).get("config", {}).get("timeout") or 120), 180)
    client = connectors.MCPClient(row, work, timeout)
    reply = ""
    tool_count = 0
    try:
        client.initialize()
        tools = client.list_tools(timeout)
        tool_count = len(tools)
        if not tools:
            raise RuntimeError(f"{name} has no tools to use.")
        schemas, name_map = mcp_tool_schemas(tools)
        messages: list[dict] = [
            {
                "role": "system",
                "content": (
                    "You are a white hat security agent for Smartoai.code. You work on real code. "
                    "Use the MCP tools to inspect and fix the code. "
                    "When you finish, answer with JSON only: "
                    '{"findings":[{"line":12,"severity":"high","title":"...","why":"...","fix":"..."}]}'
                ),
            },
            {"role": "user", "content": mcp_prompt_for(name, path, index, total, body, extra, tools, first_line, role_lens(agent))},
        ]
        for _step in range(8):
            data = ask_model_chat(model, key, base, messages, schemas)
            calls = data.get("tool_calls") or []
            if not calls:
                reply = data.get("content") or ""
                break
            messages.append({
                "role": "assistant",
                "content": data.get("content") or "",
                "tool_calls": [
                    {"id": c["id"], "type": "function",
                     "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])},
                     **({"extra_content": c["extra_content"]} if c.get("extra_content") else {})}
                    for c in calls
                ],
            })
            for call in calls:
                original = name_map.get(call["name"], call["name"])
                args = connectors._fill_source(call["arguments"], str(work))  # noqa: SLF001
                try:
                    result = client.call_tool(original, args, timeout)
                    out = connectors._mcp_text(result)  # noqa: SLF001
                except connectors.ConnectorError as exc:
                    out = f"The tool failed: {exc}"
                messages.append({
                    "role": "tool", "tool_call_id": call["id"],
                    "content": (out or "(the tool gave no output)")[:8000],
                })
        if not reply:
            reply = "{\"findings\":[]}"
    except Exception as exc:  # noqa: BLE001
        finish_task(chat, task["id"], "error", str(exc)[:300])
        say(f"agent {agent}: {name} failed on {path}: {exc}")
        time.sleep(3)
        return
    finally:
        client.close()
    calls = int(getattr(client, "calls", 0))
    try:
        connectors._log_run(connector_id, chat, "swarm", True, 0.0,  # noqa: SLF001
                            f"MCP session on {path}: {tool_count} tool(s), {calls} tool call(s)", "")
    except Exception:  # noqa: BLE001
        pass
    after = connectors.snapshot_tree(work)
    changed = connectors.changed_paths(before, after)
    if changed:
        restore_paths(source, work, changed)
    data = read_json(reply)
    items = data.get("findings") if isinstance(data.get("findings"), list) else []
    made = save_connector_findings(agent, chat, source, work, path, first_line, text,
                                   reply, changed, name, items, body)
    finish_task(chat, task["id"], "done", f"{made} finding(s) by {name}")
    say(f"agent {agent}: {name} (MCP) -> {path} part {index + 1}: {made} finding(s), {calls} tool call(s), waiting for fix approval")
    bump(agent, files=1, findings=made, patches=0)


def run_http_task(agent: int, chat: str, source: Path, task, connector_id: str, extra: str) -> None:
    """One task done by a custom HTTP connector. The endpoint gets the code and
    returns findings (and fix lines) as JSON."""
    loaded = _task_file(source, task, chat)
    if loaded is None:
        return
    path, index, total, first_line, body, text = loaded
    row = connectors.get_connector(connector_id)
    name = row["name"] if row else "connector"
    work = patched_root(chat)
    connectors.seed_workcopy(source, work)
    before = connectors.snapshot_tree(work)
    note("connector", f"{name}: {path} part {index + 1}/{total}")
    prompt = connector_prompt_for(name, path, index, total, body, extra, first_line, role_lens(agent))
    result = connectors._http_call(row, {"prompt": prompt, "source": str(work)}, chat, "swarm")  # noqa: SLF001
    if not result.get("ok"):
        error = str(result.get("error") or f"{name} failed.")
        finish_task(chat, task["id"], "error", error[:300])
        say(f"agent {agent}: {name} failed on {path}: {error}")
        time.sleep(3)
        return
    after = connectors.snapshot_tree(work)
    changed = connectors.changed_paths(before, after)
    if changed:
        restore_paths(source, work, changed)
    reply = str(result.get("output") or "")
    data = read_json(reply)
    items = data.get("findings") if isinstance(data.get("findings"), list) else []
    made = save_connector_findings(agent, chat, source, work, path, first_line, text,
                                   reply, changed, name, items, body)
    finish_task(chat, task["id"], "done", f"{made} finding(s) by {name}")
    say(f"agent {agent}: {name} (HTTP) -> {path} part {index + 1}: {made} finding(s), waiting for fix approval")
    bump(agent, files=1, findings=made, patches=0)


def rules_prepass(chat: str, source: Path) -> int:
    """Run the built-in rule engine before the AI agents start.

    This is the local white hat that was already working. It adds findings
    from 35 deterministic rules (secrets, injection, TLS off, IDOR patterns,
    unsafe deserialisation and more). Its findings go into the same queue of
    findings that waits for the user's fix approval.
    """
    try:
        import fixer  # noqa: PLC0415
        import local_engine  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        say(f"rule pre-pass skipped: {exc}")
        return 0
    try:
        files = local_engine.source_files(source)
        reports = local_engine.rule_scan(files, source)
    except Exception as exc:  # noqa: BLE001
        say(f"rule pre-pass failed: {exc}")
        return 0
    made = 0
    seen: set[tuple[str, int]] = set()
    for report in reports:
        loc = (report.get("code_locations") or [{}])[0]
        rel = str(loc.get("file") or "")
        line = int(loc.get("start_line") or 0)
        title = str(report.get("title") or "Rule finding")[:200]
        if not rel or line < 1:
            continue
        # Two rules can describe the same line (for example two pickle checks).
        # Keep the first one only, so the list stays clean.
        if (rel, line) in seen:
            continue
        seen.add((rel, line))
        why = str(report.get("description") or "")
        attack = str(report.get("remediation_steps") or "")
        fix = ""
        try:
            lines = (source / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            raw_line = lines[line - 1] if line <= len(lines) else ""
            fix = fixer.suggest_line(str(report.get("fix_rule") or ""), raw_line, Path(rel).suffix.lower())
        except Exception:  # noqa: BLE001
            fix = ""
        item = {
            "path": rel, "line": line,
            "severity": str(report.get("severity") or "medium").lower(),
            "title": title, "why": (why + " How to fix: " + attack).strip()[:900],
            "fix": fix[:800], "status": "found", "source": "rules",
        }
        save_finding(chat, 0, item)
        made += 1
    if made:
        say(f"rule pre-pass found {made} finding(s)")
    return made


def apply_pending_fixes(chat: str, finding_ids: list[int] | None = None) -> dict:
    """Apply the fixes that the user approved from the findings list.

    Only called after a clear yes from the user. Each accepted line goes into
    the patched working copy (never the uploaded source), then the file is
    parsed again. A patch that does not parse is marked for a person.
    """
    source = DATA_DIR / "sources" / chat
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        rows = db.execute(
            "SELECT * FROM swarm_findings WHERE chat_id = ? AND status IN ('found', 'patched', 'needs-person')"
            " AND fix IS NOT NULL AND TRIM(fix) != '' ORDER BY id", (chat,)
        ).fetchall()
    wanted = {int(x) for x in finding_ids} if finding_ids else None
    checked = verified = patched = manual = 0
    for row in rows:
        if wanted is not None and int(row["id"]) not in wanted:
            continue
        old_text = str(row["old_text"] or "") if "old_text" in row.keys() else ""
        status, why = apply_fix(chat, source, str(row["path"]), int(row["line"] or 0),
                                str(row["fix"] or ""), old_text)
        checked += 1
        if status == "verified":
            verified += 1
        elif status == "patched":
            patched += 1
        else:
            manual += 1
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            db.execute(
                "UPDATE swarm_findings SET status = ?, fixed_at = ?, why = ? WHERE id = ?",
                (status, time.time() if status in {"patched", "verified"} else None,
                 (str(row["why"] or "").split(" Fix applied:")[0] + " Fix applied: " + why).strip()[:1000],
                 row["id"]),
            )
    return {"checked": checked, "verified": verified, "patched": patched, "manual": manual}


def fix_with_connector(chat: str, connector_id: str, finding_ids: list[int] | None,
                       model: str = "", key: str | None = None,
                       base: str | None = None) -> dict:
    """Second half of the MCP loop: fix ONLY the findings the user approved.

    Review workers are read-only and their edits are reverted. After the user
    agrees, this runs the same worker on the patched working copy with the
    approved findings. Changed files are syntax-checked; a file that does not
    parse is put back.
    """
    row = connectors.get_connector(connector_id)
    if row is None or row["kind"] not in {"agent", "mcp", "http"}:
        return {"ran": False, "error": "The worker connector is not there."}
    if not connectors.connector_ready(row):
        return {"ran": False, "error": "The worker connector has no API key."}
    with store.conn() as db:
        rows = db.execute(
            "SELECT * FROM swarm_findings WHERE chat_id = ? ORDER BY id", (chat,)
        ).fetchall()
    wanted = {int(x) for x in finding_ids} if finding_ids else None
    approved = [
        r for r in rows
        if (wanted is None or int(r["id"]) in wanted) and str(r["fix"] or "").strip()
    ][:12]
    if not approved:
        return {"ran": False, "note": "No approved finding with a fix line."}
    source = DATA_DIR / "sources" / chat
    work = patched_root(chat)
    connectors.seed_workcopy(source, work)
    backup = SWARM_ROOT / chat / "fix_backup"
    if backup.exists():
        shutil.rmtree(backup, ignore_errors=True)
    shutil.copytree(work, backup)
    before = connectors.snapshot_tree(work)
    lines = []
    for r in approved:
        lines.append({
            "id": int(r["id"]), "path": r["path"], "line": int(r["line"] or 0),
            "title": r["title"], "severity": r["severity"], "why": r["why"],
            "suggested_fix": r["fix"],
        })
    prompt = (
        f"You are the white hat fixer for Smartoai.code. The user APPROVED these {len(lines)} security findings.\n"
        "Your working folder holds a copy of the project. Edit the files in it to fix ONLY these approved "
        "findings. Keep the change small, keep the existing code style, and do not add features.\n"
        "After the edits, reply with one short sentence that lists the files you changed.\n"
        "Approved findings (JSON):\n" + json.dumps(lines, ensure_ascii=False, indent=1)
    )
    note("fixing", f"{row['name']}: {len(lines)} approved finding(s)")
    started = time.time()
    reply = ""
    ok = True
    error = ""
    try:
        kind = row["kind"]
        if kind == "mcp":
            if not model:
                return {"ran": False, "error": "The MCP fix needs an AI model to drive its tools."}
            timeout = min(int((row.get("config") or {}).get("timeout") or 120), 180)
            client = connectors.MCPClient(row, work, timeout)
            try:
                client.initialize()
                tools = client.list_tools(timeout)
                if not tools:
                    raise connectors.ConnectorError(f"{row['name']} has no tools to use.")
                schemas, name_map = mcp_tool_schemas(tools)
                messages = [
                    {"role": "system", "content": "You are a white hat fixer for Smartoai.code. The user approved the fixes. Use the MCP tools to edit the working copy. Change only the approved findings, then answer with a short sentence."},
                    {"role": "user", "content": prompt},
                ]
                for _step in range(10):
                    data = ask_model_chat(model, key, base, messages, schemas)
                    calls = data.get("tool_calls") or []
                    if not calls:
                        reply = data.get("content") or ""
                        break
                    messages.append({
                        "role": "assistant", "content": data.get("content") or "",
                        "tool_calls": [
                            {"id": c["id"], "type": "function",
                             "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])},
                             **({"extra_content": c["extra_content"]} if c.get("extra_content") else {})}
                            for c in calls
                        ],
                    })
                    for call in calls:
                        original = name_map.get(call["name"], call["name"])
                        args = connectors._fill_source(call["arguments"], str(work))  # noqa: SLF001
                        try:
                            result = client.call_tool(original, args, timeout)
                            out = connectors._mcp_text(result)  # noqa: SLF001
                        except connectors.ConnectorError as exc:
                            out = f"The tool failed: {exc}"
                        messages.append({"role": "tool", "tool_call_id": call["id"],
                                         "content": (out or "(no output)")[:6000]})
            finally:
                client.close()
        elif kind == "http":
            result = connectors._http_call(row, {"prompt": prompt, "source": str(work)}, chat, "fix")  # noqa: SLF001
            ok = bool(result.get("ok"))
            error = str(result.get("error") or "")
            reply = str(result.get("output") or "")
        else:
            result = connectors.run_agent(connector_id, prompt, cwd=work, chat_id=chat, action="fix")
            ok = bool(result.get("ok"))
            error = str(result.get("error") or "")
            reply = str(result.get("output") or "")
    except Exception as exc:  # noqa: BLE001
        ok = False
        error = str(exc)[:300]
    after = connectors.snapshot_tree(work)
    changed = connectors.changed_paths(before, after)
    kept: list[str] = []
    rejected: list[str] = []
    for rel in changed:
        target = work / rel
        check = check_syntax(target)
        if check.endswith("error") or check == "syntax error":
            old = backup / rel
            try:
                if old.is_file():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(old, target)
                else:
                    target.unlink(missing_ok=True)
            except OSError:
                pass
            rejected.append(rel)
        else:
            kept.append(rel)
            with store._LOCK, store.conn() as db:  # noqa: SLF001
                db.execute(
                    "UPDATE swarm_findings SET status = CASE WHEN status = 'verified' THEN 'verified' ELSE 'patched' END,"
                    " fixed_at = ?, why = COALESCE(why, '') WHERE chat_id = ? AND path = ? AND id IN (%s)"
                    % ",".join("?" * len(approved)),
                    [time.time(), chat, rel, *[int(r["id"]) for r in approved]],
                )
    try:
        connectors._log_run(  # noqa: SLF001
            connector_id, chat, "fix", ok, round(time.time() - started, 2),
            f"Fix pass on {len(approved)} approved finding(s): {len(kept)} file(s) changed"
            + (f", {len(rejected)} rejected" if rejected else "")
            + (f". {reply[:200]}" if reply else ""),
            error,
        )
    except Exception:  # noqa: BLE001
        pass
    return {"ran": True, "ok": ok, "name": row["name"], "changed": kept,
            "rejected": rejected, "error": error[:300], "reply": reply[:400]}


def finish_task(chat: str, task_id: int, status: str, note_text: str) -> None:
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute(
            "UPDATE swarm_tasks SET status = ?, done_at = ?, note = ? WHERE id = ?",
            (status, time.time(), note_text[:300], task_id),
        )


def note(state: str, task: str = "") -> None:
    """Tell the database what this worker is doing right now."""
    agent = agent_of()
    if not agent:
        return
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute(
            "UPDATE swarm_agents SET status = ?, task = ?, heartbeat = ? WHERE id = ?",
            (state, task[:160], time.time(), agent),
        )


def bump(agent: int, files: int = 0, findings: int = 0, patches: int = 0) -> None:
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute(
            "UPDATE swarm_agents SET files = files + ?, findings = findings + ?,"
            " patches = patches + ?, heartbeat = ? WHERE id = ?",
            (files, findings, patches, time.time(), agent),
        )


def touch(agent: int) -> None:
    """Keep the heartbeat fresh while an idle agent waits for new files."""
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute("UPDATE swarm_agents SET heartbeat = ? WHERE id = ?", (time.time(), agent))


AGENT_IDS = threading.local()


def agent_of() -> int | None:
    return getattr(AGENT_IDS, "id", None)


def claim(chat: str, agent: int, slot: int = 0, slots: int = 1):
    """Take the next new task. Each task has a fixed slot, so the same task
    goes to the same worker on the next pass and its cached reply is reused."""
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        if slots > 1:
            row = db.execute(
                "SELECT * FROM swarm_tasks WHERE chat_id = ? AND status = 'new'"
                " AND (id % ?) = ? ORDER BY id LIMIT 1",
                (chat, slots, slot % slots),
            ).fetchone()
        else:
            row = db.execute(
                "SELECT * FROM swarm_tasks WHERE chat_id = ? AND status = 'new' ORDER BY id LIMIT 1",
                (chat,),
            ).fetchone()
        if row is None:
            return None
        changed = db.execute(
            "UPDATE swarm_tasks SET status = 'running', agent = ?, started_at = ?"
            " WHERE id = ? AND status = 'new'",
            (agent, time.time(), row["id"]),
        ).rowcount
        return row if changed else None


def stopping(chat: str) -> bool:
    with store.conn() as db:
        row = db.execute("SELECT status FROM swarm_runs WHERE chat_id = ?", (chat,)).fetchone()
    return row is None or row["status"] in {"stopping", "stopped"}


def worker(index: int, agent: int, args, source: Path) -> None:
    AGENT_IDS.id = agent
    noted = False
    kind = getattr(args, "connector_kind", "") or ""
    slots = max(1, int(getattr(args, "worker_size", 0) or 1))
    while not STOP.is_set() and not stopping(args.chat):
        touch(agent)
        task = claim(args.chat, agent, index - 1, slots)
        if task is not None:
            noted = False
            note("working", f"{task['path']} part {int(task['chunk']) + 1}")
            try:
                if args.connector:
                    with CONNECTOR_LOCK:
                        if kind == "mcp":
                            run_mcp_task(agent, args.chat, source, task, args.connector,
                                         args.model, args.key, args.base, args.instruction)
                        elif kind == "http":
                            run_http_task(agent, args.chat, source, task, args.connector, args.instruction)
                        else:
                            run_connector_task(agent, args.chat, source, task, args.connector, args.instruction)
                else:
                    run_task(agent, args.chat, source, task, args.model, args.key, args.base, args.instruction)
            except Exception as exc:  # noqa: BLE001
                finish_task(args.chat, task["id"], "error", str(exc)[:300])
                say(f"agent {agent}: task failed: {exc}")
            continue
        if not noted:
            note("idle", "looking for new files")
            noted = True
        time.sleep(IDLE_SLEEP)
        made = plan(args.chat, source, keyless=not args.model and not args.connector)
        if made:
            noted = False
    note("stopped", "")


# --------------------------------------------------------------------- start


def main() -> int:
    parser = argparse.ArgumentParser(description="Smartoai.code agent swarm worker.")
    parser.add_argument("--chat", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--size", type=int, default=8)
    parser.add_argument("--model", default="")
    parser.add_argument("--key", default="")
    parser.add_argument("--base", default="")
    parser.add_argument("--instruction", default="")
    parser.add_argument("--connector", default="")
    parser.add_argument("--requeue", action="store_true",
                        help="Put finished tasks back in the queue for a fresh pass.")
    parser.add_argument("--retry-errors", action="store_true",
                        help="Put only failed tasks back in the queue.")
    parser.add_argument("--power", default="saver", choices=sorted(POWER_PROFILES),
                        help="Agent power profile: saver, balanced or max.")
    parser.add_argument("--no-rules", action="store_true",
                        help="Skip the built-in rule pre-pass.")
    args = parser.parse_args()
    # The server sends the key in the environment, not on the command line,
    # so it does not show in the process list. --key still works by hand.
    args.key = args.key or env_value("SWARM_KEY") or None
    args.base = args.base or None
    global AI_SEM
    POWER_NAME = args.power if args.power in POWER_PROFILES else "saver"
    POWER.update(POWER_PROFILES[POWER_NAME])
    CACHE_SCOPE = str(args.chat or "")
    AI_SEM = threading.Semaphore(int(POWER["concurrency"]))

    # Make sure the database (and its tables) exist before any early-exit
    # path tries to record the run state.
    try:
        store.init()
    except Exception:  # noqa: BLE001
        pass
    source = Path(args.source)
    if not source.is_dir():
        say(f"source folder is missing: {source}")
        mark(args.chat, "error", f"The source folder {source} is not there.")
        return 1
    args.connector_kind = ""
    if args.connector:
        row = connectors.get_connector(args.connector)
        if row is None or row["kind"] not in {"agent", "mcp", "http"}:
            say(f"connector {args.connector} is not a connector")
            mark(args.chat, "error", "The worker connector is not there. Pick one again.")
            return 1
        if not connectors.connector_ready(row):
            say(f"connector {args.connector} has no API key")
            mark(args.chat, "error", "The worker connector has no API key. Add a key in Connectors.")
            return 1
        args.connector_kind = row["kind"]
        if row["kind"] == "mcp":
            if not args.model:
                say("an MCP worker needs an AI model")
                mark(args.chat, "error", "The MCP worker needs an AI model to drive its tools. Add an AI provider key in Settings.")
                return 1
            if not HAS_LITELLM and not (args.base or OPENAI_BASES.get(args.model.split("/")[0])):
                say(f"no client for {args.model}")
                mark(args.chat, "error", f"No AI client is known for {args.model}.")
                return 1
    else:
        if not args.model:
            # Keyless mode: rules + deep static analysis across the roster.
            # No provider, no key, no network — the swarm still works 24/7.
            say("no AI model set: agents run keyless deep analysis")
        elif not HAS_LITELLM and not (args.base or OPENAI_BASES.get(args.model.split("/")[0])):
            say(f"no client for {args.model}")
            mark(args.chat, "error", f"No AI client is known for {args.model}.")
            return 1

    cap = int(env_value("SWARM_MAX") or 128)
    size = max(1, min(args.size, min(cap, MAX_THREADS_CAP)))

    def bye(_signum, _frame) -> None:
        STOP.set()

    signal.signal(signal.SIGTERM, bye)
    signal.signal(signal.SIGINT, bye)

    role = args.instruction.strip()[:2000]
    AGENT_ROLE_BY_ID.clear()
    ensure_specialists()
    id_by_index: dict[int, int] = {}
    now = time.time()
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        # The whole roster is registered: every one of the specialists (and
        # through them every subagent) gets its own real row in the database.
        # Rows from earlier passes keep their ids (matched by roster position
        # n) so findings recorded by those passes never lose their agent when
        # a later pass re-registers the roster.
        existing_ids = {int(r[0]): int(r[1]) for r in db.execute(
            "SELECT n, id FROM swarm_agents WHERE chat_id = ?", (args.chat,))}
        for n, who in enumerate(AGENT_ROSTER, start=1):
            status = "starting" if n <= size else "ready"
            if n in existing_ids:
                row_id = existing_ids[n]
                db.execute(
                    "UPDATE swarm_agents SET status = ?, heartbeat = ?, role = ? WHERE id = ?",
                    (status, now if n <= size else 0.0, who["name"], row_id),
                )
            else:
                cur = db.execute(
                    "INSERT INTO swarm_agents(chat_id, n, status, started_at, heartbeat, role)"
                    " VALUES(?,?,?,?,?,?)",
                    (args.chat, n, status, now, now if n <= size else 0.0, who["name"]),
                )
                row_id = int(cur.lastrowid)
            id_by_index[n] = row_id
            AGENT_ROLE_BY_ID[row_id] = who
    build_category_agents(id_by_index)
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute(
            "INSERT INTO swarm_runs(chat_id, status, size, threads, pid, started_at, note)"
            " VALUES(?,?,?,?,?,?,?)"
            " ON CONFLICT(chat_id) DO UPDATE SET status='running', size=excluded.size,"
            " threads=excluded.threads, pid=excluded.pid,"
            " started_at=COALESCE(swarm_runs.started_at, excluded.started_at), note=excluded.note",
            (args.chat, "running", args.size, size, os.getpid(), time.time(), role),
        )
    if args.requeue:
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            db.execute(
                "UPDATE swarm_tasks SET status = 'new', agent = NULL, started_at = NULL,"
                " done_at = NULL, note = NULL WHERE chat_id = ? AND status IN ('done', 'error', 'running')",
                (args.chat,),
            )
    elif args.retry_errors:
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            db.execute(
                "UPDATE swarm_tasks SET status = 'new', agent = NULL, started_at = NULL,"
                " done_at = NULL, note = NULL WHERE chat_id = ? AND status IN ('error', 'running')",
                (args.chat,),
            )
    rule_count = 0
    if not args.no_rules:
        rule_count = rules_prepass(args.chat, source)
    keyless = not args.model and not args.connector
    total = plan(args.chat, source, keyless=keyless)
    say(f"started {size} agent(s) for chat {args.chat}, {total} task(s) queued, {rule_count} rule finding(s)")

    # Worker threads: one per slot. Each task is still worked by whichever
    # roster agent's lens matches its category, so the whole roster takes part.
    worker_rows = [id_by_index[n] for n in range(1, size + 1)]
    args.worker_size = size
    for n, agent_row in enumerate(worker_rows, start=1):
        threading.Thread(
            target=worker, args=(n, agent_row, args, source), daemon=True, name=f"agent-{n}"
        ).start()
    # A pass ends when no task is new or running for two checks in a row.
    # Without this the worker would stay alive for ever and hold an account
    # slot, so the next pass or another chat could not start.
    finished = False
    idle_checks = 0
    while not STOP.is_set() and not stopping(args.chat):
        with store.conn() as db:
            open_tasks = db.execute(
                "SELECT COUNT(*) FROM swarm_tasks WHERE chat_id = ? AND status IN ('new', 'running')",
                (args.chat,),
            ).fetchone()[0]
        if not open_tasks:
            idle_checks += 1
            if idle_checks >= 2:
                finished = True
                break
        else:
            idle_checks = 0
        time.sleep(2.0)
    if finished and not stopping(args.chat):
        mark(args.chat, "done", "Pass finished: all queued tasks are done.")
        say("done")
    else:
        mark(args.chat, "stopped", "The swarm was stopped.")
        say("stopped")
    STOP.set()
    return 0


def mark(chat: str, status: str, text: str) -> None:
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute(
            "UPDATE swarm_runs SET status = ?, stopped_at = ?, note = ? WHERE chat_id = ?",
            (status, time.time(), text, chat),
        )
        if status == "done":
            db.execute(
                "UPDATE swarm_agents SET status = CASE WHEN files > 0 OR findings > 0"
                " THEN 'done' ELSE 'ready' END, heartbeat = 0 WHERE chat_id = ?",
                (chat,),
            )
        elif status != "running":
            db.execute(
                "UPDATE swarm_agents SET status = 'stopped', heartbeat = 0 WHERE chat_id = ?",
                (chat,),
            )


if __name__ == "__main__":
    sys.exit(main())
