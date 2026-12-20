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
import store  # noqa: E402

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

AGENT_ROSTER: list[dict] = []
for _i, _role in enumerate(_BASE_ROSTER + EXTRA_AGENTS):
    _item = dict(_role)
    _item["subagents"] = [
        SUBAGENTS[(_i * 2) % len(SUBAGENTS)],
        SUBAGENTS[(_i * 2 + 1) % len(SUBAGENTS)],
    ]
    AGENT_ROSTER.append(_item)

AGENT_ROLE_BY_ID: dict[int, dict] = {}


def roster_public() -> list[dict]:
    return [
        {"name": r["name"], "lens": r["lens"][:90],
         "subagents": [s["name"] for s in r.get("subagents") or []]}
        for r in AGENT_ROSTER
    ]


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
        if path.suffix.lower() not in TEXT_EXT:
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


def plan(chat: str, source: Path) -> int:
    """Add one task for each file part that has no task yet."""
    made = 0
    now = time.time()
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        known = {
            (row["path"], row["chunk"])
            for row in db.execute(
                "SELECT path, chunk FROM swarm_tasks WHERE chat_id = ?", (chat,)
            )
        }
    known_paths = {path for path, _chunk in known}
    rows: list[tuple] = []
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
        for index, (_first_line, _body) in enumerate(parts):
            if (rel, index) in known:
                continue
            if len(known) + len(rows) >= MAX_TASKS:
                break
            rows.append((chat, rel, index, len(parts), "review", "new", now))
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
            # row wins. A fix the user already approved stays approved.
            existing_fix = str(row["fix"] or "").strip()
            new_fix = str(item.get("fix") or "").strip()
            status = row["status"] if row["status"] in {"patched", "verified"} else item["status"]
            if new_fix and not existing_fix:
                db.execute(
                    "UPDATE swarm_findings SET title = ?, why = ?, fix = ?, severity = ?, status = ?,"
                    " source = COALESCE(?, source), old_text = COALESCE(?, old_text) WHERE id = ?",
                    (item["title"], item["why"], item["fix"], item["severity"], status,
                     item.get("source"), item.get("old_text") or None, row["id"]),
                )
            elif existing_fix and item.get("old_text") and not item.get("status") == "verified":
                # Refresh the suggested line from a later pass, but never undo
                # a patch that is already in place.
                db.execute(
                    "UPDATE swarm_findings SET why = ?, fix = ?, severity = ?, old_text = ?,"
                    " source = COALESCE(?, source) WHERE id = ?",
                    (item["why"], item["fix"], item["severity"], item.get("old_text"),
                     item.get("source"), row["id"]),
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


def run_task(agent: int, chat: str, source: Path, task, model, key, base, extra) -> None:
    path = str(task["path"])
    index = int(task["chunk"])
    total = int(task["total"])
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
    note("reading", f"{path} part {index + 1}/{total}")
    lens = role_lens(agent)
    try:
        reply = ask_model(model, key, base, prompt_for(path, index, total, body, extra, first_line, lens))
    except Exception as exc:  # noqa: BLE001
        finish_task(chat, task["id"], "error", str(exc)[:300])
        say(f"agent {agent}: {path} failed: {exc}")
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
    bump(agent, files=1, findings=made, patches=0)


def connector_prompt_for(name: str, path: str, index: int, total: int, body: str, extra: str,
                         first_line: int = 1, lens: str = "") -> str:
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
        made = plan(args.chat, source)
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
            say("no AI model set, so the agents cannot read code")
            mark(args.chat, "error", "No AI model is set. Add a provider key in Settings.")
            return 1
        if not HAS_LITELLM and not (args.base or OPENAI_BASES.get(args.model.split("/")[0])):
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
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute("DELETE FROM swarm_agents WHERE chat_id = ?", (args.chat,))
        for n in range(1, size + 1):
            who = AGENT_ROSTER[(n - 1) % len(AGENT_ROSTER)]
            cur = db.execute(
                "INSERT INTO swarm_agents(chat_id, n, status, started_at, heartbeat, role)"
                " VALUES(?,?,?,?,?,?)",
                (args.chat, n, "starting", time.time(), time.time(), who["name"]),
            )
            AGENT_ROLE_BY_ID[int(cur.lastrowid)] = who
        db.execute(
            "UPDATE swarm_runs SET status = 'running', size = ?, threads = ?, pid = ?,"
            " started_at = COALESCE(started_at, ?), note = ? WHERE chat_id = ?",
            (args.size, size, os.getpid(), time.time(), role, args.chat),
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
    total = plan(args.chat, source)
    say(f"started {size} agent(s) for chat {args.chat}, {total} task(s) queued, {rule_count} rule finding(s)")

    # One real thread per agent row, so each agent has its own id and its own
    # heartbeat in the database.
    with store.conn() as db:
        rows = [row["id"] for row in db.execute(
            "SELECT id FROM swarm_agents WHERE chat_id = ? ORDER BY n", (args.chat,))]
    args.worker_size = size
    for n, agent_row in enumerate(rows, start=1):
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
        if status != "running":
            db.execute(
                "UPDATE swarm_agents SET status = 'stopped', heartbeat = 0 WHERE chat_id = ?",
                (chat,),
            )


if __name__ == "__main__":
    sys.exit(main())
