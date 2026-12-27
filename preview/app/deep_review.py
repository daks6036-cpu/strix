"""Beyond-rules deep review for the Smartoai.code pipeline.

The static rule engine matches one line at a time. This module reasons
across lines and across a whole file — the kind of thing a careful human
reviewer does and a signature list cannot:

- **Taint tracking**: values that originate from request input
  (``req.query``, ``request.form``, ``$_GET`` …) are followed through
  assignments and string building until they reach a dangerous sink
  (SQL execution, shell commands, ``eval``, HTML rendering, file paths,
  redirects, template rendering) with no sanitiser on the way. A sink
  line that merely contains the word "query" proves nothing; knowing
  that *this* variable was born from user input is the finding.
- **Tainted logging**: the same tainted values written to logs/console.
- **Unprotected routes**: a file registers routes but never mentions
  authentication anywhere — no middleware, no decorator, no session.
- **Auth endpoints without rate limiting**: login-shaped routes in a
  file that has no throttling vocabulary at all.
- **Raw error responses**: handlers that hand the exception object (or
  its string form) straight to the client.

Findings are advisory-grade evidence with honest titles: each one names
the tainted variable, the line it was born on and the sink it reached,
so a human can confirm or dismiss it quickly.
"""

from __future__ import annotations

import re
from pathlib import Path

try:  # reuse the engine's text handling when available (same pattern as test_review)
    import local_engine as _le

    _MAX_BYTES = getattr(_le, "MAX_FILE_BYTES", 2_000_000)
    _read_text = _le.read_text
    _TEXT_EXTS = getattr(_le, "TEXT_EXT", None) or getattr(_le, "TEXT_EXTS", None)
except Exception:  # noqa: BLE001
    _le = None
    _MAX_BYTES = 2_000_000

    def _read_text(path: Path) -> str:  # type: ignore[no-redef]
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return ""

    _TEXT_EXTS = None

_SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "vendor",
              "dist", "build", ".next", ".nuxt", "target", ".tox"}
_FALLBACK_EXTS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
                  ".py", ".php", ".rb", ".java", ".go", ".cs", ".html", ".htm", ".ejs"}
_CODE_EXTS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
              ".py", ".php", ".rb", ".java", ".go", ".cs"}


def _collect(root: Path) -> list[Path]:
    out: list[Path] = []
    exts = _TEXT_EXTS or _FALLBACK_EXTS
    for path in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in exts:
            continue
        try:
            if path.stat().st_size > _MAX_BYTES:
                continue
        except OSError:
            continue
        out.append(path)
    return out


# --------------------------------------------------------------------- taint

_SOURCE_RX = re.compile(
    r"(?:\breq\.(?:query|params|body|headers|cookies)\b"
    r"|\brequest\.(?:args|form|values|json|cookies|headers|data|files)\b"
    r"|\bself\.request\b"
    r"|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"
    r"|\binput\s*\()")

_SANITIZE_RX = re.compile(
    r"(?i)sanitiz|escape|quote|validat|allowlist|whitelist|basename|strip_tags|"
    r"htmlspecialchars|prepared|bindparam|parameteriz|encodeURI|"
    r"\bint\s*\(|\bfloat\s*\(|\bbool\s*\(|parseInt|parseFloat|\bNumber\s*\(")

_ASSIGN_RXS = [
    re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=(?!=)\s*(.+)$"),
    re.compile(r"(?:^|[;,\s])([A-Za-z_$][\w$]*)\s*=(?!=)\s*(.+)$"),
    re.compile(r"^\s*([A-Za-z_][\w]*)\s*(?::[^=\n]+)?=(?!=)\s*(.+)$"),
    re.compile(r"\$([A-Za-z_][\w]*)\s*=(?!=)\s*(.+)$"),
    re.compile(r"(?:^|[\s;])([A-Za-z_][\w]*)\s*:=\s*(.+)$"),
]
_DESTRUCTURE_RX = re.compile(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(.+)$")

# (kind, line regex, severity, cwe, human label)
_SINKS = [
    ("sql", re.compile(r"\.(?:execute|executemany|executescript|query|raw|statement)\s*\("),
     "critical", "CWE-89", "SQL execution"),
    ("shell", re.compile(r"\b(?:execSync|execFile|exec|spawnSync|spawn)\s*\(|\bos\.system\s*\("
                         r"|\bpopen\s*\(|\bsubprocess\.\w+\s*\("),
     "high", "CWE-78", "shell command execution"),
    ("code", re.compile(r"\beval\s*\(|new\s+Function\s*\(|render_template_string\s*\("),
     "high", "CWE-95", "dynamic code execution"),
    ("html", re.compile(r"\.innerHTML\s*=(?!=)|\bdocument\.write(?:ln)?\s*\(|v-html\s*="),
     "high", "CWE-79", "HTML rendering"),
    ("path", re.compile(r"\bsendFile\s*\(|\breadFile(?:Sync)?\s*\(|\bfs\.(?:readFile|createReadStream)\s*\("
                        r"|\bopen\s*\("),
     "medium", "CWE-22", "file access"),
    ("redirect", re.compile(r"\bres\.redirect\s*\(|\bredirect\s*\("),
     "medium", "CWE-601", "redirect"),
]
_LOG_RX = re.compile(r"\bconsole\.(?:log|warn|error|debug|info)\s*\(|"
                     r"\b(?:logger|logging|log|print)\s*\.\s*\w+\s*\(|\bprint\s*\(")

_ROUTE_RX = re.compile(
    r"\b(?:app|router|server|api|bp|blueprint)\s*\.\s*(?:get|post|put|patch|delete|all|use|route)\s*\("
    r"|@(?:app|router|bp|blueprint)\.(?:route|get|post|put|patch|delete)\s*\("
    r"|\.(?:HandleFunc|Handle)\s*\(")
_AUTH_RX = re.compile(
    r"(?i)authenticated|authentication|authoriz|login_required|current_user|"
    r"is_authenticated|requireauth|require_auth|verifytoken|verify_token|"
    r"authmiddleware|passport|session\s*\[|guard\b|protect\b")
_LOGIN_ROUTE_RX = re.compile(r"(?i)login|signin|sign-in|authenticate")
_RATE_RX = re.compile(r"(?i)rate.?limit|throttl|lockout|too.?many|429|attempts")
_RAW_ERROR_RXS = [
    re.compile(r"\bres\.(?:json|send)\s*\(\s*\{[^}\n]*\b(?:err|error|exception)\b"),
    re.compile(r"\bres\.status\([^)\n]*\)\s*\.\s*(?:json|send)\s*\([^)\n]*\berr\b"),
    re.compile(r"[\"']error[\"']\s*:\s*(?:str|repr)\s*\("),
    re.compile(r"\bjsonify\s*\([^)\n]*(?:str\(\s*e\b|traceback|exception)"),
]


def _word_in(var: str, line: str) -> bool:
    return bool(re.search(r"\b" + re.escape(var) + r"\b", line))


def _tainted_names_in(line: str, tainted: dict[str, int]) -> list[str]:
    return [v for v in tainted if _word_in(v, line)]


def review_file(rel: str, text: str) -> list[dict]:
    """All deep-review findings for one file's text."""
    findings: list[dict] = []
    lines = text.splitlines()
    suffix = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    is_code = ("." + suffix) in _CODE_EXTS

    def add(check: str, severity: str, cwe: str, title: str, idx: int,
            detail: str, remediation: str) -> None:
        findings.append({
            "id": check, "check": check, "title": title, "severity": severity,
            "cwe": cwe, "file": rel, "line": idx + 1,
            "snippet": lines[idx].strip()[:220] if 0 <= idx < len(lines) else "",
            "detail": detail, "remediation": remediation,
        })

    if is_code:
        has_auth = bool(_AUTH_RX.search(text))
        tainted: dict[str, int] = {}  # var -> line number (1-based) where it was born
        for i, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*", "/*")):
                continue
            # --- sinks and logging first (uses taint known so far) ---
            if tainted or _SOURCE_RX.search(line):
                names = _tainted_names_in(line, tainted)
                src_hit = _SOURCE_RX.search(line)
                clean = bool(_SANITIZE_RX.search(line))
                if not clean:
                    for kind, sink_rx, sev, cwe, label in _SINKS:
                        if not sink_rx.search(line):
                            continue
                        if kind == "sql" and re.search(r",\s*[\[(]", line):
                            # bound-parameter call: execute(sql, params) /
                            # query("...?", [values]) passes values as data,
                            # so tainted variables here are not interpolated.
                            continue
                        hit_var = names[0] if names else (src_hit.group(0) if src_hit else "")
                        if not hit_var:
                            continue
                        # a sink inside its own assignment RHS still counts, but
                        # plain re-assignment lines are not sinks: sink_rx needs
                        # a call, so this is safe.
                        born = tainted.get(names[0], i + 1) if names else i + 1
                        add(f"tainted-{kind}", sev, cwe,
                            f"User input reaches {label} (possible {label.lower()} injection)",
                            i,
                            f"'{hit_var}' originates from request input (line {born}) and flows "
                            f"into {label.lower()} on this line with no sanitiser, cast or "
                            f"parameter binding in between.",
                            "Validate and sanitise the value at the boundary, and pass it to "
                            "the sink as data (bound parameters, argv arrays, escaped output) "
                            "rather than building code/queries/paths by concatenation.")
                        break  # one sink finding per line keeps the report readable
                    if _LOG_RX.search(line) and (names or src_hit):
                        hit_var = names[0] if names else src_hit.group(0)  # type: ignore[union-attr]
                        born = tainted.get(names[0], i + 1) if names else i + 1
                        add("tainted-log", "medium", "CWE-532",
                            "Request data written to logs",
                            i,
                            f"'{hit_var}' (from request input at line {born}) is written to "
                            "the log/console here; request bodies routinely carry credentials, "
                            "tokens and personal data into permanent log storage.",
                            "Log structured metadata (ids, lengths, status) instead of raw "
                            "request values; redact secret-shaped fields before logging.")
                if has_auth and names:
                    _idvar = next((v for v in names if re.search(r"(?i)(^|_)ids?$|_id$|uuid|^[a-z]+id$", v)), None)
                    if _idvar and re.search(r"(?i)findById|findOne|findUnique|objects\.(?:get|filter)|\.execute\s*\(|\.query\s*\(", line):
                        _window = "\n".join(lines[max(0, i - 2):i + 1])
                        if not re.search(r"(?i)owner|tenant|user_id|current_user|account_id|org_id", _window):
                            add("auth-surface-object-access", "high", "CWE-639",
                                "Object fetched by id in authenticated code with no owner scoping",
                                i,
                                f"'{_idvar}' comes from the request and is used to fetch an object in a file that does authenticate users - but no owner/tenant predicate appears on or near this lookup, so any signed-in user can likely read other users' objects by changing the id.",
                                "Scope the lookup to the caller in the query itself (WHERE id = ? AND owner_id = current user), on every object endpoint.")
            # --- taint propagation through assignments ---
            rhs_pool: list[tuple[int, list[str]]] = []
            dm = _DESTRUCTURE_RX.search(line)
            if dm:
                names = []
                for part in dm.group(1).split(","):
                    part = part.strip()
                    if not part:
                        continue
                    if ":" in part:
                        part = part.rsplit(":", 1)[-1].strip()
                    part = part.split("=")[0].strip().lstrip(".")
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", part):
                        names.append(part)
                rhs_pool.append((i, names))
                rhs_text = dm.group(2)
                for name in names:
                    _propagate(name, rhs_text, i, tainted)
            else:
                for rx in _ASSIGN_RXS:
                    m = rx.search(line)
                    if m:
                        _propagate(m.group(1), m.group(2), i, tainted)
                        break

        # --- whole-file consistency checks ---
        route_lines = [i for i, l in enumerate(lines) if _ROUTE_RX.search(l)]
        if route_lines and not _AUTH_RX.search(text):
            add("unprotected-routes", "medium", "CWE-862",
                "Routes defined with no authentication anywhere in the file",
                route_lines[0],
                "This file registers routes but never mentions authentication (no auth "
                "middleware, login decorator, session check or guard). If that is accurate, "
                "every route here is reachable by anyone who can reach the server.",
                "Protect the routes with your auth middleware/decorator, especially anything "
                "that reads or mutates data; if auth lives in another file, say so in a comment.")
        login_lines = [i for i in route_lines if _LOGIN_ROUTE_RX.search(lines[i])]
        if login_lines and not _RATE_RX.search(text):
            add("auth-endpoint-no-ratelimit", "medium", "CWE-307",
                "Login-style endpoint with no rate limiting in the file",
                login_lines[0],
                "A login/authentication route exists here, but the file contains no rate "
                "limiting, throttling, attempt counting or lockout vocabulary — credential "
                "stuffing and brute force run at full speed unless it is handled elsewhere.",
                "Rate-limit auth endpoints (per IP and per account) with backoff/lockout; "
                "confirm any limiter configured outside this file actually covers this route.")
    if suffix in ("html", "htm", "ejs", "hbs", "erb", "jinja", "twig", "vue", "svelte", "jsx", "tsx"):
        _form_get = re.search(r"(?i)<form\b[^>]*method\s*=\s*[\"']?get\b", text)
        if _form_get and re.search(r"(?i)type\s*=\s*[\"']password[\"']", text):
            add("credentials-in-get-form", "medium", "CWE-359",
                "Password form submits via GET",
                text[:_form_get.start()].count("\n"),
                "A form with method=get contains a password field: credentials land in the URL, browser history, server/proxy logs and Referer headers.",
                "Use method=post for any form carrying credentials, and never place secrets in query strings.")
    if is_code and not _AUTH_RX.search(text):
        _ws = re.search(r"handleUpgrade\s*\(|on\s*\(\s*['\"]upgrade['\"]|new\s+WebSocket\.Server\s*\(", text)
        if _ws:
            add("ws-upgrade-no-auth", "medium", "CWE-862",
                "WebSocket upgrade handled with no authentication in the file",
                text[:_ws.start()].count("\n"),
                "The file upgrades connections to WebSockets but never mentions authentication or authorization, so the socket surface is likely open to unauthenticated clients.",
                "Authenticate during the upgrade handshake (verifyClient / session check / token verification) before completing it.")
    # raw error responses apply to markup-less code and templates alike
    for i, line in enumerate(lines):
        if any(rx.search(line) for rx in _RAW_ERROR_RXS):
            add("raw-error-response", "low", "CWE-209",
                "Raw error/exception sent to the client",
                i,
                "This line returns the exception object (or its string form) in the HTTP "
                "response. Internal error text leaks implementation details, file paths and "
                "sometimes secrets, and helps attackers map the system.",
                "Log the detail server-side with a correlation id; return a generic client "
                "message plus that id.")
            break  # one per file is signal enough

    return findings[:25]


def _propagate(name: str, rhs: str, idx: int, tainted: dict[str, int]) -> None:
    if _SANITIZE_RX.search(rhs):
        tainted.pop(name, None)
        return
    if _SOURCE_RX.search(rhs) or _tainted_names_in(rhs, tainted):
        tainted.setdefault(name, idx + 1)


def review(root: str | Path | None) -> dict:
    """Run the deep review over the source tree at ``root``."""
    if root is None:
        return {"available": False, "files_examined": 0, "findings": [],
                "by_check": {}, "note": "No source tree is attached to this scan."}
    root = Path(root)
    if not root.is_dir():
        return {"available": False, "files_examined": 0, "findings": [],
                "by_check": {}, "note": "The uploaded source is not available for a deep review."}
    files = _collect(root)
    findings: list[dict] = []
    for path in files:
        text = _read_text(path)
        if not text:
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        findings.extend(review_file(rel, text))
        if len(findings) >= 4000:
            break
    by_check: dict[str, int] = {}
    for f in findings:
        by_check[f["check"]] = by_check.get(f["check"], 0) + 1
    return {"available": True, "files_examined": len(files),
            "findings": findings, "by_check": by_check}
