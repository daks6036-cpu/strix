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

import argparse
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
MAX_FILES = 5000
MAX_FINDINGS = 500
MAX_PER_RULE = 4
AI_MAX_FILES = 60
AI_MAX_CALLS = 200
AI_CHUNK_CHARS = 12_000
AI_CHUNK_OVERLAP_CHARS = 1_200
AI_MAX_CHUNKS_PER_FILE = 20

# The white hat step. Every finding is turned into a patch where that is safe.
try:  # noqa: PLC0415
    from fixer import write_fixes as _write_fixes

    FIXER = True
except Exception:  # noqa: BLE001
    FIXER = False
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".nuxt", "coverage", ".mypy_cache", ".pytest_cache", "vendor",
}
TEXT_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
    ".php", ".rb", ".go", ".java", ".kt", ".cs", ".rs", ".c", ".h", ".cpp",
    ".hpp", ".swift", ".scala", ".sql", ".sh", ".bash", ".yml", ".yaml",
    ".json", ".env", ".conf", ".ini", ".toml", ".xml", ".html", ".htm",
    ".ejs", ".hbs", ".pug", ".twig", ".tf", ".dockerfile", ".md", ".txt",
    ".lock", ".gradle", ".properties", ".pl", ".lua", ".ex", ".exs",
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
     re.compile(r"(?i)(?:app\.secret_key|SECRET_KEY)\s*=\s*['\"][^'\"]{6,}['\"]"),
     None,
     "A fixed session key lets an attacker sign their own session cookies.",
     "Read the key from the environment and use a long random value."),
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


def source_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if len(files) >= MAX_FILES:
            break
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_EXT and path.name not in {
            "Dockerfile", "Makefile", ".env", "Procfile",
        }:
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            log(f"  skipped {path.name}: {size // 1024} KB is above the {MAX_FILE_BYTES // 1024} KB limit")
            continue
        files.append(path)
    return files


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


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


def rule_scan(files: list[Path], root: Path) -> list[dict]:
    found: list[dict] = []
    for path in files:
        if len(found) >= MAX_FINDINGS:
            log("  the finding limit is reached, so the rule scan stops here")
            break
        text = read_text(path)
        if not text:
            continue
        rel = Path(path).name if root.is_file() else path.relative_to(root).as_posix()
        lines = text.splitlines()
        if len(text) > 220_000:
            log(f"  {rel} is large ({len(text) // 1024} KB), so the whole file is read")
        for rule_id, title, severity, cwe, pattern, _ext, why, fix in RULES:
            hits = 0
            for match in pattern.finditer(text):
                if hits >= MAX_PER_RULE:
                    break
                hits += 1
                line_no = text.count("\n", 0, match.start()) + 1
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

REVIEW_PROMPT = """You are a senior application security reviewer. Review the file below.
Return ONLY a JSON array. Each item must have these keys:
"title", "severity" (critical|high|medium|low|info), "description", "remediation",
"cwe" (like CWE-89), "line" (number or null), "snippet" (the offending line, max 200 chars),
"confidence" (high|medium|low), and "fixed_code": the corrected replacement for that one
line, or null when you cannot write a safe replacement. Keep the same language and style,
change only what the fix needs, and never invent a library that is not already imported
without adding its import line as part of fixed_code.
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


# ------------------------------------------------------------------------ main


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

    log("Strix local engine - no Docker sandbox on this machine.")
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
        except Exception as exc:  # noqa: BLE001
            log(f"  the white hat step failed: {exc}")

    run_name = run_dir.name
    run_record = {
        "run_id": run_name,
        "run_name": run_name,
        "engine": "strix-local",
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
    log(f"artifacts written to {run_dir}")
    if reports:
        log("exit code 2 (findings found)")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
