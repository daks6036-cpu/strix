"""Test & performance review: does this app actually get tested, and will it
stay fast under load?

Three evidence-based subscores, blended into the Test meter (0-100, higher
is better):

- **tests** (45%): are there automated tests, how many per source file, do
  they actually assert things, and how many are skipped or trivial.
- **performance** (35%): starts at 100 and loses points for patterns that
  hurt real apps - database/network calls inside loops (N+1), unbounded
  "fetch everything" queries, blocking sync calls in server code, polling
  loops, nested-loop blowups, catastrophic regexes, whole-file reads.
- **health** (20%): project basics that decide whether anyone can build,
  run and maintain this - lockfile, CI configuration, README, env example,
  .gitignore.

Uploaded code is *analysed*, never executed: this measures the tests and
code smells that are in the upload, it does not run the app or its suite
(running untrusted uploads would be a security hole of our own). Every
signal becomes a finding (category ``test``) with file:line evidence.
Different ecosystems are handled the same way: test detection covers
pytest/Jest/Vitest/Go/Java/Rust/Cypress/Playwright layouts, and when the
upload is tiny the "tests" subscore drops out instead of punishing a
snippet for having no suite.
"""

from __future__ import annotations

import re
from pathlib import Path

import local_engine

_CODE_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
              ".php", ".rb", ".go", ".java", ".kt", ".cs", ".rs", ".c", ".h", ".cpp",
              ".cc", ".swift", ".scala", ".sh", ".bash"}
_JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_TEST_PATH = re.compile(r"(?i)(^|/)(?:tests?|__tests__|spec|e2e|cypress|fixtures)/|"
                        r"(^|/)(?:test_[^/]+|[^/]+_test|[^/]+\.(?:test|spec)|[^/]+Tests?)\.[a-z0-9]+$")
_CASE_RX = [re.compile(p, re.M) for p in (
    r"^\s*(?:async\s+)?def\s+test_\w+",
    r"\b(?:it|test)\s*\(",
    r"^\s*func\s+Test\w*\s*\(",
    r"@Test\b",
    r"#\[test\]",
)]
_ASSERT_RX = [re.compile(p) for p in (
    r"\bassert\s",
    r"\bexpect\s*\(",
    r"\bassert\.",
    r"\bassertEquals?\s*\(",
    r"\bt\s*\.\s*(?:Errorf|Fatalf?|Fail)\s*\(",
    r"\.(?:should\.|toBe\(|toEqual\()",
)]
_SKIP_RX = re.compile(r"@pytest\.mark\.skip|pytest\.skip|\b(?:it|test|describe)\.skip\s*\(|"
                      r"\bxit\s*\(|@Ignore\b|@Disabled\b|\bt\.Skip\s*\(|#\[ignore\]|@xfail|pytest\.mark\.xfail")
_TRIVIAL_RX = re.compile(r"assert\s+True\b|assert\s+1\s*==\s*1|expect\(\s*true\s*\)|assertTrue\(\s*true|assert\s+True\s*$", re.M)

_LOOP_RX = re.compile(r"\b(?:for|while)\b[^;{]*[:{]\s*$")
_IO_IN_LOOP_RX = re.compile(r"\b(?:query|execute|executemany|fetch|axios|urlopen|readFile|readFileSync|"
                            r"sendFile|createReadStream|findOne|findMany|findAll|getAll)\s*\(")
_UNBOUNDED_RX = [
    (re.compile(r"(?i)SELECT\s+\*[^;\n]*\bFROM\b"), "Unbounded SELECT * with no LIMIT"),
    (re.compile(r"\.(?:findMany|findAll|getAll|listAll)\s*\(\s*\)"), "Fetch-all call with no limit or filter"),
    (re.compile(r"\.find\(\s*\{\s*\}\s*\)"), "Empty-filter find reads the whole collection"),
]
_SYNC_JS_RX = re.compile(r"\b(?:readFileSync|writeFileSync|execSync|spawnSync|readdirSync|existsSync)\s*\(")
_POLL_RX = re.compile(r"\bsetInterval\s*\(")
_REGEX_BOMB_RX = [re.compile(r"\((?:[^()\\]|\\.){1,30}\+\)\+"), re.compile(r"\((?:[^()\\]|\\.){1,30}\*\)\*")]
_WHOLE_READ_RX = re.compile(r"\.read\(\)")

_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
              "poetry.lock", "pipfile.lock", "cargo.lock", "gemfile.lock", "composer.lock",
              "go.sum", "bun.lockb"}
_MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "pom.xml", "build.gradle",
              "go.mod", "cargo.toml", "gemfile", "composer.json", "pipfile"}
_ENV_EXAMPLES = {".env.example", ".env.sample", ".env.template", ".env.dist"}


_TEST_DIRS = {"test", "tests", "__tests__", "e2e", "cypress", "spec", "fixtures"}


def _collect(root: Path) -> tuple[list[Path], set[str]]:
    """Text files in scope INCLUDING test directories, plus every file name.

    The shared ``local_engine.source_files`` skips tests (right for security
    scanning), but a test review needs them, so walk with the same rules
    minus the test-dir exclusion. The same single walk also collects the
    plain file-name facts the health checks need (lockfiles and CI configs
    are outside the code scanner's scope), instead of probing twice.
    """
    skip = (set(local_engine.SKIP_DIRS) | {"node_modules", ".git", ".hg"}) - _TEST_DIRS
    files: list[Path] = []
    names: set[str] = set()
    seen = 0
    for path in sorted(root.rglob("*")):
        seen += 1
        if seen > 60000:
            break
        if not path.is_file():
            continue
        try:
            parts = path.relative_to(root).parts
        except ValueError:
            continue
        if not any(part in local_engine.SKIP_DIRS for part in parts):
            names.add("/".join(parts).lower())
            names.add(path.name.lower())
        if len(files) >= 4000 or path.is_symlink():
            continue
        if any(part in skip for part in parts):
            continue
        lname = path.name.lower()
        if lname in local_engine.GENERATED_FILES or lname.endswith(local_engine.GENERATED_SUFFIX):
            continue
        if path.suffix.lower() not in local_engine.TEXT_EXT and path.name not in {
                "Dockerfile", "Makefile", ".env", "Procfile"}:
            continue
        try:
            if path.stat().st_size > local_engine.MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(path)
    return files, names


def _is_test_rel(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel.replace("\\", "/")))


def _sig(stype, severity, title, detail, remediation, rel, line_no, snippet, cost=0):
    return {"type": stype, "severity": severity, "title": title, "detail": detail,
            "remediation": remediation, "file": rel, "line": line_no,
            "snippet": snippet[:180] if snippet else "", "cost": cost}


def _count(rxs, text) -> int:
    return sum(len(rx.findall(text)) for rx in rxs)


def _perf_signals(rel, text, suffix, lines):
    out = []
    counts = {"loop-io": 0, "unbounded": 0, "sync-block": 0, "polling": 0,
              "nested-loop": 0, "regex-bomb": 0, "whole-read": 0,
              "loop-serialize": 0, "loop-regex-compile": 0, "loop-concat": 0,
              "busy-wait": 0, "async-unawaited": 0,
              "request-no-timeout": 0, "unguarded-json-parse": 0,
              "test-env-branches": 0, "retry-without-backoff": 0,
              "blocking-io-in-handler": 0, "no-connection-pooling": 0,
              "missing-graceful-shutdown": 0}

    def add(stype, sev, title, detail, fix, idx, cost, cap):
        counts[stype] += 1
        if counts[stype] <= cap:
            out.append(_sig(stype, sev, title, detail, fix, rel, idx + 1, lines[idx].strip(), cost))

    is_server_py = suffix == ".py" and ("@app." in text or "FastAPI" in text or "Flask(" in text)
    for i, line in enumerate(lines):
        stripped = line.strip()
        if _LOOP_RX.search(stripped):
            window = lines[i + 1:i + 5]
            if any(_IO_IN_LOOP_RX.search(w) for w in window) and not _is_test_rel(rel):
                hit = next(j for j in range(i + 1, min(i + 5, len(lines))) if _IO_IN_LOOP_RX.search(lines[j]))
                add("loop-io", "medium",
                    "Database or network call inside a loop (N+1 pattern)",
                    "One query per item turns a small list into hundreds of round-trips; under load this is the classic 'works on my machine, dies in production' bug.",
                    "Fetch once outside the loop (one IN query / batch call), then map results in memory.",
                    hit, 12, 3)
            nxt = next((w for w in window if w.strip()), "")
            if nxt and _LOOP_RX.search(nxt.strip()) and (len(nxt) - len(nxt.lstrip())) > (len(line) - len(line.lstrip())):
                add("nested-loop", "info",
                    "Nested loops over collections",
                    "Nested iteration grows quadratically - fine for 10 items, a hang waiting for 10,000. Worth a second look.",
                    "If the inner loop searches the same collection, build a lookup dict/set first.",
                    i, 5, 1)
            if not _is_test_rel(rel):
                ser_rx = re.compile(r"\bJSON\.(?:parse|stringify)\s*\(|\bjson\.(?:loads|dumps)\s*\(")
                if any(ser_rx.search(w) for w in window):
                    _hi = next(j for j in range(i + 1, min(i + 5, len(lines))) if ser_rx.search(lines[j]))
                    add("loop-serialize", "low",
                        "JSON serialisation inside a loop",
                        "Parsing/stringifying every item re-does the same CPU work per row; batch it or parse once outside the loop.",
                        "Move JSON.parse/stringify outside the loop, or process the whole batch in one call.",
                        _hi, 5, 2)
                re_rx = re.compile(r"new\s+RegExp\s*\(|\bre\.compile\s*\(")
                if any(re_rx.search(w) for w in window):
                    _hj = next(j for j in range(i + 1, min(i + 5, len(lines))) if re_rx.search(lines[j]))
                    add("loop-regex-compile", "low",
                        "Regex compiled inside a loop",
                        "Compiling the same pattern on every iteration burns CPU and can dominate hot paths.",
                        "Compile the pattern once, outside the loop.",
                        _hj, 6, 2)
                cat_rx = re.compile(r"\b[A-Za-z_$][\w$]*?(?i:str|text|html|out|acc|result|buffer|content|markup|body)[\w$]*\s*\+=")
                if any(cat_rx.search(w) for w in window):
                    _hk = next(j for j in range(i + 1, min(i + 5, len(lines))) if cat_rx.search(lines[j]))
                    add("loop-concat", "info",
                        "String building by repeated concatenation in a loop",
                        "Repeated += on strings copies the accumulated text each time - quadratic behaviour on long outputs.",
                        "Collect parts in a list and join once, or use a template/builder.",
                        _hk, 3, 2)
        for rx, title in _UNBOUNDED_RX:
            if rx.search(line) and "LIMIT" not in line.upper() and "limit" not in line:
                add("unbounded", "low", title,
                    "Reading the whole table/collection into memory grows until it does not fit - and takes every other request down with it.",
                    "Paginate or limit the result, and select only the columns you need.",
                    i, 8, 3)
        if suffix == ".py" and _WHOLE_READ_RX.search(line):
            add("whole-read", "low", "Whole file read into memory",
                "Reading an entire file without a size cap loads it all into RAM; a large upload becomes an outage.",
                "Stream the file in chunks, or bound the read with an explicit size.",
                i, 6, 2)
        if suffix in _JS_EXTS and _SYNC_JS_RX.search(line):
            add("sync-block", "low", "Blocking synchronous call in shipped code",
                "Sync file/process calls freeze the whole Node event loop - every other user's request waits behind this one.",
                "Use the async equivalents in request handlers; reserve sync calls for startup scripts.",
                i, 8, 2)
        if is_server_py and re.search(r"\btime\.sleep\s*\(", line):
            add("sync-block", "low", "time.sleep inside server code",
                "Sleeping in a request handler ties up a worker for the duration; under load workers exhaust and the app stalls.",
                "Move waits to a background job/queue, or use async sleep in async handlers.",
                i, 8, 2)
        if _POLL_RX.search(line):
            add("polling", "info", "setInterval polling loop",
                "Fixed-interval polling hammers the server and drains batteries/clients even when nothing changes.",
                "Prefer push (websockets/SSE), or poll with backoff and jitter only when the tab/view is active.",
                i, 5, 2)
        if re.search(r"\bwhile\s*\(\s*(?:true|1)\s*\)", stripped) or re.match(r"while\s+(?:True|1)\s*:\s*$", stripped):
            _body = [w.strip() for w in lines[i + 1:i + 4] if w.strip()]
            _busy = not _body or _body[0] in ("pass", "continue") or not any(
                re.search(r"\b(?:sleep|await|fetch|query|execute|read|write|send|recv|poll|select)\b", w) for w in _body)
            if _busy and not _is_test_rel(rel):
                add("busy-wait", "low", "Busy-wait loop with no sleep or I/O",
                    "A while(true) with nothing to wait on spins a CPU core at 100% doing nothing.",
                    "Block on an event/queue/timer with backoff instead of spinning.",
                    i, 8, 1)
        if suffix in _JS_EXTS and re.search(r"\.(?:arrayBuffer|blob)\s*\(", line):
            add("whole-read", "low", "Whole response buffered into memory",
                "arrayBuffer()/blob() loads the entire response before you touch any of it; large payloads blow up memory.",
                "Stream the response body and process it in chunks.",
                i, 6, 2)
        if re.search(r"(?i)\bretr(y|ies)\b|for\s+attempt\s+in|attempts?\s*[:=]\s*\d|maxRetries", line):
            _win = "\n".join(lines[i:i + 5])
            if not re.search(r"(?i)sleep|backoff|delay|setTimeout|wait\s*\(", _win):
                add("retry-without-backoff", "low", "Retry loop with no backoff or delay",
                    "Retrying immediately (or in a tight loop) hammers the failing dependency, turns a blip into a self-inflicted outage, and can worsen the exact condition that caused the failure.",
                    "Add exponential backoff with jitter and a max attempt count; fail fast on non-retryable errors.",
                    i, 6, 3)
        if (is_server_py or suffix in _JS_EXTS) and re.search(r"\bsend_mail\s*\(|smtplib\.SMTP|\.sendMail\s*\(", line) and not _is_test_rel(rel):
            add("blocking-io-in-handler", "low", "Mail sent inline in request-handling code",
                "Sending mail synchronously inside a handler ties up a worker for the SMTP round-trip (often seconds) and couples user-facing latency to a third party's speed.",
                "Queue the message and send it from a worker; return to the user immediately.",
                i, 4, 3)
        for rx in _REGEX_BOMB_RX:
            if rx.search(line):
                add("regex-bomb", "low", "Regex with nested quantifiers",
                    "Patterns like (a+)+ can take exponential time on crafted input - a one-request CPU denial of service.",
                    "Rewrite without nested quantifiers; test the pattern against long near-matching strings.",
                    i, 8, 1)
    # ---- file-level checks: async discipline, HTTP timeouts, JSON guards,
    # and test-only branches leaking into shipped code --------------------
    if suffix in _JS_EXTS or suffix == ".py":
        async_names: set[str] = set()
        if suffix in _JS_EXTS:
            async_names.update(re.findall(r"async\s+function\s+([A-Za-z_$][\w$]*)", text))
            async_names.update(re.findall(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*async\b", text))
            async_names.update(re.findall(r"([A-Za-z_$][\w$]*)\s*[:=]\s*async\s*(?:function\b|\()", text))
        else:
            async_names.update(re.findall(r"^\s*async\s+def\s+(\w+)", text, re.M))
        depths: list[int] = []
        if suffix in _JS_EXTS:
            _d = 0
            for _ln in lines:
                depths.append(_d)
                _d += _ln.count("{") - _ln.count("}")
        for name in async_names:
            call_rx = re.compile(r"(?<![\w$.])" + re.escape(name) + r"\s*\(")
            def_rx = re.compile(r"(?:async\s+(?:function|def)\s+" + re.escape(name) + r"\b|(?:const|let|var)\s+"
                                + re.escape(name) + r"\s*=|^\s*" + re.escape(name) + r"\s*[:=]\s*async\b)")
            for i, line in enumerate(lines):
                if def_rx.search(line):
                    continue
                if suffix in _JS_EXTS:
                    if depths[i] == 0:  # top-level entrypoint invocation, not a dropped promise
                        continue
                elif not line[:1].isspace():  # module-level call in Python: bootstrap, not fire-and-forget
                    continue
                if suffix == ".py" and ("create_task" in line or "ensure_future" in line):
                    continue
                f = call_rx.search(line)
                if not f:
                    continue
                prefix = line[:f.start()]
                if "await" in prefix or re.search(r"\breturn\b[^=]*$", prefix):
                    continue
                if suffix in _JS_EXTS and ".catch(" in line[f.end():]:
                    continue
                add("async-unawaited", "medium",
                    "Async function called without await/catch (fire-and-forget)",
                    f"'{name}' is async but this call is neither awaited nor rejection-handled: its errors vanish, its completion races the rest of the flow, and failures surface far from the cause.",
                    "Await the call, return its promise, or attach .catch(...) / schedule it explicitly as a background task.",
                    i, 10, 6)
        if suffix == ".py":
            for i, line in enumerate(lines):
                if re.search(r"\brequests\.(?:get|post|put|delete|patch|head|options|request)\s*\(", line) \
                        or re.search(r"\burlopen\s*\(", line):
                    window = "\n".join(lines[i:i + 4])
                    if "timeout" not in window:
                        add("request-no-timeout", "medium",
                            "Outbound HTTP request with no timeout",
                            "A request with no timeout can hang forever on a slow or dead peer, tying up the worker/connection indefinitely — one bad upstream becomes an outage.",
                            "Pass timeout=... (connect and read deadlines) to every outbound HTTP call.",
                            i, 10, 4)
        elif suffix in _JS_EXTS:
            for i, line in enumerate(lines):
                if re.search(r"\bfetch\s*\(", line):
                    window = "\n".join(lines[i:i + 3])
                    if "AbortSignal" not in window and "timeout" not in window.lower() and "signal" not in window:
                        add("request-no-timeout", "medium",
                            "fetch() with no timeout/abort signal",
                            "A fetch with no AbortSignal timeout can hang forever on a slow or dead peer, freezing the awaiting flow indefinitely.",
                            "Pass { signal: AbortSignal.timeout(ms) } (or an AbortController) to every fetch.",
                            i, 10, 4)
        if suffix in _JS_EXTS:
            parse_hits = [i for i, line in enumerate(lines) if "JSON.parse(" in line]
            if len(parse_hits) >= 2:
                add("unguarded-json-parse", "low",
                    "Repeated JSON.parse with no visible guard",
                    "JSON.parse throws on malformed input; several unguarded parses mean one bad payload crashes the flow instead of degrading gracefully.",
                    "Wrap parses in try/catch (or a safe-parse helper) and validate the shape before use.",
                    parse_hits[0], 6, 2)
        elif suffix == ".py":
            loads_hits = [i for i, line in enumerate(lines) if re.search(r"\bjson\.loads\s*\(", line)]
            if len(loads_hits) >= 3:
                add("unguarded-json-parse", "low",
                    "Repeated json.loads with no visible guard",
                    "json.loads raises on malformed input; many unguarded loads mean one bad payload crashes the request instead of returning a clean error.",
                    "Parse inside try/except that returns a proper client error, and validate fields after parsing.",
                    loads_hits[0], 6, 2)
        for i, line in enumerate(lines):
            env_hit = False
            if suffix in _JS_EXTS:
                env_hit = bool(re.search(r"process\.env\.[A-Za-z_$][\w$]*(TEST|MOCK|FAKE|STUB|SANDBOX)", line, re.I))
            elif suffix == ".py":
                env_hit = bool(re.search(r"(?:environ(?:\.get)?|getenv)\s*\(\s*[\"'][^\"']*(TEST|MOCK|FAKE|STUB)", line, re.I)) \
                    or bool(re.search(r"^\s*(?:import|from)\s+((?:unittest\.)?mock|faker)\b", line))
            if env_hit:
                add("test-env-branches", "medium",
                    "Test/mock environment branches in shipped code",
                    "Code paths keyed to test/mock env vars in production files mean behaviour differs between environments, and a leaked env var can silently switch real users onto fake data or stub logic.",
                    "Keep test doubles in test code; configure real behaviour with ordinary settings, and fail loudly on unknown environments.",
                    i, 12, 4)
    # ---- wave 8: pressure behaviour (pooling, shutdown) ----------------
    if suffix in _JS_EXTS:
        _conns = len(re.findall(r"\bcreateConnection\s*\(", text))
        if _conns >= 2 and "createPool" not in text:
            add("no-connection-pooling", "low",
                "Fresh DB connections per call site, no pool in the file",
                "Each createConnection opens a new TCP+auth handshake; under load this exhausts connections and adds latency to every query. No pool is created in this file.",
                "Create one pool at startup (createPool with a sane connection limit) and run all queries through it.",
                next((i for i, l in enumerate(lines) if "createConnection" in l), 0), 8, 2)
    elif suffix == ".py":
        _conns = len(re.findall(r"\b(?:sqlite3\.connect|psycopg2\.connect|pymysql\.connect)\s*\(", text))
        if _conns >= 2:
            add("no-connection-pooling", "low",
                "Fresh DB connections per call site, no pool in the file",
                "Repeated connect() calls with no pooling in sight mean a new connection per use — under concurrency this exhausts the database and slows every request.",
                "Reuse one pooled connection (or SQLAlchemy's engine pool) instead of connecting per operation.",
                next((i for i, l in enumerate(lines) if ".connect(" in l), 0), 8, 2)
    if re.search(r"\.listen\s*\(|app\.run\s*\(|uvicorn\.run\s*\(", text) \
            and not re.search(r"SIGTERM|SIGINT|graceful|signal\.signal|process\.on\(\s*['\"]exit", text):
        add("missing-graceful-shutdown", "low",
            "Server starts here but no graceful-shutdown handling was found",
            "Without SIGTERM/SIGINT handling the process is killed mid-request on every deploy or scale-in: in-flight requests fail and connections drop ungracefully.",
            "Handle SIGTERM: stop accepting new requests, drain in-flight ones with a timeout, then close pools.",
            next((i for i, l in enumerate(lines) if re.search(r"\.listen\s*\(|app\.run\s*\(|uvicorn\.run\s*\(", l)), 0), 4, 2)
    return out


def _health(root: Path, names: set[str], has_manifest: bool, code_files: int, largest_rel: str, largest_line: str):
    """Project-health subscore from filesystem facts (no source reading)."""
    score = 0
    present: list[str] = []
    missing: list[tuple[str, int]] = []
    def item(ok: bool, label: str, points: int):
        nonlocal score
        if ok:
            score += points
            present.append(label)
        else:
            missing.append((label, points))
    item(bool(names & _LOCKFILES), "lockfile (reproducible installs)", 20)
    item(any(".github/workflows" in n or n in {".gitlab-ci.yml", "jenkinsfile",
                                                "azure-pipelines.yml", ".circleci/config.yml"} for n in names),
         "CI pipeline configuration", 20)
    item(any(n.startswith("readme") for n in names), "README with setup/run instructions", 15)
    item(bool(names & _ENV_EXAMPLES), ".env.example documenting required variables", 10)
    item(".gitignore" in names, ".gitignore keeping secrets/junk out of the repo", 10)
    item(any(n in {".github/dependabot.yml", "dependabot.yml", ".dependabot/config.yml", ".github/renovate.json", "renovate.json", ".pre-commit-config.yaml"} for n in names),
         "update automation (Dependabot/Renovate/pre-commit)", 10)
    item(any(n.startswith(("changelog", "changes", "history", "contributing")) for n in names),
         "CHANGELOG or CONTRIBUTING notes", 10)
    item(any(n == "dockerfile" or n.startswith("dockerfile.") or n in {".nvmrc", ".python-version", ".tool-versions"} for n in names),
         "pinned runtime (Dockerfile/.nvmrc/.python-version)", 5)
    signals = []
    if has_manifest and not (names & _LOCKFILES):
        signals.append(_sig("missing-lockfile", "low",
                            "No lockfile - installs are not reproducible",
                            "Without a lockfile every machine resolves different dependency versions; 'works here' bugs and surprise breakage follow.",
                            "Generate and commit the lockfile (package-lock.json, poetry.lock, go.sum, ...).",
                            largest_rel, 1, "", 0))
    if code_files >= 5 and not any(".github/workflows" in n or n in {".gitlab-ci.yml", "jenkinsfile"} for n in names):
        signals.append(_sig("missing-ci", "info",
                            "No CI configuration found",
                            "Nothing automatically builds or tests this project on change, so breakage is found by users first.",
                            "Add a small CI workflow that installs from the lockfile and runs the test suite.",
                            largest_rel, 1, "", 0))
    if has_manifest and not any(n in {".github/dependabot.yml", "dependabot.yml", ".dependabot/config.yml", ".github/renovate.json", "renovate.json", ".pre-commit-config.yaml"} for n in names):
        signals.append(_sig("missing-update-automation", "info",
                            "No dependency-update automation found",
                            "Without Dependabot/Renovate or a pre-commit hook, dependency bumps and basic hygiene checks rely on someone remembering.",
                            "Add Dependabot/Renovate for dependency PRs and a small pre-commit config for formatting/lint/secrets.",
                            largest_rel, 1, "", 0))
    return min(100, score), present, signals


def review(root: str | Path | None) -> dict:
    """Run the test & performance review over the source tree at ``root``."""
    if root is None:
        return {"available": False, "files_examined": 0, "score": None,
                "subscores": {}, "signals": [], "note": "No source tree is attached to this scan."}
    root = Path(root)
    if not root.is_dir():
        return {"available": False, "files_examined": 0, "score": None,
                "subscores": {}, "signals": [], "note": "The uploaded source is not available for a test review."}

    code_files = 0
    test_files = 0
    total_lines = 0
    cases = asserts = skipped = trivial = 0
    sleeps = networks = snapshots = body_mentions = 0
    boots = flushes = clocks = route_mentions = 0
    perf_signals: list[dict] = []
    server_seen = False
    route_paths = 0
    health_seen = False
    largest_rel, largest_lines, largest_first = "", 0, ""
    _files, names = _collect(root)
    for path in _files:
        suffix = path.suffix.lower()
        if suffix not in _CODE_EXTS and path.name not in {"Dockerfile", "Makefile"}:
            continue
        text = local_engine.read_text(path)
        if not text:
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        lines = text.splitlines()
        total_lines += len(lines)
        if len(lines) > largest_lines:
            largest_rel, largest_lines = rel, len(lines)
            largest_first = lines[0].strip() if lines else ""
        if _is_test_rel(rel):
            test_files += 1
            cases += _count(_CASE_RX, text)
            asserts += _count(_ASSERT_RX, text)
            skipped += len(_SKIP_RX.findall(text))
            trivial += len(_TRIVIAL_RX.findall(text))
            sleeps += len(re.findall(r"\btime\.sleep\s*\(|\bsleep\s*\(\s*\d|\bsetTimeout\s*\(", text))
            networks += len(re.findall(r"\brequests\.(?:get|post|put|delete|request)\s*\(|\bfetch\s*\(|\baxios\.|\burlopen\s*\(", text))
            snapshots += len(re.findall(r"toMatch(?:Inline)?Snapshot|assertMatchSnapshot|matchSnapshot", text))
            body_mentions += len(re.findall(r"\.body\b|response\.json|\.json\(\)|textContent", text))
            boots += len(re.findall(r"subprocess\.(?:Popen|run)\s*\([^)]*(?:uvicorn|flask|gunicorn|runserver|node\s+server)|uvicorn\.run\s*\(|createServer\s*\(", text))
            flushes += len(re.findall(r"\.objects\.all\(\)\.delete\(\)|deleteMany\s*\(|flushdb|TRUNCATE\s+TABLE|\.flush\s*\(", text))
            clocks += len(re.findall(r"datetime\.now\s*\(|date\.today\s*\(|Date\.now\s*\(|new Date\s*\(\s*\)", text))
            route_mentions += len(re.findall(r"['\"]/(?:api|auth|users|orders|login|register|payments|admin|checkout|health)\b", text))
        else:
            code_files += 1
            perf_signals.extend(_perf_signals(rel, text, suffix, lines))
            if re.search(r"\.listen\s*\(|@app\.|FastAPI\s*\(|Flask\s*\(|app\.run\s*\(|createServer\s*\(|uvicorn", text):
                server_seen = True
            route_paths += len(re.findall(r"@(?:app|router)\.(?:get|post|put|delete|patch|route)\b|\bapp\.(?:get|post|put|delete|use|all)\s*\(|\brouter\.(?:get|post|put|delete|use)\s*\(", text))
            if re.search(r"(?i)['\"]/(health|ready|healthz|readyz|livez)\b|health[_-]?check|actuator/health", text):
                health_seen = True

    signals: list[dict] = list(perf_signals)
    if server_seen and not health_seen and code_files >= 3:
        signals.append(_sig("no-health-endpoint", "low",
                            "No health/readiness endpoint found anywhere in the upload",
                            "Server code was found but no /health, /ready or equivalent probe route exists in any examined file; orchestrators cannot tell a hung instance from a healthy one, so bad instances stay in rotation.",
                            "Add a lightweight /health (liveness) and /ready (readiness incl. dependency checks) endpoint.",
                            largest_rel, 1, "", 0))

    # ---- tests subscore ----
    if code_files <= 2 and total_lines < 80:
        tests_score = None
    elif test_files == 0:
        tests_score = 0
        signals.append(_sig("no-tests", "medium",
                            "No automated tests found in this upload",
                            f"Examined {code_files} source file(s) and found no test files. Untested code ships every regression straight to users.",
                            "Add a test suite (unit tests for logic, a few end-to-end tests for critical flows like login and payment).",
                            largest_rel, 1, "", 0))
    else:
        present = min(100.0, 250.0 * test_files / max(1, code_files))
        density = min(100.0, 25.0 * cases / max(1, code_files))
        assert_ratio = min(100.0, 60.0 * asserts / max(1, cases)) if cases else 0.0
        base = 0.4 * present + 0.3 * density + 0.3 * assert_ratio
        skip_pen = min(25.0, 100.0 * skipped / max(1, cases)) if cases else 0.0
        trivial_pen = min(15.0, 50.0 * trivial / max(1, cases)) if cases else 0.0
        tests_score = max(0, min(100, round(base - skip_pen - trivial_pen)))
        if cases == 0:
            signals.append(_sig("empty-test-files", "medium",
                                "Test files contain no recognisable test cases",
                                "Files that look like tests exist, but no test functions were found in them - they cannot be protecting anything.",
                                "Write real test cases with assertions for the behaviours that matter.",
                                largest_rel, 1, "", 0))
        elif asserts == 0:
            signals.append(_sig("assert-free-tests", "medium",
                                "Tests make no assertions",
                                f"{cases} test case(s) found but no assertions - tests that cannot fail only pretend to test.",
                                "Assert the observable outcomes (status, values, side effects) in every test.",
                                largest_rel, 1, "", 0))
        if skipped >= 3:
            signals.append(_sig("skipped-tests", "low",
                                f"{skipped} test(s) are skipped or marked expected-fail",
                                "Skipped tests are untested code paths wearing a green badge.",
                                "Fix or delete skipped tests; each one is a promise nobody is keeping.",
                                largest_rel, 1, "", 0))
        if trivial >= 1:
            signals.append(_sig("trivial-tests", "low",
                                "Trivial always-true assertions found in tests",
                                "Assertions like 'assert True' pass no matter what the code does and inflate the test count.",
                                "Replace placeholder assertions with checks of real behaviour.",
                                largest_rel, 1, "", 0))

        if sleeps >= 2:
            signals.append(_sig("sleep-in-tests", "low",
                                f"{sleeps} sleep/wait call(s) inside tests",
                                "Tests that sleep are slow and flaky - they wait fixed times instead of waiting for a condition, then fail randomly under load.",
                                "Poll for the expected condition with a timeout, or use fake timers/clocks.",
                                largest_rel, 1, "", 0))
        if networks >= 2:
            signals.append(_sig("network-in-tests", "low",
                                f"{networks} real-network call(s) inside tests",
                                "Tests calling live URLs depend on the network and third parties; they flake in CI and teach nothing about your own logic.",
                                "Mock the transport layer; reserve live calls for a tiny smoke suite.",
                                largest_rel, 1, "", 0))
        if cases >= 4 and snapshots >= max(2, int(cases * 0.6)):
            signals.append(_sig("snapshot-heavy-tests", "low",
                                "Most assertions are snapshots",
                                "Snapshot tests mostly record whatever the code did today - they catch accidents, not wrong behaviour, and invite blind --update fixes.",
                                "Replace key snapshots with explicit assertions on the values that matter.",
                                largest_rel, 1, "", 0))
        if cases >= 3 and asserts > 0 and body_mentions == 0:
            signals.append(_sig("status-only-assertions", "info",
                                "Tests never assert on response bodies/values",
                                "Assertions only check that things ran (status/truthiness) without verifying returned data - whole classes of bugs sail through green.",
                                "Assert on payloads and side effects, not just status codes.",
                                largest_rel, 1, "", 0))
        if route_paths >= 2 and test_files >= 1 and route_mentions == 0:
            signals.append(_sig("routes-untested", "medium",
                                "Tests never call the routes the app exposes",
                                f"{route_paths} route registrations were found in the app code, but no test references an API path - endpoints can break without a single red test.",
                                "Exercise each route (or at least each critical one: auth, payments, data) from the test suite.",
                                largest_rel, 1, "", 0))
        if boots >= 1:
            signals.append(_sig("server-boot-in-tests", "low",
                                f"{boots} server-boot call(s) inside tests",
                                "Booting a real server per test module is slow, port-flaky and usually unnecessary; most suites can exercise the app in-process.",
                                "Use an in-process test client; reserve real server boots for a small smoke suite.",
                                largest_rel, 1, "", 0))
        if flushes >= 1:
            signals.append(_sig("database-flush-in-tests", "medium",
                                f"{flushes} whole-database flush/delete call(s) inside tests",
                                "Tests that truncate or delete everything are order-coupled, and will destroy real data if ever pointed at the wrong database.",
                                "Isolate data per test (factories/transactions) and guard any flush behind an explicit test-environment check.",
                                largest_rel, 1, "", 0))
        if clocks >= 2:
            signals.append(_sig("clock-dependent-tests", "low",
                                f"{clocks} live-clock call(s) inside tests",
                                "Assertions built on datetime.now()/Date.now() flip results at midnight, month ends and leap days - classic intermittent CI failures.",
                                "Inject or freeze the clock in tests instead of reading the live one.",
                                largest_rel, 1, "", 0))

    # ---- performance subscore ----
    if code_files == 0:
        perf_score = None
    else:
        caps = {"loop-io": 36, "unbounded": 24, "sync-block": 20, "polling": 10,
                "nested-loop": 10, "regex-bomb": 8, "whole-read": 12,
                "loop-serialize": 10, "loop-regex-compile": 12, "loop-concat": 6,
                "busy-wait": 8, "async-unawaited": 30,
                "request-no-timeout": 20, "unguarded-json-parse": 12,
                "test-env-branches": 24, "retry-without-backoff": 12,
                "blocking-io-in-handler": 8, "no-connection-pooling": 16,
                "missing-graceful-shutdown": 8}
        spent: dict[str, int] = {}
        for s in perf_signals:
            spent[s["type"]] = min(caps.get(s["type"], 0), spent.get(s["type"], 0) + s["cost"])
        perf_score = max(0, 100 - sum(spent.values()))

    # ---- health subscore ----
    has_manifest = bool(names & _MANIFESTS)
    health_score, health_present, health_signals = _health(root, names, has_manifest, code_files, largest_rel, largest_first)
    signals.extend(health_signals)

    subscores: dict[str, int | None] = {"tests": tests_score, "performance": perf_score, "health": health_score}
    weights = {"tests": 0.45, "performance": 0.35, "health": 0.20}
    parts = {k: float(v) for k, v in subscores.items() if v is not None}
    if parts:
        total_w = sum(weights[k] for k in parts)
        score = max(0, min(100, round(sum(parts[k] * weights[k] for k in parts) / total_w)))
    else:
        score = None

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    signals.sort(key=lambda s: (sev_rank.get(s["severity"], 5), s["file"], s["line"]))
    return {
        "available": True,
        "files_examined": code_files + test_files,
        "code_files": code_files,
        "test_files": test_files,
        "test_cases": cases,
        "lines": total_lines,
        "score": score,
        "subscores": subscores,
        "health_present": health_present,
        "signals": signals[:30],
    }
