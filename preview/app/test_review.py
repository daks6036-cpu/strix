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

    # ---- wave 21: vacuous tests (assert-True / empty bodies) ----
    _w21_assert_true = 0
    _w21_empty_tests = 0
    _w21_first_rel = ""
    for _path in _files:
        if _path.suffix.lower() not in _CODE_EXTS:
            continue
        _text = local_engine.read_text(_path)
        if not _text:
            continue
        try:
            _rel = _path.relative_to(root).as_posix()
        except ValueError:
            _rel = _path.name
        _hits = len(re.findall(r"(?m)^\s*assert\s+True\b", _text))
        _hits += len(re.findall(r"def\s+test_\w+\s*\([^)]*\):\s*\n\s*pass\b", _text))
        if _hits:
            _w21_assert_true += _hits
            _w21_first_rel = _w21_first_rel or _rel
    if _w21_assert_true >= 1:
        signals.append(_sig("vacuous-test", "medium",
                            "Tests that assert nothing (assert True / empty bodies)",
                            f"{_w21_assert_true} vacuous test(s) found (first in {_w21_first_rel}). A test that only asserts True — or has an empty body — passes forever and proves nothing; it inflates coverage while bugs sail through.",
                            "Delete vacuous tests or make them assert on real behaviour (returned data, side effects, error cases).",
                            _w21_first_rel or largest_rel, 1, "", 0))

    # ---- wave 23: retry-masking + snapshot-heavy suites ----
    _w23_rel = ""
    _w23_hits = 0
    for _path23 in _files:
        try:
            _rel23 = _path23.relative_to(root).as_posix()
        except ValueError:
            _rel23 = _path23.name
        _nm23 = _path23.name.lower()
        _is_cfg23 = bool(re.search(r"(jest|vitest|playwright|cypress)", _nm23)) and "config" in _nm23
        if not _is_test_rel(_rel23) and not _is_cfg23:
            continue
        _text23 = local_engine.read_text(_path23)
        if not _text23:
            continue
        _h23 = len(re.findall(r"(?i)\bretries\s*[:=]\s*['\"]?\d*[1-9]\d*|rerunfailures|flaky\s*=\s*true|--retries\b", _text23))
        if _h23:
            _w23_hits += _h23
            _w23_rel = _w23_rel or _rel23
    if _w23_hits >= 1:
        signals.append(_sig("retry-masking", "medium",
                            "Tests are configured to retry failures away",
                            f"{_w23_hits} retry setting(s) found (first in {_w23_rel}). A suite that re-runs failing tests until they pass trades a red build for silent flakiness — real bugs get retried into hiding.",
                            "Keep retries at zero in CI; fix the flake (shared state, timing, ordering) instead of masking it.",
                            _w23_rel or largest_rel, 1, "", 0))

    # ---- wave 24: mega test files ----
    _w24_mega_rel = ""
    _w24_mega_lines = 0
    for _path24 in _files:
        try:
            _rel24 = _path24.relative_to(root).as_posix()
        except ValueError:
            _rel24 = _path24.name
        if not _is_test_rel(_rel24):
            continue
        _text24 = local_engine.read_text(_path24)
        if not _text24:
            continue
        _lines24 = _text24.count("\n") + 1
        if _lines24 > _w24_mega_lines:
            _w24_mega_lines = _lines24
            _w24_mega_rel = _rel24
    if _w24_mega_lines > 800:
        signals.append(_sig("mega-test-file", "low",
                            "One giant test file carries the suite",
                            f"{_w24_mega_rel} runs past 800 lines ({_w24_mega_lines}). Mega-files slow every edit, hide ordering coupling and make failures hard to locate.",
                            "Split by behaviour/unit under test; share builders via fixtures instead of copying setup.",
                            _w24_mega_rel or largest_rel, 1, "", 0))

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

    signals.extend(_wave13_test_signals(root))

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
        "signals": signals[:80],
    }


# ---------------------------------------------------------------------------
# Wave 13: fifty professional-QA signals (Loop goes beyond counting tests —
# it audits assertion quality, coverage of error/auth/validation paths,
# determinism, and fixture hygiene the way a senior QA engineer reviews a
# suite). Entries use the module's _sig shape; cost stays 0 so the existing
# subscore maths is untouched — these surface as findings.
_W13_TEST_RE = re.compile(r"(?i)(test_|_test\.|/tests?/|__tests__|/spec/|conftest|fixture)")


def _w13_is_test(rel: str) -> bool:
    return bool(_W13_TEST_RE.search(rel.replace(chr(92), "/")))


def _w13_line_of(text: str, pattern: str) -> int:
    try:
        m = re.search(pattern, text, re.I)
    except re.error:
        return 1
    return text.count("\n", 0, m.start()) + 1 if m else 1


def _wave13_test_signals(root) -> list[dict]:
    out: list[dict] = []

    def add(stype, sev, title, detail, remediation, rel, text, pattern):
        out.append(_sig(stype, sev, title, detail, remediation, rel,
                        _w13_line_of(text, pattern) if pattern else 1,
                        (text.splitlines()[_w13_line_of(text, pattern) - 1].strip()[:160]
                         if pattern and text.splitlines() else ""), 0))

    try:
        all_files, _names = _collect(root)
    except Exception:  # noqa: BLE001
        return out
    tests: list[tuple[str, str]] = []
    app_texts: list[tuple[str, str]] = []
    for path in all_files:
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        suffix = path.suffix.lower()
        if suffix not in _CODE_EXTS and path.name not in {"Dockerfile", "Makefile"}:
            continue
        text = local_engine.read_text(path)
        if not text:
            continue
        (tests if _w13_is_test(rel) else app_texts).append((rel, text))
    if not tests:
        return out
    app_blob = "\n".join(t for _r, t in app_texts)
    suite = "\n".join(t for _r, t in tests)
    has_app = bool(app_texts)

    total_cases = 0
    total_asserts = 0
    for rel, text in tests:
        cases = len(re.findall(r"(?m)^\s*(?:async\s+)?def\s+test_|^\s*(?:it|test)\s*\(", text))
        asserts = len(re.findall(r"\bassert\b|expect\(|assert[A-Z]", text))
        total_cases += cases
        total_asserts += asserts
        low = rel.lower()

        def cnt(pat, flags=re.I):
            try:
                return len(re.findall(pat, text, flags))
            except re.error:
                return 0

        # ---- per-file assertion quality ----
        if cnt(r"assertTrue\s*\([^)]*is\s+not\s+None|assert\s+\w+\s+is\s+not\s+None"):
            add("assert-true-not-none", "medium", "Assertions only check 'is not None'",
                "assertTrue(x is not None) proves an object exists, not that it is right; the values inside can be garbage.",
                "Assert on the fields/values that matter, not mere existence.", rel, text,
                r"assertTrue\s*\([^)]*is\s+not\s+None|assert\s+\w+\s+is\s+not\s+None")
        if cases >= 3 and asserts and cnt(r"assert\s+len\(|assertEqual\s*\(\s*len\(|expect\([^)]*\)\.toHaveLength") >= max(2, asserts // 2):
            add("assert-len-only", "low", "Most assertions only check lengths",
                "Length-only assertions pass with wrong content of the right size (wrong user, wrong ids, wrong order).",
                "Assert on content/identity, with length as a secondary check.", rel, text,
                r"assert\s+len\(|assertEqual\s*\(\s*len\(|toHaveLength")
        if cases >= 2 and asserts == 0:
            add("tests-without-asserts-wave13", "high", "Test cases with no assertions at all",
                f"{cases} test case(s) in this file never assert anything — they can only fail by crashing.",
                "Assert on return values, state changes and side effects in every test.", rel, text,
                r"def\s+test_|^\s*(?:it|test)\s*\(")
        if cnt(r"^\s*#\s*(?:async\s+)?def\s+test_|^\s*#\s*assert\b|^\s*//\s*(?:it|test|describe)\("):
            add("commented-out-tests", "medium", "Tests commented out instead of deleted/fixed",
                "Commented-out tests rot silently; they are neither protection nor coverage, and they hide broken intent.",
                "Delete disabled tests or restore them fixed; track known-broken cases as tracked skips with reasons.", rel, text,
                r"^\s*#\s*(?:async\s+)?def\s+test_|^\s*#\s*assert\b")
        if cnt(r"flaky|rerun|retry.*test|@retry|pytest\.mark\.flaky|retries\s*[:=]"):
            add("flaky-test-markers", "medium", "Flaky-test markers/retries present",
                "Retries and flaky markers institutionalise nondeterminism; green-by-retry hides real race/order bugs.",
                "Fix the nondeterminism (isolation, clocks, async waits); delete retry wrappers.", rel, text,
                r"flaky|rerun|retry.*test|@retry")
        mocks = cnt(r"\bMock\b|\bmock\b|MagicMock|jest\.mock|vi\.mock|sinon\.|unittest\.mock|patch\(")
        if mocks >= 6 and asserts and mocks > asserts:
            add("mock-heavier-than-assertions", "medium", "Mocks outnumber assertions",
                f"This file arranges {mocks} mock(s) against {asserts} assertion(s) — the test mostly verifies its own stubs.",
                "Trim mocks to true boundaries (network, clock, external services); assert on real behaviour.", rel, text,
                r"\bMock\b|MagicMock|jest\.mock|patch\(")
        if cnt(r"https?://localhost:\d+|http://127\.0\.0\.1:\d+|localhost:\d{4,5}"):
            add("fixed-localhost-ports-in-tests", "medium", "Tests hardcode localhost ports/URLs",
                "Fixed ports collide with parallel runs and other services; hardcoded localhost bypasses client fixtures.",
                "Use in-process clients or ephemeral ports (port 0) bound by the fixture.", rel, text,
                r"https?://localhost:\d+|localhost:\d{4,5}")
        if cnt(r"sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY"):
            add("live-secrets-in-test-fixtures", "high", "Real-looking secret keys inside tests/fixtures",
                "Test fixtures containing live-format API keys/tokens are credential leaks with a test-suite alibi.",
                "Replace with obviously-fake test credentials; load real ones from env/secret manager in CI only.", rel, text,
                r"sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|PRIVATE KEY")
        personal = len(re.findall(r"[A-Za-z0-9._%+-]+@(?!example\.com|test\.|localhost)[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))
        if personal >= 3:
            add("real-personal-data-in-fixtures", "medium", "Real-looking personal emails in fixtures",
                f"{personal} non-example email addresses in test data: either they are real people's data in the repo, or fake data that looks real (both bad).",
                "Use example./test domains and clearly synthetic personas.", rel, text,
                r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        if cnt(r"wait_for\s*\(|waitUntil|poll|until\(\)|sleep\(|setTimeout|time\.sleep"):
            waits = cnt(r"wait_for\s*\(|waitUntil|sleep\(|time\.sleep")
            if waits >= 3:
                add("polling-waits-in-tests", "low", "Tests poll/sleep waiting for conditions",
                    f"{waits} sleep/poll waits in this file — slow, and still racy when the condition needs longer.",
                    "Wait on events/conditions with explicit timeouts (assertEventually-style helpers), not fixed sleeps.", rel, text,
                    r"wait_for\s*\(|waitUntil|sleep\(|time\.sleep")
        net_calls = cnt(r"requests\.(get|post|put|delete|patch)|httpx\.|urllib\.request|axios\.|fetch\(['\"]https?://|http\.get\(")
        mocked = cnt(r"responses\.|mock|patch\(|nock|msw|respx|httmock|wiremock")
        if net_calls and not mocked:
            add("network-not-mocked", "medium", "Tests make real network calls without mocking",
                "Live HTTP in tests depends on third parties and the network; failures will be environmental, not informative.",
                "Mock the transport (responses/msW/respx) or use an in-process client against the real app.", rel, text,
                r"requests\.(get|post|put|delete|patch)|httpx\.|axios\.|fetch\(['\"]https?://")
        prints = cnt(r"(?m)^\s*print\(|console\.log\(")
        if prints >= 3:
            add("debug-prints-in-tests", "low", "Debug printing inside tests",
                f"{prints} print/console.log call(s) in tests — output noise hides real failures in CI logs.",
                "Remove debug prints; use assertions or a proper test logger.", rel, text, r"print\(|console\.log\(")
        if cnt(r"\bpdb\b|breakpoint\(\)|debugger;|set_trace"):
            add("debugger-left-in-tests", "high", "Debugger breakpoints left in tests",
                "breakpoint()/pdb/debugger in test code hangs CI or silently no-ops locally; either way the suite is not running as intended.",
                "Remove all debugger entry points from tests.", rel, text, r"\bpdb\b|breakpoint\(\)|debugger;")
        if cnt(r"def\s+test_\d+\b|def\s+test_[a-z]\b|test_\d+\s*[:=]|it\(['\"]test \d"):
            add("generic-test-names", "low", "Tests named by number, not behaviour",
                "test_1/test_a names say nothing when they fail at 2am; the name should state the behaviour under test.",
                "Rename to describe behaviour: test_expired_token_returns_401.", rel, text,
                r"def\s+test_\d+\b|def\s+test_[a-z]\b")
        if cnt(r"datetime\.now\(\)|datetime\.today\(\)|new Date\(\)|Date\.now\(\)") and cnt(r"tzinfo|timezone|utcnow\(\)\.replace\(tzinfo|ZoneInfo"):
            pass  # timezone-aware usage present; the naive variant is flagged below
        elif cnt(r"datetime\.now\(\)|datetime\.today\(\)") and ".py" in low:
            add("timezone-naive-clock-in-tests", "medium", "Naive local datetimes used as 'now'",
                "datetime.now() without tzinfo makes assertions depend on the runner's timezone — green locally, red in CI.",
                "Use timezone-aware UTC now (datetime.now(timezone.utc)) or injected clocks.", rel, text,
                r"datetime\.now\(\)|datetime\.today\(\)")
        if cnt(r"\brandom\b|Math\.random|randint|shuffle\(") and not cnt(r"random\.seed|seed\s*[:=]|faker\.seed|Faker\.seed"):
            add("randomness-without-seed-in-tests", "medium", "Randomness in tests without a seed",
                "Unseeded random data makes failures unrepeatable: the failing input is gone when you re-run.",
                "Seed every RNG/faker (per-test seeds recorded on failure).", rel, text,
                r"\brandom\b|Math\.random|randint|shuffle\(")
        if cnt(r"Faker\(\)|faker\.(fake|name|email)") and not cnt(r"\.seed\(|seed\s*[:=]"):
            add("faker-without-seed", "low", "Faker used without seeding",
                "Unseeded Faker generates different data per run; failures cannot be reproduced from the report alone.",
                "Seed Faker instances and log the seed on failure.", rel, text, r"Faker\(\)|faker\.")
        if cnt(r"os\.environ|process\.env|getenv\(|env\[") and not cnt(r"monkeypatch|setenv|mock\.patch\.dict|patch\.dict|stubEnv|vi\.stubEnv"):
            add("environment-dependent-tests", "medium", "Tests read the ambient environment",
                "Tests that read process.env inherit CI machine state; missing variables become mystery failures.",
                "Inject env via fixtures/monkeypatch with explicit values per test.", rel, text,
                r"os\.environ|process\.env|getenv\(")
        if cnt(r"open\([^)]*['\"][wa]['\"]|\.write_text\(|writeFileSync|fs\.write"):
            add("filesystem-writes-in-tests", "medium", "Tests write files into the working tree",
                "Tests writing to cwd pollute the repo, race each other under parallelism, and can overwrite real files.",
                "Write only into per-test temp dirs (tmp_path/tmpdir fixtures).", rel, text,
                r"open\([^)]*['\"][wa]['\"]|\.write_text\(|writeFileSync")
        if cnt(r"(?m)^\s*global\s+\w+"):
            add("global-mutable-state-in-tests", "medium", "Tests mutate module-level globals",
                "Module-global mutation leaks state between tests; order of execution changes outcomes.",
                "Prefer fixtures with fresh state per test; reset globals in teardown if unavoidable.", rel, text,
                r"global\s+\w+")
        setups = cnt(r"def\s+setUp\b|def\s+setUpClass|beforeEach|beforeAll|setup\s*=") 
        teardowns = cnt(r"def\s+tearDown|afterEach|afterAll|teardown\s*=")
        if setups and not teardowns:
            add("setup-without-teardown", "low", "setUp with no matching tearDown",
                "Setup that allocates (files, servers, DB rows) without teardown leaks state into neighbouring tests.",
                "Pair every allocation in setUp with cleanup in tearDown/fixture finalizers.", rel, text,
                r"def\s+setUp\b|beforeEach|beforeAll")
        if cnt(r"(?:[A-Za-z0-9+/]{120,}={0,2}\s*$)|b[\"'][A-Za-z0-9+/=]{200,}"):
            add("large-embedded-fixture-blobs", "low", "Large embedded fixture blobs in test source",
                "Huge base64/string blobs in test files bloat diffs and hide what the fixture actually is.",
                "Store fixtures as files with descriptive names; keep test code readable.", rel, text,
                r"[A-Za-z0-9+/]{120,}={0,2}")
        if cnt(r"(?m)^\s*(?:@pytest\.mark\.skip\b(?!\s*\(|\s*=)|\.skip\(\))") or cnt(r"@pytest\.mark\.skip\s*$|it\.skip\(['\"][^'\"]*['\"]\)"):
            add("skips-without-reasons", "low", "Skipped tests without a recorded reason",
                "Bare skips rot: nobody knows why the test is off or when it may return.",
                "Give every skip a reason and a tracking issue; prefer xfail(strict) for known bugs.", rel, text,
                r"mark\.skip|\.skip\(")
        if cnt(r"xfail") and not cnt(r"strict\s*=\s*True|strict:\s*true"):
            add("xfail-without-strict", "low", "xfail without strict=True",
                "Non-strict xfail silently passes when the bug is fixed — the marker hides the fix forever.",
                "Use strict=True so XPASS fails the suite and forces marker removal.", rel, text, r"xfail")
        if cnt(r"TODO|FIXME|XXX"):
            add("todo-markers-in-tests", "info", "TODO/FIXME markers inside tests",
                "Open TODOs in the suite are known-unwritten coverage; they should be issues, not comments.",
                "Move test TODOs into the tracker with owners; keep the suite comment-clean.", rel, text, r"TODO|FIXME|XXX")
        if cnt(r"password\s*[:=]\s*['\"][^'\"]{4,}['\"]|passwd\s*[:=]") and not cnt(r"example|fake|test123|password123|letmein|changeme"):
            add("hardcoded-passwords-in-tests", "low", "Hardcoded non-example passwords in tests",
                "Real-looking passwords in test code train people to commit credentials; auditors cannot tell fake from real.",
                "Use obviously-synthetic passwords (e.g. 'test-password-123') from constants/fixtures.", rel, text,
                r"password\s*[:=]\s*['\"][^'\"]{4,}['\"]")
        date_literals = cnt(r"\b20\d{2}-\d{2}-\d{2}\b|\b\d{1,2}/\d{1,2}/20\d{2}\b")
        frozen = cnt(r"freeze|freezegun|fake\.now|setSystemTime|useFakeTimers|clock\.set|@clock")
        if date_literals >= 4 and not frozen:
            add("hardcoded-dates-without-freeze", "medium", "Many hardcoded dates, no clock control",
                f"{date_literals} date literals with no freeze/fake-clock anywhere in this file — the suite expires on schedule.",
                "Freeze time (freezegun/fake timers) or compute dates relative to an injected now.", rel, text,
                r"\b20\d{2}-\d{2}-\d{2}\b")
        if cnt(r"toLocaleString|setlocale|locale\.") and not cnt(r"utc|UTC|en-US|iso"):
            add("locale-dependent-assertions", "low", "Assertions depend on the runner's locale",
                "Locale-formatted strings (dates, numbers) differ between developer machines and CI runners.",
                "Pin locale in fixtures or assert on locale-independent representations (ISO).", rel, text,
                r"toLocaleString|setlocale")

    # ---- suite-level professional checks ----
    if total_cases >= 3 and total_asserts < max(1, total_cases // 2):
        add("assertion-starved-suite", "high", "Suite-wide assertion starvation",
            f"Across the suite: {total_cases} test case(s) but only {total_asserts} assertion(s) — most tests prove little.",
            "Target at least one meaningful assertion per test (values, state, side effects).",
            tests[0][0], tests[0][1], r"def\s+test_|it\(|test\(")
    edge = len(re.findall(r"(?i)empty|null|undefined|zero|negative|boundar|overflow|invalid|malformed", suite))
    if total_cases >= 5 and edge == 0:
        add("no-boundary-or-edge-tests", "medium", "No boundary/edge-case tests anywhere",
            f"{total_cases} tests but zero edge-case vocabulary (empty/null/boundary/invalid) — happy paths only.",
            "Add boundary tests: empty, null, zero, max-length, malformed inputs for each critical path.", tests[0][0], tests[0][1], r"def\s+test_")
    err_asserts = len(re.findall(r"raises|throws|toThrow|rejects|status.*5\d\d|assertTrue|expect\([^)]*\)\.toThrow", suite))
    app_raises = len(re.findall(r"(?m)^\s*raise\s|throw new|panic\(", app_blob))
    if has_app and total_cases >= 3 and app_raises >= 3 and err_asserts == 0:
        add("no-error-path-tests", "high", "Error paths exist in the app but are never tested",
            f"The app raises/throws in {app_raises} place(s) yet no test asserts on failures (raises/throws/5xx).",
            "Test each error path: invalid input, missing entity, downstream failure.", tests[0][0], tests[0][1], r"def\s+test_")
    auth_app = bool(re.search(r"(?i)authorization|bearer|session|login|auth", app_blob))
    auth_tests = len(re.findall(r"(?i)401|unauthor|unauthenticated|login|permission|forbidden|403", suite))
    if has_app and auth_app and total_cases >= 3 and auth_tests == 0:
        add("no-auth-path-tests", "high", "Authentication exists but no auth tests",
            "The app has auth/session code, but no test mentions 401/403/login — the most security-critical paths are unverified.",
            "Test unauthenticated (401), forbidden (403), and happy-path login for protected routes.", tests[0][0], tests[0][1], r"def\s+test_")
    invalid_tests = len(re.findall(r"400|invalid|validation|bad request|malformed|missing field", suite, re.I))
    validates = bool(re.search(r"(?i)validat|schema|zod|pydantic|joi|yup|serializer", app_blob))
    if has_app and validates and total_cases >= 3 and invalid_tests == 0:
        add("no-validation-tests", "medium", "Input validation exists but is never tested",
            "Validators/schemas are in the app, yet no test sends invalid input — validators drift silently.",
            "For each validated endpoint/field, test rejection of malformed input with 400s.", tests[0][0], tests[0][1], r"def\s+test_")
    if has_app and total_cases >= 3 and not re.search(r"\b404\b|not found|NotFound", suite):
        add("no-not-found-tests", "medium", "No 404 / not-found tests",
            "No test asserts missing-resource behaviour; broken lookups surface as 500s in production.",
            "Assert 404 (or empty-result) behaviour for detail endpoints.", tests[0][0], tests[0][1], r"def\s+test_")
    cov_cfg = bool(re.search(r"(?i)codecov|coverage|fail_under|fail-under|nyc|istanbul|c8|coverageThreshold", suite + app_blob))
    cov_files = any(re.search(r"(?i)coveragerc|setup\.cfg|pyproject\.toml|\.coveragerc|nyc|\.nycrc|jest\.config|vitest\.config", r) for r, _t in tests + app_texts)
    if total_cases >= 3 and not (cov_cfg or cov_files):
        add("coverage-not-configured", "medium", "Test coverage is not configured or measured",
            "No coverage tooling/threshold found in tests or config — 'tested' is unverifiable and regressions hide in unmeasured code.",
            "Add coverage measurement with a ratcheting threshold in CI.", tests[0][0], tests[0][1], r"def\s+test_")
    elif cov_cfg and not re.search(r"fail_under|fail-under|coverageThreshold|--coverage.*(threshold|fail)|branches:\s*\d+|lines:\s*\d+", suite + app_blob):
        add("coverage-without-threshold", "low", "Coverage measured but not enforced",
            "Coverage runs without a fail-under threshold, so coverage can only decay.",
            "Set a fail-under/threshold and ratchet it up per release.", tests[0][0], tests[0][1], r"coverage")
    if total_cases >= 3 and not re.search(r"(?i)mutmut|stryker|pitest|mutation", suite + app_blob):
        add("no-mutation-testing", "info", "No mutation testing configured",
            "Assertions can be weak while coverage looks fine; mutation testing is the only cheap way to catch test-strength rot.",
            "Pilot mutation testing (mutmut/Stryker/PIT) on the critical modules.", tests[0][0], tests[0][1], r"def\s+test_")
    if has_app and re.search(r"(?i)@app\.(get|post|put|delete)|app\.(get|post|put|delete)\(|router\.", app_blob) \
            and not re.search(r"(?i)openapi|swagger|pact|contract|schema.*assert|assert.*schema", suite):
        add("no-contract-tests", "low", "API routes without contract/schema tests",
            "The app exposes HTTP routes but tests never assert response schemas/contracts — field renames break clients silently.",
            "Assert response schemas (or add consumer contract tests) for the public API.", tests[0][0], tests[0][1], r"def\s+test_")
    factory = len(re.findall(r"(?i)factory|faker|build\w*\(|make\w+\(|a\w+Factory|builder\w*\(", suite))
    inline = len(re.findall(r"\{\s*['\"][a-zA-Z_]+['\"]\s*:", suite))
    if total_cases >= 5 and inline >= 20 and factory == 0:
        add("no-test-data-factories", "low", "Entities built inline everywhere; no factories/fixtures builders",
            f"{inline} inline dict literals and no factory/builder/faker usage — test data is copy-pasted and brittle.",
            "Introduce factories/builders (factory_boy, Fishery, Faker) for repeated entities.", tests[0][0], tests[0][1], r"\{\s*['\"]")
    mock_only = total_cases >= 3 and len(re.findall(r"(?i)browser|page\.|selenium|playwright|cypress|puppeteer|webdriver|supertest|requests\.|httpx\.", suite)) >= total_cases \
        and not re.search(r"(?m)^\s*(?:def\s+test_|it\(|test\()(?![\s\S]{0,400}(?:browser|page\.|selenium|playwright|cypress))", suite)
    if mock_only:
        add("e2e-only-suite", "medium", "Suite is end-to-end only (no fast unit layer)",
            "Every test drives a browser/server; failures are slow to run and hard to localise to a component.",
            "Push most coverage down to unit/component tests; keep a thin e2e smoke layer.", tests[0][0], tests[0][1], r"browser|selenium|playwright|cypress")
    if total_cases >= 3 and not re.search(r"(?i)pytest-xdist|runInBand|parallel|workers|maxWorkers|test.concurrent|vitest.*pool|jest.*maxWorkers", suite + app_blob):
        add("no-parallel-test-execution", "info", "No parallel test execution configured",
            "Suites grow linearly in CI time without worker parallelism (xdist/Jest workers/parallel projects).",
            "Enable safe parallelism (isolated data/ports) in CI.", tests[0][0], tests[0][1], r"def\s+test_")
    return out


def check_count() -> int:
    """Distinct Loop signal types this engine can emit (wave-13 included)."""
    try:
        source = Path(__file__).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 0
    found = set(re.findall(r'_sig\(\s*"([a-z0-9-]+)"', source))
    found |= set(re.findall(r'(?m)^\s*(?:add|emit)\(\s*"([a-z0-9-]+)"', source))
    return len(found)


def _wave13_test_extra(tests, app_texts, suite, app_blob, total_cases, total_asserts, producing_add):
    """Second wave of Loop signals (9 more QA-grade checks). ``producing_add``
    is a shim with the same (stype, sev, title, detail, remediation, rel,
    text, pattern) signature as the inner add() in _wave13_test_signals."""
    res: list[dict] = []

    def emit(stype, sev, title, detail, remediation, rel, text, pattern):
        # reuse the caller's add() by capturing into a temp list via closure trick:
        res.append((stype, sev, title, detail, remediation, rel, text, pattern))

    for rel, text in tests:
        lines = text.splitlines()
        if len(lines) > 600:
            emit("oversized-test-file", "low", "Oversized test file needs splitting",
                 f"{len(lines)} lines in one test file — failures hide, reviews skim, and ownership blurs.",
                 "Split by feature/behaviour into focused modules.", rel, text, r"def\s+test_")
        truthy = len(re.findall(r"assertTrue\(|assert\s+\w+\.ok\b|toBeTruthy\(\)|toBeDefined\(\)|assert\.ok\(", text))
        specifics = len(re.findall(r"assertEqual|assertIn|assertDict|expect\([^)]*\)\.to(E|Have|Match)|\.json\(\)", text))
        if truthy >= 3 and specifics == 0:
            emit("truthiness-only-assertions", "medium", "Assertions stop at truthiness",
                 "assertTrue/expect(...).toBeTruthy() proves something ran, not that it is correct; payload bugs sail through.",
                 "Assert on status AND payload values/exit codes on the happy path.", rel, text,
                 r"assertTrue\(|toBeTruthy\(\)")
        assert_lines = [ln.strip() for ln in lines if re.search(r"\bassert\b", ln)]
        seen: dict[str, int] = {}
        for ln in assert_lines:
            seen[ln] = seen.get(ln, 0) + 1
        dup = [ln for ln, n in seen.items() if n >= 4]
        if dup:
            emit("duplicated-assertions-parametrize", "low", "Same assertion repeated instead of parametrised",
                 f"An identical assertion appears 4+ times ({dup[0][:70]}...) — classic missing parametrize/fixture-table.",
                 "Collapse repetitions into a parametrised table (pytest.mark.parametrize / it.each).", rel, text,
                 r"\bassert\b")
        sess = re.search(r"scope\s*=\s*['\"]session['\"]", text)
        if sess and re.search(r"(?m)^\s*global\s+|\.\w+\s*=[^=]", text):
            emit("session-scoped-mutating-fixture", "medium", "Session-scoped fixture mutates shared state",
                 "A session-scoped fixture that mutates state leaks between every test in the run — order-dependent green/red.",
                 "Scope mutable fixtures per-test/function; session scope only for truly immutable resources.", rel, text,
                 r"scope\s*=\s*['\"]session['\"]")
        if re.search(r"subprocess\.(Popen|run|call)\([^)]{0,120}(uvicorn|gunicorn|flask|node\s|npm\s|rails\s|dotnet\s)", text):
            emit("real-server-subprocess-in-tests", "medium", "Tests shell out to a real server binary",
                 "Booting the production binary via subprocess is the slowest, flakiest way to test; port/env coupling is guaranteed.",
                 "Exercise the app in-process; keep one smoke test that boots the real binary.", rel, text,
                 r"subprocess\.(Popen|run|call)")
        if re.search(r'\.db\b|sqlite3?://|test\.db|database\.sqlite|\.sqlite3', text, re.I):
            emit("fixed-database-file-in-tests", "medium", "Tests share a fixed database file",
                 "A hardcoded .db/sqlite path is shared across runs and parallel workers — stale state and collisions follow.",
                 "Use per-test temp database files (tmp_path) or in-memory databases.", rel, text, r'\.db\b|sqlite')
    if tests and total_asserts >= 10 and not re.search(r"assertNot|assertIsNone|not\.to|rejects\.toThrow|assert\.not|expect\([^)]*\)\.not\.", suite):
        emit("no-negative-assertions", "medium", "No negative assertions in the whole suite",
             f"{total_asserts} assertions but none use negation (assertNot*/expect.not) — absence/error states are never verified.",
             "Assert what must NOT happen too (not in results, errors raised, fields absent).",
             tests[0][0], tests[0][1], r"def\s+test_")
    setup_files = sum(1 for _r, t in tests if re.search(r"def\s+setUp|setup_method|beforeEach", t))
    shared_fixtures = len(re.findall(r"@pytest\.fixture|@given|beforeAll|defineFixture|test\.extend", suite))
    if setup_files >= 2 and shared_fixtures == 0:
        emit("no-shared-fixtures", "low", "Repeated setUp with no shared fixtures",
             "Multiple files hand-roll setUp while the suite defines zero shared fixtures — duplication and drift guaranteed.",
             "Extract shared fixtures (conftest/fixtures module) for common setup.", tests[0][0], tests[0][1], r"def\s+setUp")
    sleeps = [int(x) for x in re.findall(r"(?:sleep|delay|timeout)\s*\(\s*(\d+)|time\.sleep\(\s*([\d.]+)", suite)]
    sleep_secs = sum(sleeps)
    if sleep_secs >= 10:
        emit("cumulative-sleep-budget", "medium", "Suite burns 10s+ on sleeps",
             f"Hardcoded sleeps in tests sum to ~{sleep_secs}s per run — CI minutes spent waiting, still flaky at the margins.",
             "Replace sleeps with condition waits/events; keep total sleep near zero.", tests[0][0], tests[0][1], r"sleep")
    # materialise via the caller's add()
    before = []  # add() appends to the caller list directly
    for (stype, sev, title, detail, remediation, rel, text, pattern) in res:
        producing_add(stype, sev, title, detail, remediation, rel, text, pattern)
    return before

