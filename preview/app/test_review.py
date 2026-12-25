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
              "busy-wait": 0}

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
        for rx in _REGEX_BOMB_RX:
            if rx.search(line):
                add("regex-bomb", "low", "Regex with nested quantifiers",
                    "Patterns like (a+)+ can take exponential time on crafted input - a one-request CPU denial of service.",
                    "Rewrite without nested quantifiers; test the pattern against long near-matching strings.",
                    i, 8, 1)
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
    perf_signals: list[dict] = []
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
        else:
            code_files += 1
            perf_signals.extend(_perf_signals(rel, text, suffix, lines))

    signals: list[dict] = list(perf_signals)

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

    # ---- performance subscore ----
    if code_files == 0:
        perf_score = None
    else:
        caps = {"loop-io": 36, "unbounded": 24, "sync-block": 20, "polling": 10,
                "nested-loop": 10, "regex-bomb": 8, "whole-read": 12,
                "loop-serialize": 10, "loop-regex-compile": 12, "loop-concat": 6,
                "busy-wait": 8}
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
