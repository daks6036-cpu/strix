"""AI-slop review: how much of this upload looks like unreviewed generated code.

"AI slop" here is a measurable, evidence-based judgment, not a vibe: shipped
placeholder text, code an assistant left half-written ("rest of the logic
goes here"), fake users and lorem ipsum in production paths, placeholder
credentials, empty error handlers, debug logging left everywhere, imports
nobody uses, files that are mostly restated comments, emoji sprinkled through
logic, and the same long line copy-pasted again and again.

Each signal carries weighted points and file:line evidence. The score blends
the points against the size of the codebase::

    score = round(100 * points / (points + 0.35 * lines_of_code + 25))

so a big, clean codebase scores near zero, a small placeholder-riddled one
scores high, and two different uploads honestly get two different numbers.
The score is computed fresh from the files every time - nothing is seeded,
cached from other projects, or hardcoded.

Signals are also returned as findings (category ``ai-slop``) so the pipeline
can attribute them like any other finding.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import local_engine

_JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_CODE_EXTS = _JS_EXTS | {".py", ".php", ".rb", ".java", ".go", ".cs", ".vue", ".svelte"}

_EMOJI = re.compile(
    "[\U0001F000-\U0001FAFF\u2600-\u27BF\u2300-\u23FF\u2B00-\u2BFF\uFE0F]"
)

# (regex, signal type, points per hit, hit cap, severity, title, detail, remediation)
_TEXT_SIGNALS = [
    (r"(?i)lorem ipsum", "lorem-ipsum", 8, 2, "low",
     "Placeholder lorem ipsum text shipped in code",
     "Filler text where real content belongs is a hallmark of generated-and-never-reviewed code.",
     "Replace placeholder copy with the real content, or remove the placeholder entirely."),
    (r"(?i)\bas an ai\b|\blanguage model\b|i (?:cannot|can't|am unable to) (?:provide|help)|certainly!?\s*[\"']",
     "ai-self-reference", 10, 2, "medium",
     "Assistant self-reference left in the code",
     "Text that talks about being an AI assistant was pasted into the product and never cleaned up.",
     "Rewrite the text as product copy meant for your users."),
    (r"(?i)(?:rest of (?:the )?(?:code|logic|implementation|function)|implementation omitted|"
     r"left as an exercise|for brevity|in a real (?:app|application)[^.\n]{0,40}would|"
     r"similarly (?:for|to) the (?:rest|other))",
     "omitted-implementation", 8, 2, "medium",
     "Implementation left unwritten in the shipped code",
     "The code says - in so many words - that a chunk of the feature was never written.",
     "Write the missing logic, or remove the stub so the gap is visible in your tracker, not in production."),
    (r"(?i)YOUR_[A-Z0-9_]+_HERE|your[-_ ]?(?:api[-_ ]?key|secret|token|password)[-_ ]?here|sk-your[-_]|replace[-_ ]?me[-_ ]?with",
     "placeholder-credential", 6, 3, "medium",
     "Placeholder credential left in the code",
     "A stand-in value where a real secret belongs: at best the feature fails, at worst it ships authenticating as nobody.",
     "Load real credentials from the environment and delete the placeholder."),
    (r"(?i)\bjohn\.doe\b|\bjane\.doe\b|@example\.com\b|\btest user\b|\bdummy user\b",
     "example-identity", 3, 3, "low",
     "Example identity used in non-test code",
     "Fake users baked into shipped code paths usually mean sample data was never replaced with real accounts.",
     "Move example identities into tests/fixtures, and seed production paths with real data only."),
    (r"(?i)\b(?:mock|fake|dummy|sample)(?:Data|Users|Posts|Items|Records|Response)?\s*[:=]\s*[\[{]",
     "mock-data", 3, 3, "low",
     "Mock/fake data built in shipped code",
     "Handmade stand-in data in the product is demo code that survived into the release.",
     "Serve real data from your backend; keep mocks in tests only."),
    (r"(?i)picsum\.photos|placehold\.co|dummyimage\.com|via\.placeholder|placekitten\.com",
     "placeholder-images", 4, 3, "low",
     "Placeholder image service in shipped code",
     "Stock stand-in images in the product look unfinished because they are.",
     "Host the real images with the app and reference them directly."),
    (r"\bdebugger\s*;", "debugger-statement", 5, 2, "low",
     "debugger statement left in shipped code",
     "A stray debugger; pauses execution when devtools are open - a leftover from debugging that never got cleaned up.",
     "Remove the debugger statement (and the debug session that created it)."),
    (r"\balert\s*\(", "alert-leftover", 3, 3, "low",
     "alert() call left in shipped code",
     "alert() popups are demo/debug scaffolding that end users should never see.",
     "Replace alerts with proper in-app notifications, or remove them."),
    (r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?\s*\}",
     "empty-catch", 3, 4, "low",
     "Empty error handler swallows failures",
     "An empty catch hides every failure it covers - the classic generated-code shortcut that turns bugs into mysteries.",
     "Handle the error: log it with context, fall back visibly, or rethrow."),
]

_TODO = re.compile(r"\b(?:TODO|FIXME|XXX)\b")
_CONSOLE_LOG = re.compile(r"console\.log\s*\(")
_RESTATING_COMMENT = re.compile(r"(?i)^\s*(?://|#)\s*(?:import|define|declare|initialize|create|set up)\b[^\n]{0,50}$")
_EMPTY_CATCH_LENS = None  # empty-catch also exists as a lens check; kept here for scoring


def _sig(stype: str, points: int, rel: str, line_no: int, severity: str,
         title: str, detail: str, remediation: str, lines: list[str] | None = None) -> dict:
    snippet = ""
    if lines and 1 <= line_no <= len(lines):
        snippet = lines[line_no - 1].strip()[:180]
    return {
        "type": stype, "points": points, "file": rel, "line": line_no,
        "severity": severity, "title": title, "detail": detail,
        "remediation": remediation, "snippet": snippet,
    }


def _is_test_path(rel: str) -> bool:
    return any(part in rel.lower() for part in ("test", "spec", "fixture", "__tests__"))


def _unused_imports(rel: str, text: str, suffix: str) -> list[dict]:
    """Imports whose names never appear again in the file (dead weight)."""
    lines = text.splitlines()
    imports: list[tuple[str, int]] = []  # (local name, line number)
    if suffix == ".py":
        for i, line in enumerate(lines, 1):
            m = re.match(r"\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?", line)
            if m:
                imports.append((m.group(2) or m.group(1).split(".")[0], i))
                continue
            m = re.match(r"\s*from\s+[\w.]+\s+import\s+(.+)$", line)
            if m:
                body = m.group(1).strip().strip("()")
                for part in body.split(","):
                    part = part.strip()
                    if not part or part == "*":
                        continue
                    bits = re.split(r"\s+as\s+", part)
                    imports.append(((bits[1] if len(bits) > 1 else bits[0]).strip(), i))
    elif suffix in _JS_EXTS:
        for i, line in enumerate(lines, 1):
            m = re.search(r"\bimport\s+([A-Za-z_$][\w$]*)\s*(?:,|from\b)", line)
            if m:
                imports.append((m.group(1), i))
            m = re.search(r"\bimport\s*(?:type\s*)?\{([^}]*)\}", line)
            if m:
                for part in m.group(1).split(","):
                    part = part.strip().removeprefix("type ").strip()
                    if not part:
                        continue
                    bits = re.split(r"\s+as\s+", part)
                    imports.append(((bits[1] if len(bits) > 1 else bits[0]).strip(), i))
            m = re.search(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(", line)
            if m:
                imports.append((m.group(1), i))
    if not imports:
        return []
    body_lines = [ln for ln in lines if not re.match(r"\s*(import\b|from\s+[\w.]+\s+import\b|.*=\s*require\s*\()", ln)]
    body = "\n".join(body_lines)
    out: list[dict] = []
    seen: set[str] = set()
    for name, line_no in imports:
        if not name or name in seen:
            continue
        seen.add(name)
        if not re.search(r"\b" + re.escape(name) + r"\b", body):
            out.append(_sig("unused-import", 2, rel, line_no, "low",
                            f"Imported name `{name}` is never used",
                            "Dead imports are leftovers from generated or heavily edited code; they slow review and confuse readers.",
                            "Remove the unused import.", lines=lines))
    return out[:5]  # at most 5 per file (10 points)


def _file_signals(rel: str, text: str, suffix: str) -> list[dict]:
    sigs: list[dict] = []
    lines = text.splitlines()
    test_path = _is_test_path(rel)

    def first_line(pattern: re.Pattern, flags: int = 0) -> int:
        rx = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        m = rx.search(text)
        return text.count("\n", 0, m.start()) + 1 if m else 1

    for pattern, stype, per, cap, sev, title, detail, fix in _TEXT_SIGNALS:
        if stype == "example-identity" and test_path:
            continue
        hits = len(re.findall(pattern, text))
        if hits:
            sigs.append(_sig(stype, per * min(hits, cap), rel,
                             first_line(pattern), sev, title,
                             f"{detail} ({hits} occurrence(s) in this file.)", fix, lines=lines))

    todos = len(_TODO.findall(text))
    if todos:
        sigs.append(_sig("todo-markers", min(8, todos), rel, first_line(_TODO), "info",
                         f"{todos} TODO/FIXME marker(s) left in shipped code",
                         "Open markers in shipped code are unfinished work the next reader has to rediscover.",
                         "Finish the work or move each marker into your issue tracker with an owner.", lines=lines))

    if suffix in _JS_EXTS:
        logs = len(_CONSOLE_LOG.findall(text))
        if logs > 3:
            sigs.append(_sig("debug-logging", min(8, logs - 3), rel,
                             first_line(_CONSOLE_LOG), "low",
                             f"{logs} debug console.log call(s) left in shipped code",
                             "Debug logging left in production code bloats output and can leak request data into consoles and log drains.",
                             "Remove debug logs, or route them through your logger behind a debug flag.", lines=lines))

    sigs.extend(_unused_imports(rel, text, suffix))

    nonempty = [ln for ln in lines if ln.strip()]
    if len(nonempty) >= 40:
        comments = sum(1 for ln in nonempty
                       if ln.lstrip().startswith(("//", "#", "/*", "*", "<!--")))
        if nonempty and comments / len(nonempty) > 0.45:
            sigs.append(_sig("comment-heavy", 6, rel, 1, "low",
                             "File is mostly comments narrating the code",
                             f"{comments} of {len(nonempty)} lines are comments - generated code often narrates each trivial step instead of saying something useful.",
                             "Delete comments that restate the code; keep only the ones explaining why.", lines=lines))
        restating = sum(1 for ln in lines if _RESTATING_COMMENT.match(ln))
        if restating >= 3:
            sigs.append(_sig("restating-comments", 4, rel, 1, "low",
                             "Comments merely restate the next line of code",
                             "Comments like \"import the libraries\" above an import add noise, not understanding - a common generated-code tell.",
                             "Remove narration comments; let names and structure carry the obvious.", lines=lines))

    run = 0
    best_run = 0
    for ln in lines:
        s = ln.lstrip()
        codey = s.startswith(("//", "#")) and re.search(r"(;|\{|\bfunction\s|\bconst\s|\bvar\s|\breturn\s|=>)", s)
        run = run + 1 if codey else 0
        best_run = max(best_run, run)
    if best_run >= 3:
        sigs.append(_sig("commented-out-code", 6, rel, 1, "low",
                         f"Block of ~{best_run} commented-out code lines",
                         "Dead code kept as comments is generated-code archaeology: it rots, confuses readers, and hides the real logic.",
                         "Delete commented-out code; version control remembers it better than comments do.", lines=lines))

    emoji = len(_EMOJI.findall(text))
    if emoji >= 5:
        sigs.append(_sig("emoji-in-code", min(8, emoji), rel, first_line(_EMOJI), "low",
                         f"{emoji} emoji character(s) inside code or comments",
                         "Emoji scattered through logic and comments read as generated output that was never reviewed for production.",
                         "Move genuine product emoji into user-facing copy only; keep code and comments plain.", lines=lines))

    repeated = Counter(ln.strip() for ln in lines
                       if len(ln.strip()) >= 40 and not ln.strip().startswith(("import ", "from ")))
    dup_lines = [ln for ln, n in repeated.items() if n >= 4]
    if dup_lines:
        sigs.append(_sig("duplicated-lines", min(9, 3 * len(dup_lines)), rel, 1, "low",
                         f"{len(dup_lines)} long line(s) copy-pasted 4+ times in one file",
                         "Repeated copy-pasted blocks are a strong sign of generated filler; each copy is another place for bugs to hide.",
                         "Extract the repeated logic into one function and call it.", lines=lines))

    return sigs


def review(root: str | Path | None) -> dict:
    """Measure AI-slop signals over the source tree at ``root``.

    Returns ``{"available", "files_examined", "lines", "points", "score",
    "signals"}`` where ``score`` is 0-100 (higher = more slop) or ``None``
    when there is nothing to measure.
    """
    if root is None:
        return {"available": False, "files_examined": 0, "lines": 0, "points": 0,
                "score": None, "signals": [], "note": "No source tree is attached to this scan."}
    root = Path(root)
    if not root.is_dir():
        return {"available": False, "files_examined": 0, "lines": 0, "points": 0,
                "score": None, "signals": [], "note": "The uploaded source is not available for a slop review."}
    signals: list[dict] = []
    total_lines = 0
    files = 0
    for path in local_engine.source_files(root):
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
        files += 1
        total_lines += len(text.splitlines())
        signals.extend(_file_signals(rel, text, suffix))
    points = sum(s["points"] for s in signals)
    if files == 0 or total_lines == 0:
        score = None
    else:
        # +25 smoothing: a handful of lines should not saturate the meter.
        score = min(100, round(100 * points / (points + 0.35 * total_lines + 25))) if (points + total_lines) else 0
    signals.sort(key=lambda s: -s["points"])
    return {"available": True, "files_examined": files, "lines": total_lines,
            "points": points, "score": score, "signals": signals[:60]}
