"""Wave 22: per-field scorecard + standalone fix prompt.

compute_scores() turns a chat's findings into a transparent mark for each
of the six review fields (Shield, Legal, Spark, Testing, Build, Pixel):
start at 100, deduct per finding by severity (critical 8, high 4,
medium 1.5, low 0.5, info 0), floor at 0; the overall mark is 60% the
field average + 40% the weakest field, so one burning field cannot be
averaged away by five clean ones. The formula is deliberately
simple and is shown to the user verbatim in the UI, so a score can always
be argued with. Zero findings scores 100 with verdict "No findings" —
which the UI must never present as proof of quality (see the landing
page's honest-warning section).

build_fix_prompt() renders one self-contained prompt an engineer (or any
other AI) can paste anywhere to fix everything the scan found.
"""
from __future__ import annotations

FIELD_META = [
    # key, display name, short name, colour (also drives the 3D verdict rings)
    ("shield", "Shield", "Cybersecurity", "#f3123c"),
    ("legal", "Legal", "Clauses & privacy", "#38bdf8"),
    ("idea", "Spark", "Idea & market", "#fbbf24"),
    ("testing", "Testing", "Tests & speed", "#34d399"),
    ("build", "Build", "Code quality", "#a78bfa"),
    ("look", "Pixel", "Look & polish", "#f472b6"),
]

CATEGORY_TO_FIELD = {
    "static-analysis": "shield",
    "injection-sql": "shield",
    "injection-command": "shield",
    "injection-code": "shield",
    "secrets": "shield",
    "crypto": "shield",
    "ssrf": "shield",
    "xxe": "shield",
    "auth-session": "shield",
    "jwt": "shield",
    "deserialization": "shield",
    "open-redirect": "shield",
    "rate-limit": "shield",
    "xss": "shield",
    "deep-review": "shield",
    "file-level": "shield",
    "local-model": "shield",
    "legal": "legal",
    "idea-validation": "idea",
    "test-performance": "testing",
    "build-quality": "build",
    "ai-slop": "build",
    "ui": "look",
    "look": "look",
}

SEVERITIES = ("critical", "high", "medium", "low", "info")
_WEIGHTS = {"critical": 8.0, "high": 4.0, "medium": 1.5, "low": 0.5, "info": 0.0}


def field_for_category(category: str | None) -> str:
    return CATEGORY_TO_FIELD.get(str(category or "").lower(), "shield")


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def _verdict(score: int, total: int) -> str:
    if total == 0:
        return "No findings"
    if score >= 90:
        return "Excellent"
    if score >= 80:
        return "Good"
    if score >= 70:
        return "Fair"
    if score >= 50:
        return "Poor"
    return "Critical"


def compute_scores(findings: list) -> dict:
    """Per-field marks (0-100) + grades + verdicts from a findings list."""
    counts = {key: {s: 0 for s in SEVERITIES} for key, *_ in FIELD_META}
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        field = field_for_category(f.get("category"))
        sev = str(f.get("severity") or "info").lower()
        if sev not in counts[field]:
            sev = "info"
        counts[field][sev] += 1
    fields: dict = {}
    for key, name, short, colour in FIELD_META:
        c = counts[key]
        total = sum(c.values())
        deduction = sum(c[s] * _WEIGHTS[s] for s in SEVERITIES)
        score = max(0, round(100 - deduction))
        fields[key] = {
            "name": name,
            "short": short,
            "colour": colour,
            "score": score,
            "grade": _grade(score),
            "verdict": _verdict(score, total),
            "counts": {**c, "total": total},
        }
    if fields:
        _mean = sum(f["score"] for f in fields.values()) / len(fields)
        _weakest = min(f["score"] for f in fields.values())
        overall = round(0.6 * _mean + 0.4 * _weakest)
    else:
        overall = 100
    weakest = min(fields, key=lambda k: fields[k]["score"]) if fields else None
    return {
        "fields": fields,
        "overall": overall,
        "overall_grade": _grade(overall),
        "overall_verdict": _verdict(overall, sum(sum(f["counts"].values()) for f in fields.values())),
        "weakest_field": weakest,
        "total_findings": sum(sum(f["counts"].values()) for f in fields.values()),
        "formula": "per field: 100 minus critical×8, high×4, medium×1.5, low×0.5 per finding (floor 0); overall = 60% field-average + 40% weakest field",
    }


def _finding_location(f: dict) -> str:
    locs = f.get("code_locations") or []
    if locs and isinstance(locs[0], dict):
        fn = locs[0].get("file") or ""
        ln = locs[0].get("start_line") or locs[0].get("line")
        if fn and ln:
            return f"{fn}:{ln}"
        if fn:
            return str(fn)
    ep = f.get("endpoint")
    return str(ep) if ep else "whole project"


def build_fix_prompt(chat: dict, scores: dict | None = None, max_findings: int = 250) -> str:
    """One standalone prompt covering scores + every finding, grouped by field."""
    findings = [f for f in (chat or {}).get("findings") or [] if isinstance(f, dict)]
    if scores is None:
        scores = compute_scores(findings)
    title = str((chat or {}).get("title") or "this application")
    scanned = str(((chat or {}).get("agent_run") or {}).get("finished_at") or "recent scan")
    sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
    grouped: dict[str, list] = {key: [] for key, *_ in FIELD_META}
    for f in findings:
        grouped[field_for_category(f.get("category"))].append(f)
    for key in grouped:
        grouped[key].sort(key=lambda f: sev_rank.get(str(f.get("severity") or "info").lower(), 4))

    lines = [
        "You are a senior engineer. Fix EVERY issue listed below in the application "
        f'"{title}" (scanned {scanned} by Smartoai.code). The findings are grouped by '
        "review field, worst first inside each group. Work through them in order.",
        "",
        f'Overall score: {scores["overall"]}/100 ({scores["overall_grade"]} — {scores["overall_verdict"]}). '
        "Field scores: " + " · ".join(
            f'{meta[1]} {scores["fields"][meta[0]]["score"]}/100 '
            f'({scores["fields"][meta[0]]["verdict"]})'
            for meta in FIELD_META
        ) + ".",
        "",
        "Rules for this fix job:",
        "- Fix the code, never weaken or delete tests to make a finding disappear.",
        "- Preserve existing behaviour unless a finding says the behaviour is the bug.",
        "- After each fix, add or extend a test that would fail without it; run the test suite at the end and report the result.",
        "- If a finding is genuinely a false positive, do not change correct code — reply explaining why in one line.",
        "- Do not paste real secrets into code, logs or commit messages while fixing secret-handling findings; rotate any exposed secret.",
        "",
    ]
    shown = 0
    truncated = 0
    for key, name, short, _colour in FIELD_META:
        items = grouped[key]
        fmeta = scores["fields"][key]
        lines.append(f'## {name} — {short}: {fmeta["score"]}/100 ({fmeta["verdict"]})')
        if not items:
            lines.append("- No findings recorded in this field.")
            lines.append("")
            continue
        for f in items:
            if shown >= max_findings:
                truncated += 1
                continue
            shown += 1
            sev = str(f.get("severity") or "info").upper()
            head = f'- [{sev}] {f.get("title") or "Untitled finding"} — {_finding_location(f)}'
            cwe = f.get("cwe")
            if cwe:
                head += f" ({cwe})"
            lines.append(head)
            desc = str(f.get("description") or "").strip()
            if desc:
                lines.append(f"  What: {desc}")
            fix = str(f.get("remediation") or f.get("fix_note") or "").strip()
            if fix:
                lines.append(f"  Fix: {fix}")
        lines.append("")
    if truncated:
        lines.append(f"Note: {truncated} further finding(s) were omitted to keep this prompt a "
                     "workable size; re-run the scan after these fixes to surface them.")
        lines.append("")
    lines.append("Start by listing the order you will fix things in, then implement. "
                 "Finish with a summary table: finding → change made → test that proves it.")
    return "\n".join(lines)
