"""The five quality meters, computed from real scan evidence.

Every value here is derived from the findings and reviews of the upload in
front of us - never seeded, never copied between projects. Different apps
get different meters because their evidence differs.

- ``security``  0-100, higher is better. 100 minus weighted open security
  findings (critical 12, high 7, medium 3, low 1, info 0), floored at 0.
  Legal findings never touch this number.
- ``legal``     0-100, higher is better. Share of applicable legal checks
  that pass; "needs human review" counts half.
- ``ai_slop``   0-100, higher is *worse*. How much AI-generated slop the
  slop review measured in the source (see slop_review.py).
- ``test``      0-100, higher is better. From the test & performance
  review: automated-test presence/quality, performance-risk patterns, and
  project health (lockfile, CI, docs).
- ``overall``   0-100, higher is better. Blend of the available meters:
  security 40%, legal 20%, test 20%, cleanliness (100 - ai_slop) 20%.
  Meters that could not be measured are left out and the weights
  renormalise, so the overall is only ever as complete as the evidence.
"""

from __future__ import annotations

SEVERITY_WEIGHTS = {"critical": 12, "high": 7, "medium": 3, "low": 1, "info": 0}
OVERALL_WEIGHTS = {"security": 0.40, "legal": 0.20, "test": 0.20, "cleanliness": 0.20}


def security_score(files_examined: int, severity_counts: dict) -> int | None:
    """Security meter from file coverage and severity counts of *security*
    findings only (legal findings must be excluded by the caller)."""
    if not files_examined:
        return None
    weight = sum(SEVERITY_WEIGHTS.get(str(sev).lower(), 2) * int(n or 0)
                 for sev, n in (severity_counts or {}).items())
    return max(0, 100 - weight)


def legal_score(summary: dict | None) -> int | None:
    """Legal meter from a legal_review summary dict."""
    if not summary:
        return None
    passed = int(summary.get("pass") or 0)
    issues = int(summary.get("issue") or 0)
    review = int(summary.get("needs-review") or 0)
    denom = passed + issues + review
    if denom == 0:
        return None
    return round(100 * (passed + 0.5 * review) / denom)


def overall_score(security: int | None, legal: int | None, ai_slop: int | None,
                test: int | None = None) -> int | None:
    """Blend the available meters; unmeasured ones drop out, weights renormalise."""
    parts: dict[str, float] = {}
    if security is not None:
        parts["security"] = float(security)
    if legal is not None:
        parts["legal"] = float(legal)
    if test is not None:
        parts["test"] = float(test)
    if ai_slop is not None:
        parts["cleanliness"] = 100.0 - float(ai_slop)
    if not parts:
        return None
    total_w = sum(OVERALL_WEIGHTS[k] for k in parts)
    value = sum(parts[k] * OVERALL_WEIGHTS[k] for k in parts) / total_w
    return max(0, min(100, round(value)))


def compute(files_examined: int, severity_counts: dict,
            legal_summary: dict | None, ai_slop: int | None,
            test: int | None = None) -> dict:
    """All five meters from one scan's evidence. ``None`` = not measurable."""
    security = security_score(files_examined, severity_counts)
    legal = legal_score(legal_summary)
    overall = overall_score(security, legal, ai_slop, test)
    return {"security": security, "legal": legal, "ai_slop": ai_slop,
            "test": test, "overall": overall}
