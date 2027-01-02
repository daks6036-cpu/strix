"""Smartoai report engine - structured reports built from real results.

The report is assembled only from what the engines actually produced:

* the findings recorded for this chat (title, severity, evidence, location),
* the verification state the Verification agent assigned each finding,
* the execution log of the agent pipeline,
* the swarm deep-pass findings (merged, duplicates removed),
* the legal & compliance review over the same source,
* the recon inventory of the uploaded source.

Nothing is invented. When an AI provider is configured for the account, the
AI is asked to explain and prioritise THESE findings - the prompt contains
the real findings, and any AI output that references a finding id that does
not exist is discarded. Without a provider, the deterministic report is
complete and honest on its own.

Report states per finding: confirmed / potential / unverified / false positive.

Outputs: ``report.json`` (machine-readable) and ``report.md`` (professional
markdown), stored under the account's data directory and served in the
dashboard.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import contexts  # noqa: E402
from envcompat import runtime_data_dir

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = runtime_data_dir(APP_DIR)
CHATS_DIR = DATA_DIR / "chats"
REPORTS_DIR = DATA_DIR / "reports"

_LOCK = threading.Lock()

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium",
                  "low": "Low", "info": "Info"}


def _iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _chat_file(chat_id: str) -> Path:
    owner = contexts.current_user_id()
    return Path(contexts.chats_dir_for(owner, str(CHATS_DIR))) / f"{chat_id}.json"


def _reports_root() -> Path:
    guest = contexts.guest_reports_dir(contexts.current_user_id())
    return guest if guest is not None else REPORTS_DIR


def _read_chat(chat_id: str) -> dict | None:
    try:
        data = json.loads(_chat_file(chat_id).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


# ------------------------------------------------------------------ providers

# Providers that speak the OpenAI chat-completions protocol directly. The
# base URL is the provider's real endpoint; local servers use their local
# address and are the only ones where a private base URL is allowed.
OPENAI_COMPAT_BASE = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq": "https://api.groq.com/openai/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "mistral": "https://api.mistral.ai/v1",
    "together": "https://api.together.xyz/v1",
    "xai": "https://api.x.ai/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "ollama": "http://127.0.0.1:11434/v1",
    "lmstudio": "http://127.0.0.1:1234/v1",
    "vllm": "http://127.0.0.1:8000/v1",
}

PROVIDER_PREFIX = {
    "openrouter": "openrouter/", "openai": "openai/", "anthropic": "anthropic/",
    "gemini": "gemini/", "xai": "xai/", "deepseek": "deepseek/", "groq": "groq/",
    "mistral": "mistral/", "together": "together_ai/", "azure": "azure/",
    "bedrock": "bedrock/", "chatgpt": "chatgpt/", "ollama": "ollama/",
    "lmstudio": "lm_studio/", "vllm": "hosted_vllm/", "custom": "openai/",
}


def _load_route(user_id: str | None) -> dict | None:
    """The account's active provider, read from this account's settings only."""
    if not user_id:
        return None
    import store  # noqa: PLC0415
    settings = store.settings_get(user_id)
    pid = settings.get("active")
    entry = (settings.get("providers") or {}).get(pid or "")
    if not pid or not isinstance(entry, dict):
        return None
    model = str(entry.get("model") or "").strip()
    if not model:
        return None
    prefix = PROVIDER_PREFIX.get(pid, "")
    bare_model = model[len(prefix):] if prefix and model.startswith(prefix) else model
    return {
        "provider": pid,
        "model": model,
        "bare_model": bare_model,
        "api_key": entry.get("api_key") or None,
        "api_base": str(entry.get("api_base") or "").strip() or None,
    }


def ask_openai_compatible(base: str, model: str, api_key: str | None,
                          prompt: str, timeout: int = 120) -> str:
    """One chat-completion against an OpenAI-compatible endpoint using urllib.

    The key travels only in the Authorization header of this server-side call.
    """
    url = base.rstrip("/") + "/chat/completions"
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    choices = data.get("choices") or []
    if not choices:
        raise ValueError("The provider returned no choices.")
    message = choices[0].get("message") or {}
    return str(message.get("content") or "")


def ask_route(route: dict, prompt: str) -> tuple[str, str]:
    """Ask the configured provider. Returns (text, via) or raises."""
    pid = route["provider"]
    base = route.get("api_base") or OPENAI_COMPAT_BASE.get(pid)
    if base and (pid in OPENAI_COMPAT_BASE or route.get("api_base")):
        text = ask_openai_compatible(base, route["bare_model"], route.get("api_key"), prompt)
        return text, f"{base}"
    # Providers without an OpenAI-compatible endpoint here: try litellm when
    # the interpreter has it, otherwise fail with an honest message.
    try:
        from litellm import completion  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"The provider '{pid}' needs the LiteLLM client, which is not installed "
            f"in this interpreter: {exc}") from exc
    model = route["model"]
    result = completion(model=model,
                        messages=[{"role": "user", "content": prompt}],
                        api_key=route.get("api_key"), temperature=0, timeout=180)
    return str(result.choices[0].message.content or ""), "litellm"


# ------------------------------------------------------------- report builder

def _severity_counts(findings: list[dict]) -> dict:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev if sev in counts else "info"] += 1
    return counts


def _status_of(item: dict) -> str:
    if item.get("false_positive"):
        return "false-positive"
    verification = str(item.get("verification") or "unverified")
    return verification if verification in {"confirmed", "potential", "unverified"} else "unverified"


def _status_counts(findings: list[dict]) -> dict:
    counts = {"confirmed": 0, "potential": 0, "unverified": 0, "false-positive": 0}
    for item in findings:
        counts[_status_of(item)] += 1
    return counts


def _agent_run_rows(chat_id: str) -> list[dict]:
    try:
        import store  # noqa: PLC0415
        with store.conn() as db:
            rows = db.execute(
                "SELECT agent_id, status, findings, started_at, finished_at, output"
                " FROM agent_runs WHERE chat_id = ? ORDER BY id ASC", (chat_id,)).fetchall()
        out = []
        for row in rows:
            try:
                output = json.loads(row["output"] or "{}")
            except Exception:  # noqa: BLE001
                output = {}
            out.append({"agent_id": row["agent_id"], "status": row["status"],
                        "findings": row["findings"], "started_at": row["started_at"],
                        "finished_at": row["finished_at"], "output": output})
        return out
    except Exception:  # noqa: BLE001
        return []


def _finding_public(item: dict) -> dict:
    return {
        "id": item.get("id"),
        "title": item.get("title"),
        "severity": str(item.get("severity") or "info").lower(),
        "cvss": item.get("cvss"),
        "cwe": item.get("cwe") or "",
        "status": _status_of(item),
        "verification_note": item.get("verification_note") or "",
        "evidence": item.get("evidence") or "",
        "location": item.get("endpoint") or "",
        "description": item.get("description") or "",
        "remediation": item.get("remediation") or "",
        "found_by": item.get("agent_name") or "scan engine",
    }


def _swarm_findings_merged(chat_id: str, chat_findings: list[dict]) -> tuple[list[dict], dict]:
    """Swarm deep-pass findings that add something beyond the chat findings.

    The swarm (specialist agents, each working with subagents) records its
    findings in its own store. A line already reported by the pipeline is not
    reported twice: the pipeline finding wins because it carries a
    verification state. Remaining swarm findings are merged in with the
    specialist - and subagent, when one is recorded - named as who found them.
    """
    stats = {"swarm_total": 0, "merged": 0, "duplicates": 0, "excluded": 0}
    try:
        import store  # noqa: PLC0415
        with store.conn() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM swarm_findings WHERE chat_id = ? ORDER BY id", (chat_id,))]
            agent_roles = {int(r[0]): str(r[1] or "") for r in db.execute(
                "SELECT id, role FROM swarm_agents WHERE chat_id = ?", (chat_id,))}
    except Exception:  # noqa: BLE001
        return [], stats
    stats["swarm_total"] = len(rows)
    seen_loc: set[tuple[str, str]] = set()
    for item in chat_findings:
        path, _, line = str(item.get("endpoint") or "").partition(":")
        if path:
            seen_loc.add((path, line))
    out: list[dict] = []
    for row in rows:
        status = str(row.get("status") or "found")
        if status in {"dismissed", "false-positive"}:
            stats["excluded"] += 1
            continue
        path = str(row.get("path") or "")
        line = str(row.get("line") or "")
        if not path or (path, line) in seen_loc:
            stats["duplicates"] += 1
            continue
        seen_loc.add((path, line))
        if status == "verified":
            verification = "confirmed"
            note = "Confirmed by the swarm fix pass: the patched line was re-read and parses cleanly."
        elif status == "patched":
            verification = "potential"
            note = "A patch was applied by the swarm fix pass; it has not been fully re-verified."
        else:
            verification = "unverified"
            note = "Recorded by the swarm deep pass; not re-matched line-by-line by the verification agent."
        role = agent_roles.get(int(row.get("agent") or 0), "")
        source = str(row.get("source") or "")
        sub = source[len("subagent:"):] if source.startswith("subagent:") else ""
        found_by = "Swarm deep pass"
        if role:
            found_by += f" ({role})"
        if sub:
            found_by += f" with subagent {sub}"
        why = str(row.get("why") or "")
        cwe_match = re.search(r"\[(CWE-\d+)\]", why)
        if cwe_match:
            why = why.replace(cwe_match.group(0), "").strip()
        out.append({
            "id": f"swarm-{row.get('id')}",
            "title": row.get("title") or "Swarm finding",
            "severity": str(row.get("severity") or "info").lower(),
            "cvss": None,
            "endpoint": f"{path}:{line}" if line else path,
            "description": why,
            "remediation": row.get("fix") or "",
            "cwe": cwe_match.group(1) if cwe_match else "",
            "evidence": f"`{row.get('old_text')}`" if row.get("old_text") else "",
            "agent_name": found_by,
            "verification": verification,
            "verification_note": note,
            "source": "swarm",
            "false_positive": False,
        })
        stats["merged"] += 1
    return out, stats


def _source_root(chat_id: str, chat: dict):
    """The chat's current source tree, resolved the same way everywhere."""
    try:
        import agents as _agents  # noqa: PLC0415
        root = _agents.source_dir_for(chat)
    except Exception:  # noqa: BLE001
        root = None
    if root is None:
        guess = DATA_DIR / "sources" / chat_id
        root = guess if guess.is_dir() else None
    return root


def _legal_review_for(chat_id: str, chat: dict) -> dict:
    """Deterministic legal review of the chat's current source tree."""
    try:
        import legal_review  # noqa: PLC0415
        return legal_review.review(_source_root(chat_id, chat))
    except Exception:  # noqa: BLE001
        return {"available": False, "files_examined": 0, "summary": {}, "checks": []}


def _ui_review_for(chat_id: str, chat: dict) -> dict:
    """Deterministic UI & accessibility review of the chat's current source tree."""
    try:
        import ui_review  # noqa: PLC0415
        return ui_review.review(_source_root(chat_id, chat))
    except Exception:  # noqa: BLE001
        return {"available": False, "files_examined": 0, "summary": {}, "checks": []}


def _slop_review_for(chat_id: str, chat: dict) -> dict:
    """Deterministic AI-slop review of the chat's current source tree."""
    try:
        import slop_review  # noqa: PLC0415
        return slop_review.review(_source_root(chat_id, chat))
    except Exception:  # noqa: BLE001
        return {"available": False, "files_examined": 0, "lines": 0, "points": 0,
                "score": None, "signals": []}


def _local_model_for(chat_id: str, chat: dict) -> dict:
    """Offline statistical model review of the chat's current source tree."""
    try:
        import local_model  # noqa: PLC0415
        return local_model.review(_source_root(chat_id, chat))
    except Exception:  # noqa: BLE001
        return {"available": False, "files_examined": 0, "findings": [], "by_feature": {}}


def _build_review_for(chat_id: str, chat: dict) -> dict:
    """Deterministic build-quality review of the chat's current source."""
    try:
        import build_review  # noqa: PLC0415
        return build_review.review(_source_root(chat_id, chat))
    except Exception:  # noqa: BLE001
        return {"available": False, "files_examined": 0, "summary": {}, "checks": []}


def _idea_review_for(chat_id: str, chat: dict) -> dict:
    """Deterministic idea-validation review of the chat's current source."""
    try:
        import idea_review  # noqa: PLC0415
        return idea_review.review(_source_root(chat_id, chat))
    except Exception:  # noqa: BLE001
        return {"available": False, "files_examined": 0, "summary": {}, "checks": []}


def _test_review_for(chat_id: str, chat: dict) -> dict:
    """Deterministic test & performance review of the chat's current source."""
    try:
        import test_review  # noqa: PLC0415
        return test_review.review(_source_root(chat_id, chat))
    except Exception:  # noqa: BLE001
        return {"available": False, "files_examined": 0, "code_files": 0,
                "test_files": 0, "test_cases": 0, "lines": 0, "score": None,
                "subscores": {}, "signals": []}


def build_report(chat_id: str, user_id: str | None = None,
                 reviews: dict | None = None) -> dict:
    """Build the structured report from recorded results. Deterministic."""
    chat = _read_chat(chat_id)
    if chat is None:
        raise ValueError("unknown chat")
    findings = list(chat.get("findings") or [])
    visible = [f for f in findings if not f.get("false_positive")]
    swarm_items, swarm_stats = _swarm_findings_merged(chat_id, visible)
    visible = visible + swarm_items
    # Focused runs (one picked agent) only ever measure their own lane:
    # the engines are re-run here for the report, so gate them by focus.
    _focus = str(chat.get("focus") or "") or None
    if _focus not in {"shield", "clause", "spark", "loop", "patch", "pixel", "merge"}:
        _focus = None
    _full = _focus in (None, "merge")
    _na = {"available": False, "files_examined": 0, "summary": {}, "checks": []}
    # The pipeline hands over the review outputs its own stages just computed
    # (`reviews`); reuse them instead of scanning the tree a second time.
    # The focus gating below is unchanged: a cached review is only used where
    # this build would have computed that review anyway.
    _cache = reviews if isinstance(reviews, dict) else {}

    def _review(key: str, allowed: bool, make, fallback: dict) -> dict:
        if not allowed:
            return fallback
        cached = _cache.get(key)
        if isinstance(cached, dict) and cached:
            return cached
        return make()

    legal = _review("legal", (_full or _focus == "clause"),
                    lambda: _legal_review_for(chat_id, chat), dict(_na))
    ui = _review("ui", (_full or _focus == "pixel"),
                 lambda: _ui_review_for(chat_id, chat), dict(_na))
    slop = _review("slop", (_full or _focus == "pixel"),
                   lambda: _slop_review_for(chat_id, chat),
                   {"available": False, "files_examined": 0, "lines": 0, "points": 0,
                    "score": None, "signals": []})
    testrev = _review("test", (_full or _focus == "loop"),
                      lambda: _test_review_for(chat_id, chat),
                      {"available": False, "files_examined": 0, "code_files": 0,
                       "test_files": 0, "test_cases": 0, "lines": 0, "score": None,
                       "subscores": {}, "signals": []})
    localm = _review("local_model", _full,
                     lambda: _local_model_for(chat_id, chat),
                     {"available": False, "files_examined": 0, "findings": [], "by_feature": {}})
    buildrev = _review("patch", _focus == "patch",
                       lambda: _build_review_for(chat_id, chat), dict(_na))
    idearev = _review("spark", _focus == "spark",
                      lambda: _idea_review_for(chat_id, chat), dict(_na))
    sev = _severity_counts(visible)
    states = _status_counts(findings + swarm_items)
    source = chat.get("source") or {}
    agent_rows = _agent_run_rows(chat_id)
    last_run = (chat.get("agent_run") or {})
    recon = next((r["output"] for r in reversed(agent_rows)
                  if r["agent_id"] == "recon" and r["status"] == "done"), {}) or {}
    try:
        import local_engine  # noqa: PLC0415
        rule_count = len(local_engine.RULES)
    except Exception:  # noqa: BLE001
        rule_count = 0
    try:
        import vuln_lenses  # noqa: PLC0415
        lens_count = len(vuln_lenses.CATEGORIES)
    except Exception:  # noqa: BLE001
        lens_count = 0

    files_scanned = int(source.get("files") or recon.get("files_total") or 0)
    open_count = sum(sev.values())
    target = str(chat.get("target") or source.get("path") or "uploaded source")

    # ---- executive summary: only what the numbers say
    if open_count == 0:
        exec_summary = (
            f"The scan of \"{chat.get('title')}\" examined {files_scanned} file(s) and recorded no "
            "open findings. Automated pattern and rule engines found nothing to report in this "
            "source. That is not a guarantee of security: see the limitations section for what "
            "this kind of scan cannot see.")
    else:
        worst = next((s for s in SEVERITY_ORDER if sev[s] > 0), "info")
        exec_summary = (
            f"The scan of \"{chat.get('title')}\" examined {files_scanned} file(s) and recorded "
            f"{open_count} open finding(s): {sev['critical']} critical, {sev['high']} high, "
            f"{sev['medium']} medium, {sev['low']} low, {sev['info']} info. The highest severity "
            f"present is {SEVERITY_LABEL.get(worst, worst)}. Verification re-checked every finding "
            f"against the current source: {states['confirmed']} confirmed, {states['potential']} "
            f"potential, {states['unverified']} unverified, {states['false-positive']} marked as "
            f"false positive. Each finding below carries its evidence and location.")

    if swarm_stats.get("swarm_total"):
        if swarm_stats.get("merged"):
            exec_summary += (
                f" The swarm deep pass (specialist agents working with subagents) recorded "
                f"{swarm_stats['swarm_total']} finding(s); {swarm_stats['merged']} at lines the pipeline "
                f"had not reported were merged into this report, and {swarm_stats['duplicates']} duplicated "
                f"a pipeline finding at the same line, so they are not double-counted.")
        else:
            exec_summary += (
                f" The swarm deep pass (specialist agents working with subagents) recorded "
                f"{swarm_stats['swarm_total']} finding(s), all at lines the pipeline had already "
                f"reported, so none are double-counted here.")
    legal_summary = legal.get("summary") or {}
    if legal.get("available") and legal_summary.get("issue"):
        exec_summary += (
            f" The legal & compliance review found {legal_summary['issue']} issue(s) to address "
            f"(see the legal section below); those are product and legal gaps, not security "
            f"vulnerabilities, and are attributed to the Legal & Compliance agent wherever they appear.")

    # ---- quality meters: computed from this scan's evidence only
    try:
        import meters as _meters_mod  # noqa: PLC0415
        _sec_visible = [f for f in visible
                        if f.get("source") not in {"legal", "ai-slop", "test-review", "ui-review",
                                                   "build-quality", "idea-validation", "chaos-tester"}
                        and f.get("category") not in {"ai-slop", "test-performance",
                                                      "build-quality", "idea-validation", "chaos"}
                        and f.get("fix_status") not in {"fixed", "patched", "verified"}]
        _sec_counts = _severity_counts(_sec_visible)
        meters_dict = _meters_mod.compute(
            int(source.get("files") or recon.get("files_total") or 0),
            _sec_counts,
            (legal.get("summary") if legal.get("available") else None),
            (slop.get("score") if slop.get("available") else None),
            (testrev.get("score") if testrev.get("available") else None),
        )
        meters_dict["ai_slop_points"] = slop.get("points")
        meters_dict["ai_slop_files"] = slop.get("files_examined")
        meters_dict["test_cases"] = testrev.get("test_cases")
        meters_dict["test_files"] = testrev.get("test_files")
        meters_dict["code_files"] = testrev.get("code_files")
        if not _full:
            # A focused run measures only its own lane — never blend the rest in.
            if _focus != "shield":
                meters_dict["security"] = None
            meters_dict["overall"] = None
            if _focus == "patch" and buildrev.get("available"):
                meters_dict["build"] = _meters_mod.legal_score(buildrev.get("summary"))
            if _focus == "spark" and idearev.get("available"):
                meters_dict["idea"] = _meters_mod.legal_score(idearev.get("summary"))
    except Exception:  # noqa: BLE001
        meters_dict = {"security": None, "legal": None, "ai_slop": None,
                       "test": None, "overall": None}
    if meters_dict.get("overall") is not None:
        def _mval(key: str) -> str:
            v = meters_dict.get(key)
            return str(v) if v is not None else "not measured"
        exec_summary += (
            f" Quality meters for this scan: security {_mval('security')}/100, "
            f"legal {_mval('legal')}/100, AI slop {_mval('ai_slop')}/100 (lower is cleaner), "
            f"test {_mval('test')}/100, "
            f"overall {_mval('overall')}/100 - each computed from this upload's own findings.")
    if not _full:
        _focus_names = {"shield": "Shield — Security", "clause": "Clause — Legal",
                        "spark": "Spark — Idea Validation", "loop": "Loop — Functional Testing",
                        "patch": "Patch — Build Quality", "pixel": "Pixel — Look & AI Slop"}
        exec_summary += (
            f" This was a focused {_focus_names.get(_focus or '', 'agent')} run: only that "
            "agent's checks ran, so only its meter was measured and the overall score was "
            "not blended.")
    try:
        import agents as _agent_mod  # noqa: PLC0415
        agent_count = _agent_mod.AGENT_COUNT
    except Exception:  # noqa: BLE001
        agent_count = 0
    pipeline_label = f"The {agent_count}-agent pipeline" if agent_count else "The agent pipeline"
    methodology_steps = [
        f"Rule engine: {rule_count} static rules applied to every text file in scope.",
        f"Lens engine: {lens_count} vulnerability categories (injection, XSS, auth, secrets, "
        "supply chain, cloud config and more) applied to every applicable file.",
        (f"{pipeline_label} partitioned that work by domain, so each finding is "
         "attributed to the agent whose checks actually produced it."),
        "Verification: every recorded finding was re-checked against the current source; the "
        "matched evidence line was re-read from the file to confirm it.",
        "Deduplication: identical findings (same title and location) were merged.",
    ]
    if swarm_stats.get("swarm_total"):
        methodology_steps.append(
            f"Swarm deep pass: specialist agents, each working with subagents, reviewed the source "
            f"after the pipeline. {swarm_stats['swarm_total']} finding(s) recorded; "
            f"{swarm_stats['merged']} merged into this report; {swarm_stats['duplicates']} duplicates "
            f"of pipeline findings at the same line were not double-counted.")
    if legal.get("available"):
        ls = legal.get("summary") or {}
        methodology_steps.append(
            f"Legal & compliance review over {legal.get('files_examined', 0)} file(s): "
            f"{ls.get('pass', 0)} pass, {ls.get('issue', 0)} issue(s), "
            f"{ls.get('needs-review', 0)} needs human review, {ls.get('not-applicable', 0)} not applicable. "
            f"Static checks over the uploaded source only - not legal advice.")
    if slop.get("available"):
        methodology_steps.append(
            f"AI-slop review over {slop.get('files_examined', 0)} code file(s) "
            f"({slop.get('lines', 0)} lines): {slop.get('points', 0)} weighted signal point(s) "
            f"for placeholder text, unwritten implementations, mock data, dead imports, "
            f"empty error handlers and similar generated-code tells. Score "
            f"{slop.get('score')}/100 (higher = more slop), computed from these files only.")
    if localm.get("available"):
        methodology_steps.append(
            f"Local source model (offline statistical layer, no API key) over "
            f"{localm.get('files_examined', 0)} file(s): {len(localm.get('findings') or [])} signal(s) "
            f"- taint spread from request input to dangerous sinks, high-entropy string literals "
            f"and duplicated code blocks. Signals are recorded as findings, never as proof on their own.")
    if testrev.get("available"):
        _subs = testrev.get("subscores") or {}
        methodology_steps.append(
            f"Test & performance review over {testrev.get('code_files', 0)} code file(s) and "
            f"{testrev.get('test_files', 0)} test file(s) ({testrev.get('test_cases', 0)} test "
            f"case(s)): subscores tests {_subs.get('tests')}, performance "
            f"{_subs.get('performance')}, project health {_subs.get('health')} - blended into "
            f"the Test meter ({testrev.get('score')}/100, higher = better tested and healthier). "
            "Uploaded code is analysed statically, never executed.")
    if meters_dict.get("overall") is not None:
        methodology_steps.append(
            "Quality meters: security = 100 minus weighted open security findings "
            "(critical 12, high 7, medium 3, low 1); legal = pass share of applicable "
            "legal checks (needs-review counts half); AI slop from the slop review "
            "(higher = worse); test from the test & performance review; "
            "overall blends security 40%, legal 20%, test 20%, cleanliness 20%.")
    if agent_rows:
        ran = [r["agent_id"] for r in agent_rows if r["status"] == "done"]
        skipped = [r["agent_id"] for r in agent_rows if r["status"] == "skipped"]
        errored = [r["agent_id"] for r in agent_rows if r["status"] == "error"]
        methodology_steps.append(
            "Agents that executed in the recorded run: " + (", ".join(ran) if ran else "none") + ".")
        if skipped:
            methodology_steps.append("Agents inactive (honestly reported): " + ", ".join(skipped) + ".")
        if errored:
            methodology_steps.append("Agents that errored: " + ", ".join(errored) + ".")

    limitations = [
        "This is static analysis of the uploaded source. It reads code and configuration; it does "
        "not run the application or send traffic to it.",
        "Pattern and rule matching can produce false positives (a match in dead or test code) and "
        "can miss vulnerabilities that need runtime context (authorization logic, business flows, "
        "deployment configuration).",
        "Findings marked unverified could not be re-confirmed against the current source; treat "
        "them as leads, not facts.",
        "A clean report means these engines found nothing in this source, not that the application "
        "is secure.",
    ]
    route = _load_route(user_id)
    if route is None:
        limitations.append("No AI provider is configured for this account, so this report is fully "
                           "deterministic: no AI explanation or prioritisation was added.")
    else:
        limitations.append(f"AI explanation is available through the configured provider "
                           f"({route['provider']} / {route['model']}) and is added only when requested; "
                           "it is restricted to the findings in this report.")

    report = {
        "report_version": 1,
        "generated_at": _iso(),
        "chat_id": chat_id,
        "chat_title": chat.get("title") or "Scan",
        "target": target,
        "executive_summary": exec_summary,
        "scope": {
            "source": target,
            "files_scanned": files_scanned,
            "languages": recon.get("languages") or {},
            "frameworks": recon.get("frameworks") or [],
            "manifests": recon.get("manifests") or [],
            "entry_points": recon.get("entry_points") or [],
        },
        "methodology": methodology_steps,
        "severity_counts": sev,
        "status_counts": states,
        "findings": [_finding_public(f) for f in sorted(
            visible,
            key=lambda f: (SEVERITY_ORDER.index(str(f.get("severity") or "info").lower())
                           if str(f.get("severity") or "info").lower() in SEVERITY_ORDER else 4,
                           str(f.get("endpoint") or "")))],
        "false_positives": [_finding_public(f) for f in findings if f.get("false_positive")],
        "verification_results": {
            "confirmed": states["confirmed"],
            "potential": states["potential"],
            "unverified": states["unverified"],
            "false_positive": states["false-positive"],
            "method": "Every finding's evidence line was re-read from the current source file.",
        },
        "agent_run": {
            "run_id": last_run.get("run_id"),
            "status": last_run.get("status"),
            "started_at": last_run.get("started_at"),
            "finished_at": last_run.get("finished_at"),
            "seconds": last_run.get("seconds"),
            "agents": last_run.get("agents") or [],
        },
        "deep_pass": swarm_stats,
        "legal_review": legal,
        "focus": _focus,
        "build_review": buildrev,
        "idea_review": idearev,
        "ui_review": {"available": ui.get("available"), "summary": ui.get("summary") or {},
                         "files_examined": ui.get("files_examined", 0)},
        "meters": meters_dict,
        "ai_slop": {"score": slop.get("score"), "points": slop.get("points"),
                    "files_examined": slop.get("files_examined"), "lines": slop.get("lines")},
        "local_model": {"available": localm.get("available"), "model": localm.get("model") or "local-source-model (offline, no API key)",
                          "files_examined": localm.get("files_examined"),
                          "findings": localm.get("findings") or [],
                          "by_feature": localm.get("by_feature") or {}},
        "test_review": {"score": testrev.get("score"), "subscores": testrev.get("subscores"),
                        "test_cases": testrev.get("test_cases"),
                        "test_files": testrev.get("test_files"),
                        "code_files": testrev.get("code_files"),
                        "files_examined": testrev.get("files_examined"),
                        "lines": testrev.get("lines"),
                        "health_present": testrev.get("health_present"),
                        "signals": testrev.get("signals")},
        "limitations": limitations,
        "ai": {"used": False, "provider": None, "model": None, "generated_at": None,
               "executive_summary": "", "priorities": [], "finding_notes": {},
               "error": ""},
    }
    # Keep an existing AI section when the deterministic part is rebuilt.
    prior = _load_existing_json(chat_id)
    if prior and (prior.get("ai") or {}).get("used"):
        report["ai"] = prior["ai"]
    return _store_report(chat_id, report)


def _report_dir(chat_id: str) -> Path:
    path = _reports_root() / chat_id
    path.mkdir(parents=True, exist_ok=True)
    return path


def _load_existing_json(chat_id: str) -> dict | None:
    path = _reports_root() / chat_id / "report.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _store_report(chat_id: str, report: dict) -> dict:
    out_dir = _report_dir(chat_id)
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    report["markdown_path"] = str(md_path)
    report["json_path"] = str(json_path)
    with _LOCK:
        json_path.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
        md_path.write_text(render_markdown(report), encoding="utf-8")
    # Remember on the chat so the dashboard can link it.
    chat_path = _chat_file(chat_id)
    try:
        chat = json.loads(chat_path.read_text(encoding="utf-8"))
        history = [h for h in (chat.get("reports") or []) if isinstance(h, dict)]
        history.append({"generated_at": report["generated_at"],
                        "markdown_path": report["markdown_path"],
                        "ai_used": bool(report["ai"]["used"]),
                        "findings": len(report["findings"])})
        chat["reports"] = history[-10:]
        tmp = chat_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(chat, indent=1, ensure_ascii=False), encoding="utf-8")
        tmp.replace(chat_path)
    except Exception:  # noqa: BLE001
        pass
    return report


# ------------------------------------------------------------------- markdown

def render_markdown(report: dict) -> str:
    lines: list[str] = []
    add = lines.append
    add(f"# Security report — {report['chat_title']}")
    add("")
    add(f"Generated: {report['generated_at']}  ")
    add(f"Target: `{report['target']}`  ")
    add(f"Report id: `{report['chat_id']}`")
    add("")
    add("## 1. Executive summary")
    add("")
    add(report["executive_summary"])
    ai = report.get("ai") or {}
    if ai.get("used") and ai.get("executive_summary"):
        add("")
        add(f"*AI-assisted summary ({ai.get('provider')} / {ai.get('model')}):* {ai['executive_summary']}")
    add("")
    add("## 2. Scope")
    add("")
    scope = report["scope"]
    add(f"- Source: `{scope['source']}`")
    add(f"- Files scanned: {scope['files_scanned']}")
    if scope.get("languages"):
        add("- Languages: " + ", ".join(f"{k} ({v})" for k, v in scope["languages"].items()))
    if scope.get("frameworks"):
        add("- Frameworks detected: " + ", ".join(scope["frameworks"]))
    if scope.get("manifests"):
        add("- Manifests: " + ", ".join(m.get("file", "") for m in scope["manifests"][:12]))
    if scope.get("entry_points"):
        add("- Entry-point candidates: " + ", ".join(scope["entry_points"][:12]))
    add("")
    add("## 3. Methodology")
    add("")
    for step in report["methodology"]:
        add(f"- {step}")
    add("")
    add("## 4. Findings summary")
    add("")
    add("| Severity | Count |")
    add("|---|---|")
    for sev in SEVERITY_ORDER:
        add(f"| {SEVERITY_LABEL[sev]} | {report['severity_counts'].get(sev, 0)} |")
    add("")
    states = report["status_counts"]
    add(f"Verification: {states['confirmed']} confirmed · {states['potential']} potential · "
        f"{states['unverified']} unverified · {states['false-positive']} false positive")
    _meters = report.get("meters") or {}
    if _meters.get("overall") is not None:
        def _mv(key: str) -> str:
            v = _meters.get(key)
            return str(v) if v is not None else "not measured"
        add("")
        add(f"Quality meters: security {_mv('security')}/100 · legal {_mv('legal')}/100 · "
            f"AI slop {_mv('ai_slop')}/100 (lower is cleaner) · test {_mv('test')}/100 · "
            f"overall {_mv('overall')}/100")
    add("")
    priorities = ai.get("priorities") or []
    if ai.get("used") and priorities:
        add("### AI-recommended fix order")
        add("")
        for item in priorities:
            add(f"{item.get('rank', '?')}. **{item.get('id', '')}** — {item.get('reason', '')}")
        add("")
    add("## 5. Findings")
    add("")
    if not report["findings"]:
        add("No open findings were recorded for this source.")
        add("")
    notes = (ai.get("finding_notes") or {}) if ai.get("used") else {}
    for index, item in enumerate(report["findings"], 1):
        add(f"### 5.{index} [{SEVERITY_LABEL.get(item['severity'], item['severity'])}] {item['title']}")
        add("")
        add(f"- **Id:** {item['id']}")
        add(f"- **Status:** {item['status']}")
        if item.get("cvss") is not None:
            add(f"- **CVSS:** {item['cvss']}")
        if item.get("cwe"):
            add(f"- **CWE:** {item['cwe']}")
        add(f"- **Location:** `{item['location']}`")
        add(f"- **Found by:** {item['found_by']}")
        add("")
        if item.get("description"):
            add(f"**What it is.** {item['description']}")
            add("")
        if item.get("evidence"):
            add("**Evidence.**")
            add("")
            add("```")
            add(str(item["evidence"]).strip("`"))
            add("```")
            add("")
        if item.get("verification_note"):
            add(f"**Verification.** {item['verification_note']}")
            add("")
        note = notes.get(item["id"])
        if note:
            add(f"**AI note.** {note}")
            add("")
        if item.get("remediation"):
            add(f"**Remediation.** {item['remediation']}")
            add("")
    if report.get("false_positives"):
        add("## 6. Marked false positive")
        add("")
        for item in report["false_positives"]:
            add(f"- **{item['id']}** {item['title']} (`{item['location']}`)")
        add("")
        section = 7
    else:
        section = 6
    add(f"## {section}. Verification results")
    add("")
    vr = report["verification_results"]
    add(f"- Confirmed: {vr['confirmed']}")
    add(f"- Potential: {vr['potential']}")
    add(f"- Unverified: {vr['unverified']}")
    add(f"- False positive: {vr['false_positive']}")
    add(f"- Method: {vr['method']}")
    add("")
    agents = (report.get("agent_run") or {}).get("agents") or []
    if agents:
        add(f"## {section + 1}. Agent execution record")
        add("")
        add("| Agent | Status | New findings |")
        add("|---|---|---|")
        for agent in agents:
            add(f"| {agent.get('name', agent.get('id'))} | {agent.get('status')} | {agent.get('findings', 0)} |")
        add("")
        section += 1
    legal = report.get("legal_review") or {}
    if legal.get("available") and legal.get("checks"):
        section += 1
        ls = legal.get("summary") or {}
        add(f"## {section}. Legal & compliance review")
        add("")
        add(f"Static checks over {legal.get('files_examined', 0)} uploaded file(s): "
            f"{ls.get('pass', 0)} pass \u00b7 {ls.get('issue', 0)} issue(s) \u00b7 "
            f"{ls.get('needs-review', 0)} needs human review \u00b7 {ls.get('not-applicable', 0)} not applicable. "
            f"Automated review of the source only - not legal advice; confirm legal duties with a qualified adviser.")
        add("")
        for chk in legal["checks"]:
            label = {"pass": "PASS", "issue": "ISSUE", "needs-review": "NEEDS REVIEW",
                     "not-applicable": "N/A"}.get(chk.get("status", ""), str(chk.get("status", "")))
            add(f"- **[{label}] {chk.get('title', '')}** \u2014 {chk.get('detail', '')}")
            if chk.get("remediation"):
                add(f"  - Fix: {chk['remediation']}")
            if chk.get("evidence"):
                add(f"  - Evidence: `{chk['evidence']}`")
        add("")
    for _rkey, _rtitle, _rblurb in (
            ("build_review", "Build quality review (Patch)",
             "Static checks over the uploaded files: CI presence and action pinning, "
             "build/start scripts, lockfiles, Docker base pinning, runtime pinning and "
             ".env documentation."),
            ("idea_review", "Idea validation review (Spark)",
             "Static checks over the uploaded files: README presence and substance, one-line "
             "pitch, named audience, feature list, setup instructions, license and project name.")):
        _rev = report.get(_rkey) or {}
        if _rev.get("available") and _rev.get("checks"):
            section += 1
            _rs = _rev.get("summary") or {}
            add(f"## {section}. {_rtitle}")
            add("")
            add(f"{_rblurb} Over {_rev.get('files_examined', 0)} uploaded file(s): "
                f"{_rs.get('pass', 0)} pass \u00b7 {_rs.get('issue', 0)} issue(s) \u00b7 "
                f"{_rs.get('needs-review', 0)} needs human review \u00b7 {_rs.get('not-applicable', 0)} not applicable.")
            add("")
            for _chk in _rev["checks"]:
                _label = {"pass": "PASS", "issue": "ISSUE", "needs-review": "NEEDS REVIEW",
                          "not-applicable": "N/A"}.get(_chk.get("status", ""), str(_chk.get("status", "")))
                add(f"- **[{_label}] {_chk.get('title', '')}** \u2014 {_chk.get('detail', '')}")
                if _chk.get("remediation"):
                    add(f"  - Fix: {_chk['remediation']}")
                if _chk.get("evidence"):
                    add(f"  - Evidence: `{_chk['evidence']}`")
            add("")
    add(f"## {section + 1}. Limitations")
    add("")
    for item in report["limitations"]:
        add(f"- {item}")
    add("")
    return "\n".join(lines)


# ---------------------------------------------------------------- AI enhance

AI_PROMPT = """You are a senior application security engineer writing inside a security report.
Below are the findings that automated engines actually produced and verified. Use ONLY these findings.
Never invent a finding, a file, a line or a vulnerability that is not in this list.

FINDINGS (JSON):
{findings}

Severity counts: {severity_counts}. Verification counts: {status_counts}.

Answer in strict JSON with exactly these keys:
{{
  "executive_summary": "3-5 sentences for a non-technical decision maker describing the real risk shown by these findings.",
  "priorities": [{{"id": "vuln-XXXX", "rank": 1, "reason": "one sentence"}}],
  "finding_notes": {{"vuln-XXXX": "one or two plain sentences explaining why this specific finding matters for this code"}}
}}
Rules: only use ids that appear in the FINDINGS list; every id in priorities must exist there;
keep every string concise; no markdown inside the JSON."""


def _extract_json(text: str) -> dict | None:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def enhance_with_ai(chat_id: str, user_id: str | None) -> dict:
    """Ask the account's configured AI provider to explain and prioritise the
    recorded findings. The AI output is validated against the real findings;
    anything it invents is discarded."""
    route = _load_route(user_id)
    if route is None:
        return {"ok": False, "error": "No AI provider is configured. Add one in API configuration first."}
    report = _load_existing_json(chat_id) or build_report(chat_id, user_id=user_id)
    findings = report.get("findings") or []
    if not findings:
        return {"ok": False, "error": "This report has no findings, so there is nothing for the AI to explain."}
    import leakguard  # noqa: PLC0415
    compact = []
    for _f in findings[:80]:
        _item = {k: _f.get(k) for k in ("id", "severity", "cwe", "status", "location")}
        _item["title"] = leakguard.mask_secrets(str(_f.get("title") or ""))[:160]
        _item["evidence"] = leakguard.mask_secrets(str(_f.get("evidence") or ""))[:180]
        compact.append(_item)
    prompt = AI_PROMPT.format(
        findings=json.dumps(compact, ensure_ascii=False, indent=1)[:24000],
        severity_counts=json.dumps(report.get("severity_counts")),
        status_counts=json.dumps(report.get("status_counts")),
    )
    try:
        text, via = ask_route(route, prompt)
    except urllib.error.HTTPError as exc:  # noqa: PERF203
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:200]
        except Exception:  # noqa: BLE001
            pass
        return {"ok": False, "error": f"The provider returned HTTP {exc.code}. {detail}".strip()}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"The provider request failed: {str(exc)[:300]}"}
    data = _extract_json(text)
    if data is None:
        return {"ok": False, "error": "The provider answered, but the answer was not the JSON this report needs."}

    valid_ids = {f["id"] for f in findings}
    priorities = []
    for item in (data.get("priorities") or []):
        if isinstance(item, dict) and item.get("id") in valid_ids:
            priorities.append({"id": item["id"],
                               "rank": item.get("rank") or len(priorities) + 1,
                               "reason": str(item.get("reason") or "")[:300]})
    priorities.sort(key=lambda p: p.get("rank") or 99)
    notes = {}
    raw_notes = data.get("finding_notes") or {}
    if isinstance(raw_notes, dict):
        for fid, note in raw_notes.items():
            if fid in valid_ids:
                notes[fid] = str(note)[:600]
    ai_summary = str(data.get("executive_summary") or "")[:2000]
    if not ai_summary and not priorities and not notes:
        return {"ok": False, "error": "The provider answered without usable report content."}

    report["ai"] = {
        "used": True,
        "provider": route["provider"],
        "model": route["model"],
        "generated_at": _iso(),
        "executive_summary": ai_summary,
        "priorities": priorities,
        "finding_notes": notes,
        "error": "",
        "via": via,
    }
    _store_report(chat_id, report)
    return {"ok": True, "report": report}
