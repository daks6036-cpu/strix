"""Smartoai agent hierarchy - eleven agents that genuinely execute.

Every agent below is a real unit of work inside one pipeline. Nothing here
is decorative: each agent has a defined responsibility, takes a defined
input, produces a defined output, calls real detection tools in this code
base, writes execution logs, and has an explicit completion criterion. When
an agent cannot run (for example no source is uploaded) it reports itself as
inactive with the reason, instead of pretending to work.

The eleven agents:

1.  Orchestrator              plans the run, schedules the rest, tracks progress
2.  Application Reconnaissance inventories files, languages, frameworks, entry points
3.  Static Analysis           rule sweep + core lenses on every text file
4.  Authentication Security   auth, session, JWT, privilege, CSRF, rate-limit lenses
5.  API Security              GraphQL, mass-assignment, WebSocket, redirect lenses
6.  Dependency Analysis       supply-chain + cloud-config lenses + manifest audit
7.  Frontend Security         XSS, client-exposure, CORS/header lenses
8.  Backend Security          injection, traversal, SSRF, upload, XXE, logic lenses
9.  Legal & Compliance        privacy/terms links, consent, deletion, billing, contact checks
10. Verification              re-checks every finding against the current source
11. Report Generation         builds the structured report from verified results

The detection tools are the existing engines of this app: the static rule set in
``local_engine`` and the 36-category lens engine in ``vuln_lenses``. The
agents partition that work by domain, so every category has exactly one owner
and every finding is attributed to the agent that actually produced it.
"""

from __future__ import annotations

import contextvars
import json
import re
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from envcompat import runtime_data_dir

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = runtime_data_dir(APP_DIR)
CHATS_DIR = DATA_DIR / "chats"
SOURCES_DIR = DATA_DIR / "sources"
REPORTS_DIR = DATA_DIR / "reports"

CHAT_LOCK = threading.Lock()
RUNNING: dict[str, dict] = {}  # chat_id -> live run state


def _iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# ------------------------------------------------------------------ the roster

AGENTS: list[dict] = [
    {
        "id": "orchestrator",
        "name": "Orchestrator",
        "role": "Plans the run, schedules every other agent, tracks progress and aggregates the result.",
        "input": "The chat record and its uploaded source.",
        "output": "An execution plan, per-agent task states and one run summary.",
        "tools": ["plan", "schedule", "progress tracking"],
        "runs_when": "Always, first and last.",
        "done_when": "Every scheduled agent has finished, errored or reported itself inactive, and the run summary is written.",
        "categories": [],
    },
    {
        "id": "recon",
        "name": "Application Reconnaissance",
        "role": "Inventories the uploaded application: files, languages, frameworks, manifests and entry points.",
        "input": "The uploaded source tree.",
        "output": "A file inventory with language and framework detection, manifest list and entry-point candidates.",
        "tools": ["file walk", "language detection", "framework fingerprints"],
        "runs_when": "A source tree exists in this chat.",
        "done_when": "Every file in scope is counted and classified, or the file cap is reached and noted.",
        "categories": [],
    },
    {
        "id": "static-analysis",
        "name": "Static Analysis",
        "role": "Runs the static rule engine, the core code lenses (including the ReDoS and timing-attack lenses) and the AI-slop review over every text file in scope.",
        "input": "Text files from the source tree.",
        "output": "Findings with file, line, matched snippet and rule or lens attribution.",
        "tools": ["local_engine.RULES (static rules)", "vuln_lenses core categories", "slop_review (AI-generated-code signals)", "local_model (offline statistical source model, no API key)"],
        "runs_when": "At least one text file is in scope.",
        "done_when": "Every text file was scanned by the rule set and the core lenses, or the finding cap stopped the pass and that is noted in the log.",
        "categories": ["secrets", "crypto", "injection-code", "deserialization", "errors-debug", "logging", "ai-slop", "redos", "timing-attacks"],
    },
    {
        "id": "auth-security",
        "name": "Authentication Security",
        "role": "Hunts broken authentication: session flaws, JWT handling, privilege paths, CSRF and missing auth rate limits.",
        "input": "Server-side and client code that touches identity.",
        "output": "Authentication findings attributed to this agent.",
        "tools": ["vuln_lenses: auth-session, jwt, privilege, csrf, rate-limit"],
        "runs_when": "At least one file matches the categories' extensions.",
        "done_when": "Every in-scope file was reviewed by all five authentication categories.",
        "categories": ["auth-session", "jwt", "privilege", "csrf", "rate-limit"],
    },
    {
        "id": "api-security",
        "name": "API Security",
        "role": "Reviews API surfaces: GraphQL exposure, mass assignment, WebSocket trust and open redirects.",
        "input": "API route, schema and handler code.",
        "output": "API findings attributed to this agent.",
        "tools": ["vuln_lenses: graphql, mass-assignment, websocket, open-redirect"],
        "runs_when": "At least one file matches the categories' extensions.",
        "done_when": "Every in-scope file was reviewed by all five API categories.",
        "categories": ["graphql", "mass-assignment", "websocket", "open-redirect", "oauth-oidc"],
    },
    {
        "id": "dependency-analysis",
        "name": "Dependency Analysis",
        "role": "Audits manifests and build files: supply-chain lenses plus real manifest checks (install hooks, unpinned sources, missing lockfiles).",
        "input": "Manifest and CI files (package.json, requirements.txt, CI workflows, Dockerfiles, IaC).",
        "output": "Supply-chain and dependency findings attributed to this agent.",
        "tools": ["vuln_lenses: supply-chain, cloud-config", "manifest audit"],
        "runs_when": "The tree contains at least one manifest, CI or infrastructure file.",
        "done_when": "Every manifest in scope was audited and the supply-chain and cloud-config lenses ran over matching files.",
        "categories": ["supply-chain", "cloud-config"],
    },
    {
        "id": "frontend-security",
        "name": "Frontend Security",
        "role": "Reviews the browser side: XSS sinks, secrets exposed in client code, CORS or header mistakes, postMessage origin trust, tokens stored in web-accessible storage, and clickjacking/framing exposure.",
        "input": "HTML, JavaScript and template files.",
        "output": "Frontend findings attributed to this agent.",
        "tools": ["vuln_lenses: xss, client-exposure, headers-cors"],
        "runs_when": "The tree contains at least one frontend file.",
        "done_when": "Every frontend file was reviewed by all six frontend categories.",
        "categories": ["xss", "client-exposure", "headers-cors", "postmessage", "token-storage", "clickjacking"],
    },
    {
        "id": "backend-security",
        "name": "Backend Security",
        "role": "Reviews the server side: SQL/NoSQL/command injection, template injection, traversal, SSRF, uploads, XXE, business logic and email injection.",
        "input": "Server-side source files.",
        "output": "Backend findings attributed to this agent.",
        "tools": ["vuln_lenses: injection-sql, nosql, injection-command, template-injection, path-traversal, ssrf, file-upload, xxe, business-logic, email-injection"],
        "runs_when": "The tree contains at least one backend source file.",
        "done_when": "Every backend file was reviewed by all ten backend categories.",
        "categories": ["injection-sql", "nosql", "injection-command", "template-injection",
                       "path-traversal", "ssrf", "file-upload", "xxe", "business-logic", "email-injection"],
    },
    {
        "id": "legal-compliance",
        "name": "Legal & Compliance Review",
        "role": "Checks how the product meets its legal obligations in the uploaded source: linked privacy policy and terms, consent before tracking, account deletion and data export, marketing opt-outs, billing clarity, contact routes, retention writing, a security contact, and whether card numbers or ID documents are stored.",
        "input": "The uploaded source tree, including pages and interface copy.",
        "output": "Pass / issue / not-applicable / needs-review for each legal check with file evidence; issues become findings attributed to this agent.",
        "tools": ["legal_review.review (static legal checks over the source)"],
        "runs_when": "A source tree exists in this chat.",
        "done_when": "Every legal check ran over the examined files and reported its honest state, with issues recorded as findings.",
        "categories": [],
    },
    {
        "id": "ui-review",
        "name": "UI & Accessibility Review",
        "role": "Reviews how the interface actually works for people: alt text, form labels, heading order, real links and buttons, document titles, viewport, visible focus, reduced-motion support and landmark regions.",
        "input": "Markup, component and stylesheet files from the uploaded source.",
        "output": "Pass / issue / needs-review / not-applicable for each interface check with file evidence; issues become findings attributed to this agent.",
        "tools": ["ui_review.review (static interface checks over the source)"],
        "runs_when": "The tree contains at least one frontend (markup/CSS/component) file.",
        "done_when": "Every interface check ran over the examined files and reported its honest state, with issues recorded as findings.",
        "categories": [],
    },
    {
        "id": "deep-review",
        "name": "Deep Review",
        "role": "Reasons across lines instead of matching signatures: follows request input through assignments to dangerous sinks (taint tracking), checks that registered routes actually sit behind authentication, that login-style endpoints have rate limiting, that handlers never return raw exceptions to clients, and - in files that authenticate users - hunts object-level access flaws behind the sign-in wall.",
        "input": "The uploaded source tree.",
        "output": "Cross-line findings with the tainted variable, its origin line and the sink it reached, attributed to this agent.",
        "tools": ["deep_review.review (intra-file taint tracking, route-protection and endpoint-consistency analysis)"],
        "runs_when": "A source tree exists in this chat.",
        "done_when": "Every in-scope code file was taint-tracked and consistency-checked, with findings recorded or an honest all-clear.",
        "categories": [],
    },
    {
        "id": "verification",
        "name": "Verification & Testing",
        "role": "Re-checks every finding against the current source and marks it confirmed, potential or unverified; removes duplicates. Also assesses how well the app is tested and how it performs: test-suite quality, performance-risk patterns, and project health (lockfile, CI, docs), feeding the Test meter.",
        "input": "All findings recorded for this chat, the source tree, and its test files.",
        "output": "Each finding carries a verification state and a note with the reason; test/performance findings recorded with evidence.",
        "tools": ["evidence re-match against current files", "deduplication", "test_review.review (test quality, performance risks, pressure/resilience behaviour, project health)"],
        "runs_when": "The chat has at least one finding or a source tree to test-review.",
        "done_when": "Every finding has a verification state, duplicates are removed, and the test & performance review has run.",
        "categories": [],
    },
    {
        "id": "report-generation",
        "name": "Report Generation",
        "role": "Builds the structured security report from the verified findings: executive summary, scope, methodology, findings by severity, evidence, remediation, verification results and limitations.",
        "input": "Verified findings, the recon output and the agent run log.",
        "output": "report.json and report.md stored with the chat and served in the dashboard.",
        "tools": ["report.build_report"],
        "runs_when": "The pipeline reached this stage; runs even with zero findings so the report can say so honestly.",
        "done_when": "The report files are written and linked to the run.",
        "categories": [],
    },
]

AGENT_BY_ID = {a["id"]: a for a in AGENTS}
AGENT_COUNT = len(AGENTS)


# --------------------------------------------------------------- small helpers

def _chat_path(chat_id: str) -> Path:
    # Routed through contexts: a guest's chat files live in its temp tree;
    # everyone else's in the persistent chats directory.
    import contexts

    owner = contexts.current_user_id()
    return Path(contexts.chats_dir_for(owner, str(CHATS_DIR))) / f"{chat_id}.json"


def _read_chat(chat_id: str) -> dict | None:
    try:
        data = json.loads(_chat_path(chat_id).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _write_chat(chat: dict) -> None:
    chat["updated_at"] = time.time()
    path = _chat_path(chat["id"])
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(chat, indent=1, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    # Let the server's chat-summary cache know a chat changed outside it.
    try:
        (path.parent / ".bump").write_text(str(time.time()), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


def _update_chat(chat_id: str, mutator) -> dict | None:
    with CHAT_LOCK:
        chat = _read_chat(chat_id)
        if chat is None:
            return None
        mutator(chat)
        _write_chat(chat)
        return chat


def source_dir_for(chat: dict) -> Path | None:
    import contexts

    stored = Path(contexts.sources_dir_for(chat.get("owner_id") or chat.get("user_id"),
                                            str(SOURCES_DIR))) / str(chat.get("id") or "")
    if stored.is_dir():
        return stored
    source = chat.get("source") or {}
    raw = str(source.get("path") or "")
    if raw:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = APP_DIR.parent.parent / raw if (APP_DIR.parent.parent / raw).exists() else APP_DIR / raw
        if candidate.exists():
            return candidate
    return None


# --------------------------------------------------------- agent_runs plumbing

def _run_row_create(chat_id: str, agent_id: str, run_id: str) -> int:
    import store  # noqa: PLC0415
    with store.conn() as db:
        cur = db.execute(
            "INSERT INTO agent_runs (chat_id, agent_id, status, input, output, log, findings, started_at)"
            " VALUES (?, ?, 'queued', '', '', '[]', 0, ?)",
            (chat_id, agent_id, _iso()),
        )
        db.commit()
        return int(cur.lastrowid or 0)


def _run_row_update(row_id: int, **fields) -> None:
    import store  # noqa: PLC0415
    if not fields:
        return
    cols, vals = [], []
    for key, value in fields.items():
        if key in {"input", "output", "log"} and not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False)
        cols.append(f"{key} = ?")
        vals.append(value)
    vals.append(row_id)
    with store.conn() as db:
        db.execute(f"UPDATE agent_runs SET {', '.join(cols)} WHERE id = ?", vals)
        db.commit()


class AgentContext:
    """One agent's execution state during a pipeline run."""

    def __init__(self, chat_id: str, agent: dict, run_id: str):
        self.chat_id = chat_id
        self.agent = agent
        self.run_id = run_id
        self.row_id = _run_row_create(chat_id, agent["id"], run_id)
        self.log: list[dict] = []
        self.findings = 0
        self.started = time.time()
        self.input_summary = ""
        self.output_summary: dict = {}

    def _live_entry(self, live: dict) -> dict:
        # Seeded by _live_init, but never trust it: pseudo-agents (Patch/Spark
        # in Overall runs) must not KeyError the whole pipeline.
        return live["agents"].setdefault(
            self.agent["id"],
            {"name": self.agent.get("name", self.agent["id"]), "status": "running",
             "findings": 0, "log_tail": "", "seconds": 0.0})

    def line(self, text: str) -> None:
        self.log.append({"t": _iso(), "line": text})
        live = RUNNING.get(self.chat_id)
        if live is not None:
            entry = self._live_entry(live)
            entry["log_tail"] = text
            entry["status"] = "running"

    def start(self, input_summary: str) -> None:
        self.input_summary = input_summary
        _run_row_update(self.row_id, status="running", input=input_summary, started_at=_iso())
        live = RUNNING.get(self.chat_id)
        if live is not None:
            entry = self._live_entry(live)
            entry["status"] = "running"
            entry["started_at"] = _iso()

    def finish(self, status: str, output: dict | None = None, findings: int = 0) -> None:
        self.output_summary = output or {}
        self.findings = findings
        _run_row_update(
            self.row_id,
            status=status,
            output=self.output_summary,
            log=self.log,
            findings=findings,
            finished_at=_iso(),
        )
        live = RUNNING.get(self.chat_id)
        if live is not None:
            entry = self._live_entry(live)
            entry["status"] = status
            entry["findings"] = findings
            entry["finished_at"] = _iso()
            entry["output"] = self.output_summary
            entry["seconds"] = round(time.time() - self.started, 2)

    def inactive(self, reason: str) -> None:
        self.line(f"Inactive: {reason}")
        self.finish("skipped", {"inactive_reason": reason})


# ------------------------------------------------------------- finding storage

_SEV_CVSS = {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0}


def _finding_key(item: dict) -> tuple:
    return (str(item.get("title") or "").strip().lower(),
            str(item.get("endpoint") or "").strip().lower())


def _next_vuln_number(findings: list[dict]) -> int:
    highest = 0
    for item in findings:
        match = re.fullmatch(r"vuln-(\d+)", str(item.get("id") or ""))
        if match:
            highest = max(highest, int(match.group(1)))
    return highest + 1


def _engine_finding_to_chat(item: dict, agent: dict, number: int) -> dict:
    location = (item.get("code_locations") or [{}])[0]
    file_name = str(location.get("file") or "")
    line_no = location.get("start_line")
    endpoint = f"{file_name}:{line_no}" if file_name and line_no else (file_name or item.get("endpoint") or "")
    out = {
        "id": f"vuln-{number:04d}",
        "title": item.get("title") or "Untitled finding",
        "severity": str(item.get("severity") or "info"),
        "cvss": item.get("cvss") if item.get("cvss") is not None else _SEV_CVSS.get(str(item.get("severity")), 0.0),
        "endpoint": endpoint,
        "description": item.get("description") or "",
        "remediation": item.get("remediation_steps") or item.get("remediation") or "",
        "fix_status": "manual",
        "fix_note": "",
        "fix_diff": "",
        "cwe": item.get("cwe") or "",
        "agent_id": agent["id"],
        "agent_name": agent["name"],
        "category": item.get("category") or agent["id"],
        "confidence": item.get("confidence") or "high",
        "evidence": item.get("evidence") or (f"`{location.get('snippet')}`" if location.get("snippet") else ""),
        "technical_analysis": item.get("technical_analysis") or item.get("analysis") or "",
        "verification": "unverified",
        "verification_note": "Not verified yet.",
        "proof": item.get("proof") or None,
        "source": item.get("_source") or item.get("source") or "agent",
        "run_at": _iso(),
    }
    return out


def _merge_findings(chat_id: str, agent: dict, engine_items: list[dict]) -> tuple[int, int]:
    """Add new findings and attribute existing identical ones to the agent.

    Returns (added, attributed).
    """
    added = 0
    attributed = 0

    def mutate(chat: dict) -> None:
        nonlocal added, attributed
        findings = chat.setdefault("findings", [])
        index = {_finding_key(f): f for f in findings}
        number = _next_vuln_number(findings)
        for item in engine_items:
            shaped = _engine_finding_to_chat(item, agent, number)
            key = _finding_key(shaped)
            existing = index.get(key)
            if existing is not None:
                # Findings first recorded by the generic engine pass carry no
                # provenance fields; backfill them from the claiming agent's
                # shaped copy so every stored finding is fully attributed.
                existing.setdefault("source", shaped["source"])
                existing.setdefault("confidence", shaped["confidence"])
                existing.setdefault("technical_analysis", shaped["technical_analysis"])
                _locs = item.get("code_locations")
                if not _locs and shaped.get("endpoint"):
                    _fp, _, _lp = str(shaped["endpoint"]).rpartition(":")
                    _locs = [{"file": _fp or str(shaped["endpoint"]),
                              "start_line": int(_lp) if _lp.isdigit() else 1,
                              "snippet": ""}]
                existing.setdefault("code_locations", _locs or [])
                existing.setdefault("proof", shaped["proof"])
                existing.setdefault("run_at", shaped["run_at"])
                if not existing.get("agent_id"):
                    existing["agent_id"] = agent["id"]
                    existing["agent_name"] = agent["name"]
                    existing["category"] = shaped["category"]
                    existing.setdefault("cwe", shaped["cwe"])
                    if not existing.get("evidence"):
                        existing["evidence"] = shaped["evidence"]
                    attributed += 1
                continue
            findings.append(shaped)
            index[key] = shaped
            number += 1
            added += 1

    _update_chat(chat_id, mutate)
    return added, attributed


# --------------------------------------------------------------- file scoping

def _files_in_scope(root: Path) -> list[Path]:
    import local_engine  # noqa: PLC0415
    return local_engine.source_files(root)


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _read(path: Path) -> str:
    import local_engine  # noqa: PLC0415
    return local_engine.read_text(path)


# -------------------------------------------------------------- reconnaissance

_LANG_BY_EXT = {
    "py": "Python", "js": "JavaScript", "mjs": "JavaScript", "cjs": "JavaScript",
    "ts": "TypeScript", "tsx": "TypeScript (React)", "jsx": "JavaScript (React)",
    "vue": "Vue", "svelte": "Svelte", "php": "PHP", "rb": "Ruby", "go": "Go",
    "java": "Java", "kt": "Kotlin", "cs": "C#", "rs": "Rust", "c": "C", "h": "C header",
    "cpp": "C++", "hpp": "C++ header", "swift": "Swift", "scala": "Scala",
    "sql": "SQL", "sh": "Shell", "bash": "Shell", "yml": "YAML", "yaml": "YAML",
    "json": "JSON", "html": "HTML", "htm": "HTML", "css": "CSS", "tf": "Terraform",
    "gradle": "Gradle", "lua": "Lua", "ex": "Elixir", "exs": "Elixir", "pl": "Perl",
    "dockerfile": "Dockerfile",
}

_MANIFEST_NAMES = {
    "package.json": "npm", "requirements.txt": "pip", "pyproject.toml": "Python project",
    "pipfile": "pipenv", "poetry.lock": "poetry", "go.mod": "Go modules",
    "cargo.toml": "Cargo", "cargo.lock": "Cargo lockfile", "gemfile": "Bundler",
    "composer.json": "Composer", "pom.xml": "Maven", "build.gradle": "Gradle",
    "dockerfile": "Docker", "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose", "package-lock.json": "npm lockfile",
    "yarn.lock": "yarn lockfile", "pnpm-lock.yaml": "pnpm lockfile",
}

_FRAMEWORK_HINTS = [
    ("Django", [r"manage\.py", r"from django", r"django\."]),
    ("Flask", [r"from flask", r"import flask"]),
    ("FastAPI", [r"fastapi", r"from fastapi"]),
    ("Express", [r"require\(['\"]express", r"from ['\"]express"]),
    ("Next.js", [r"next/", r"next\.config"]),
    ("React", [r"from ['\"]react", r"require\(['\"]react"]),
    ("Vue", [r"from ['\"]vue", r"new Vue"]),
    ("Angular", [r"@angular/"]),
    ("Spring", [r"org\.springframework"]),
    ("Laravel", [r"Illuminate\\"]),
    ("Rails", [r"Rails\.application", r"config/application\.rb"]),
]


def _run_recon(ctx: AgentContext, root: Path) -> dict:
    import local_engine  # noqa: PLC0415
    files = _files_in_scope(root)
    languages: dict[str, int] = {}
    manifests: list[dict] = []
    entry_points: list[str] = []
    frameworks: set[str] = set()
    total_bytes = 0
    text_files = 0
    for path in files:
        rel = _rel(path, root)
        ext = path.suffix.lower().lstrip(".")
        name = path.name.lower()
        lang = _LANG_BY_EXT.get(ext) or ("Dockerfile" if name == "dockerfile" else "")
        if lang:
            languages[lang] = languages.get(lang, 0) + 1
        if name in _MANIFEST_NAMES:
            manifests.append({"file": rel, "kind": _MANIFEST_NAMES[name]})
        try:
            total_bytes += path.stat().st_size
        except OSError:
            pass
        text = _read(path)
        if not text:
            continue
        text_files += 1
        head = text[:4000]
        if re.search(r"__main__|app\s*=\s*Flask|FastAPI\(|uvicorn\.run|app\.listen|serve\(", head):
            entry_points.append(rel)
        for framework, patterns in _FRAMEWORK_HINTS:
            if framework in frameworks:
                continue
            if any(re.search(p, head) or re.search(p, rel) for p in patterns):
                frameworks.add(framework)
    top_langs = sorted(languages.items(), key=lambda kv: kv[1], reverse=True)[:8]
    summary = {
        "files_total": len(files),
        "text_files": text_files,
        "total_bytes": total_bytes,
        "languages": dict(top_langs),
        "frameworks": sorted(frameworks),
        "manifests": manifests[:40],
        "entry_points": entry_points[:40],
        "file_cap_reached": len(files) >= local_engine.MAX_FILES,
        "scope_stats": dict(getattr(local_engine, "LAST_SCOPE_STATS", {}) or {}),
        "scale_class": ("enterprise-scale" if (len(files) >= 20000 or total_bytes >= 1_000_000_000)
                        else "large" if len(files) >= 2000 else "standard"),
    }
    ctx.line(f"Inventoried {len(files)} files ({text_files} readable as text, {total_bytes} bytes).")
    _scope = getattr(local_engine, "LAST_SCOPE_STATS", {}) or {}
    if _scope:
        ctx.line(f"Scope: {_scope.get('candidates', len(files))} candidate text files, "
                 f"{_scope.get('examined', len(files))} examined"
                 f"{' (cap reached - auth/entry-point/API files were prioritised)' if _scope.get('capped') else ''}; "
                 f"{_scope.get('skipped_generated', 0)} generated and {_scope.get('skipped_minified', 0)} minified/bundled files skipped.")
    if top_langs:
        ctx.line("Languages: " + ", ".join(f"{k} ({v})" for k, v in top_langs))
    if frameworks:
        ctx.line("Frameworks detected: " + ", ".join(sorted(frameworks)))
    if manifests:
        ctx.line(f"Manifests found: {len(manifests)} ({', '.join(m['file'] for m in manifests[:6])}{'…' if len(manifests) > 6 else ''})")
    if entry_points:
        ctx.line(f"Entry-point candidates: {len(entry_points)}")
    return summary


# --------------------------------------------------------- domain agent runner

def _run_domain_agent(ctx: AgentContext, root: Path, agent: dict) -> tuple[list[dict], dict]:
    """Run this agent's own lens categories over the files they apply to."""
    import vuln_lenses  # noqa: PLC0415
    categories = agent["categories"]
    items: list[dict] = []
    scanned = 0
    matched_files = 0
    cap = 4000
    for path in _files_in_scope(root):
        if len(items) >= cap:
            ctx.line("Finding cap reached; the pass stops here and that is recorded.")
            break
        text = _read(path)
        if not text:
            continue
        rel = _rel(path, root)
        applicable = []
        for key in categories:
            spec = vuln_lenses.CATEGORIES.get(key) or {}
            exts = spec.get("exts") or set()
            suffix = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
            if "*" in exts or suffix in exts:
                applicable.append(key)
        if not applicable:
            continue
        matched_files += 1
        scanned += 1
        try:
            found = vuln_lenses.review_file(rel, text, 1, applicable)
        except Exception as exc:  # noqa: BLE001
            ctx.line(f"Review failed on {rel}: {exc}")
            continue
        lines = text.splitlines()
        for item in found:
            line_no = int(item.get("line") or 1)
            snippet = lines[line_no - 1].strip()[:220] if 1 <= line_no <= len(lines) else ""
            item.setdefault("code_locations", [{"file": rel, "start_line": line_no, "snippet": snippet}])
            item.setdefault("description", item.get("why") or "")
            item.setdefault("remediation_steps", item.get("fix") or "")
            item.setdefault("technical_analysis",
                            f"Lens `{item.get('category', 'lens')}` matched this line in `{rel}`.")
            item.setdefault("evidence", f"`{snippet}`" if snippet else "")
            item.setdefault("confidence", "high")
            item.setdefault("source", "lens")
            items.append(item)
    ctx.line(f"Reviewed {matched_files} applicable files with categories: {', '.join(categories)}.")
    stats = {"files_reviewed": matched_files, "engine_matches": len(items)}
    return items, stats


def _run_static_rules(ctx: AgentContext, root: Path) -> tuple[list[dict], dict]:
    """The static rule engine over every text file."""
    import local_engine  # noqa: PLC0415
    files = _files_in_scope(root)
    found = local_engine.rule_scan(files, root)
    ctx.line(f"Rule sweep finished: {len(local_engine.RULES)} rules over {len(files)} files, {len(found)} matches.")
    # Wave 13: actually execute the dangerous patterns in a sandbox to prove
    # them, instead of only pattern-matching. Bounded and timeout-guarded.
    proof_stats: dict = {}
    try:
        import poc_runner  # noqa: PLC0415
        proof_stats = poc_runner.attach_proofs(found)
        if proof_stats.get("attempted"):
            ctx.line(f"Sandbox proof run: {proof_stats['attempted']} pattern(s) executed in isolated "
                     f"subprocesses — {proof_stats.get('proved', 0)} proved exploitable, "
                     f"{proof_stats.get('not_reproduced', 0)} not reproduced, "
                     f"{proof_stats.get('skipped', 0)} skipped ({proof_stats.get('seconds', 0)}s).")
    except Exception as exc:  # noqa: BLE001
        ctx.line(f"Sandbox proof run unavailable: {exc}")
    return found, {"files_scanned": len(files), "rule_matches": len(found), "proofs": proof_stats}


# ----------------------------------------------------------- dependency audit

_RISKY_RANGE = re.compile(r"^(?:\*|latest|next|x|X|>=?\s*0)$")


def _manifest_findings(root: Path) -> list[dict]:
    """Real manifest checks. Every item produced here is backed by evidence in
    the actual file: install hooks, unpinned versions, remote sources, missing
    lockfiles."""
    items: list[dict] = []

    def add(title: str, severity: str, cwe: str, rel: str, why: str, fix: str,
            line: int = 1, snippet: str = "") -> None:
        items.append({
            "title": title, "severity": severity, "cwe": cwe,
            "description": why, "remediation_steps": fix,
            "code_locations": [{"file": rel, "start_line": line, "snippet": snippet}],
            "category": "dependency-manifest", "confidence": "high",
            "technical_analysis": f"Manifest audit matched `{rel}`.",
            "evidence": f"`{snippet}`" if snippet else f"`{rel}`",
            "source": "manifest-audit",
        })

    for path in _files_in_scope(root):
        name = path.name.lower()
        rel = _rel(path, root)
        if name == "package.json":
            try:
                data = json.loads(_read(path) or "{}")
            except Exception:  # noqa: BLE001
                continue
            scripts = data.get("scripts") or {}
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                if hook in scripts:
                    line = _line_of(_read(path), f'"{hook}"')
                    add(f"npm {hook} hook runs code at install time", "medium", "CWE-829", rel,
                        f"The manifest defines a `{hook}` script (`{str(scripts[hook])[:120]}`). "
                        "Install hooks run automatically on every machine that installs this package, "
                        "which is a supply-chain execution point.",
                        "Review the hook, keep it minimal, and pin and verify the packages it runs.",
                        line, f'"{hook}": "{str(scripts[hook])[:80]}"')
            unpinned = []
            risky_sources = []
            for section in ("dependencies", "devDependencies"):
                for dep, version in (data.get(section) or {}).items():
                    v = str(version).strip()
                    if _RISKY_RANGE.match(v) or v.startswith(("git://", "http://", "https://", "file:")):
                        if v.startswith(("git://", "http://", "https://", "file:")):
                            risky_sources.append((dep, v))
                        else:
                            unpinned.append((dep, v))
            if unpinned:
                line = _line_of(_read(path), unpinned[0][0])
                names = ", ".join(f"{d}@{v}" for d, v in unpinned[:6])
                add("Unpinned npm dependency versions", "low", "CWE-1104", rel,
                    f"{len(unpinned)} dependencies use an open version range or tag ({names}). "
                    "A future publish of any of them changes what your build installs.",
                    "Pin exact versions or use a lockfile that the build respects.",
                    line, f'"{unpinned[0][0]}": "{unpinned[0][1]}"')
            if risky_sources:
                line = _line_of(_read(path), risky_sources[0][0])
                names = ", ".join(f"{d} ({v[:60]})" for d, v in risky_sources[:4])
                add("npm dependency fetched from a remote URL", "medium", "CWE-829", rel,
                    f"Dependencies resolve from a raw URL instead of the registry ({names}). "
                    "The content at that URL can change at any time.",
                    "Publish through a registry with integrity hashes, or vendor the dependency.",
                    line, f'"{risky_sources[0][0]}": "{risky_sources[0][1][:80]}"')
            total_deps = len(data.get("dependencies") or {}) + len(data.get("devDependencies") or {})
            if total_deps:
                lock = path.parent / "package-lock.json"
                yarn = path.parent / "yarn.lock"
                pnpm = path.parent / "pnpm-lock.yaml"
                if not (lock.exists() or yarn.exists() or pnpm.exists()):
                    add("No lockfile next to package.json", "low", "CWE-1104", rel,
                        f"The manifest declares {total_deps} dependencies but no lockfile "
                        "(package-lock.json, yarn.lock or pnpm-lock.yaml) sits next to it, so "
                        "transitive versions float between installs.",
                        "Commit a lockfile and install with `npm ci` in CI and production.",
                        1, '"dependencies"')
        elif name == "requirements.txt":
            text = _read(path) or ""
            unpinned_lines = []
            for i, raw_line in enumerate(text.splitlines(), 1):
                line = raw_line.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                if "==" not in line and not line.endswith((".whl", ".tar.gz")):
                    unpinned_lines.append((i, line))
            if unpinned_lines:
                i, sample = unpinned_lines[0]
                add("Unpinned Python requirements", "low", "CWE-1104", rel,
                    f"{len(unpinned_lines)} requirement lines are not pinned with `==` "
                    f"(for example `{sample}`). The version installed tomorrow can differ from the one you tested.",
                    "Pin every requirement with `==` and keep a compiled lockfile for deployments.",
                    i, sample[:120])
    return items


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


# ------------------------------------------------------------------ verifier

def _run_verification(ctx: AgentContext, root: Path | None, chat_id: str,
                        reviews: dict | None = None) -> dict:
    """Test & performance review, then re-check every finding against the source."""
    test_stats: dict = {}
    if root is not None:
        try:
            import test_review  # noqa: PLC0415
            tout = test_review.review(root)
            if isinstance(reviews, dict):
                reviews["test"] = tout
            if tout.get("available"):
                titems = [{
                    "title": s.get("title") or "Test/performance signal",
                    "severity": s.get("severity") or "low",
                    "description": s.get("detail") or "",
                    "remediation": s.get("remediation") or "",
                    "cwe": "",
                    "category": "test-performance",
                    "_source": "test-review",
                    "confidence": "high",
                    "evidence": f"`{s.get('snippet')}`" if s.get("snippet") else "",
                    "analysis": f"Test/performance signal `{s.get('type')}`.",
                    "code_locations": [{"file": s.get("file") or "",
                                        "start_line": int(s.get("line") or 1),
                                        "snippet": s.get("snippet") or ""}],
                } for s in (tout.get("signals") or [])]
                added, attributed = _merge_findings(
                    chat_id, AGENT_BY_ID["verification"], titems)
                subs = tout.get("subscores") or {}
                ctx.line(f"Test & performance review: Test meter {tout.get('score')}/100 "
                         f"(tests {subs.get('tests')}, performance {subs.get('performance')}, "
                         f"project health {subs.get('health')}); {tout.get('test_cases', 0)} test "
                         f"case(s) in {tout.get('test_files', 0)} test file(s) across "
                         f"{tout.get('code_files', 0)} code file(s). {added} finding(s) recorded, "
                         f"{attributed} already present.")
                test_stats = {"test_score": tout.get("score"), "test_subscores": subs,
                              "test_cases": tout.get("test_cases"), "test_files": tout.get("test_files"),
                              "code_files": tout.get("code_files"),
                              "test_signals": len(titems), "test_new": added}
        except Exception as exc:  # noqa: BLE001
            ctx.line(f"Test & performance review failed: {exc}")
    chat = _read_chat(chat_id) or {}
    findings = chat.get("findings") or []
    if not findings:
        ctx.line("No findings recorded; verification has nothing to check.")
        return {"checked": 0, "confirmed": 0, "potential": 0, "unverified": 0,
                "duplicates_removed": 0, **test_stats}
    confirmed = potential = unverified = duplicates = 0
    seen: dict[tuple, dict] = {}
    kept: list[dict] = []
    for item in findings:
        key = _finding_key(item)
        if key in seen:
            duplicates += 1
            first = seen[key]
            if not first.get("agent_id") and item.get("agent_id"):
                first["agent_id"] = item["agent_id"]
                first["agent_name"] = item.get("agent_name")
            continue
        seen[key] = item
        kept.append(item)
        if str(item.get("source") or "") == "legal":
            item["verification"] = "potential"
            item["verification_note"] = ("Legal check: based on the presence or absence of documents and "
                                         "code paths in the upload rather than one line to re-match. "
                                         "A human should confirm it before acting.")
            potential += 1
            continue
        endpoint = str(item.get("endpoint") or "")
        file_part = endpoint.split(":", 1)[0] if endpoint else ""
        line_part = endpoint.split(":", 1)[1] if ":" in endpoint else ""
        snippet = str(item.get("evidence") or "").strip().strip("`")
        file_path = (root / file_part) if (root and file_part) else None
        if file_path is not None and file_path.is_file():
            text = _read(file_path) or ""
            lines = text.splitlines()
            if snippet:
                try:
                    line_no = int(line_part) if line_part else 0
                except ValueError:
                    line_no = 0
                current = lines[line_no - 1].strip()[:220] if 1 <= line_no <= len(lines) else ""
                if current and snippet in current or current in snippet:
                    item["verification"] = "confirmed"
                    item["verification_note"] = f"Confirmed: the matched line is still in {file_part}:{line_no}."
                    confirmed += 1
                else:
                    found_at = next((i for i, ln in enumerate(lines, 1) if snippet in ln), 0)
                    if found_at:
                        item["verification"] = "confirmed"
                        item["verification_note"] = f"Confirmed: the evidence moved to {file_part}:{found_at}."
                        confirmed += 1
                    else:
                        item["verification"] = "unverified"
                        item["verification_note"] = ("Unverified: the original evidence is no longer in the file; "
                                                    "the code may have changed since the scan.")
                        unverified += 1
            else:
                try:
                    line_no = int(line_part) if line_part else 0
                except ValueError:
                    line_no = 0
                if line_no and 1 <= line_no <= len(lines):
                    item["verification"] = "potential"
                    item["verification_note"] = ("Potential: the location still exists but this finding has no stored "
                                                "evidence line, so it cannot be re-matched automatically.")
                    potential += 1
                else:
                    item["verification"] = "unverified"
                    item["verification_note"] = "Unverified: the recorded location is outside the current file."
                    unverified += 1
        else:
            if file_part and root is not None:
                item["verification"] = "unverified"
                item["verification_note"] = f"Unverified: {file_part} is not part of the current source."
                unverified += 1
            else:
                item["verification"] = "unverified"
                item["verification_note"] = "Unverified: this finding has no file location to re-check."
                unverified += 1
        if str(item.get("confidence") or "") == "low" and item.get("verification") == "confirmed":
            item["verification"] = "potential"
            item["verification_note"] += " The detector marked it low confidence, so it stays potential until reviewed."
            confirmed -= 1
            potential += 1

    def mutate(chat_doc: dict) -> None:
        chat_doc["findings"] = kept

    _update_chat(chat_id, mutate)
    ctx.line(f"Checked {len(kept)} findings: {confirmed} confirmed, {potential} potential, "
             f"{unverified} unverified, {duplicates} duplicates removed.")
    return {"checked": len(kept), "confirmed": confirmed, "potential": potential,
            "unverified": unverified, "duplicates_removed": duplicates, **test_stats}


# ----------------------------------------------------------------- the report

def _run_report(ctx: AgentContext, chat_id: str, user_id: str | None,
                reviews: dict | None = None) -> dict:
    import report as report_mod  # noqa: PLC0415
    built = report_mod.build_report(chat_id, user_id=user_id, reviews=reviews)
    # Persist this scan's quality meters on the chat so the dashboard can
    # aggregate per-app meters without re-reading every source tree.
    try:
        def _store_meters(doc: dict) -> None:
            if built.get("meters"):
                doc["meters"] = built["meters"]
        _update_chat(chat_id, _store_meters)
    except Exception:  # noqa: BLE001
        pass
    ctx.line(f"Report written: {built.get('markdown_path', '')}")
    ctx.line(f"Report JSON: {built.get('json_path', '')}")
    return {"markdown_path": built.get("markdown_path"), "json_path": built.get("json_path"),
            "findings": built.get("finding_count", 0), "severity_counts": built.get("severity_counts") or {}}


# ------------------------------------------------------------------ pipeline

PIPELINE_ORDER = ["orchestrator", "recon", "static-analysis", "auth-security", "api-security",
                  "dependency-analysis", "frontend-security", "backend-security", "legal-compliance",
                  "ui-review", "verification", "report-generation"]

# The seven Reviewfloor crew members a visitor can pick to lead a scan.
# ``merge`` (Merge — Overall) is the full pipeline; every other focus runs
# only its own stage(s) and skips the rest. Focus is stored on the chat.
FOCUS_AGENTS = {
    "shield": "Shield — Security",
    "clause": "Clause — Legal",
    "spark": "Spark — Idea Validation",
    "loop": "Loop — Functional Testing",
    "patch": "Patch — Build Quality",
    "pixel": "Pixel — Look & AI Slop",
    "merge": "Merge — Overall",
}
FOCUS_IDS = set(FOCUS_AGENTS)

# Patch and Spark have no 13-agent roster entry of their own (the roster
# stays at 13 by design); these pseudo-agents carry their focused runs.
PSEUDO_AGENTS = {
    "patch": {
        "id": "patch", "name": "Patch — Build Quality",
        "role": "Build-quality review over the upload (CI, lockfiles, Docker pins, scripts).",
        "input": "The chat record and its uploaded source.",
        "output": "Build-quality findings from the focused Patch run.",
        "tools": ["build_review"],
        "runs_when": "When Patch leads a focused run, and inside every Overall (Merge) run.",
        "done_when": "The build review over the source tree has finished.",
        "categories": [],
    },
    "spark": {
        "id": "spark", "name": "Spark — Idea Validation",
        "role": "Idea-validation review over the upload (README, pitch, audience, setup, license).",
        "input": "The chat record and its uploaded source.",
        "output": "Idea-validation findings from the focused Spark run.",
        "tools": ["idea_review"],
        "runs_when": "When Spark leads a focused run, and inside every Overall (Merge) run.",
        "done_when": "The idea review over the source tree has finished.",
        "categories": [],
    },
}


def _live_init(chat_id: str, run_id: str, focus: str | None = None) -> None:
    RUNNING[chat_id] = {
        "run_id": run_id,
        "started_at": _iso(),
        "status": "running",
        "agents": {a["id"]: {"name": a["name"], "status": "queued", "findings": 0,
                              "log_tail": "", "seconds": 0.0}
                   for a in AGENTS},
    }
    _seed_pseudo = ([focus] if focus in PSEUDO_AGENTS
                    else list(PSEUDO_AGENTS) if focus in (None, "merge") else [])
    for _pid in _seed_pseudo:
        RUNNING[chat_id]["agents"][_pid] = {
            "name": PSEUDO_AGENTS[_pid]["name"], "status": "queued",
            "findings": 0, "log_tail": "", "seconds": 0.0}


def _prune_live() -> None:
    """Drop finished live states so the RUNNING map cannot grow forever."""
    now = time.time()
    for key in list(RUNNING.keys()):
        entry = RUNNING.get(key) or {}
        if entry.get("status") in {"completed", "failed"}:
            finished = entry.get("finished_at_ts") or 0
            if now - finished > 1800:
                RUNNING.pop(key, None)


def _prune_agent_runs(chat_id: str, keep: int = 200) -> None:
    """Keep the execution log bounded per chat."""
    try:
        import store  # noqa: PLC0415
        with store.conn() as db:
            db.execute(
                "DELETE FROM agent_runs WHERE chat_id = ? AND id NOT IN ("
                " SELECT id FROM agent_runs WHERE chat_id = ? ORDER BY id DESC LIMIT ?)",
                (chat_id, chat_id, keep),
            )
            db.commit()
    except Exception:  # noqa: BLE001
        pass


def start_pipeline(chat_id: str, user_id: str | None = None) -> dict:
    """Start the agent pipeline on a chat in the background. One at a time."""
    live = RUNNING.get(chat_id)
    if live and live.get("status") == "running":
        return {"ok": False, "error": "An agent run is already working on this chat."}
    chat = _read_chat(chat_id)
    if chat is None:
        return {"ok": False, "error": "unknown chat"}
    run = chat.get("run") or {}
    if run.get("status") == "running":
        return {"ok": False, "error": "A scan is running in this chat. Wait for it to finish."}
    run_id = uuid.uuid4().hex[:12]
    _prune_live()
    _prune_agent_runs(chat_id)
    _focus = str(chat.get("focus") or "") or None
    if _focus not in FOCUS_IDS:
        _focus = None
    _live_init(chat_id, run_id, _focus)
    # The pipeline runs on its own thread; carry the request context (guest
    # routing) into it explicitly so it reads/writes the same ephemeral tree.
    import contexts

    _ctx = contextvars.copy_context() if contexts.is_guest() else None
    if _ctx is not None:
        target = lambda *a, **kw: _ctx.run(_pipeline, *a, **kw)  # noqa: E731
    else:
        target = _pipeline
    thread = threading.Thread(target=target, args=(chat_id, user_id, run_id),
                              name=f"agents-{chat_id}", daemon=True)
    thread.start()
    return {"ok": True, "run_id": run_id}


def _run_focused_review(chat_id: str, run_id: str, agent: dict, engine, root,
                        category: str, source: str, label: str,
                        brief: dict | None = None, persona_line: str = "",
                        cache: dict | None = None) -> dict:
    """Run one checklist-style engine (Patch/Spark) as a focused stage."""
    ctx = AgentContext(chat_id, agent, run_id)
    ctx.start(f"chat={chat_id} focus={agent['id']}")
    if persona_line:
        ctx.line(persona_line)
    try:
        if root is None:
            ctx.inactive("no source tree is attached to this chat")
            return {"available": False}
        if brief:
            try:
                out = engine.review(root, brief)
            except TypeError:
                out = engine.review(root)
        else:
            out = engine.review(root)
        if isinstance(cache, dict):
            cache[agent["id"]] = out
        items: list[dict] = []
        for chk in out.get("checks") or []:
            if chk.get("status") != "issue":
                continue
            ev = str(chk.get("evidence") or "")
            file_part, _, line_part = ev.partition(":")
            snippet = (ev + " - " + str(chk.get("detail") or "")[:180]).strip(" -")
            items.append({
                "title": chk.get("title") or "Review issue",
                "severity": chk.get("severity") or "medium",
                "description": chk.get("detail") or "",
                "remediation": chk.get("remediation") or "",
                "cwe": "",
                "category": category,
                "_source": source,
                "confidence": "high",
                "evidence": f"`{snippet}`" if snippet else "",
                "analysis": f"{label} check `{chk.get('id')}`.",
                "code_locations": ([{"file": file_part,
                                     "start_line": int(line_part) if line_part.isdigit() else 1,
                                     "snippet": ""}] if file_part else []),
            })
        added, attributed = _merge_findings(chat_id, agent, items)
        summ = out.get("summary") or {}
        ctx.line(f"{label} examined {out.get('files_examined', 0)} file(s): "
                 f"{summ.get('pass', 0)} pass, {summ.get('issue', 0)} issue(s), "
                 f"{summ.get('needs-review', 0)} needs review, "
                 f"{summ.get('not-applicable', 0)} not applicable. "
                 f"{added} finding(s) recorded, {attributed} already present.")
        stats = {"files_examined": out.get("files_examined", 0),
                 "summary": summ, "new_findings": added, "attributed": attributed,
                 "brief_supplied": bool(brief)}
        if isinstance(out.get("demand"), dict):
            stats["demand"] = out["demand"]
        ctx.finish("done", stats, findings=added)
        return stats
    except Exception as exc:  # noqa: BLE001
        ctx.line(f"{label} failed: {exc}")
        ctx.finish("error", {"error": str(exc)})
        return {"error": str(exc)}


def _pipeline(chat_id: str, user_id: str | None, run_id: str) -> None:
    run_started = time.time()
    chat = _read_chat(chat_id)
    root = source_dir_for(chat) if chat else None
    source_note = str(root) if root else ""
    results: dict[str, dict] = {}
    focus = str((chat or {}).get("focus") or "") or None
    if focus not in FOCUS_IDS:
        focus = None
    _focus_label = FOCUS_AGENTS.get(focus, "") if focus else ""

    def _skip(agent_id: str) -> None:
        sctx = AgentContext(chat_id, AGENT_BY_ID[agent_id], run_id)
        sctx.start(f"chat={chat_id} focus={focus}")
        sctx.inactive(f"Skipped — focused run: only {_focus_label} runs.")
        results[agent_id] = {"skipped_focus": focus}

    def _skip_pseudo(pseudo_id: str) -> None:
        sctx = AgentContext(chat_id, PSEUDO_AGENTS[pseudo_id], run_id)
        sctx.start(f"chat={chat_id} focus={focus}")
        sctx.inactive(f"Skipped — focused run: only {_focus_label} runs.")
        results[pseudo_id] = {"skipped_focus": focus}

    # Shield's red team and Loop's chaos tester attack the SAME booted
    # sandbox copy; run it once per pipeline and share the journal.
    _rt_cache: dict = {}

    # Full review outputs produced by this run's own stages, handed to the
    # report stage so build_report does not re-scan the whole tree a second
    # time. On a 7k-file repo that duplicate pass cost ~90s (wave 17).
    # Standalone report builds (no cache) still compute the reviews.
    _reviews: dict = {}

    def _redteam_once() -> dict:
        if "result" not in _rt_cache:
            result = {"booted": False, "journal": [], "findings": [],
                      "boot_error": "no source tree attached", "seconds": 0.0,
                      "kind": None, "proved": 0, "suspected": 0}
            if root is not None:
                try:
                    import redteam  # noqa: PLC0415
                    result = redteam.attack(root)
                except Exception as exc:  # noqa: BLE001
                    result["boot_error"] = f"red-team unavailable: {exc}"
            _rt_cache["result"] = result
        return _rt_cache["result"]

    try:
        # ---- orchestrator opens the run
        orch = AgentContext(chat_id, AGENT_BY_ID["orchestrator"], run_id)
        orch.start(f"chat={chat_id} source={source_note or 'none'}")
        orch.line(f"Run {run_id} opened for chat {chat_id}.")
        orch.line("Execution order: " + " → ".join(PIPELINE_ORDER[1:]))
        if focus and focus != "merge":
            orch.line(f"Focused run: {_focus_label} only — every other stage is skipped.")
        if root is None:
            orch.line("No source tree is attached to this chat; detection agents will report inactive.")
        else:
            orch.line(f"Source in scope: {root}")

        recon_summary: dict = {}
        if root is not None:
            ctx = AgentContext(chat_id, AGENT_BY_ID["recon"], run_id)
            ctx.start(f"source={source_note}")
            try:
                recon_summary = _run_recon(ctx, root)
                ctx.finish("done", recon_summary)
            except Exception as exc:  # noqa: BLE001
                ctx.line(f"Recon failed: {exc}")
                ctx.finish("error", {"error": str(exc)})
            results["recon"] = recon_summary
        else:
            ctx = AgentContext(chat_id, AGENT_BY_ID["recon"], run_id)
            ctx.start("source=none")
            ctx.inactive("no source tree is attached to this chat")

        detection_ids = ["static-analysis", "auth-security", "api-security",
                         "dependency-analysis", "frontend-security", "backend-security"]
        total_added = 0
        for agent_id in detection_ids:
            agent = AGENT_BY_ID[agent_id]
            if focus in ("clause", "pixel", "loop", "patch", "spark"):
                _skip(agent_id)
                continue
            ctx = AgentContext(chat_id, agent, run_id)
            if root is None:
                ctx.start("source=none")
                ctx.inactive("no source tree is attached to this chat")
                continue
            ctx.start(f"source={source_note} categories={','.join(agent['categories']) or 'rules'}")
            try:
                items: list[dict] = []
                stats: dict = {}
                if agent_id == "static-analysis":
                    rule_items, rule_stats = _run_static_rules(ctx, root)
                    lens_items, lens_stats = _run_domain_agent(ctx, root, agent)
                    if focus == "shield":
                        ctx.line("Focused Shield run: AI-slop and local-model signals belong to Pixel's review, so they are skipped here.")
                        items = [it for it in rule_items + lens_items
                                 if it.get("category") != "ai-slop"]
                        stats = {**rule_stats, **lens_stats}
                    else:
                        import slop_review  # noqa: PLC0415
                        slop_out = slop_review.review(root)
                        _reviews["slop"] = slop_out
                        slop_items = [{
                            "title": s.get("title") or "AI-slop signal",
                            "severity": s.get("severity") or "low",
                            "description": s.get("detail") or "",
                            "remediation": s.get("remediation") or "",
                            "cwe": "",
                            "category": "ai-slop",
                            "_source": "ai-slop",
                            "confidence": "high",
                            "evidence": f"`{s.get('snippet')}`" if s.get("snippet") else "",
                            "analysis": f"AI-slop signal `{s.get('type')}` (+{s.get('points')} points).",
                            "code_locations": [{"file": s.get("file") or "",
                                                "start_line": int(s.get("line") or 1),
                                                "snippet": s.get("snippet") or ""}],
                        } for s in (slop_out.get("signals") or [])]
                        ctx.line(f"AI-slop review: score {slop_out.get('score')}/100 "
                                 f"({slop_out.get('points')} weighted signal point(s) over "
                                 f"{slop_out.get('lines')} lines in {slop_out.get('files_examined')} file(s)); "
                                 f"{len(slop_items)} signal finding(s) recorded.")
                        import local_model  # noqa: PLC0415
                        lm_out = local_model.review(root)
                        _reviews["local_model"] = lm_out
                        lm_items = []
                        for s in (lm_out.get("findings") or []):
                            _dim = s.get("dimension") or "security"
                            lm_items.append({
                                "title": s.get("title") or "Local model signal",
                                "severity": s.get("severity") or "low",
                                "description": s.get("detail") or "",
                                "remediation": s.get("remediation") or "",
                                "cwe": "",
                                "category": "ai-slop" if _dim == "slop" else "local-model",
                                "_source": "local-model",
                                "confidence": "high" if _dim == "security" else "medium",
                                "evidence": f"`{s.get('snippet')}`" if s.get("snippet") else "",
                                "analysis": f"Local source model signal `{s.get('type')}` (offline, no API key).",
                                "code_locations": [{"file": s.get("file") or "",
                                                    "start_line": int(s.get("line") or 1),
                                                    "snippet": s.get("snippet") or ""}],
                            })
                        if lm_items:
                            ctx.line(f"Local source model (offline, no API key): {len(lm_items)} signal(s) "
                                     f"over {lm_out.get('files_examined')} file(s) - "
                                     f"{lm_out.get('by_feature')}. Signals recorded as findings.")
                        items = rule_items + lens_items + slop_items + lm_items
                        stats = {**rule_stats, **lens_stats,
                                 "slop_score": slop_out.get("score"),
                                 "slop_points": slop_out.get("points"),
                                 "slop_signals": len(slop_items),
                                 "local_model_findings": len(lm_items),
                                 "local_model_by_feature": lm_out.get("by_feature") or {}}
                elif agent_id == "dependency-analysis":
                    lens_items, lens_stats = _run_domain_agent(ctx, root, agent)
                    manifest_items = _manifest_findings(root)
                    import local_engine  # noqa: PLC0415
                    manifest_names = {"package.json", "requirements.txt"}
                    manifest_files = [p for p in _files_in_scope(root) if p.name.lower() in manifest_names]
                    ctx.line(f"Manifest audit examined {len(manifest_files)} manifest file(s) and produced "
                             f"{len(manifest_items)} findings from real manifest contents.")
                    items = lens_items + manifest_items
                    stats = {**lens_stats, "manifest_findings": len(manifest_items),
                             "manifest_files": len(manifest_files),
                             "files_reviewed": lens_stats.get("files_reviewed", 0) + len(manifest_files)}
                else:
                    items, stats = _run_domain_agent(ctx, root, agent)
                if agent_id == "static-analysis":
                    nothing = not (stats.get("files_reviewed") or stats.get("files_scanned"))
                else:
                    nothing = not stats.get("files_reviewed", 1)
                if nothing:
                    ctx.inactive("no file in this upload matches this agent's scope")
                    continue
                if agent_id == "static-analysis":
                    # Shield, red team: boot the app in a sandbox and hack the
                    # running code for real. Proved exploits land as findings
                    # with request/response evidence; the full journal is kept
                    # in the run stats ("notes everything").
                    rt = _redteam_once()
                    rt_journal = rt.get("journal") or []
                    hack_items = [f for f in (rt.get("findings") or [])
                                  if f.get("category") == "redteam"]
                    items = items + hack_items
                    stats.update({
                        "redteam_booted": bool(rt.get("booted")),
                        "redteam_kind": rt.get("kind"),
                        "redteam_seconds": rt.get("seconds"),
                        "redteam_probes": len(rt_journal),
                        "redteam_proved": rt.get("proved") or 0,
                        "redteam_suspected": rt.get("suspected") or 0,
                        "redteam_boot_error": rt.get("boot_error") or "",
                        "redteam_journal": rt_journal[:40],
                        "redteam_new": len(hack_items),
                    })
                    if rt.get("booted"):
                        ctx.line(f"Shield (red team): booted this app in a sealed sandbox copy "
                                 f"({rt.get('kind')}, {rt.get('seconds')}s) and attacked the running code — "
                                 f"{len(rt_journal)} probe(s) journalled, {rt.get('proved') or 0} proved "
                                 f"exploit(s), {rt.get('suspected') or 0} suspected. {len(hack_items)} "
                                 f"live-exploit finding(s) recorded with request/response evidence.")
                        for _j in rt_journal:
                            if _j.get("verdict") in ("proved", "suspected"):
                                ctx.line(f"  hit: {_j.get('method')} {_j.get('target')} "
                                         f"[{_j.get('probe')}] → {_j.get('status')} ({_j.get('verdict')})")
                    else:
                        ctx.line(f"Shield (red team): could not boot this app in the sandbox "
                                 f"({rt.get('boot_error') or 'unknown reason'}). The static rules above "
                                 f"still cover the code; dynamic proof needs a bootable entrypoint "
                                 f"(Flask/FastAPI/WSGI app object or a node listen() server).")
                added, attributed = _merge_findings(chat_id, agent, items)
                total_added += added
                ctx.line(f"{len(items)} engine matches → {added} new findings recorded, "
                         f"{attributed} existing findings attributed to this agent.")
                stats.update({"new_findings": added, "attributed": attributed})
                ctx.finish("done", stats, findings=added)
            except Exception as exc:  # noqa: BLE001
                ctx.line(f"Agent failed: {exc}")
                ctx.finish("error", {"error": str(exc)})
            results[agent_id] = ctx.output_summary

        # ---- Pixel focused run: AI-slop review (feeds the AI-slop meter)
        if focus == "pixel":
            ctx = AgentContext(chat_id, AGENT_BY_ID["static-analysis"], run_id)
            ctx.start(f"chat={chat_id} focus=pixel")
            ctx.line("Pixel, artist mode: stepping back to look at this app as art — hunting "
                     "machine-generated slop, generic sameness and craft problems that make "
                     "people put it down.")
            try:
                import slop_review  # noqa: PLC0415
                if root is None:
                    ctx.inactive("no source tree is attached to this chat")
                    results["static-analysis"] = {"available": False}
                else:
                    slop_out = slop_review.review(root)
                    _reviews["slop"] = slop_out
                    slop_items = [{
                        "title": s.get("title") or "AI-slop signal",
                        "severity": s.get("severity") or "low",
                        "description": s.get("detail") or "",
                        "remediation": s.get("remediation") or "",
                        "cwe": "",
                        "category": "ai-slop",
                        "_source": "ai-slop",
                        "confidence": "high",
                        "evidence": f"`{s.get('snippet')}`" if s.get("snippet") else "",
                        "analysis": f"AI-slop signal `{s.get('type')}` (+{s.get('points')} points).",
                        "code_locations": [{"file": s.get("file") or "",
                                            "start_line": int(s.get("line") or 1),
                                            "snippet": s.get("snippet") or ""}],
                    } for s in (slop_out.get("signals") or [])]
                    added, attributed = _merge_findings(
                        chat_id, AGENT_BY_ID["static-analysis"], slop_items)
                    total_added += added
                    ctx.line(f"AI-slop review (Pixel focused run): score {slop_out.get('score')}/100 "
                             f"({slop_out.get('points')} weighted signal point(s) over "
                             f"{slop_out.get('lines')} lines in {slop_out.get('files_examined')} file(s)); "
                             f"{len(slop_items)} signal finding(s) recorded.")
                    pstats = {"slop_score": slop_out.get("score"),
                              "slop_points": slop_out.get("points"),
                              "slop_signals": len(slop_items),
                              "files_examined": slop_out.get("files_examined"),
                              "new_findings": added, "attributed": attributed}
                    ctx.finish("done", pstats, findings=added)
                    results["static-analysis"] = pstats
            except Exception as exc:  # noqa: BLE001
                ctx.line(f"Pixel slop review failed: {exc}")
                ctx.finish("error", {"error": str(exc)})

        # ---- Patch / Spark: build-quality & idea reviews.
        # They run as focused stages AND inside Overall (Merge/full) runs, so
        # an Overall sweep really does cover every expert.
        _idea_brief = (chat or {}).get("idea") if isinstance((chat or {}).get("idea"), dict) else None
        if focus == "patch" or focus in (None, "merge"):
            import build_review  # noqa: PLC0415
            results["patch"] = _run_focused_review(
                chat_id, run_id, PSEUDO_AGENTS["patch"], build_review, root,
                "build-quality", "build-quality", "Patch build-quality",
                persona_line="Patch, engineer mode: checking how this is actually built — CI, lockfiles, Docker pins, scripts — the way a senior engineer reviews a PR before merge.", cache=_reviews)
            total_added += (results.get("patch") or {}).get("new_findings") or 0
        else:
            _skip_pseudo("patch")
        if focus == "spark" or focus in (None, "merge"):
            import idea_review  # noqa: PLC0415
            results["spark"] = _run_focused_review(
                chat_id, run_id, PSEUDO_AGENTS["spark"], idea_review, root,
                "idea-validation", "idea-validation", "Spark idea-validation", brief=_idea_brief,
                persona_line="Spark, researcher mode: does this idea have demand? Checking the pitch, who it's for, how it makes money, who already competes — and simulating the market from the signals in the repo."
                + ("" if _idea_brief else " No idea brief was supplied, so Spark judges from the README/repo alone — sharper with a brief (problem, audience, monetisation)."), cache=_reviews)
            total_added += (results.get("spark") or {}).get("new_findings") or 0
        else:
            _skip_pseudo("spark")

        if focus not in (None, "merge", "clause"):
            _skip("legal-compliance")
        else:
            # ---- legal & compliance review
            ctx = AgentContext(chat_id, AGENT_BY_ID["legal-compliance"], run_id)
            ctx.start(f"chat={chat_id}")
            ctx.line("Clause, lawyer mode: reading this upload like opposing counsel — checking "
                     "privacy, terms, licensing, claims and consumer rules for issues you could "
                     "actually win with. Only provable issues become findings.")
            try:
                import legal_review  # noqa: PLC0415
                legal_agent = AGENT_BY_ID["legal-compliance"]
                if root is None:
                    ctx.inactive("no source tree is attached to this chat")
                    results["legal-compliance"] = {"available": False}
                else:
                    legal_out = legal_review.review(root)
                    _reviews["legal"] = legal_out
                    items: list[dict] = []
                    for chk in legal_out.get("checks") or []:
                        if chk.get("status") != "issue":
                            continue
                        ev = str(chk.get("evidence") or "")
                        file_part, _, line_part = ev.partition(":")
                        snippet = (ev + " - " + str(chk.get("detail") or "")[:180]).strip(" -")
                        items.append({
                            "title": chk.get("title") or "Legal issue",
                            "severity": chk.get("severity") or "medium",
                            "description": chk.get("detail") or "",
                            "remediation": chk.get("remediation") or "",
                            "cwe": "",
                            "category": "legal",
                            "_source": "legal",
                            "confidence": "high",
                            "evidence": f"`{snippet}`" if snippet else "",
                            "analysis": f"Legal & compliance check `{chk.get('id')}`.",
                            "code_locations": ([{"file": file_part,
                                                 "start_line": int(line_part) if line_part.isdigit() else 1,
                                                 "snippet": ""}] if file_part else []),
                        })
                    added, attributed = _merge_findings(chat_id, legal_agent, items)
                    total_added += added
                    summ = legal_out.get("summary") or {}
                    ctx.line(f"Legal review examined {legal_out.get('files_examined', 0)} file(s): "
                             f"{summ.get('pass', 0)} pass, {summ.get('issue', 0)} issue(s), "
                             f"{summ.get('needs-review', 0)} needs review, "
                             f"{summ.get('not-applicable', 0)} not applicable. "
                             f"{added} legal finding(s) recorded, {attributed} already present.")
                    lstats = {"files_examined": legal_out.get("files_examined", 0),
                              "summary": summ, "new_findings": added, "attributed": attributed}
                    ctx.finish("done", lstats, findings=added)
                    results["legal-compliance"] = lstats
            except Exception as exc:  # noqa: BLE001
                ctx.line(f"Legal review failed: {exc}")
                ctx.finish("error", {"error": str(exc)})

        if focus not in (None, "merge", "pixel"):
            _skip("ui-review")
        else:
            # ---- UI & accessibility review
            ctx = AgentContext(chat_id, AGENT_BY_ID["ui-review"], run_id)
            ctx.start(f"chat={chat_id}")
            try:
                import ui_review  # noqa: PLC0415
                ui_agent = AGENT_BY_ID["ui-review"]
                if root is None:
                    ctx.inactive("no source tree is attached to this chat")
                    results["ui-review"] = {"available": False}
                else:
                    ui_out = ui_review.review(root)
                    _reviews["ui"] = ui_out
                    if not ui_out.get("available"):
                        ctx.inactive(ui_out.get("note") or "no frontend files in this upload")
                        results["ui-review"] = {"available": False}
                    else:
                        items: list[dict] = []
                        for chk in ui_out.get("checks") or []:
                            if chk.get("status") != "issue":
                                continue
                            ev = str(chk.get("evidence") or "")
                            file_part, _, line_part = ev.partition(":")
                            snippet = (ev + " - " + str(chk.get("detail") or "")[:180]).strip(" -")
                            items.append({
                                "title": chk.get("title") or "UI issue",
                                "severity": chk.get("severity") or "low",
                                "description": chk.get("detail") or "",
                                "remediation": chk.get("remediation") or "",
                                "cwe": "",
                                "category": "ui-review",
                                "_source": "ui-review",
                                "confidence": "high",
                                "evidence": f"`{snippet}`" if snippet else "",
                                "analysis": f"UI & accessibility check `{chk.get('id')}`.",
                                "code_locations": ([{"file": file_part,
                                                     "start_line": int(line_part) if line_part.isdigit() else 1,
                                                     "snippet": ""}] if file_part else []),
                            })
                        added, attributed = _merge_findings(chat_id, ui_agent, items)
                        total_added += added
                        usumm = ui_out.get("summary") or {}
                        ctx.line(f"UI review examined {ui_out.get('files_examined', 0)} file(s): "
                                 f"{usumm.get('pass', 0)} pass, {usumm.get('issue', 0)} issue(s), "
                                 f"{usumm.get('needs-review', 0)} needs review, "
                                 f"{usumm.get('not-applicable', 0)} not applicable. "
                                 f"{added} UI finding(s) recorded, {attributed} already present.")
                        ustats = {"files_examined": ui_out.get("files_examined", 0),
                                  "summary": usumm, "new_findings": added, "attributed": attributed}
                        ctx.finish("done", ustats, findings=added)
                        results["ui-review"] = ustats
            except Exception as exc:  # noqa: BLE001
                ctx.line(f"UI review failed: {exc}")
                ctx.finish("error", {"error": str(exc)})

        if focus not in (None, "merge"):
            _skip("deep-review")
        else:
            # ---- deep review (beyond-rules, cross-line analysis)
            ctx = AgentContext(chat_id, AGENT_BY_ID["deep-review"], run_id)
            ctx.start(f"chat={chat_id}")
            try:
                import deep_review  # noqa: PLC0415
                deep_agent = AGENT_BY_ID["deep-review"]
                if root is None:
                    ctx.inactive("no source tree is attached to this chat")
                    results["deep-review"] = {"available": False}
                else:
                    auth_mode = False
                    try:
                        import store as _store
                        auth_mode = bool(user_id and _store.target_creds_present(str(user_id)))
                    except Exception:  # noqa: BLE001
                        auth_mode = False
                    if auth_mode:
                        ctx.line("Authenticated-surface mode: this account has a target-app sign-in on file, so authenticated routes get object-level access (IDOR-depth) analysis in Deep Review.")
                    deep_out = deep_review.review(root)
                    items: list[dict] = []
                    for f in deep_out.get("findings") or []:
                        items.append({
                            "title": f.get("title") or "Deep review finding",
                            "severity": f.get("severity") or "medium",
                            "description": f.get("detail") or "",
                            "remediation": f.get("remediation") or "",
                            "cwe": f.get("cwe") or "",
                            "category": "deep-review",
                            "_source": "deep-review",
                            "confidence": "medium",
                            "evidence": f"`{f.get('snippet')}`" if f.get("snippet") else "",
                            "analysis": f"Deep review check `{f.get('check')}` (cross-line analysis beyond the rule set).",
                            "code_locations": [{"file": f.get("file") or "",
                                                "start_line": int(f.get("line") or 1),
                                                "snippet": f.get("snippet") or ""}],
                        })
                    added, attributed = _merge_findings(chat_id, deep_agent, items)
                    total_added += added
                    ctx.line(f"Deep review examined {deep_out.get('files_examined', 0)} file(s) and "
                             f"produced {len(items)} cross-line finding(s) "
                             f"({added} new, {attributed} already present) "
                             f"by check: {deep_out.get('by_check') or {}}.")
                    dstats = {"files_examined": deep_out.get("files_examined", 0),
                              "authenticated_mode": auth_mode,
                              "by_check": deep_out.get("by_check") or {},
                              "new_findings": added, "attributed": attributed}
                    ctx.finish("done", dstats, findings=added)
                    results["deep-review"] = dstats
            except Exception as exc:  # noqa: BLE001
                ctx.line(f"Deep review failed: {exc}")
                ctx.finish("error", {"error": str(exc)})

        if focus not in (None, "merge", "loop"):
            _skip("verification")
        else:
            # ---- verification
            ctx = AgentContext(chat_id, AGENT_BY_ID["verification"], run_id)
            ctx.start(f"chat={chat_id}")
            try:
                vstats = _run_verification(ctx, root, chat_id, reviews=_reviews)
                chaos_added = 0
                if root is not None:
                    # Loop, chaos mode: "what happens if we do THIS?" — throw
                    # garbage at the running app (huge inputs, malformed JSON,
                    # missing/wrong-typed fields, boundary ids, method swaps)
                    # and record every crash or leak. Shares Shield's booted
                    # sandbox + journal via _redteam_once().
                    rt = _redteam_once()
                    chaos_items = [f for f in (rt.get("findings") or [])
                                   if f.get("category") == "chaos"]
                    ctx.line("Loop (chaos mode): \"what happens if we do THIS?\" Throwing strange "
                             "situations at the running app — huge inputs, malformed JSON, missing "
                             "and wrong-typed fields, boundary ids, duplicate parameters, wrong "
                             "HTTP methods — and writing down everything that breaks.")
                    if rt.get("booted"):
                        if chaos_items:
                            chaos_added, chaos_attr = _merge_findings(
                                chat_id, AGENT_BY_ID["verification"], chaos_items)
                            ctx.line(f"Loop chaos shelling over: the app broke or leaked on "
                                     f"{len(chaos_items)} chaos probe(s) ({chaos_added} new "
                                     f"finding(s), {chaos_attr} already present) — see the "
                                     f"chaos-tester findings for the exact payloads.")
                        else:
                            ctx.line("Loop chaos shelling over: the app survived every strange "
                                     "situation thrown at it — no crashes, no leaked internals. "
                                     "Boring is good.")
                    else:
                        ctx.line(f"Loop chaos shelling over: could not boot this app in the sandbox "
                                 f"({rt.get('boot_error') or 'unknown reason'}), so live chaos testing "
                                 f"was skipped; the static test/performance review above still ran.")
                    vstats.update({"chaos_hits": len(chaos_items), "chaos_new": chaos_added,
                                   "redteam_booted": bool(rt.get("booted")),
                                   "redteam_kind": rt.get("kind"),
                                   "redteam_seconds": rt.get("seconds")})
                if vstats["checked"] == 0 and not chaos_added and not vstats.get("test_new"):
                    ctx.inactive("this chat has no findings to verify and chaos testing found nothing broken")
                else:
                    ctx.finish("done", vstats,
                               findings=chaos_added + (vstats.get("test_new") or 0))
                results["verification"] = vstats
            except Exception as exc:  # noqa: BLE001
                ctx.line(f"Verification failed: {exc}")
                ctx.finish("error", {"error": str(exc)})

        # ---- report generation
        ctx = AgentContext(chat_id, AGENT_BY_ID["report-generation"], run_id)
        ctx.start(f"chat={chat_id}")
        try:
            rstats = _run_report(ctx, chat_id, user_id, reviews=_reviews)
            ctx.finish("done", rstats)
            results["report-generation"] = rstats
        except Exception as exc:  # noqa: BLE001
            ctx.line(f"Report generation failed: {exc}")
            ctx.finish("error", {"error": str(exc)})

        # ---- orchestrator closes the run
        elapsed = round(time.time() - run_started, 2)
        orch.line(f"Run complete in {elapsed}s. {total_added} new findings recorded.")
        orch.finish("done", {"seconds": elapsed, "new_findings": total_added,
                             "report": (results.get("report-generation") or {}).get("markdown_path")})

        def mutate(chat_doc: dict) -> None:
            live = RUNNING.get(chat_id) or {}
            agent_states = []
            for a in AGENTS:
                entry = (live.get("agents") or {}).get(a["id"]) or {}
                agent_states.append({
                    "id": a["id"], "name": a["name"],
                    "status": entry.get("status") or "idle",
                    "findings": entry.get("findings") or 0,
                    "seconds": entry.get("seconds") or 0.0,
                    "output": entry.get("output") or {},
                })
            for _pid, _pa in PSEUDO_AGENTS.items():
                if focus in (None, "merge") or focus == _pid:
                    _entry = (live.get("agents") or {}).get(_pa["id"]) or {}
                    agent_states.append({
                        "id": _pa["id"], "name": _pa["name"],
                        "status": _entry.get("status") or "idle",
                        "findings": _entry.get("findings") or 0,
                        "seconds": _entry.get("seconds") or 0.0,
                        "output": _entry.get("output") or {},
                    })
            chat_doc["agent_run"] = {
                "run_id": run_id,
                "status": "completed",
                "started_at": live.get("started_at"),
                "finished_at": _iso(),
                "seconds": elapsed,
                "new_findings": total_added,
                "agents": agent_states,
                "report": (results.get("report-generation") or {}).get("markdown_path"),
            }

        _update_chat(chat_id, mutate)
        live = RUNNING.get(chat_id)
        if live is not None:
            live["status"] = "completed"
            live["finished_at"] = _iso()
            live["finished_at_ts"] = time.time()
    except Exception as exc:  # noqa: BLE001
        live = RUNNING.get(chat_id)
        if live is not None:
            live["status"] = "failed"
            live["error"] = str(exc)
            live["finished_at_ts"] = time.time()
        def mutate_fail(chat_doc: dict) -> None:
            chat_doc["agent_run"] = {"run_id": run_id, "status": "failed", "error": str(exc),
                                     "finished_at": _iso()}
        _update_chat(chat_id, mutate_fail)


def live_status(chat_id: str) -> dict | None:
    live = RUNNING.get(chat_id)
    if live is None:
        return None
    out = {"run_id": live.get("run_id"), "status": live.get("status"),
           "started_at": live.get("started_at"), "finished_at": live.get("finished_at"),
           "error": live.get("error"),
           "agents": []}
    for a in AGENTS:
        entry = (live.get("agents") or {}).get(a["id"]) or {}
        out["agents"].append({"id": a["id"], "name": a["name"],
                              "status": entry.get("status") or "idle",
                              "findings": entry.get("findings") or 0,
                              "log_tail": entry.get("log_tail") or "",
                              "seconds": entry.get("seconds") or 0.0})
    for _aid, _entry in ((live.get("agents") or {}).items()):
        if _aid in {a["id"] for a in AGENTS}:
            continue
        _pa = PSEUDO_AGENTS.get(_aid) or {"id": _aid, "name": _aid}
        out["agents"].append({
            "id": _aid, "name": _pa["name"],
            "status": _entry.get("status") or "idle",
            "findings": _entry.get("findings") or 0,
            "log_tail": _entry.get("log_tail") or "",
            "seconds": _entry.get("seconds") or 0.0})
    return out


# ---------------------------------------------------------------- API surface

def _owned_chat_ids(user_id: str | None) -> list[str]:
    ids: list[str] = []
    if not CHATS_DIR.is_dir():
        return ids
    for path in CHATS_DIR.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if not user_id or str(data.get("owner_id") or "") == str(user_id):
            ids.append(str(data.get("id") or path.stem))
    return ids


def agent_overview(user_id: str | None, chat_id: str | None = None) -> dict:
    """The pipeline agents with their definitions and real execution history for
    this account (never another account's runs)."""
    import store  # noqa: PLC0415
    owned = set(_owned_chat_ids(user_id))
    if chat_id:
        if user_id and chat_id not in owned:
            return {"agents": [], "runs": [], "error": "unknown chat"}
        owned = {chat_id}
    history: dict[str, list[dict]] = {a["id"]: [] for a in AGENTS}
    if owned:
        marks = ",".join("?" for _ in owned)
        with store.conn() as db:
            rows = db.execute(
                f"SELECT id, chat_id, agent_id, status, input, output, log, findings, started_at, finished_at"
                f" FROM agent_runs WHERE chat_id IN ({marks}) ORDER BY id DESC LIMIT 400",
                tuple(owned),
            ).fetchall()
        for row in rows:
            entry = {
                "id": row["id"], "chat_id": row["chat_id"], "status": row["status"],
                "input": _safe_json(row["input"], row["input"]),
                "output": _safe_json(row["output"], {}),
                "findings": row["findings"], "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "log": _safe_json(row["log"], []),
            }
            history.get(row["agent_id"], []).append(entry)
    agents_out = []
    for a in AGENTS:
        runs = history.get(a["id"], [])
        last = runs[0] if runs else None
        agents_out.append({
            "id": a["id"], "name": a["name"], "role": a["role"],
            "input": a["input"], "output": a["output"], "tools": a["tools"],
            "runs_when": a["runs_when"], "done_when": a["done_when"],
            "categories": a["categories"],
            "state": (last or {}).get("status") or "idle",
            "last_run": last,
            "runs_total": len(runs),
            "findings_total": sum(int(r.get("findings") or 0) for r in runs),
        })
    live = live_status(chat_id) if chat_id else None
    return {"agents": agents_out, "live": live,
            "counts": {"agents": AGENT_COUNT,
                       "lenses": _lens_count(), "rules": _rule_count()}}


def _safe_json(raw, fallback):
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw or "")
    except Exception:  # noqa: BLE001
        return fallback


def _lens_count() -> int:
    try:
        import vuln_lenses  # noqa: PLC0415
        return len(vuln_lenses.CATEGORIES)
    except Exception:  # noqa: BLE001
        return 0


def _rule_count() -> int:
    try:
        import local_engine  # noqa: PLC0415
        return len(local_engine.RULES)
    except Exception:  # noqa: BLE001
        return 0
