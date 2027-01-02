# SPDX-License-Identifier: Apache-2.0
"""Optional Supabase backend for Smartoai.code.

The app works completely on its own local store. An account can additionally
connect its own Supabase project (project URL + a secret API key, stored
server-side per account) and sync its workspace into four tables in that
project over the standard PostgREST API:

    smartoai_assessments, smartoai_findings, smartoai_reports, smartoai_activity

Row level security is enabled on those tables with no policies and the
anon/authenticated grants revoked, so only the project's secret (service
role) key can read or write them. The key travels only in server-side
requests to the project itself: never to the browser, never into a report,
a log line or an error message. One account's configuration and rows are
never visible to, or writable by, another account.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from envcompat import env_value, runtime_data_dir

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = runtime_data_dir(APP_DIR)

TABLES = (
    "smartoai_assessments",
    "smartoai_findings",
    "smartoai_reports",
    "smartoai_activity",
)

# The same SQL the migration ships with, so any project can be prepared from
# the SQL editor too. Shown in the app when tables are missing.
SCHEMA_SQL = """create table if not exists public.smartoai_assessments (
  user_id text not null,
  chat_id text not null,
  title text not null default '',
  target text not null default '',
  status text not null default '',
  files integer not null default 0,
  findings_total integer not null default 0,
  open_findings integer not null default 0,
  severity jsonb not null default '{}'::jsonb,
  created_at timestamptz,
  updated_at timestamptz not null default now(),
  primary key (user_id, chat_id)
);
create table if not exists public.smartoai_findings (
  user_id text not null,
  chat_id text not null,
  finding_id text not null,
  title text not null default '',
  severity text not null default 'info',
  cvss real,
  cwe text not null default '',
  status text not null default '',
  verification text not null default '',
  location text not null default '',
  evidence text not null default '',
  remediation text not null default '',
  found_by text not null default '',
  false_positive boolean not null default false,
  updated_at timestamptz not null default now(),
  primary key (user_id, chat_id, finding_id)
);
create table if not exists public.smartoai_reports (
  user_id text not null,
  chat_id text not null,
  generated_at timestamptz,
  executive_summary text not null default '',
  severity_counts jsonb not null default '{}'::jsonb,
  status_counts jsonb not null default '{}'::jsonb,
  markdown text not null default '',
  ai_used boolean not null default false,
  updated_at timestamptz not null default now(),
  primary key (user_id, chat_id)
);
create table if not exists public.smartoai_activity (
  id bigint generated always as identity primary key,
  user_id text not null,
  chat_id text not null default '',
  kind text not null default '',
  text text not null default '',
  created_at timestamptz not null default now(),
  unique (user_id, kind, text, created_at)
);
create index if not exists smartoai_activity_user_idx
  on public.smartoai_activity (user_id, created_at desc);
alter table public.smartoai_assessments enable row level security;
alter table public.smartoai_findings enable row level security;
alter table public.smartoai_reports enable row level security;
alter table public.smartoai_activity enable row level security;
revoke all on public.smartoai_assessments from anon, authenticated;
revoke all on public.smartoai_findings from anon, authenticated;
revoke all on public.smartoai_reports from anon, authenticated;
revoke all on public.smartoai_activity from anon, authenticated;"""

_LOCK = threading.Lock()
_AUTOSYNC_MARKS: dict[str, float] = {}
_AUTOSYNC_MIN_GAP = 30.0


# --------------------------------------------------------------- configuration

def _settings(user_id: str | None) -> dict:
    if not user_id:
        return {}
    try:
        import store  # noqa: PLC0415
        return (store.settings_get(user_id) or {}).get("supabase") or {}
    except Exception:  # noqa: BLE001
        return {}


_CFG_LOCK = threading.RLock()


def _save_settings(user_id: str, cfg: dict) -> None:
    import store  # noqa: PLC0415
    with _CFG_LOCK:
        settings = store.settings_get(user_id) or {}
        if cfg:
            settings["supabase"] = cfg
        else:
            settings.pop("supabase", None)
        store.settings_set(user_id, settings)


def _merge_writeback(user_id: str, started_cfg: dict, **updates) -> None:
    """Persist last-test/last-sync bookkeeping without resurrecting config.

    A sync or test reads the configuration, talks to the project, then writes
    bookkeeping back. If the user disconnected (or saved a different project)
    in between, writing the stale snapshot back would silently undo the
    disconnect and bring the URL and key back. So: write only when the stored
    configuration is still the one this operation started with.
    """
    with _CFG_LOCK:
        current = _settings(user_id)
        if not (current.get("url") and current.get("api_key")):
            return
        if started_cfg and (current.get("url") != started_cfg.get("url")
                            or current.get("api_key") != started_cfg.get("api_key")):
            return
        current.update(updates)
        _save_settings(user_id, current)


def configured(user_id: str | None) -> bool:
    cfg = _settings(user_id)
    return bool(cfg.get("url") and cfg.get("api_key"))


def safe_backend_url(url: str) -> tuple[bool, str]:
    """Validate a Supabase project URL before the server ever fetches it.

    https to a public host, or http(s) to loopback for a local or self-hosted
    endpoint. Cloud metadata, link-local and reserved addresses are refused,
    and private ranges are refused unless explicitly allowed.
    """
    value = str(url or "").strip().rstrip("/")
    parts = urllib.parse.urlsplit(value)
    host = (parts.hostname or "").lower().strip(".")
    if parts.scheme not in {"http", "https"} or not host:
        return False, "The project URL must start with https:// (or http:// for a local endpoint)."
    if parts.query or parts.fragment:
        return False, "The project URL must not carry a query string or fragment."
    if host in {"169.254.169.254", "metadata.google.internal", "metadata", "instance-data"} \
            or host.endswith(".metadata.google.internal"):
        return False, "That address is a cloud metadata endpoint. It is refused."
    loopback = host in {"localhost", "127.0.0.1", "::1"}
    if parts.scheme == "http" and not loopback:
        return False, "Use https:// for a remote project. Plain http is only allowed for a local endpoint."
    allow_private = env_value("ALLOW_PRIVATE_UPSTREAM") == "1"
    try:
        infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80),
                                   type=socket.SOCK_STREAM)
    except OSError:
        return False, "The project URL host could not be resolved."
    if not infos:
        return False, "The project URL host could not be resolved."
    for info in infos:
        raw = str(info[4][0]).split("%")[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return False, "The project URL host has an invalid address."
        if ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return False, "The project URL points to a reserved or link-local address. It is refused."
        if ip.is_private and not (loopback or allow_private):
            return False, "The project URL points into a private network. It is refused."
    return True, ""


def project_host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def public_status(user_id: str | None) -> dict:
    """Everything the browser may know. The key itself is never included."""
    cfg = _settings(user_id)
    url = str(cfg.get("url") or "")
    return {
        "configured": bool(url and cfg.get("api_key")),
        "url": url,
        "host": project_host(url),
        "has_key": bool(cfg.get("api_key")),
        "enabled": bool(cfg.get("enabled")),
        "last_sync": cfg.get("last_sync"),
        "last_result": cfg.get("last_result"),
        "last_test": cfg.get("last_test"),
        "tables": list(TABLES),
        "schema_sql": SCHEMA_SQL,
    }


def save_config(user_id: str, body: dict) -> tuple[bool, str]:
    """Save this account's Supabase backend configuration.

    ``api_key`` left empty keeps the saved key; ``remove_key`` deletes it;
    ``disconnect`` removes the whole configuration for this account.
    """
    if not user_id:
        return False, "Open the app first."
    cfg = dict(_settings(user_id))
    if body.get("disconnect"):
        _save_settings(user_id, {})
        return True, "Supabase backend disconnected. Nothing was removed from your project."
    if "url" in body:
        url = str(body.get("url") or "").strip().rstrip("/")
        if url:
            ok, why = safe_backend_url(url)
            if not ok:
                return False, why
        cfg["url"] = url
    if body.get("remove_key"):
        cfg.pop("api_key", None)
    elif body.get("api_key") is not None and str(body.get("api_key")).strip():
        key = str(body.get("api_key")).strip()
        if len(key) > 1000:
            return False, "The API key is too long."
        cfg["api_key"] = key
    if "enabled" in body:
        cfg["enabled"] = bool(body.get("enabled"))
    if not cfg.get("url"):
        return False, "Add the project URL first, for example https://your-ref.supabase.co."
    if cfg.get("url") and not cfg.get("api_key"):
        _save_settings(user_id, cfg)
        return True, "URL saved. Add a secret (service role) API key to finish."
    _save_settings(user_id, cfg)
    return True, "Supabase backend saved for this account."


# ------------------------------------------------------------------ REST calls

def _scrub(text: str, key: str) -> str:
    out = str(text)
    if key:
        out = out.replace(key, "***")
    return out[:400]


def _rest(cfg: dict, method: str, path: str, body=None, prefer: str = "",
          timeout: float = 25.0) -> tuple[int, object]:
    """One PostgREST request. The key travels in headers only, never a URL."""
    base = str(cfg.get("url") or "").rstrip("/")
    key = str(cfg.get("api_key") or "")
    if not base or not key:
        return 0, "The Supabase backend is not configured."
    url = f"{base}/rest/v1/{path}"
    headers = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if prefer:
        headers["Prefer"] = prefer
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw or b"")
        except Exception:  # noqa: BLE001
            parsed = raw.decode("utf-8", "replace")
        return exc.code, parsed
    except Exception as exc:  # noqa: BLE001
        return 0, (f"The project could not be reached from this server: {type(exc).__name__}: "
                         f"{_scrub(exc, key)}. Check the URL and this server's network access.")
    try:
        return status, json.loads(raw or b"null")
    except Exception:  # noqa: BLE001
        return status, raw.decode("utf-8", "replace")


def _table_error_detail(table: str, status: int, payload: object) -> str:
    if status == 401 or status == 403:
        return "The key was refused. Use this project's secret (service role) API key."
    if status == 404:
        return f"Table {table} was not found. Run the schema SQL in your project first."
    if status == 0:
        return str(payload)
    return f"Unexpected answer for {table}: HTTP {status}."


def test_connection(user_id: str) -> dict:
    """Prove the configuration against the real project: reach the REST API
    with the saved key and check each of the four tables."""
    cfg = _settings(user_id)
    if not (cfg.get("url") and cfg.get("api_key")):
        return {"ok": False, "detail": "Save a project URL and an API key first.", "tables": {}}
    key = str(cfg.get("api_key") or "")
    tables: dict[str, str] = {}
    detail = ""
    for table in TABLES:
        status, payload = _rest(cfg, "GET", f"{table}?select=*&limit=1")
        if status == 200:
            tables[table] = "ok"
        else:
            tables[table] = "missing" if status == 404 else ("denied" if status in {401, 403} else "error")
            if not detail:
                detail = _table_error_detail(table, status, payload)
    ok = all(state == "ok" for state in tables.values())
    if ok:
        detail = f"Connected to {project_host(cfg.get('url'))}. All four tables are reachable with this key."
    result = {"ok": ok, "detail": _scrub(detail, key), "tables": tables, "at": time.time()}
    try:
        _merge_writeback(user_id, cfg,
                         last_test={"ok": ok, "detail": result["detail"], "tables": tables, "at": result["at"]})
    except Exception:  # noqa: BLE001
        pass
    return result


# -------------------------------------------------------------------- row work

def _iso(ts) -> str | None:
    try:
        value = float(ts)
        if value <= 0:
            return None
        return dt.datetime.fromtimestamp(value, tz=dt.timezone.utc).isoformat()
    except (TypeError, ValueError):
        return None


def _chat_rows(user_id: str, chat: dict) -> tuple[dict, list[dict], dict | None]:
    """Build the assessment row, its finding rows and its report row from one
    chat this account owns. Nothing outside this chat is ever read."""
    findings = list(chat.get("findings") or [])
    sev: dict[str, int] = {}
    open_count = 0
    for item in findings:
        if item.get("false_positive"):
            continue
        level = str(item.get("severity") or "info")
        sev[level] = sev.get(level, 0) + 1
        if str(item.get("status") or "") not in {"fixed", "patched", "verified", "dismissed"}:
            open_count += 1
    source = chat.get("source") or {}
    assessment = {
        "user_id": user_id,
        "chat_id": str(chat.get("id") or ""),
        "title": str(chat.get("title") or ""),
        "target": str(chat.get("target") or source.get("path") or ""),
        "status": str((chat.get("run") or {}).get("status") or ""),
        "files": int(source.get("files") or 0),
        "findings_total": len(findings),
        "open_findings": open_count,
        "severity": sev,
        "created_at": _iso(chat.get("created_at")),
        "updated_at": _iso(chat.get("updated_at")) or dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    finding_rows = []
    for item in findings:
        cvss = item.get("cvss")
        try:
            cvss = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss = None
        finding_rows.append({
            "user_id": user_id,
            "chat_id": str(chat.get("id") or ""),
            "finding_id": str(item.get("id") or ""),
            "title": str(item.get("title") or "")[:500],
            "severity": str(item.get("severity") or "info"),
            "cvss": cvss,
            "cwe": str(item.get("cwe") or ""),
            "status": str(item.get("status") or ""),
            "verification": str(item.get("verification") or ""),
            "location": str(item.get("location") or "")[:500],
            "evidence": str(item.get("evidence") or "")[:4000],
            "remediation": str(item.get("remediation") or "")[:4000],
            "found_by": str(item.get("found_by") or item.get("agent_name") or ""),
            "false_positive": bool(item.get("false_positive")),
        })
    report_row = None
    try:
        report_path = DATA_DIR / "reports" / str(chat.get("id")) / "report.json"
        if report_path.is_file():
            rep = json.loads(report_path.read_text(encoding="utf-8"))
            md_path = report_path.with_name("report.md")
            markdown = md_path.read_text(encoding="utf-8") if md_path.is_file() else ""
            report_row = {
                "user_id": user_id,
                "chat_id": str(chat.get("id") or ""),
                "generated_at": _iso(rep.get("generated_at") if isinstance(rep.get("generated_at"), (int, float)) else None)
                                or dt.datetime.now(dt.timezone.utc).isoformat(),
                "executive_summary": str(rep.get("executive_summary") or "")[:8000],
                "severity_counts": rep.get("severity_counts") or {},
                "status_counts": rep.get("status_counts") or {},
                "markdown": markdown[:200_000],
                "ai_used": bool((rep.get("ai") or {}).get("used")),
            }
    except Exception:  # noqa: BLE001
        report_row = None
    return assessment, finding_rows, report_row


def _upsert(cfg: dict, table: str, rows: list[dict], conflict: str) -> tuple[int, object]:
    if not rows:
        return 200, []
    return _rest(cfg, "POST", f"{table}?on_conflict={conflict}", body=rows,
                 prefer="resolution=merge-duplicates,return=minimal")


def _activity_rows(user_id: str) -> list[dict]:
    try:
        import store  # noqa: PLC0415
        entries = store.activity_list(user_id, limit=200)
    except Exception:  # noqa: BLE001
        return []
    rows = []
    for item in entries:
        rows.append({
            "user_id": user_id,
            "chat_id": str(item.get("chat_id") or ""),
            "kind": str(item.get("kind") or ""),
            "text": str(item.get("text") or "")[:1000],
            "created_at": _iso(item.get("created_at")) or dt.datetime.now(dt.timezone.utc).isoformat(),
        })
    return rows


def sync_account(user_id: str) -> dict:
    """Push this account's own workspace into its own Supabase project.

    Only rows built from this account's chats and activity are sent, and
    every row carries this account's user_id.
    """
    cfg = _settings(user_id)
    if not (cfg.get("url") and cfg.get("api_key")):
        return {"ok": False, "error": "The Supabase backend is not configured for this account."}
    import server  # noqa: PLC0415  (late import: server imports this module)
    key = str(cfg.get("api_key") or "")
    assessments: list[dict] = []
    finding_rows: list[dict] = []
    report_rows: list[dict] = []
    for summary in server.chat_summaries(user_id) or []:
        chat_id = str(summary.get("id") or "")
        chat = server.load_chat(chat_id, user_id)
        if not chat:
            continue
        arow, frows, rrow = _chat_rows(user_id, chat)
        assessments.append(arow)
        finding_rows.extend(frows)
        if rrow:
            report_rows.append(rrow)
    counts = {"assessments": 0, "findings": 0, "reports": 0, "activity": 0}
    steps = (
        ("smartoai_assessments", assessments, "user_id,chat_id", "assessments"),
        ("smartoai_findings", finding_rows, "user_id,chat_id,finding_id", "findings"),
        ("smartoai_reports", report_rows, "user_id,chat_id", "reports"),
    )
    for table, rows, conflict, label in steps:
        status, payload = _upsert(cfg, table, rows, conflict)
        if status not in {200, 201, 204}:
            detail = _scrub(_table_error_detail(table, status, payload), key)
            _remember_sync(user_id, cfg, False, detail, counts)
            return {"ok": False, "error": detail, "synced": counts}
        counts[label] = len(rows)
    activity = _activity_rows(user_id)
    status, payload = _rest(cfg, "POST",
                            "smartoai_activity?on_conflict=user_id,kind,text,created_at",
                            body=activity,
                            prefer="resolution=ignore-duplicates,return=minimal") if activity else (200, [])
    if status not in {200, 201, 204}:
        detail = _scrub(_table_error_detail("smartoai_activity", status, payload), key)
        _remember_sync(user_id, cfg, False, detail, counts)
        return {"ok": False, "error": detail, "synced": counts}
    counts["activity"] = len(activity)
    detail = (f"Synced {counts['assessments']} assessment(s), {counts['findings']} finding(s), "
              f"{counts['reports']} report(s) and {counts['activity']} activity row(s) to "
              f"{project_host(cfg.get('url'))}.")
    _remember_sync(user_id, cfg, True, detail, counts)
    return {"ok": True, "detail": detail, "synced": counts}


def _remember_sync(user_id: str, started_cfg: dict, ok: bool, detail: str, counts: dict) -> None:
    try:
        _merge_writeback(user_id, started_cfg,
                         last_sync=time.time(),
                         last_result={"ok": ok, "detail": detail, "synced": counts})
    except Exception:  # noqa: BLE001
        pass


def sync_chat_quiet(user_id: str, chat_id: str) -> None:
    """Incremental auto-sync for one chat. Failures are recorded, not raised."""
    try:
        cfg = _settings(user_id)
        if not (cfg.get("enabled") and cfg.get("url") and cfg.get("api_key")):
            return
        import server  # noqa: PLC0415
        chat = server.load_chat(chat_id, user_id)
        if not chat:
            return
        key = str(cfg.get("api_key") or "")
        arow, frows, rrow = _chat_rows(user_id, chat)
        for table, rows, conflict in (
            ("smartoai_assessments", [arow], "user_id,chat_id"),
            ("smartoai_findings", frows, "user_id,chat_id,finding_id"),
            ("smartoai_reports", [rrow] if rrow else [], "user_id,chat_id"),
        ):
            status, payload = _upsert(cfg, table, rows, conflict)
            if status not in {200, 201, 204}:
                _remember_sync(user_id, cfg, False, _scrub(_table_error_detail(table, status, payload), key), {})
                return
        _remember_sync(user_id, cfg, True, f"Auto-synced assessment {chat_id}.", {})
    except Exception:  # noqa: BLE001
        pass


def maybe_autosync(user_id: str | None, chat_id: str) -> None:
    """Called when a chat is saved. Runs at most every 30 s per chat, and only
    when this account turned auto-sync on."""
    if not user_id or not chat_id:
        return
    try:
        cfg = _settings(user_id)
        if not (cfg.get("enabled") and cfg.get("url") and cfg.get("api_key")):
            return
        now = time.time()
        with _LOCK:
            if now - _AUTOSYNC_MARKS.get(chat_id, 0.0) < _AUTOSYNC_MIN_GAP:
                return
            _AUTOSYNC_MARKS[chat_id] = now
        threading.Thread(target=sync_chat_quiet, args=(user_id, chat_id),
                         name=f"sb-sync-{chat_id[:6]}", daemon=True).start()
    except Exception:  # noqa: BLE001
        pass
