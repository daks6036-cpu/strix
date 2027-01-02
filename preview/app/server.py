"""Smartoai.code - a local app front end for the real Strix pentest engine.

This is not a rewrite of Strix. It is a small web app (stdlib only) that talks
to the same engine the CLI uses:

* a chat per workspace, with a sidebar of past chats,
* source upload (zip / tar / single files) into that chat's workspace,
* AI provider setup (cloud providers and local servers),
* a chat message that starts a real ``strix`` run, whose output and findings
  are shown live in the thread.

Every scan is started as ``<uv> run strix -n -t <target> ...``. The engine
needs Docker and an LLM key; the app shows that truth in its setup checks and
in the run log. Nothing about the run is simulated.

Usage:
    python3 preview/app/server.py [--port 3000] [--host 0.0.0.0]
"""

from __future__ import annotations

import argparse
import gzip
import io
import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import time
import uuid
import zipfile
from email.message import Message
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from envcompat import env_value, runtime_data_dir  # noqa: E402

import auth  # noqa: E402
import agents as agent_pipeline  # noqa: E402
import contextvars

import contexts  # noqa: E402
import report as report_engine  # noqa: E402
import cloud  # noqa: E402
import connectors  # noqa: E402
import leakguard  # noqa: E402
import supabase_backend  # noqa: E402
import store  # noqa: E402
import twofa  # noqa: E402
ROOT = APP_DIR.parent.parent
STATIC_DIR = APP_DIR / "static"
LOCAL_ENGINE = APP_DIR / "local_engine.py"
DATA_DIR = runtime_data_dir(APP_DIR)
CHATS_DIR = DATA_DIR / "chats"
SOURCES_DIR = DATA_DIR / "sources"
SETTINGS_PATH = DATA_DIR / "settings.json"
RUNS_DIR = ROOT / "strix_runs"
SWARM_DIR = DATA_DIR / "swarm"
SWARM_ENGINE = APP_DIR / "swarm_engine.py"

SESSION_COOKIE = "smartoai_session"
VISITOR_COOKIE = "smartoai_vid"
# Old cookie names still work, so a current sign-in is not lost.
LEGACY_COOKIES = {"smartoai_session": "vigil_session", "smartoai_vid": "vigil_vid"}
COOKIE_AGE = 30 * 24 * 3600
SWARM: dict[str, subprocess.Popen] = {}
FIX_LOCKS: dict[str, threading.Lock] = {}
FIX_LOCKS_GUARD = threading.Lock()
UPLOAD_SLOTS = threading.BoundedSemaphore(int(env_value("UPLOAD_SLOTS") or 8))
REQUEST_SLOTS = threading.BoundedSemaphore(int(env_value("MAX_REQUESTS") or 256))
RATE_GUARD = threading.Lock()
AUTOPILOT_WAKE = threading.Event()
AUTOPILOT_THREAD_NAME = "vigil-autopilot"

try:
    MAX_UPLOAD = int(env_value("SMARTOAI_MAX_UPLOAD_BYTES") or 0) or (10 * 1024 * 1024 * 1024)
except (TypeError, ValueError):
    MAX_UPLOAD = 10 * 1024 * 1024 * 1024  # 10 GiB per file
MAX_JSON_BODY = 1 * 1024 * 1024  # 1 MiB for JSON requests
MAX_CHATS_PER_USER = int(env_value("MAX_CHATS") or 200)
MAX_UNPACKED_FILES = 300_000
MAX_UNPACKED_BYTES = 16 * 1024 * 1024 * 1024  # stop a zip bomb at 16 GiB
UPLOAD_CHUNK = 1024 * 1024
SKIP_PARTS = {".git", "node_modules", "__MACOSX", ".venv", "venv", "dist", "build", ".next"}
# Uploads are never executed or served as pages. These types are still refused
# because they are binaries or hidden archives, not source code to review.
BLOCKED_UPLOAD_EXT = {
    ".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".com", ".msi", ".scr", ".pif",
    ".jar", ".class", ".apk", ".ipa", ".deb", ".rpm", ".dmg", ".iso", ".zip", ".tar",
    ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar",
}
BLOCKED_MAGIC = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce",
                 b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
ACTIVE_WORDS = (b"<script", b"javascript:", b"onerror=", b"onload=", b"<iframe", b"<object")

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# Provider catalogue. ``prefix`` is the LiteLLM route prefix Strix expects in
# ``STRIX_LLM``. Local servers need a base URL and no key.
PROVIDERS = [
    {"id": "openrouter", "name": "OpenRouter", "prefix": "openrouter/",
     "default_model": "z-ai/glm-5.3", "kind": "cloud", "needs_key": True,
     "note": "One key for many models."},
    {"id": "openai", "name": "OpenAI", "prefix": "openai/",
     "default_model": "gpt-5", "kind": "cloud", "needs_key": True, "note": ""},
    {"id": "anthropic", "name": "Anthropic", "prefix": "anthropic/",
     "default_model": "claude-sonnet-4-5", "kind": "cloud", "needs_key": True,
     "note": ""},
    {"id": "gemini", "name": "Google Gemini", "prefix": "gemini/",
     "default_model": "gemini-2.5-flash", "kind": "cloud", "needs_key": True,
     "note": "gemini-2.5-flash and gemini-2.5-pro are the models this key can use."},
    {"id": "xai", "name": "xAI", "prefix": "xai/", "default_model": "grok-4",
     "kind": "cloud", "needs_key": True, "note": ""},
    {"id": "deepseek", "name": "DeepSeek", "prefix": "deepseek/",
     "default_model": "deepseek-chat", "kind": "cloud", "needs_key": True,
     "note": ""},
    {"id": "groq", "name": "Groq", "prefix": "groq/",
     "default_model": "llama-3.3-70b-versatile", "kind": "cloud",
     "needs_key": True, "note": ""},
    {"id": "mistral", "name": "Mistral", "prefix": "mistral/",
     "default_model": "mistral-large-latest", "kind": "cloud",
     "needs_key": True, "note": ""},
    {"id": "together", "name": "Together AI", "prefix": "together_ai/",
     "default_model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
     "kind": "cloud", "needs_key": True, "note": ""},
    {"id": "azure", "name": "Azure OpenAI", "prefix": "azure/",
     "default_model": "gpt-5", "kind": "cloud", "needs_key": True,
     "needs_base": True, "base_hint": "https://<resource>.openai.azure.com",
     "note": "Uses your deployment name as the model."},
    {"id": "bedrock", "name": "AWS Bedrock", "prefix": "bedrock/",
     "default_model": "anthropic.claude-sonnet-4-5-20250929-v1:0",
     "kind": "cloud", "needs_key": False,
     "note": "Uses the AWS credentials in your environment."},
    {"id": "chatgpt", "name": "ChatGPT subscription", "prefix": "chatgpt/",
     "default_model": "gpt-5.4", "kind": "cloud", "needs_key": False,
     "note": "Sign in once from a terminal: strix auth login chatgpt"},
    {"id": "ollama", "name": "Ollama", "prefix": "ollama/",
     "default_model": "qwen3:32b", "kind": "local", "needs_key": False,
     "needs_base": True, "base_hint": "http://localhost:11434",
     "note": "Runs on your machine. No API key."},
    {"id": "lmstudio", "name": "LM Studio", "prefix": "openai/",
     "default_model": "local-model", "kind": "local", "needs_key": False,
     "needs_base": True, "base_hint": "http://localhost:1234/v1",
     "note": "Any OpenAI-compatible server."},
    {"id": "vllm", "name": "vLLM / llama.cpp", "prefix": "openai/",
     "default_model": "local-model", "kind": "local", "needs_key": False,
     "needs_base": True, "base_hint": "http://localhost:8000/v1",
     "note": "Any OpenAI-compatible server."},
    {"id": "custom", "name": "Custom (LiteLLM)", "prefix": "",
     "default_model": "openrouter/z-ai/glm-5.3", "kind": "cloud",
     "needs_key": True, "note": "Type any LiteLLM model id."},
]
PROVIDER_BY_ID = {p["id"]: p for p in PROVIDERS}

LIVE: dict[str, dict] = {}
LOCK = threading.Lock()
ENGINE: dict = {"status": "idle", "log": []}


# ---------------------------------------------------------------- persistence


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(path)


def load_settings(user_id: str | None = None) -> dict:
    """AI provider settings for ONE account. A key is never read from or
    written to another account, and the old global file is not used."""
    settings = store.settings_get(user_id) if user_id else {}
    if not isinstance(settings, dict):
        settings = {}
    settings.setdefault("active", None)
    if not isinstance(settings.get("providers"), dict):
        settings["providers"] = {}
    settings.setdefault("scan_mode", "quick")
    settings.setdefault("max_budget", 10)
    settings.setdefault("engine", "auto")
    settings.setdefault("power", "saver")
    settings.setdefault("key_alerts", True)
    if settings.get("power") not in {"saver", "balanced", "max"}:
        settings["power"] = "saver"
    return settings


def public_settings(user_id: str | None = None) -> dict:
    """Settings safe for the browser: keys are never sent back."""
    settings = load_settings(user_id)
    saved = {}
    for pid, entry in settings.get("providers", {}).items():
        if not isinstance(entry, dict):
            continue
        last_test = entry.get("last_test") if isinstance(entry.get("last_test"), dict) else None
        saved[pid] = {
            "model": entry.get("model") or "",
            "api_base": entry.get("api_base") or "",
            "has_key": bool(entry.get("api_key")),
            "last_test": ({"ok": bool(last_test.get("ok")),
                           "detail": str(last_test.get("detail") or "")[:200],
                           "at": last_test.get("at")} if last_test else None),
        }
    return {
        "active": settings.get("active"),
        "providers": saved,
        "scan_mode": settings.get("scan_mode", "quick"),
        "max_budget": settings.get("max_budget", 10),
        "engine": settings.get("engine", "auto"),
        "power": settings.get("power", "saver"),
        "key_alerts": bool(settings.get("key_alerts", True)),
    }


# Environment names each vendor's SDK and LiteLLM read on their own. Setting
# them as well makes a saved key work no matter which client ends up calling.
PROVIDER_ENV = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "xai": ("XAI_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "mistral": ("MISTRAL_API_KEY",),
    "together": ("TOGETHERAI_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
}


def provider_env(pid: str, api_key: str | None) -> dict[str, str]:
    if not api_key:
        return {}
    return {name: api_key for name in PROVIDER_ENV.get(pid, ())}


def active_route(user_id: str | None = None) -> tuple[str, str, str | None, str | None] | None:
    """(model_id, provider_id, api_key, api_base) for this account's active provider."""
    settings = load_settings(user_id)
    pid = settings.get("active")
    entry = settings.get("providers", {}).get(pid or "")
    if not pid or not isinstance(entry, dict) or pid not in PROVIDER_BY_ID:
        return None
    model = str(entry.get("model") or "").strip()
    if not model:
        return None
    prefix = PROVIDER_BY_ID[pid]["prefix"]
    model_id = model if (not prefix or model.startswith(prefix)) else prefix + model
    return model_id, pid, entry.get("api_key") or None, entry.get("api_base") or None


def needs_key(user_id: str | None = None) -> bool:
    """A key is optional now: the swarm runs keyless deep analysis and the
    local engine runs its full static rule set with no provider at all. This stays False so
    the app never blocks anyone behind a key form. Add a key in Settings only
    if you want the AI review on top of the rules."""
    return False


def me_payload(user: dict | None) -> dict:
    flags = store.user_flags(user)
    uid = user["id"] if user else None
    provider = str((user or {}).get("provider") or "")
    has_password = False
    if uid:
        try:
            with store.conn() as db:
                row = db.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()
            has_password = bool(row and row["password_hash"])
        except Exception:  # noqa: BLE001
            has_password = False
    return {"user": user, "show_rating": flags["show_rating"], "needs_key": needs_key(uid),
            "two_factor": store.twofa_status(uid),
            "alerts_unread": store.alert_unread(uid),
            "identity": {
                "kind": "account" if provider in {"email", "google", "apple"} else provider or "guest",
                "is_guest": provider == "guest",
                "is_operator": provider == "local",
                "has_password": has_password,
            }}


def chat_path(chat_id: str, owner_id: str | None = None) -> Path:
    # Guest chats live under the guest's temp root; real chats in CHATS_DIR.
    owner = owner_id or contexts.current_user_id()
    return Path(contexts.chats_dir_for(owner, str(CHATS_DIR))) / f"{chat_id}.json"


def _chat_sources(chat_id: str, owner_id: str | None = None) -> Path:
    owner = owner_id or contexts.current_user_id()
    return Path(contexts.sources_dir_for(owner, str(SOURCES_DIR))) / chat_id


def _maybe_drop_guest(uid: str | None) -> None:
    """Destroy a guest's ephemeral session once its last chat is gone."""
    try:
        if uid and contexts.is_guest_user(uid) and not chat_summaries(uid):
            contexts.GUESTS.discard(uid)
    except Exception:  # noqa: BLE001
        pass


_GUEST_SWEEP_AT = [0.0]
GUEST_IDLE_TTL = 7200  # 2h: backstop for guests who leave without a beacon


def _sweep_guests() -> None:
    """Periodically destroy guest sessions idle past the TTL (wave 20).
    Throttled to once a minute; called from the request path."""
    now = time.time()
    if now - _GUEST_SWEEP_AT[0] < 60:
        return
    _GUEST_SWEEP_AT[0] = now
    try:
        contexts.GUESTS.sweep(GUEST_IDLE_TTL)
    except Exception:  # noqa: BLE001
        pass


def valid_id(chat_id: str) -> bool:
    return bool(re.fullmatch(r"[a-f0-9]{12}", chat_id))


_CHAT_SUMMARY_CACHE: dict = {"at": 0.0, "items": None}


def load_chat(chat_id: str, owner_id: str | None = None) -> dict | None:
    """Read one chat. When ``owner_id`` is given, a chat of another account
    is reported as not there, so an id cannot be used to read someone else's
    code, findings or messages."""
    if not valid_id(chat_id):
        return None
    data = _read_json(chat_path(chat_id, owner_id), None)
    if not isinstance(data, dict):
        return None
    if owner_id is not None and str(data.get("owner_id") or "") != str(owner_id):
        return None
    return data


def save_chat(chat: dict) -> None:
    chat["updated_at"] = time.time()
    owner = chat.get("user_id") or chat.get("owner_id") or contexts.current_user_id()
    _write_json(chat_path(chat["id"], owner), chat)
    _CHAT_SUMMARY_CACHE["at"] = 0.0
    # When this account turned Supabase auto-sync on, push the change in the
    # background. The hook itself is cheap and silent when not configured.
    owner = chat.get("user_id") or chat.get("owner_id")
    if isinstance(owner, str) and owner:
        supabase_backend.maybe_autosync(owner, str(chat.get("id") or ""))


def chat_summaries(owner_id: str | None = None) -> list[dict]:
    if owner_id is not None and contexts.is_guest_user(owner_id):
        items = []
        found = contexts.guest_dirs(owner_id)
        gdir = Path(found[0]) if found else None
        if gdir is not None and gdir.is_dir():
            for path in gdir.glob("*.json"):
                data = _read_json(path, None)
                if not isinstance(data, dict):
                    continue
                run = data.get("run") or {}
                items.append(
                    {
                        "id": data.get("id"),
                        "title": data.get("title") or "New scan",
                        "updated_at": data.get("updated_at") or 0,
                        "target": data.get("target") or (data.get("source") or {}).get("path"),
                        "files": int((data.get("source") or {}).get("files") or 0),
                        "status": run.get("status") or "idle",
                        "findings": len(data.get("findings") or []),
                        "focus": data.get("focus"),
                    }
                )
        items.sort(key=lambda item: item["updated_at"], reverse=True)
        return items
    now = time.time()
    cached = _CHAT_SUMMARY_CACHE["items"]
    try:
        bump_at = (CHATS_DIR / ".bump").stat().st_mtime
    except OSError:
        bump_at = 0.0
    if (cached is None or now - _CHAT_SUMMARY_CACHE["at"] > 1.5
            or bump_at > _CHAT_SUMMARY_CACHE["at"]):
        items = []
        if CHATS_DIR.is_dir():
            for path in CHATS_DIR.glob("*.json"):
                data = _read_json(path, None)
                if not isinstance(data, dict):
                    continue
                run = data.get("run") or {}
                items.append(
                    {
                        "id": data.get("id"),
                        "owner_id": data.get("owner_id") or "",
                        "title": data.get("title") or "New scan",
                        "updated_at": data.get("updated_at") or 0,
                        "target": data.get("target") or (data.get("source") or {}).get("path"),
                        "files": int((data.get("source") or {}).get("files") or 0),
                        "status": run.get("status") or "idle",
                        "findings": len(data.get("findings") or []),
                        "focus": data.get("focus"),
                    }
                )
        _CHAT_SUMMARY_CACHE.update({"at": now, "items": items})
        cached = items
    # Copy each row: the caller removes the owner_id key, and that must not
    # change the shared cache for the next account.
    items = [dict(item) for item in cached]
    if owner_id is not None:
        items = [item for item in items if item.get("owner_id") == owner_id]
    items.sort(key=lambda item: item["updated_at"], reverse=True)
    for item in items:
        item.pop("owner_id", None)
    return items


def prune_empty_chats(keep: str | None = None) -> None:
    """Drop chats that hold nothing: no message, no source, no run.

    A brand new chat is saved at once, so an untouched one is just an empty row
    in the sidebar. This keeps the list to real work only.
    """
    if not CHATS_DIR.is_dir():
        return
    for path in CHATS_DIR.glob("*.json"):
        if keep and path.stem == keep:
            continue
        data = _read_json(path, None)
        if not isinstance(data, dict):
            continue
        if data.get("messages") or data.get("source") or data.get("run"):
            continue
        if data.get("findings"):
            continue
        # A chat made seconds ago may belong to another account that is about
        # to upload code. Only old empty chats are cleaned up.
        if time.time() - float(data.get("created_at") or 0) < 3600:
            continue
        path.unlink(missing_ok=True)
        shutil.rmtree(_chat_sources(path.stem, str(data.get("owner_id") or "")), ignore_errors=True)


def new_chat(title: str = "New scan", owner_id: str = "", focus: str | None = None,
             idea: dict | None = None) -> dict:
    chat = {
        "id": uuid.uuid4().hex[:12],
        "owner_id": owner_id,
        "title": title,
        "focus": focus,
        "idea": idea or None,
        "created_at": time.time(),
        "updated_at": time.time(),
        "target": "",
        "source": None,
        "messages": [],
        "run": None,
        "findings": [],
        "fixes": [],
    }
    save_chat(chat)
    return chat


# ------------------------------------------------------------------- uploads


def _safe_rel(name: str) -> str | None:
    """A safe path inside the workspace, or None when the name is not safe."""
    clean = unquote(name or "").replace("\\", "/").lstrip("/")
    parts = [p for p in clean.split("/") if p not in {"", "."}]
    if not parts or any(p == ".." for p in parts):
        return None
    if any(p in SKIP_PARTS for p in parts):
        return None
    return "/".join(parts[:60])


def _upload_verdict(rel: str, path: Path) -> tuple[str, str]:
    """Check one uploaded file before it stays in the workspace.

    Returns ``("ok", "")``, ``("warn", reason)`` or ``("blocked", reason)``.
    Uploaded code is never served and never run; this stops binaries, hidden
    archives and the EICAR test virus, and warns on active HTML/SVG markup.
    """
    ext = Path(rel).suffix.lower()
    if ext in BLOCKED_UPLOAD_EXT:
        return "blocked", f"{ext} is a binary or a nested archive"
    try:
        with path.open("rb") as handle:
            head = handle.read(2048)
    except OSError:
        return "ok", ""
    if any(head.startswith(magic) for magic in BLOCKED_MAGIC):
        return "blocked", "the file is an executable or a compiled binary"
    if EICAR in head:
        return "blocked", "the file is the EICAR antivirus test virus"
    low = head.lower()
    if ext in {".html", ".htm", ".xhtml", ".svg"} and any(word in low for word in ACTIVE_WORDS):
        return "warn", "active script or frame markup in HTML/SVG (kept as text, never served)"
    return "ok", ""


def extract_upload(path: Path, dest: Path, name: str | None = None) -> dict:
    """Unpack an upload into the chat workspace.

    Returns the number of files and bytes written, so the caller can update the
    counters without a second walk of a very large tree. Unsafe files are
    removed and counted in ``blocked``.
    """
    dest.mkdir(parents=True, exist_ok=True)
    written = 0
    total = 0
    names: list[str] = []
    blocked: list[dict] = []
    warnings: list[dict] = []

    def take(rel: str, size: int) -> bool:
        return written < MAX_UNPACKED_FILES and total + size <= MAX_UNPACKED_BYTES

    def keep(rel: str, target: Path, size: int) -> bool:
        nonlocal written, total
        verdict, reason = _upload_verdict(rel, target)
        if verdict == "blocked":
            target.unlink(missing_ok=True)
            blocked.append({"path": rel, "reason": reason})
            return False
        if verdict == "warn":
            warnings.append({"path": rel, "reason": reason})
        written += 1
        total += size
        if len(names) < 400:
            names.append(rel)
        return True

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                rel = _safe_rel(info.filename)
                if not rel or info.is_dir() or not take(rel, info.file_size):
                    continue
                (dest / rel).parent.mkdir(parents=True, exist_ok=True)
                actual = 0
                with zf.open(info) as src, (dest / rel).open("wb") as out:
                    while True:
                        if not take(rel, 0) or total + actual > MAX_UNPACKED_BYTES:
                            raise ValueError("the archive expands past the size limit")
                        chunk = src.read(UPLOAD_CHUNK)
                        if not chunk:
                            break
                        actual += len(chunk)
                        out.write(chunk)
                keep(rel, dest / rel, actual)
        return {"files": written, "bytes": total, "names": names,
                "blocked": blocked[:40], "warnings": warnings[:40]}
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                rel = _safe_rel(member.name)
                if not rel or not take(rel, member.size):
                    continue
                src = tf.extractfile(member)
                if src is None:
                    continue
                (dest / rel).parent.mkdir(parents=True, exist_ok=True)
                actual = 0
                with src, (dest / rel).open("wb") as out:
                    while True:
                        if total + actual > MAX_UNPACKED_BYTES:
                            raise ValueError("the archive expands past the size limit")
                        chunk = src.read(UPLOAD_CHUNK)
                        if not chunk:
                            break
                        actual += len(chunk)
                        out.write(chunk)
                keep(rel, dest / rel, actual)
        return {"files": written, "bytes": total, "names": names,
                "blocked": blocked[:40], "warnings": warnings[:40]}
    # A plain file. A folder upload keeps its relative path, so the tree stays.
    rel = _safe_rel(name or path.name)
    if not rel:
        raw = Path(name or path.name).name
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", raw).lstrip(".")[:120] or "upload.bin"
        rel = safe_name
    (dest / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(path), dest / rel)
    size = (dest / rel).stat().st_size
    verdict, reason = _upload_verdict(rel, dest / rel)
    if verdict == "blocked":
        (dest / rel).unlink(missing_ok=True)
        return {"files": 0, "bytes": 0, "names": [], "blocked": [{"path": rel, "reason": reason}],
                "warnings": []}
    if verdict == "warn":
        warnings.append({"path": rel, "reason": reason})
    return {"files": 1, "bytes": size, "names": [rel], "blocked": [], "warnings": warnings[:40]}


def _display_path(path: Path) -> str:
    """Path for the chat record. A data folder outside the repo is kept absolute."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def refresh_source(chat: dict) -> None:
    """Add the files of one upload to the chat counters, with no second walk."""
    dest = _chat_sources(chat["id"], str(chat.get("owner_id") or chat.get("user_id") or ""))
    source = chat.get("source") or {}
    files = [str(n) for n in (source.get("names") or [])]
    try:
        chat["source"] = {
            "path": _display_path(dest),
            "files": int(source.get("files") or 0),
            "bytes": int(source.get("bytes") or 0),
            "names": files[:400],
            "uploaded_at": time.time(),
        }
    except ValueError:
        chat["source"] = {"path": str(dest), "files": 0, "bytes": 0, "names": [],
                          "uploaded_at": time.time()}
    if not chat.get("title") or chat["title"] == "New scan":
        flat = [f for f in files if "/" in f]
        if flat:
            chat["title"] = f"Scan of {flat[0].split('/')[0]}"
        elif files:
            chat["title"] = f"Scan of {files[0]}"


def add_source_files(chat: dict, added: dict) -> None:
    """Merge the result of one unpack into the chat source record."""
    source = chat.get("source") or {}
    names = list(source.get("names") or [])
    for rel in added.get("names") or []:
        if rel not in names and len(names) < 400:
            names.append(rel)
    chat["source"] = {
        "path": _display_path(_chat_sources(chat["id"], str(chat.get("owner_id") or chat.get("user_id") or ""))),
        "files": int(source.get("files") or 0) + int(added.get("files") or 0),
        "bytes": int(source.get("bytes") or 0) + int(added.get("bytes") or 0),
        "names": names,
        "uploaded_at": time.time(),
    }
    if not chat.get("title") or chat["title"] == "New scan":
        flat = [f for f in names if "/" in f]
        if flat:
            chat["title"] = f"Scan of {flat[0].split('/')[0]}"
        elif names:
            chat["title"] = f"Scan of {names[0]}"


# ---------------------------------------------------------------- preflight


def engine_binary() -> Path | None:
    for candidate in (ROOT / ".venv" / "bin" / "strix", ROOT / ".venv" / "Scripts" / "strix.exe"):
        if candidate.is_file():
            return candidate
    found = shutil.which("strix")
    return Path(found) if found else None


def python_binary() -> str | None:
    """The interpreter that holds the Strix dependencies, or None."""
    for candidate in (ROOT / ".venv" / "bin" / "python", ROOT / ".venv" / "Scripts" / "python.exe"):
        if candidate.is_file():
            return str(candidate)
    return shutil.which("python3")


def uv_binary() -> str | None:
    for candidate in (Path.home() / ".local" / "bin" / "uv", Path("/usr/local/bin/uv")):
        if candidate.is_file():
            return str(candidate)
    return shutil.which("uv")


_DOCKER_CACHE: dict = {"at": 0.0, "value": None}


def docker_check() -> dict:
    now = time.time()
    if _DOCKER_CACHE["value"] and now - _DOCKER_CACHE["at"] < 10:
        return _DOCKER_CACHE["value"]
    binary = shutil.which("docker")
    if not binary:
        value = {"ok": False, "detail": "Docker is not installed on this machine."}
    else:
        try:
            out = subprocess.run(
                [binary, "info"], capture_output=True, text=True, timeout=6, check=False
            )
            ok = out.returncode == 0
            value = {
                "ok": ok,
                "detail": "Docker is ready." if ok else "Docker is installed but not running.",
            }
        except Exception:
            value = {"ok": False, "detail": "Docker did not answer."}
    _DOCKER_CACHE.update({"at": now, "value": value})
    return value


_HOST_CACHE: dict = {"at": 0.0, "value": None}


def host_check() -> dict:
    """Can the full Strix agent run on this machine, with no container?"""
    now = time.time()
    if _HOST_CACHE["value"] and now - _HOST_CACHE["at"] < 30:
        return _HOST_CACHE["value"]
    python = python_binary()
    if python is None:
        value = {"ok": False, "detail": "The scan engine dependencies are not installed yet."}
    else:
        try:
            probe = subprocess.run(
                [python, "-c", "import agents.sandbox, strix.runtime.backends; "
                 "print(strix.runtime.backends.supported_backends())"],
                capture_output=True, text=True, timeout=25, check=False,
            )
            ok = probe.returncode == 0 and "host" in (probe.stdout or "")
            value = {
                "ok": ok,
                "detail": "The host backend is ready." if ok
                else "The scan engine dependencies are missing or old. Click Install.",
            }
        except Exception:
            value = {"ok": False, "detail": "The host backend did not answer."}
    _HOST_CACHE.update({"at": now, "value": value})
    return value


def run_mode(user_id: str | None = None) -> str:
    """``sandbox``, ``host`` (full agent, no Docker) or ``local`` (fallback)."""
    if docker_check()["ok"]:
        return "sandbox"
    wanted = load_settings(user_id).get("engine", "auto")
    if wanted == "local":
        return "local"
    if host_check()["ok"]:
        return "host"
    return "local"


def _preflight_now(user_id: str | None = None) -> dict:
    route = active_route(user_id)
    mode = run_mode(user_id)
    engine_ok = python_binary() is not None and LOCAL_ENGINE.is_file() or engine_binary() is not None
    checks = [
        {
            "id": "engine",
            "label": "Scan engine",
            "ok": engine_ok,
            "required": True,
            "detail": "Engine installed." if engine_ok
            else "Dependencies are not installed yet. Click Install.",
            "action": None if engine_ok else "install",
        },
        {
            "id": "mode",
            "label": {"sandbox": "Docker sandbox", "host": "Host engine", "local": "Local engine"}[mode],
            "ok": True,
            "required": True,
            "detail": {
                "sandbox": "Docker is ready, so the full agent runs in its sandbox.",
                "host": "No Docker. The full agent runs on this machine in an isolated "
                "workspace, with no container.",
                "local": "No Docker and no installed engine. The built-in local engine runs "
                "the rule scan, the live header check and the AI review.",
            }[mode],
            "action": None,
        },
        {
            "id": "provider",
            "label": "AI provider",
            "ok": route is not None,
            "required": mode != "local",
            "detail": f"{route[0]}" if route else (
                "No provider set up yet. The scan needs a model."
                if mode != "local"
                else "No provider set up yet. The rule scan still runs."
            ),
            "action": None if route else "provider",
        },
    ]
    return {
        "checks": checks,
        "ready": all(check["ok"] for check in checks if check.get("required")),
        "mode": mode,
        "engine_setup": {"status": ENGINE["status"], "log": ENGINE["log"][-40:]},
    }


# The setup checks start a child process (it imports the engine), so they cost
# about a second. The page must not wait for that on every load: keep the last
# answer and refresh it in the background.
PREFLIGHT_TTL = 45.0
_PREFLIGHT: dict[str, dict] = {}
_PREFLIGHT_GUARD = threading.Lock()


def _refresh_preflight(user_id: str | None) -> None:
    key = user_id or ""
    with _PREFLIGHT_GUARD:
        entry = _PREFLIGHT.setdefault(key, {"at": 0.0, "value": None, "busy": False})
        if entry["busy"]:
            return
        entry["busy"] = True

    def worker() -> None:
        try:
            value = _preflight_now(user_id)
            with _PREFLIGHT_GUARD:
                _PREFLIGHT[key] = {"at": time.time(), "value": value, "busy": False}
        except Exception:  # noqa: BLE001
            with _PREFLIGHT_GUARD:
                _PREFLIGHT.setdefault(key, {"at": 0.0, "value": None, "busy": False})["busy"] = False

    threading.Thread(target=worker, name="preflight", daemon=True).start()


def preflight(user_id: str | None = None, wait: bool = False) -> dict:
    """The cached setup state for one account. A stale answer is still
    better than a wait. The cache is small and bounded."""
    key = user_id or ""
    with _PREFLIGHT_GUARD:
        entry = _PREFLIGHT.get(key)
        if entry is None:
            if len(_PREFLIGHT) > 5000:
                _PREFLIGHT.clear()
            entry = {"at": 0.0, "value": None, "busy": False}
            _PREFLIGHT[key] = entry
        cached = entry["value"]
        at = entry["at"]
    fresh = cached is not None and time.time() - at < PREFLIGHT_TTL
    if fresh and not wait:
        return cached
    if cached is None or wait:
        value = _preflight_now(user_id)
        with _PREFLIGHT_GUARD:
            _PREFLIGHT[key] = {"at": time.time(), "value": value, "busy": False}
        return value
    _refresh_preflight(user_id)
    return cached


def install_engine() -> None:
    with LOCK:
        if ENGINE["status"] == "running":
            return
        ENGINE.update({"status": "running", "log": []})

    def worker() -> None:
        uv = uv_binary() or "uv"
        cmd = [uv, "sync", "--frozen", "--no-dev"]
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                ENGINE["log"].append(ANSI.sub("", line.rstrip()))
                del ENGINE["log"][:-200]
            code = proc.wait()
            ENGINE["status"] = "done" if code == 0 else "failed"
            ENGINE["log"].append(f"exit code {code}")
        except Exception as exc:  # noqa: BLE001
            ENGINE["status"] = "failed"
            ENGINE["log"].append(f"install failed: {exc}")

    threading.Thread(target=worker, name="engine-install", daemon=True).start()


# --------------------------------------------------------------------- scans


def _tail(path: Path, limit: int = 300) -> list[str]:
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return lines[-limit:]


def read_findings(run_dir: Path) -> list[dict]:
    data = _read_json(run_dir / "vulnerabilities.json", [])
    if not isinstance(data, list):
        return []
    fixes = {str((f or {}).get("id")): f for f in read_fixes(run_dir) if isinstance(f, dict)}
    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        fix = fixes.get(str(item.get("id"))) or {}
        findings.append(
            {
                "id": item.get("id"),
                "title": item.get("title") or "Untitled finding",
                "severity": (item.get("severity") or "info"),
                "cvss": item.get("cvss"),
                "endpoint": item.get("endpoint"),
                "description": item.get("description") or "",
                "remediation": item.get("remediation_steps") or "",
                "fix_status": fix.get("status") or "",
                "fix_note": fix.get("summary") or "",
                "fix_diff": fix.get("diff") or "",
            }
        )
    return findings


def read_fixes(run_dir: Path) -> list[dict]:
    data = _read_json(run_dir / "fixes.json", [])
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def run_snapshot(base: Path = RUNS_DIR) -> set[str]:
    if not base.is_dir():
        return set()
    return {p.name for p in base.iterdir() if p.is_dir()}


def _runs_base(owner: str | None) -> Path:
    """Where this owner's engine run directories live (temp dir for guests)."""
    guest = contexts.guest_runs_dir(owner)
    return guest if guest is not None else RUNS_DIR


TARGET_RE = re.compile(r"^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{1,600}$")


def clean_target(value: str | None) -> tuple[str, str]:
    """Check a scan target before it becomes an argument of a command line.

    A value that starts with a dash, or holds a new line or a control
    character, could be read as a flag by the engine. It is refused.
    """
    target = str(value or "").strip()
    if not target:
        return "", ""
    if target.startswith("-") or "\n" in target or "\r" in target or "\0" in target:
        return "", "The target is not valid. Do not start it with a dash or add new lines."
    if any(ord(ch) < 32 for ch in target):
        return "", "The target holds a control character."
    if len(target) > 600 or not TARGET_RE.fullmatch(target):
        return "", "The target is not valid. Use a URL, a domain, an IP or a source file name."
    return target, ""


def safe_provider_base(url: str, kind: str = "local") -> tuple[bool, str]:
    """Check a user-supplied provider base URL before the server fetches it.

    Blocks cloud metadata, link-local, reserved and private addresses unless
    ``SMARTOAI_ALLOW_PRIVATE_UPSTREAM=1``. Loopback is allowed for a local
    model server only. Public hosts are resolved and every address is checked.
    """
    value = str(url or "").strip()
    parts = urlsplit(value)
    host = (parts.hostname or "").lower().strip(".")
    if parts.scheme not in {"http", "https"} or not host:
        return False, "The base URL must start with http:// or https://."
    if host in {"169.254.169.254", "metadata.google.internal", "metadata", "instance-data"} or host.endswith(".metadata.google.internal"):
        return False, "The base URL points to a cloud metadata address. It is refused."
    allow_private = env_value("ALLOW_PRIVATE_UPSTREAM") == "1"
    try:
        infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        return False, "The base URL host could not be resolved."
    if not infos:
        return False, "The base URL host could not be resolved."
    for info in infos:
        raw = str(info[4][0]).split("%")[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return False, "The base URL host has an invalid address."
        if ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return False, "The base URL points to a reserved or link-local address. It is refused."
        if ip.is_loopback:
            if kind != "local" and not allow_private:
                return False, "A cloud provider base URL cannot point to localhost."
            continue
        if ip.is_private and not allow_private:
            return False, "The base URL points to a private network. Set SMARTOAI_ALLOW_PRIVATE_UPSTREAM=1 only if you trust that server."
    return True, ""


def start_scan(chat_id: str, instruction: str, target: str | None) -> dict:
    chat = load_chat(chat_id)
    if chat is None:
        raise ValueError("unknown chat")
    if (chat.get("run") or {}).get("status") == "running":
        raise ValueError("a scan is already running in this chat")

    owner = str(chat.get("owner_id") or "") or None
    _focus = str(chat.get("focus") or "") or None
    if _focus in agent_pipeline.FOCUS_IDS and _focus != "merge":
        # Focused run (one picked agent): skip the generic engine pass —
        # the picked agent's pipeline stage produces the findings itself.
        result = agent_pipeline.start_pipeline(chat_id, user_id=owner)
        return {"ok": bool(result.get("ok")),
                "reason": None if result.get("ok") else "pipeline",
                "run_id": result.get("run_id")}
    route = active_route(owner)
    # No API key is required: without a provider the rules-only local engine
    # runs, so an upload can always start a real scan.
    mode = run_mode(owner) if route is not None else "local"
    if contexts.is_guest_user(owner):
        # Guests never leave the process: sandbox/host/swarm workers run
        # elsewhere and could not honour the ephemeral guarantee.
        mode = "local"
    runs_base = _runs_base(owner)

    source = chat.get("source") or {}
    safe, problem = clean_target(target)
    if problem:
        return {"ok": False, "reason": "target", "error": problem}
    chosen = safe or source.get("path") or ""
    if not chosen:
        return {"ok": False, "reason": "target"}

    settings = load_settings(owner)
    env = dict(os.environ)
    env.update({"NO_COLOR": "1", "TERM": "dumb"})
    env["PATH"] = f"{Path.home() / '.local' / 'bin'}:" + env.get("PATH", "")
    env.pop("VIRTUAL_ENV", None)

    if route is not None:
        model_id, provider_id, api_key, api_base = route
        env["STRIX_LLM"] = model_id
        if api_key:
            env["LLM_API_KEY"] = api_key
            env.update(provider_env(provider_id, api_key))
        # A base URL only belongs to a local server. Sending one with a cloud
        # key makes the client call the wrong host, so it is dropped here too.
        if api_base and PROVIDER_BY_ID[provider_id]["kind"] == "local":
            env["LLM_API_BASE"] = api_base
        else:
            env.pop("LLM_API_BASE", None)
        model_label = model_id
    else:
        model_label = "rules only (no AI provider)"

    # The model gets every agent power, and the white hat loop stays the agent's
    # job: find a hole, prove it, write the patch, then check the patch closes it.
    instruction = (
        instruction
        + "\n\nAct as an autonomous white hat. Read every file fully, including large"
        " files; if a tool shows only the start of a large file, read the rest in parts"
        " before you report."
        "\nWork in a loop: find a loophole, prove it, write the patch, then check that"
        " the patch closes it. Do not stop after the first finding. Repeat until a full"
        " pass finds no new bug. Rank each finding by how easy it is to abuse, and give"
        " the fix for each one. Test only systems the user is allowed to test."
    )

    if mode in {"sandbox", "host"}:
        uv = uv_binary()
        if uv is None:
            return {"ok": False, "reason": "no-uv"}
        if mode == "host":
            # The full agent, on this machine. Caido lives in the sandbox image,
            # so the proxy is off and the tools that need it step down.
            env["STRIX_RUNTIME_BACKEND"] = "host"
            env["STRIX_DISABLE_PROXY"] = "1"
        cmd = [
            uv, "run", "strix", "-n",
            "-t", chosen,
            "--scan-mode", str(settings.get("scan_mode") or "quick"),
            "--max-budget", str(settings.get("max_budget") or 10),
            "--instruction", instruction,
        ]
    else:
        python = python_binary()
        if python is None or not LOCAL_ENGINE.is_file():
            return {"ok": False, "reason": "no-uv"}
        run_name = f"local-{chat_id}-{time.strftime('%Y%m%d-%H%M%S')}"
        runs_base.mkdir(parents=True, exist_ok=True)
        cmd = [
            python, str(LOCAL_ENGINE),
            "--source", chosen,
            "--run-dir", str(runs_base / run_name),
            "--instruction", instruction,
        ]

    before = run_snapshot(runs_base)
    chat["run"] = {
        "status": "running",
        "started_at": time.time(),
        "finished_at": None,
        "exit_code": None,
        "log": [],
        "hint": None,
        "engine": {"sandbox": "Docker sandbox", "host": "Host engine", "local": "Local engine"}[mode],
        "command": " ".join(Path(part).name if index == 0 else part for index, part in enumerate(cmd)),
        "model": model_label,
        "mode": settings.get("scan_mode") if mode != "local" else "local",
        "target": chosen,
        "run_name": None,
    }
    chat["findings"] = []
    save_chat(chat)

    def worker() -> None:
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                start_new_session=True,
            )
        except Exception as exc:  # noqa: BLE001
            _finish(chat_id, 1, f"could not start the engine: {exc}", None, runs_base)
            return
        with LOCK:
            LIVE[chat_id] = {"proc": proc}

        assert proc.stdout is not None
        last_probe = 0.0
        for line in proc.stdout:
            text = ANSI.sub("", line.rstrip())
            if not text:
                continue
            with LOCK:
                current = load_chat(chat_id)
                if current and current.get("run"):
                    current["run"]["log"].append(text)
                    del current["run"]["log"][:-260]
                    save_chat(current)
            if time.time() - last_probe > 2.0:
                last_probe = time.time()
                _probe_run(chat_id, before, runs_base)
        code = proc.wait()
        _probe_run(chat_id, before, runs_base)
        with LOCK:
            LIVE.pop(chat_id, None)
        _finish(chat_id, code, None, before, runs_base)

    _ctx = contextvars.copy_context()
    threading.Thread(target=lambda: _ctx.run(worker), name=f"scan-{chat_id}", daemon=True).start()
    return {"ok": True}


def _findings_sig(findings: list[dict]) -> tuple:
    """A cheap value that changes when a finding or its patch changes."""
    return tuple(
        (f.get("id"), f.get("severity"), f.get("fix_status"), len(f.get("fix_diff") or ""))
        for f in findings
    )


def _probe_run(chat_id: str, before: set[str], runs_base: Path = RUNS_DIR) -> None:
    """Find the run directory the engine created and copy its results in."""
    new_dirs = [p for p in run_snapshot(runs_base) - before if (p and (runs_base / p).is_dir())]
    if not new_dirs:
        return
    newest = max((runs_base / name for name in new_dirs), key=lambda p: p.stat().st_mtime)
    record = _read_json(newest / "run.json", {})
    with LOCK:
        chat = load_chat(chat_id)
        if chat is None or not chat.get("run"):
            return
        changed = False
        if chat["run"].get("run_name") != newest.name:
            chat["run"]["run_name"] = newest.name
            changed = True
        findings = read_findings(newest)
        if findings and _findings_sig(findings) != _findings_sig(chat.get("findings") or []):
            chat["findings"] = findings
            changed = True
        fixes = read_fixes(newest)
        if fixes and len(fixes) != len(chat.get("fixes") or []):
            chat["fixes"] = fixes
            changed = True
        status = record.get("status")
        if status and chat["run"].get("status") == "running" and status != "running":
            chat["run"]["status"] = status
            changed = True
        if changed:
            save_chat(chat)


def _finish(chat_id: str, code: int, error: str | None, before: set[str] | None, runs_base: Path = RUNS_DIR) -> None:
    with LOCK:
        chat = load_chat(chat_id)
        if chat is None:
            return
        run = chat.get("run") or {}
        log = "\n".join(run.get("log") or [])
        if error:
            run["status"] = "failed"
            run["hint"] = error
        elif code == 0:
            run["status"] = "completed"
        elif code == 2:
            run["status"] = "completed"
            run["hint"] = "The engine exited with code 2: it found vulnerabilities."
        elif run.get("status") == "stopped":
            pass
        else:
            run["status"] = "failed"
        if run.get("status") == "failed":
            if "Cannot connect to Docker" in log or "docker" in log.lower() and "not" in log.lower():
                run["hint"] = (
                    "Docker is not available, so the engine cannot start its sandbox. "
                    "Start Docker on this machine, then send the message again."
                )
            elif "STRIX_LLM" in log or "No LLM model configured" in log:
                run["hint"] = "Set up an AI provider in Settings, then send the message again."
            elif "command not found" in log or "No such file" in log:
                run["hint"] = "The engine is not installed. Use Install in the setup panel."
            elif not run.get("hint"):
                run["hint"] = "The engine stopped with an error. Read the log below."
        run["exit_code"] = code
        run["finished_at"] = time.time()
        chat["run"] = run
        findings = chat.get("findings") or []
        counts: dict[str, int] = {}
        for finding in findings:
            counts[finding.get("severity", "info")] = counts.get(finding.get("severity", "info"), 0) + 1
        if run["status"] == "completed":
            if findings:
                summary = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items()))
                text = f"Scan finished. {len(findings)} finding(s) so far: {summary}."
                text += (
                    " A professional fix prompt that addresses every finding is ready:"
                    " open Findings and press \"Copy fix prompt\" (or download fix-prompt.md"
                    " from the run reports) to get one prompt that fixes them all."
                )
            else:
                text = "Scan finished. No findings were written to the report yet."
        elif run["status"] == "stopped":
            text = "Scan stopped."
        else:
            text = "The scan could not run. " + (run.get("hint") or "")
        chat.setdefault("messages", []).append(
            {"role": "agent", "text": text, "ts": time.time(), "kind": "result"}
        )
        save_chat(chat)
        store.activity_add(chat.get("owner_id"), chat_id, "scan", text[:400])
    # A completed scan is followed by the ten-agent pipeline: it attributes
    # every finding to the agent that owns its category, verifies the
    # evidence against the source and builds the structured report.
    if run.get("status") == "completed" and (chat.get("source") or {}):
        try:
            agent_pipeline.start_pipeline(chat_id, user_id=str(chat.get("owner_id") or "") or None)
        except Exception:  # noqa: BLE001
            pass


def stop_scan(chat_id: str) -> bool:
    with LOCK:
        live = LIVE.get(chat_id)
    if not live:
        return False
    proc = live["proc"]
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            return False
    with LOCK:
        chat = load_chat(chat_id)
        if chat and chat.get("run"):
            chat["run"]["status"] = "stopped"
            chat["run"]["finished_at"] = time.time()
            chat.setdefault("messages", []).append(
                {"role": "system", "text": "You stopped the scan.", "ts": time.time()}
            )
            save_chat(chat)
    LIVE.pop(chat_id, None)
    return True


# -------------------------------------------------------- swarm report files


def swarm_report_text(chat_id: str) -> str:
    """A markdown report of one swarm run, made from the real database rows."""
    state = store.swarm_state(chat_id)
    run = state.get("run") or {}
    lines = [
        "# Smartoai.code agent swarm report",
        "",
        f"- Chat: {chat_id}",
        f"- State: {run.get('status') or 'no swarm yet'}",
        f"- Worker: {run.get('connector_name') or 'built-in white hat'}",
        f"- Model: {run.get('model') or 'none'}",
        f"- Tasks done: {(state.get('tasks') or {}).get('done', 0)}",
        f"- Findings: {len(state.get('findings') or [])}",
        f"- Patches: {state.get('patched', 0)}",
        "",
    ]
    findings = state.get("findings") or []
    if not findings:
        lines.append("No finding was recorded.")
    for index, item in enumerate(findings, start=1):
        lines += [
            f"## {index}. [{str(item.get('severity') or 'info').upper()}] {item.get('title')}",
            "",
            f"- Where: `{item.get('path')}` line {item.get('line')}",
            f"- State: {item.get('status')}",
            f"- Why: {item.get('why') or ''}",
        ]
        if item.get("fix"):
            lines += ["", "```", str(item.get("fix")), "```"]
        lines.append("")
    lines += ["", "Test only systems you are allowed to test."]
    return "\n".join(lines)


def swarm_fix_prompt_text(chat_id: str) -> str:
    """One professional prompt that fixes everything at once.

    This is the deliverable after a pass: give it to any coding agent or use
    it as a work order. It carries the five quality meters, the legal &
    compliance issues, the AI-slop signals, the test & performance signals
    and every security finding with its proof and fix, in the order of work.
    Built only from the real report for this chat - nothing is invented.
    """
    state = store.swarm_state(chat_id)
    findings = list(state.get("findings") or [])
    chat = load_chat(chat_id)
    for item in (chat.get("findings") or []) if chat else []:
        loc = (item.get("code_locations") or [{}])[0]
        findings.append({
            "title": item.get("title"),
            "severity": item.get("severity"),
            "path": loc.get("file") or item.get("endpoint") or "?",
            "line": loc.get("start_line") or 0,
            "why": item.get("description") or "",
            "fix": item.get("remediation") or "",
            "status": item.get("fix_status") or "found",
            "category": item.get("category") or "",
        })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(str(f.get("severity") or "info").lower(), 4))
    # Legal, AI-slop and test items get their own sections below; the security
    # list keeps everything else so nothing is asked for twice.
    _own_section = {"legal", "ai-slop", "test-performance", "ui-review"}
    sec_findings = [f for f in findings
                    if str(f.get("category") or "") not in _own_section]
    counts: dict[str, int] = {}
    for f in sec_findings:
        sev = str(f.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
    summary = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items(), key=lambda kv: order.get(kv[0], 4)))

    # ---- five-meter context from the deterministic report (real data only)
    report: dict = {}
    try:
        import report as _report_mod  # noqa: PLC0415
        report = _report_mod.build_report(chat_id) or {}
    except Exception:  # noqa: BLE001
        report = {}
    meters = report.get("meters") or {}
    legal = report.get("legal_review") or {}
    slop = report.get("ai_slop") or {}
    testrev = report.get("test_review") or {}

    def _mv(key: str) -> str:
        v = meters.get(key)
        return str(v) if v is not None else "not measured"

    lines = [
        "# Master fix prompt \u2014 make this codebase safer, cleaner and better tested",
        "",
        "You are a senior application security engineer, a senior software engineer and a",
        "careful reviewer combined. Your job is to work through everything below in this",
        "codebase, in the order given: security findings first (critical first), then the",
        "legal & compliance issues, the AI-generated-code cleanup, and the test &",
        "performance improvements. For every item:",
        "",
        "1. Open the file at the exact line and confirm the problem is really there.",
        "2. Apply the smallest correct fix that closes the hole without changing behaviour",
        "   that legitimate users depend on. Prefer the suggested fix when it fits;",
        "   improve it when the codebase has a better pattern already in use.",
        "3. Keep the code style of the surrounding file (naming, imports, error handling).",
        "4. After the fix, re-read the changed function and check no other line in it",
        "   has the same problem; fix those too when they match the item.",
        "5. Never introduce a new dependency without saying so explicitly.",
        "6. For legal items, add or correct the document text; do not invent company",
        "   details - leave clearly-marked placeholders where a human must decide.",
        "7. For test items, add or strengthen real tests; never weaken an assertion to",
        "   make a test pass, and never fake a result.",
        "",
        "## Where this codebase stands (five quality meters, /100)",
        "",
        f"- Security: {_mv('security')} \u2014 {len(sec_findings)} open security finding(s) ({summary or 'none'}).",
        f"- Legal & compliance: {_mv('legal')}.",
        f"- AI slop: {_mv('ai_slop')} (lower is cleaner; higher = worse).",
        f"- Test & performance: {_mv('test')}.",
        f"- **Overall: {_mv('overall')}**",
        "",
    ]

    # ---- legal issues
    legal_checks = [c for c in (legal.get("checks") or [])
                    if c.get("status") in {"issue", "needs-review"}]
    if not legal_checks:
        for item in (chat.get("findings") or []) if chat else []:
            if str(item.get("category") or "") == "legal":
                legal_checks.append({
                    "title": item.get("title") or "Legal check",
                    "status": "issue",
                    "detail": item.get("description") or "",
                    "remediation": item.get("remediation") or "",
                    "evidence": ((item.get("code_locations") or [{}])[0].get("file") or ""),
                })
    if legal_checks:
        lines += [f"## Legal & compliance issues to resolve ({len(legal_checks)})", ""]
        for idx, chk in enumerate(legal_checks, start=1):
            label = "ISSUE" if chk.get("status") == "issue" else "NEEDS HUMAN REVIEW"
            lines += [f"### Legal {idx}: [{label}] {chk.get('title', '')}", ""]
            if chk.get("detail"):
                lines += [f"- Problem: {str(chk['detail']).strip()}"]
            if chk.get("remediation"):
                lines += [f"- Fix: {str(chk['remediation']).strip()}"]
            if chk.get("evidence"):
                lines += [f"- Evidence: `{chk['evidence']}`"]
            lines += [""]

    # ---- AI slop signals from the pipeline findings tagged ai-slop/local-model
    slop_items = [f for f in findings if str(f.get("category") or "") == "ai-slop"]
    if slop_items:
        lines += [f"## Cleanup: AI-generated-code signals ({len(slop_items)})", ""]
        for idx, f in enumerate(slop_items, start=1):
            sev = str(f.get("severity") or "info").upper()
            lines += [
                f"### Cleanup {idx}: [{sev}] {f.get('title')}",
                "",
                f"- File: `{f.get('path')}` line {f.get('line')}",
                f"- Problem: {str(f.get('why') or '').strip()}",
            ]
            fix = str(f.get("fix") or "").strip()
            if fix:
                lines += ["- Suggested fix:", ""]
                lines += ["    " + ln for ln in fix.splitlines()]
            lines += [""]

    # ---- test & performance signals from the report
    test_signals = testrev.get("signals") or []
    if testrev.get("score") is not None or test_signals:
        subs = testrev.get("subscores") or {}
        lines += [
            f"## Test & performance improvements (Test meter: {testrev.get('score')}/100; "
            f"tests {subs.get('tests')}, performance {subs.get('performance')}, "
            f"health {subs.get('health')})",
            "",
        ]
        for idx, sig in enumerate(test_signals, start=1):
            title = sig.get("title") or sig.get("type") or "Test signal"
            where = sig.get("file") or "project"
            line_no = sig.get("line") or 0
            lines += [f"### Test {idx}: {title}", ""]
            lines += [f"- Where: `{where}` line {line_no}"]
            if sig.get("detail"):
                lines += [f"- Problem: {str(sig['detail']).strip()}"]
            if sig.get("remediation"):
                lines += [f"- Fix: {str(sig['remediation']).strip()}"]
            if sig.get("evidence"):
                lines += [f"- Evidence: `{sig['evidence']}`"]
            lines += [""]

    # ---- security findings (the core list)
    lines += [
        "---",
        "",
        f"Security findings to fix: {len(sec_findings)} ({summary or 'none'}).",
        "",
        "---",
        "",
    ]
    for index, f in enumerate(sec_findings, start=1):
        sev = str(f.get("severity") or "info").upper()
        lines += [
            f"## Fix {index}: [{sev}] {f.get('title')}",
            "",
            f"- File: `{f.get('path')}` line {f.get('line')}",
            f"- Problem: {str(f.get('why') or '').strip()}",
        ]
        fix = str(f.get("fix") or "").strip()
        if fix:
            lines += ["- Suggested fix:", ""]
            lines += ["    " + ln for ln in fix.splitlines()]
        lines += [
            "- Acceptance: the line no longer matches the vulnerable pattern,",
            "  and the file still parses and passes its tests.",
            "",
        ]
    lines += [
        "---",
        "",
        "When every item is applied, run the test suite and the linter, then produce a short",
        "summary listing each item and the exact change that closed it. If any item cannot be",
        "fixed safely, explain why and propose the design change it needs. Re-run your",
        "scanner afterwards: the security, legal, AI-slop and test meters should all move\n"
        "toward 100 (AI slop toward 0) with no new findings introduced.\n",
    ]
    return "\n".join(str(ln) for ln in lines)

def swarm_patches_text(chat_id: str) -> str:
    """A unified diff between the uploaded source and the patched working copy."""
    source = _chat_sources(chat_id)
    work = SWARM_DIR / chat_id / "patched"
    if not source.is_dir() or not work.is_dir():
        return ""
    before = connectors.snapshot_tree(source)
    after = connectors.snapshot_tree(work)
    changed = connectors.changed_paths(before, after)
    parts = []
    for rel in changed[:60]:
        parts.append(connectors._text_diff(source / rel, work / rel, rel))  # noqa: SLF001
    return "\n".join(parts)


def swarm_sarif_text(chat_id: str) -> str:
    """SARIF 2.1.0 results from the real swarm findings, for CI and code hosts."""
    state = store.swarm_state(chat_id)
    findings = state.get("findings") or []
    rules: dict[str, dict] = {}
    results: list[dict] = []
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    for item in findings:
        title = str(item.get("title") or "Finding")
        severity = str(item.get("severity") or "medium").lower()
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "finding"
        if slug not in rules:
            rules[slug] = {
                "id": slug,
                "name": title[:120],
                "shortDescription": {"text": title[:200]},
                "properties": {"severity": severity, "cwe": item.get("cwe") or ""},
            }
        try:
            line = max(1, int(item.get("line") or 1))
        except (TypeError, ValueError):
            line = 1
        message = title + (f": {item.get('why')}" if item.get("why") else "")
        results.append({
            "ruleId": slug,
            "level": levels.get(severity, "warning"),
            "message": {"text": message[:1000]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": str(item.get("path") or "unknown").replace("\\", "/")},
                "region": {"startLine": line},
            }}],
            "properties": {
                "severity": severity,
                "status": item.get("status") or "found",
                "fix": str(item.get("fix") or "")[:500],
            },
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Smartoai.code", "rules": list(rules.values())}},
            "results": results,
            "properties": {"chat_id": chat_id, "state": (state.get("run") or {}).get("status") or "idle"},
        }],
    }
    return json.dumps(doc, indent=2)


# ------------------------------------------------- auto size, fixes, dashboard

TEXT_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
    ".php", ".rb", ".go", ".java", ".kt", ".cs", ".rs", ".c", ".h", ".cpp",
    ".hpp", ".swift", ".scala", ".sql", ".sh", ".bash", ".yml", ".yaml",
    ".json", ".env", ".conf", ".ini", ".toml", ".xml", ".html", ".htm",
    ".ejs", ".hbs", ".pug", ".twig", ".tf", ".properties", ".pl", ".lua",
}
SKIP_SCAN_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".nuxt", "coverage", ".mypy_cache", ".pytest_cache", "vendor",
    "test", "tests", "__tests__", "e2e", "cypress", "fixtures", "spec", "stories",
}
GENERATED_FILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.lock", "cargo.lock", "poetry.lock", "go.sum", "gemfile.lock",
    "pipfile.lock", "bun.lockb", "package.json",
}
GENERATED_SUFFIX = (".min.js", ".min.css", ".bundle.js", ".map", ".d.ts")


def swarm_cap() -> int:
    try:
        return max(1, min(256, int(env_value("SWARM_MAX") or 128)))
    except (TypeError, ValueError):
        return 128


def _roster() -> list[dict]:
    """The named specialist agents of the built-in swarm."""
    try:
        import swarm_engine  # noqa: PLC0415

        swarm_engine.ensure_specialists()
        return swarm_engine.roster_public()
    except Exception:  # noqa: BLE001
        return []


def _roster_count() -> int:
    return len(_roster())


def _subagent_count() -> int:
    try:
        import swarm_engine  # noqa: PLC0415

        return len(swarm_engine.SUBAGENTS)
    except Exception:  # noqa: BLE001
        return 0


def _agent_floor(state: dict) -> dict:
    """The live agent floor: who is working, who finished, and the progress.

    The swarm registers every roster agent with its own row, so this returns
    the real state of the agent roster for the UI, plus each
    finding's agent name so every result is attributed.
    """
    agents = list(state.get("agents") or [])
    now = time.time()
    order = {"working": 0, "reading": 0, "starting": 1, "done": 2, "ready": 3, "idle": 4, "stopped": 5}
    counts = {"total": len(agents), "working": 0, "done": 0, "ready": 0, "stopped": 0}
    for agent in agents:
        status = str(agent.get("status") or "ready")
        beat = float(agent.get("heartbeat") or 0)
        live = beat and now - beat < 90 and status not in {"stopped"}
        if live and status in {"working", "reading", "starting", "idle"}:
            counts["working"] += 1
            agent["status"] = "working"
        elif status == "done" or int(agent.get("findings") or 0) > 0:
            counts["done"] += 1
        elif status == "stopped":
            counts["stopped"] += 1
        else:
            counts["ready"] += 1
    agents.sort(key=lambda a: (
        order.get(str(a.get("status") or "ready"), 3),
        -int(a.get("findings") or 0),
        int(a.get("n") or 0),
    ))
    names = {a.get("id"): a.get("role") for a in agents}
    for finding in state.get("findings") or []:
        finding["agent_name"] = names.get(finding.get("agent")) or ""
    tasks = state.get("tasks") or {}
    total_tasks = sum(int(tasks.get(k) or 0) for k in ("new", "running", "done", "error"))
    done_tasks = int(tasks.get("done") or 0)
    return {
        "counts": counts,
        "agents": [
            {
                "id": a.get("id"), "n": a.get("n"), "name": a.get("role"),
                "status": a.get("status"), "task": a.get("task"),
                "files": a.get("files"), "findings": a.get("findings"),
                "patches": a.get("patches"),
            }
            for a in agents[:180]
        ],
        "progress": {
            "done": done_tasks,
            "total": total_tasks,
            "percent": round(100 * done_tasks / total_tasks) if total_tasks else 0,
        },
    }


def max_swarms_per_owner() -> int:
    try:
        return max(1, min(50, int(env_value("MAX_SWARMS") or 3)))
    except (TypeError, ValueError):
        return 3


# Skill packs for automations and autopilot. Each one adds a focused order to
# every agent in the pass. The full agent prompt stays in place.
SKILLS = [
    {"id": "general", "name": "Full audit (all bug classes)", "prompt": ""},
    {"id": "injection", "name": "Injection: SQL, NoSQL, command, template",
     "prompt": "Focus on injection: SQL, NoSQL, command, template, LDAP and XPath. Trace every user input to the query or shell call."},
    {"id": "access", "name": "Access control: IDOR, BOLA, missing authz",
     "prompt": "Focus on broken access control: IDOR, BOLA, missing login or role checks, privilege escalation and tenant isolation."},
    {"id": "secrets", "name": "Secrets and credentials",
     "prompt": "Focus on hardcoded secrets, weak keys, tokens trusted without a signature check, and private data in logs or responses."},
    {"id": "api", "name": "API and GraphQL security",
     "prompt": "Focus on API abuse: mass assignment, excessive data exposure, missing rate limits, unsafe GraphQL queries and object-level authorization."},
    {"id": "uploads", "name": "Files, uploads and path traversal",
     "prompt": "Focus on unsafe uploads, path traversal, zip slip, unsafe file write, XXE and deserialization of untrusted data."},
    {"id": "web", "name": "Web client: XSS, CSRF, redirects",
     "prompt": "Focus on XSS, CSRF, open redirect, clickjacking, postMessage, DOM sinks and unsafe template rendering."},
    {"id": "logic", "name": "Business logic and race conditions",
     "prompt": "Focus on business logic that works as designed but can be abused: price or amount changes, replay, workflow bypass and race conditions."},
    {"id": "crypto", "name": "Crypto, TLS and sessions",
     "prompt": "Focus on weak crypto, disabled certificate checks, insecure randomness, insecure cookies and session fixation."},
    {"id": "cloud", "name": "Cloud, IaC and supply chain",
     "prompt": "Focus on cloud and infrastructure configuration, over-broad IAM, public buckets, CI pipeline risk and dependency supply-chain problems."},
]
SKILL_BY_ID = {s["id"]: s for s in SKILLS}


def skill_text(skill_id: str, instruction: str) -> str:
    skill = SKILL_BY_ID.get(str(skill_id or "general")) or SKILL_BY_ID["general"]
    parts = [p for p in (skill["prompt"], str(instruction or "").strip()) if p]
    return "\n".join(parts)[:2000]


def _project_shape(chat_id: str) -> dict:
    """Measure the real source tree. The result picks the agent count."""
    source = _chat_sources(chat_id)
    files = 0
    total = 0
    chunks = 0
    if source.is_dir():
        for path in source.rglob("*"):
            if files >= 100_000:
                break
            if not path.is_file():
                continue
            rel_parts = path.relative_to(source).parts
            if any(part in SKIP_SCAN_DIRS or (part.startswith(".") and part != ".env") for part in rel_parts):
                continue
            lname = path.name.lower()
            if lname in GENERATED_FILES or lname.endswith(GENERATED_SUFFIX):
                continue
            named = (lname.startswith("dockerfile") or lname.startswith("docker-compose")
                     or lname in {"makefile", "procfile", "vagrantfile", "jenkinsfile", "gemfile", "rakefile"})
            if path.suffix.lower() not in TEXT_EXT and not named:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            files += 1
            total += size
            chunks += max(1, (size + 11_999) // 12_000)
    cap = swarm_cap()
    # Keyless lens work is cheap per agent, so the roster is dispatched wide:
    # every file part gets deep analysis plus one task per security category,
    # and each task is worked by a different specialist agent.
    if chunks <= 2:
        size_pick = 12
    elif chunks <= 8:
        size_pick = 16
    elif chunks <= 24:
        size_pick = 24
    elif chunks <= 60:
        size_pick = 32
    elif chunks <= 120:
        size_pick = 48
    elif chunks <= 300:
        size_pick = 64
    elif chunks <= 600:
        size_pick = 80
    elif chunks <= 1200:
        size_pick = 96
    elif chunks <= 2500:
        size_pick = 112
    else:
        size_pick = cap
    size_pick = max(1, min(cap, size_pick))
    return {
        "files": files, "bytes": total, "chunks": chunks,
        "auto_size": size_pick, "cap": cap,
        "explain": (
            f"Auto dispatched {size_pick} agent(s) of the {_roster_count()}-strong roster "
            f"(+ {_subagent_count()} subagents): the code has {files} text file(s), "
            f"{total // 1024} KB, about {chunks} review part(s). Each part gets deep analysis "
            f"and one task per security lens, every task worked by a specialist whose lens "
            f"matches it. This machine runs up to {cap} at once."
        ),
    }


def _mcp_ready(owner_id: str | None) -> list[dict]:
    """MCP servers of this account that are connected and ready."""
    if not owner_id:
        return []
    # An agent wrapper (HTTP) and a stdio MCP server are both "MCP" in the UI.
    return [
        c for c in connectors.list_connectors(owner_id)
        if c.get("kind") in {"mcp", "http"} and c.get("status") == "connected"
    ]


FREE_SOLVER_PRESETS = ("opencode", "muse-code", "crush", "goose")
FREE_MCP_PRESETS = ("mcp-freebuff", "mcp-everything", "mcp-fetch", "mcp-playwright", "mcp-context7")


def _solvers(owner_id: str | None) -> dict:
    """Workers this account can use to solve findings after it approves them."""
    workers: list[dict] = []
    if owner_id:
        for row in connectors.list_connectors(owner_id):
            full = connectors.get_connector(row["id"])
            if full and row.get("kind") in {"mcp", "http", "agent"} and connectors.connector_ready(full) \
                    and row.get("status") == "connected":
                workers.append({"id": row["id"], "name": row["name"], "kind": row["kind"],
                                "preset": row.get("preset") or "", "label": connectors.KIND_LABEL.get(row["kind"], row["kind"])})
    free_agents: list[dict] = []
    for pid in FREE_SOLVER_PRESETS:
        preset = connectors.PRESET_BY_ID.get(pid) or {}
        exe, wanted = connectors.resolve_command({"command": preset.get("command") or ""}, preset)
        free_agents.append({"preset": pid, "name": preset.get("name") or pid,
                            "command": preset.get("command") or wanted,
                            "installed": bool(exe), "install": preset.get("install") or "",
                            "note": "Installed on this machine. Auto can use it after your approval." if exe
                            else "Not installed yet. Install it, or connect an MCP worker."})
    free_mcp: list[dict] = []
    for pid in FREE_MCP_PRESETS:
        preset = connectors.PRESET_BY_ID.get(pid) or {}
        free_mcp.append({"preset": pid, "name": preset.get("name") or pid,
                         "description": preset.get("description") or "",
                         "install": preset.get("install") or ""})
    return {"workers": workers, "free_agents": free_agents, "free_mcp": free_mcp,
            "auto_available": bool(workers or any(a["installed"] for a in free_agents))}


def _auto_solver_connector(owner_id: str, preferred: str = "") -> tuple[dict | None, str]:
    """Pick the best ready worker: a connected MCP first, then a free coding agent."""
    if not owner_id:
        return None, "Open the app first."
    if not preferred:
        ready = []
        for c in connectors.list_connectors(owner_id):
            full = connectors.get_connector(c["id"])
            if full and c.get("kind") in {"mcp", "http", "agent"} and connectors.connector_ready(full) \
                    and c.get("status") == "connected":
                ready.append(c)
        for kind in ("mcp", "http", "agent"):
            for row in ready:
                if row.get("kind") == kind:
                    return connectors.get_connector(row["id"]), f"Connected {connectors.KIND_LABEL.get(kind, kind)}: {row['name']}."
    # No MCP yet (or a specific free agent was picked). Use a free agent.
    order = [preferred] if preferred in FREE_SOLVER_PRESETS else list(FREE_SOLVER_PRESETS)
    for pid in order:
        preset = connectors.PRESET_BY_ID.get(pid) or {}
        exe, wanted = connectors.resolve_command({"command": preset.get("command") or ""}, preset)
        if not exe:
            continue
        existing = next((c for c in connectors.list_connectors(owner_id)
                         if c.get("kind") == "agent" and c.get("preset") == pid), None)
        cid = existing["id"] if existing else ""
        if not cid:
            try:
                made = connectors.save_connector({
                    "preset": pid, "kind": "agent", "name": f"{preset.get('name') or pid} (free solver)",
                    "description": "Free coding agent installed on this machine, used to solve approved findings.",
                    "api_key": "",
                }, owner_id=owner_id)
                cid = made["id"]
            except Exception:  # noqa: BLE001
                continue
        try:
            test = connectors.test_connector(cid)
        except Exception:  # noqa: BLE001
            test = {"ok": False}
        if test.get("ok"):
            return connectors.get_connector(cid), f"Free coding agent on this machine: {preset.get('name') or pid}."
    options = _solvers(owner_id)
    hint = ", ".join(a["name"] for a in options["free_agents"]) or "OpenCode, Muse Code, Crush, Goose"
    return None, (
        "No connected MCP worker and no free coding agent was found on this machine. "
        f"Connect an MCP server in the MCP panel, or install a free agent such as {hint}, then try again. "
        "Free MCP bridges such as Freebuff, Fetch and Everything are listed in the MCP panel."
    )


def _fix_lock(chat_id: str) -> threading.Lock:
    with FIX_LOCKS_GUARD:
        lock = FIX_LOCKS.get(chat_id)
        if lock is None:
            lock = threading.Lock()
            FIX_LOCKS[chat_id] = lock
        return lock


def apply_approved_fixes(chat_id: str, finding_ids: list[int] | None = None,
                         connector_id: str = "",
                         route: tuple | None = None) -> dict:
    """The user agreed. Apply the suggested lines to the working copy now.

    If an MCP server or coding agent worked on this chat, it runs a fix pass
    next, on the approved findings only. Review always comes first; fixes
    never run before the user's yes.
    """
    with _fix_lock(chat_id):
        import swarm_engine  # noqa: PLC0415

        result = swarm_engine.apply_pending_fixes(chat_id, finding_ids)
        if connector_id:
            model_id, _pid, api_key, api_base = route if route else ("", "", None, None)
            try:
                fix = swarm_engine.fix_with_connector(
                    chat_id, connector_id, finding_ids, model_id, api_key, api_base
                )
            except Exception as exc:  # noqa: BLE001
                fix = {"ran": False, "error": str(exc)[:300]}
            result["connector_fix"] = fix
    return result


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
AUTH_GUARD: dict[str, list[float]] = {}
AUTH_GUARD_LOCK = threading.Lock()


def check_email_signup(body: dict) -> tuple[dict | None, str]:
    """Validate a new email account. No field may be empty or weak."""
    name = " ".join(str(body.get("name") or "").split())
    email = str(body.get("email") or "").strip().lower()
    password = str(body.get("password") or "")
    if not name:
        return None, "Type your name. It cannot be empty."
    if len(name) < 2 or len(name) > 60:
        return None, "Your name must be 2 to 60 characters."
    if not re.search(r"[A-Za-z\u00C0-\u024F\u0400-\u04FF]", name):
        return None, "Your name must hold at least one letter."
    if not email:
        return None, "Type your email. It cannot be empty."
    if len(email) > 254 or not EMAIL_RE.match(email) or ".." in email:
        return None, "Type a real email address, for example name@example.com."
    age_raw = body.get("age")
    if age_raw is None or str(age_raw).strip() == "":
        return None, "Type your age. It cannot be empty."
    try:
        age = int(str(age_raw).strip())
    except (TypeError, ValueError):
        return None, "Your age must be a whole number."
    if age < 13:
        return None, "You must be 13 or older to create an account."
    if age > 120:
        return None, "Type an age from 13 to 120."
    if not password:
        return None, "Type a password. It cannot be empty."
    if len(password) < 8 or len(password) > 128:
        return None, "Your password must be 8 to 128 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return None, "Your password needs at least one letter and one number."
    return {"name": name, "email": email, "password": password, "age": age}, ""


def _dashboard_meters(ids: list[str], security: int | None) -> dict:
    """Account-level meters: security from finding weights (computed by the
    caller), legal, AI-slop and test averaged across this account's chats that
    have stored per-scan meters, overall blended from the four. A chat without
    stored meters (never pipeline-scanned) contributes nothing - the meter
    then honestly reflects only the scans that measured it."""
    legal_vals: list[float] = []
    slop_vals: list[float] = []
    test_vals: list[float] = []
    for cid in ids:
        doc = load_chat(cid) or {}
        m = doc.get("meters") or {}
        if isinstance(m.get("legal"), (int, float)):
            legal_vals.append(float(m["legal"]))
        if isinstance(m.get("ai_slop"), (int, float)):
            slop_vals.append(float(m["ai_slop"]))
        if isinstance(m.get("test"), (int, float)):
            test_vals.append(float(m["test"]))
    legal_m = round(sum(legal_vals) / len(legal_vals)) if legal_vals else None
    slop_m = round(sum(slop_vals) / len(slop_vals)) if slop_vals else None
    test_m = round(sum(test_vals) / len(test_vals)) if test_vals else None
    try:
        import meters as _meters_mod  # noqa: PLC0415
        overall = _meters_mod.overall_score(security, legal_m, slop_m, test_m)
    except Exception:  # noqa: BLE001
        overall = None
    return {"security": security, "legal": legal_m, "ai_slop": slop_m,
            "test": test_m, "overall": overall}


def _dashboard(user_id: str | None) -> dict:
    """Real security posture from this account's findings. No seeded values.

    Findings live in two real stores: the chat records (rule, lens and agent
    scans) and the swarm tables (combined passes). Both are read, both are
    scoped to this account's own chats, and nothing is invented.
    """
    chats = chat_summaries(user_id) if user_id else []
    ids = [c["id"] for c in chats if c.get("id")]
    empty = {
        "score": None, "total": 0, "open": 0, "fixed": 0, "verified": 0,
        "by_severity": {}, "by_status": {}, "by_source": {}, "by_agent": {},
        "by_verification": {}, "top_files": [], "scans": 0, "chats": len(ids),
        "security_total": 0, "legal_open": 0,
        "meters": {"security": None, "legal": None, "ai_slop": None, "test": None, "overall": None},
        "fix_rate": None, "task_done": 0, "agents": 0, "cloud": cloud.status(),
        "by_category": {}, "hot": [],
        "run_stats": {"last_seconds": None, "avg_seconds": None, "runs": 0},
        "scans_7d": 0, "scans_today": 0, "files_total": 0, "running": 0,
        "mcp": _mcp_ready(user_id),
    }
    if not ids:
        return empty
    marks = ",".join("?" for _ in ids)
    weights = {"critical": 12, "high": 7, "medium": 3, "low": 1, "info": 0}
    by_sev: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_agent: dict[str, int] = {}
    by_verification: dict[str, int] = {}
    files: dict[str, int] = {}
    open_weight = 0
    total = fixed = verified = 0
    sec_total = 0
    legal_open = 0
    seen: set = set()

    def note(severity: str, status: str, source: str, agent: str, verification: str,
             path: str, open_: bool) -> None:
        nonlocal total, fixed, verified, open_weight, sec_total, legal_open
        total += 1
        if source == "legal":
            # Legal findings are real findings, but the security score measures
            # security risk; legal gaps are reported separately (legal_open).
            if open_:
                legal_open += 1
        elif source in {"ai-slop", "test-review", "chaos-tester"}:
            # AI-slop findings measure code cleanliness and test-review findings
            # measure testing/performance health, not attack surface; both are
            # counted in totals/by_source but not in the security score.
            # Chaos-tester findings (Loop robustness shelling) likewise measure
            # resilience, not attack surface.
            pass
        else:
            sec_total += 1
        by_sev[severity] = by_sev.get(severity, 0) + 1
        by_status[status] = by_status.get(status, 0) + 1
        by_source[source] = by_source.get(source, 0) + 1
        if agent:
            by_agent[agent] = by_agent.get(agent, 0) + 1
        if verification:
            by_verification[verification] = by_verification.get(verification, 0) + 1
        if path:
            files[path] = files.get(path, 0) + 1
        if open_ and source not in {"legal", "ai-slop", "test-review", "ui-review", "chaos-tester"}:
            open_weight += weights.get(severity, 2)
        else:
            fixed += 1
            if status in {"verified", "patched", "fixed"}:
                verified += 1

    # 1) findings recorded in the chats themselves (rule/lens/agent scans)
    by_category: dict[str, int] = {}
    hot: list[dict] = []
    run_seconds_list: list[float] = []
    scans_7d = scans_today = 0
    _now_ts = time.time()
    _titles = {c["id"]: str(c.get("title") or "New scan") for c in chats if c.get("id")}
    for cid in ids:
        chat = load_chat(cid)
        if not chat:
            continue
        _ar = chat.get("agent_run") or {}
        if _ar.get("status") == "completed" and isinstance(_ar.get("seconds"), (int, float)):
            run_seconds_list.append(float(_ar["seconds"]))
        try:
            _created_f = float(chat.get("created_at") or 0)
        except (TypeError, ValueError):
            _created_f = 0
        if _created_f and _now_ts - _created_f < 7 * 86400:
            scans_7d += 1
        if _created_f and _now_ts - _created_f < 86400:
            scans_today += 1
        for item in chat.get("findings") or []:
            sev = str(item.get("severity") or "info").lower()
            fp = bool(item.get("false_positive"))
            fix_status = str(item.get("fix_status") or "manual")
            if fp:
                status = "false-positive"
            elif fix_status in {"fixed", "patched", "verified"}:
                status = fix_status
            else:
                status = "open"
            endpoint = str(item.get("endpoint") or "")
            path = endpoint.split(":", 1)[0] if endpoint else ""
            note(sev, status,
                 "ai-slop" if str(item.get("category") or "") == "ai-slop" else str(item.get("source") or "scan"),
                 str(item.get("agent_name") or ""),
                 str(item.get("verification") or ""), path,
                 open_=(status == "open"))
            _cat = str(item.get("category") or item.get("source") or "scan")
            by_category[_cat] = by_category.get(_cat, 0) + 1
            if status == "open" and sev in ("critical", "high"):
                hot.append({"title": str(item.get("title") or "Finding")[:120], "severity": sev,
                            "chat_id": cid, "chat_title": _titles.get(cid, "New scan")[:60],
                            "file": path})
            _ep_path, _, _ep_line = endpoint.partition(":")
            if _ep_path:
                seen.add((cid, _ep_path, _ep_line))

    # 2) swarm findings that are not the same record as a chat finding
    task_done = 0
    scans = 0
    swarm_agents = 0
    try:
        with store.conn() as db:
            rows = db.execute(
                f"SELECT chat_id, title, severity, status, source, path, agent FROM swarm_findings"
                f" WHERE chat_id IN ({marks})", ids).fetchall()
            task_done = db.execute(
                f"SELECT COUNT(*) FROM swarm_tasks WHERE chat_id IN ({marks}) AND status = 'done'",
                ids).fetchone()[0]
            scans = db.execute(
                f"SELECT COUNT(*) FROM swarm_runs WHERE chat_id IN ({marks}) AND started_at IS NOT NULL",
                ids).fetchone()[0]
            swarm_agents = db.execute(
                f"SELECT COUNT(*) FROM swarm_agents WHERE chat_id IN ({marks})", ids).fetchone()[0]
            role_by_id = {int(r[0]): str(r[1] or "") for r in db.execute(
                f"SELECT id, role FROM swarm_agents WHERE chat_id IN ({marks})", ids)}
        for row in rows:
            key = (row["chat_id"], str(row["path"] or ""), str(row["line"] or ""))
            if key in seen:
                continue
            sev = str(row["severity"] or "info").lower()
            status = str(row["status"] or "found")
            open_ = status not in {"patched", "verified", "dismissed", "false-positive"}
            note(sev, "open" if open_ else status, str(row["source"] or "swarm"),
                 role_by_id.get(int(row["agent"] or 0), "") or str(row["agent"] or ""),
                 "", str(row["path"] or ""), open_)
    except Exception:  # noqa: BLE001
        pass

    top = sorted(files.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    if sec_total == 0:
        # No security findings: a scanned codebase scores 100, an unscanned
        # one has nothing to measure (None - shown honestly as no score).
        score = 100 if any(int(c.get("files") or 0) > 0 for c in chats) else None
    else:
        score = max(0, min(100, 100 - open_weight))
    try:
        import agents as agent_pipeline  # noqa: PLC0415
        agent_count = agent_pipeline.AGENT_COUNT
    except Exception:  # noqa: BLE001
        agent_count = swarm_agents
    return {
        "score": score, "total": total, "open": total - fixed, "fixed": fixed,
        "security_total": sec_total, "legal_open": legal_open,
        "meters": _dashboard_meters(ids, score),
        "verified": verified, "by_severity": by_sev, "by_status": by_status,
        "by_source": by_source, "by_agent": by_agent,
        "by_verification": by_verification,
        "top_files": [{"path": p, "count": n} for p, n in top],
        "scans": max(scans, len([c for c in chats if c.get("status") == "completed"])),
        "chats": len(ids),
        "fix_rate": None if total == 0 else round(100.0 * fixed / total, 1),
        "task_done": task_done, "agents": agent_count,
        "by_category": by_category,
        "hot": sorted(hot, key=lambda h: (0 if h["severity"] == "critical" else 1))[:5],
        "run_stats": {"last_seconds": run_seconds_list[0] if run_seconds_list else None,
                      "avg_seconds": round(sum(run_seconds_list) / len(run_seconds_list), 1) if run_seconds_list else None,
                      "runs": len(run_seconds_list)},
        "scans_7d": scans_7d, "scans_today": scans_today,
        "files_total": sum(int(c.get("files") or 0) for c in chats),
        "running": sum(1 for c in chats if c.get("status") == "running"),
        "cloud": cloud.status(), "mcp": _mcp_ready(user_id),
    }


def _mcp_ready(owner_id: str | None) -> list[dict]:
    """MCP servers of this account that are connected and ready."""
    if not owner_id:
        return []
    # An agent wrapper (HTTP) and a stdio MCP server are both "MCP" in the UI.
    return [
        c for c in connectors.list_connectors(owner_id)
        if c.get("kind") in {"mcp", "http"} and c.get("status") == "connected"
    ]


FREE_SOLVER_PRESETS = ("opencode", "muse-code", "crush", "goose")
FREE_MCP_PRESETS = ("mcp-freebuff", "mcp-everything", "mcp-fetch", "mcp-playwright", "mcp-context7")


def _solvers(owner_id: str | None) -> dict:
    """Workers this account can use to solve findings after it approves them."""
    workers: list[dict] = []
    if owner_id:
        for row in connectors.list_connectors(owner_id):
            full = connectors.get_connector(row["id"])
            if full and row.get("kind") in {"mcp", "http", "agent"} and connectors.connector_ready(full) \
                    and row.get("status") == "connected":
                workers.append({"id": row["id"], "name": row["name"], "kind": row["kind"],
                                "preset": row.get("preset") or "", "label": connectors.KIND_LABEL.get(row["kind"], row["kind"])})
    free_agents: list[dict] = []
    for pid in FREE_SOLVER_PRESETS:
        preset = connectors.PRESET_BY_ID.get(pid) or {}
        exe, wanted = connectors.resolve_command({"command": preset.get("command") or ""}, preset)
        free_agents.append({"preset": pid, "name": preset.get("name") or pid,
                            "command": preset.get("command") or wanted,
                            "installed": bool(exe), "install": preset.get("install") or "",
                            "note": "Installed on this machine. Auto can use it after your approval." if exe
                            else "Not installed yet. Install it, or connect an MCP worker."})
    free_mcp: list[dict] = []
    for pid in FREE_MCP_PRESETS:
        preset = connectors.PRESET_BY_ID.get(pid) or {}
        free_mcp.append({"preset": pid, "name": preset.get("name") or pid,
                         "description": preset.get("description") or "",
                         "install": preset.get("install") or ""})
    return {"workers": workers, "free_agents": free_agents, "free_mcp": free_mcp,
            "auto_available": bool(workers or any(a["installed"] for a in free_agents))}


def _auto_solver_connector(owner_id: str, preferred: str = "") -> tuple[dict | None, str]:
    """Pick the best ready worker: a connected MCP first, then a free coding agent."""
    if not owner_id:
        return None, "Open the app first."
    if not preferred:
        ready = []
        for c in connectors.list_connectors(owner_id):
            full = connectors.get_connector(c["id"])
            if full and c.get("kind") in {"mcp", "http", "agent"} and connectors.connector_ready(full) \
                    and c.get("status") == "connected":
                ready.append(c)
        for kind in ("mcp", "http", "agent"):
            for row in ready:
                if row.get("kind") == kind:
                    return connectors.get_connector(row["id"]), f"Connected {connectors.KIND_LABEL.get(kind, kind)}: {row['name']}."
    # No MCP yet (or a specific free agent was picked). Use a free agent.
    order = [preferred] if preferred in FREE_SOLVER_PRESETS else list(FREE_SOLVER_PRESETS)
    for pid in order:
        preset = connectors.PRESET_BY_ID.get(pid) or {}
        exe, wanted = connectors.resolve_command({"command": preset.get("command") or ""}, preset)
        if not exe:
            continue
        existing = next((c for c in connectors.list_connectors(owner_id)
                         if c.get("kind") == "agent" and c.get("preset") == pid), None)
        cid = existing["id"] if existing else ""
        if not cid:
            try:
                made = connectors.save_connector({
                    "preset": pid, "kind": "agent", "name": f"{preset.get('name') or pid} (free solver)",
                    "description": "Free coding agent installed on this machine, used to solve approved findings.",
                    "api_key": "",
                }, owner_id=owner_id)
                cid = made["id"]
            except Exception:  # noqa: BLE001
                continue
        try:
            test = connectors.test_connector(cid)
        except Exception:  # noqa: BLE001
            test = {"ok": False}
        if test.get("ok"):
            return connectors.get_connector(cid), f"Free coding agent on this machine: {preset.get('name') or pid}."
    options = _solvers(owner_id)
    hint = ", ".join(a["name"] for a in options["free_agents"]) or "OpenCode, Muse Code, Crush, Goose"
    return None, (
        "No connected MCP worker and no free coding agent was found on this machine. "
        f"Connect an MCP server in the MCP panel, or install a free agent such as {hint}, then try again. "
        "Free MCP bridges such as Freebuff, Fetch and Everything are listed in the MCP panel."
    )


def _fix_lock(chat_id: str) -> threading.Lock:
    with FIX_LOCKS_GUARD:
        lock = FIX_LOCKS.get(chat_id)
        if lock is None:
            lock = threading.Lock()
            FIX_LOCKS[chat_id] = lock
        return lock


def apply_approved_fixes(chat_id: str, finding_ids: list[int] | None = None,
                         connector_id: str = "",
                         route: tuple | None = None) -> dict:
    """The user agreed. Apply the suggested lines to the working copy now.

    If an MCP server or coding agent worked on this chat, it runs a fix pass
    next, on the approved findings only. Review always comes first; fixes
    never run before the user's yes.
    """
    with _fix_lock(chat_id):
        import swarm_engine  # noqa: PLC0415

        result = swarm_engine.apply_pending_fixes(chat_id, finding_ids)
        if connector_id:
            model_id, _pid, api_key, api_base = route if route else ("", "", None, None)
            try:
                fix = swarm_engine.fix_with_connector(
                    chat_id, connector_id, finding_ids, model_id, api_key, api_base
                )
            except Exception as exc:  # noqa: BLE001
                fix = {"ran": False, "error": str(exc)[:300]}
            result["connector_fix"] = fix
    return result


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
AUTH_GUARD: dict[str, list[float]] = {}
AUTH_GUARD_LOCK = threading.Lock()


def check_email_signup(body: dict) -> tuple[dict | None, str]:
    """Validate a new email account. No field may be empty or weak."""
    name = " ".join(str(body.get("name") or "").split())
    email = str(body.get("email") or "").strip().lower()
    password = str(body.get("password") or "")
    if not name:
        return None, "Type your name. It cannot be empty."
    if len(name) < 2 or len(name) > 60:
        return None, "Your name must be 2 to 60 characters."
    if not re.search(r"[A-Za-z\u00C0-\u024F\u0400-\u04FF]", name):
        return None, "Your name must hold at least one letter."
    if not email:
        return None, "Type your email. It cannot be empty."
    if len(email) > 254 or not EMAIL_RE.match(email) or ".." in email:
        return None, "Type a real email address, for example name@example.com."
    age_raw = body.get("age")
    if age_raw is None or str(age_raw).strip() == "":
        return None, "Type your age. It cannot be empty."
    try:
        age = int(str(age_raw).strip())
    except (TypeError, ValueError):
        return None, "Your age must be a whole number."
    if age < 13:
        return None, "You must be 13 or older to create an account."
    if age > 120:
        return None, "Type an age from 13 to 120."
    if not password:
        return None, "Type a password. It cannot be empty."
    if len(password) < 8 or len(password) > 128:
        return None, "Your password must be 8 to 128 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return None, "Your password needs at least one letter and one number."
    return {"name": name, "email": email, "password": password, "age": age}, ""


# ---------------------------------------------------------- swarm and autopilot


def autopilot_alive() -> bool:
    return any(t.name == AUTOPILOT_THREAD_NAME and t.is_alive() for t in threading.enumerate())


def _last_swarm_finish(chat_id: str) -> float | None:
    """When this chat's latest swarm pass finished (epoch seconds), or None."""
    try:
        store.init()
        with store.conn() as db:
            row = db.execute(
                "SELECT stopped_at, started_at FROM swarm_runs WHERE chat_id = ?", (chat_id,)
            ).fetchone()
    except Exception:  # noqa: BLE001
        return None
    if not row:
        return None
    for value in (row["stopped_at"], row["started_at"]):
        try:
            if value:
                return float(value)
        except (TypeError, ValueError):
            continue
    return None


def _swarm_alive(chat_id: str) -> bool:
    """True when a real swarm worker for this chat is alive.

    After a server restart the process is no longer in ``SWARM``, so the pid
    and the command line in ``/proc`` are checked too. That way a running
    worker is adopted, not started twice.
    """
    proc = SWARM.get(chat_id)
    if proc is not None and proc.poll() is None:
        return True
    store.init()
    with store.conn() as db:
        row = db.execute("SELECT pid, status FROM swarm_runs WHERE chat_id = ?", (chat_id,)).fetchone()
    if not row or row["status"] not in {"running", "starting"} or not row["pid"]:
        return False
    pid = int(row["pid"])
    if pid <= 0 or pid == os.getpid():
        return False
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace").split("\0")
    except OSError:
        return False
    return "swarm_engine.py" in cmdline and chat_id in cmdline


def _kill_swarm(chat_id: str) -> None:
    """Stop the swarm worker for one chat, even one adopted after a restart."""
    pids: list[int] = []
    proc = SWARM.pop(chat_id, None)
    if proc is not None and proc.poll() is None:
        pids.append(proc.pid)
    store.init()
    with store.conn() as db:
        row = db.execute("SELECT pid FROM swarm_runs WHERE chat_id = ?", (chat_id,)).fetchone()
    if row and row["pid"]:
        pid = int(row["pid"])
        if pid not in pids and pid > 0 and pid != os.getpid():
            try:
                cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace").split("\0")
            except OSError:
                cmdline = []
            if "swarm_engine.py" in cmdline and chat_id in cmdline:
                pids.append(pid)
    for pid in pids:
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except Exception:  # noqa: BLE001
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:  # noqa: BLE001
                pass
    if pids:
        time.sleep(0.3)
        for pid in pids:
            try:
                if Path(f"/proc/{pid}").exists():
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
            except Exception:  # noqa: BLE001
                pass


def _launch_swarm(chat_id: str, size: int = 0, connector_id: str = "",
                  instruction: str = "", requeue: bool = True,
                  retry_errors: bool = False) -> dict:
    """Start one real swarm worker for a chat. Used by the button and autopilot.

    ``size`` of 0 (or empty) means Auto: the server measures the source tree
    and picks the number of agents. Rules, the AI model and, when connected,
    an MCP server all take part in the same pass.
    """
    chat = load_chat(chat_id)
    if chat is None:
        return {"ok": False, "error": "The chat is not there."}
    if contexts.is_guest_user(str(chat.get("owner_id") or "")):
        return {"ok": False, "error": "Guest mode never saves anything, so the swarm (a separate worker process) is off for guests. Sign in to run one — the in-app scan still works."}
    source = _chat_sources(chat["id"], str(chat.get("owner_id") or ""))
    if not source.is_dir():
        cloud.restore_source(chat["id"], source)
    if not source.is_dir():
        return {"ok": False, "error": "Add the source code first."}
    shape = _project_shape(chat["id"])
    cap = shape["cap"]
    try:
        requested = int(size or 0)
    except (TypeError, ValueError):
        requested = 0
    auto = requested <= 0
    chosen = shape["auto_size"] if auto else max(1, min(requested, cap))
    connector_id = str(connector_id or "").strip()
    auto_mcp = False
    if not connector_id and chat.get("owner_id"):
        ready_mcp = _mcp_ready(chat["owner_id"])
        if ready_mcp:
            connector_id = ready_mcp[0]["id"]
            auto_mcp = True
    connector = None
    row = None
    if connector_id:
        row = connectors.get_connector(connector_id)
        if row is None or row["kind"] not in {"agent", "mcp", "http"}:
            return {"ok": False, "error": "Pick a connected worker first."}
        if chat.get("owner_id") and str(row.get("owner_id") or "") != str(chat.get("owner_id")):
            return {"ok": False, "error": "Pick a connected worker from your own account."}
        if not connectors.connector_ready(row):
            return {"ok": False, "error": f"{row['name']} has no API key. Add a key in MCP first."}
        checked = connectors.test_connector(connector_id)
        if not checked.get("ok"):
            detail = str(checked.get("detail") or "")
            return {"ok": False, "error": f"{row['name']} is not ready. {detail}".strip()}
        connector = checked["connector"]
        connector_kind = row["kind"]
    else:
        connector_kind = ""
    owner = str(chat.get("owner_id") or "") or None
    # One account must not fill the machine with parallel swarms.
    if owner:
        active = [c for c in store.swarm_active_chats() if c != chat["id"]]
        busy = 0
        for other in active:
            other_chat = load_chat(other)
            if other_chat and str(other_chat.get("owner_id") or "") == owner and _swarm_alive(other):
                busy += 1
        if busy >= max_swarms_per_owner():
            return {
                "ok": False,
                "error": f"This account already runs {busy} swarm(s). Stop one first, or raise SMARTOAI_MAX_SWARMS (old name: VIGIL_MAX_SWARMS).",
            }
    route = active_route(owner)
    if connector_kind == "mcp" and route is None:
        return {"ok": False, "error": "The MCP worker needs an AI model to drive its tools. Add an AI provider key first."}
    # No key needed: without a provider the swarm runs keyless deep analysis
    # across the whole roster, so 24/7 autopilot works out of the box.
    python = python_binary()
    if python is None or not SWARM_ENGINE.is_file():
        return {"ok": False, "error": "The engine is not installed yet."}
    if _swarm_alive(chat["id"]):
        return {"ok": False, "error": "The swarm is already running."}

    if route:
        model_id, provider_id, api_key, api_base = route
    else:
        model_id, provider_id, api_key, api_base = "", "", None, None
    owner_settings = load_settings(owner)
    power = owner_settings.get("power") or "saver"
    env = dict(os.environ)
    env.update({"NO_COLOR": "1", "TERM": "dumb", "SMARTOAI_SWARM_MAX": str(cap), "VIGIL_SWARM_MAX": str(cap)})
    if route:
        env["STRIX_LLM"] = model_id
        if api_key:
            env["LLM_API_KEY"] = api_key
            env.update(provider_env(provider_id, api_key))
        if api_base and PROVIDER_BY_ID[provider_id]["kind"] == "local":
            env["LLM_API_BASE"] = api_base
        else:
            env.pop("LLM_API_BASE", None)

    run_dir = SWARM_DIR / chat["id"]
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / "engine.log"
    mcp_name = connector["name"] if connector and connector_kind in {"mcp", "http"} else ""
    store.init()
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute(
            "INSERT INTO swarm_runs(chat_id, status, size, threads, model, target, started_at, stopped_at, note,"
            " connector, connector_name, auto_size, combined, mcp_name, power)"
            " VALUES(?,?,?,?,?,?,?,NULL,?,?,?,?,?,?,?)"
            " ON CONFLICT(chat_id) DO UPDATE SET status='starting', size=excluded.size,"
            " model=excluded.model, target=excluded.target, started_at=excluded.started_at,"
            " stopped_at=NULL, note=excluded.note, connector=excluded.connector,"
            " connector_name=excluded.connector_name, auto_size=excluded.auto_size,"
            " combined=excluded.combined, mcp_name=excluded.mcp_name, power=excluded.power",
            (chat["id"], "starting", chosen, 0, model_id, str(source), time.time(),
             shape["explain"], connector_id if connector else "",
             connector["name"] if connector else "", 1 if auto else 0, 1, mcp_name, power),
        )
    if api_key:
        # The key goes in the environment, not on the command line, so other
        # local users cannot read it from the process list.
        env["SMARTOAI_SWARM_KEY"] = api_key
        env["VIGIL_SWARM_KEY"] = api_key
    # The worker runs with cwd=ROOT, so every path it receives must be
    # absolute: a relative SMARTOAI_DATA_DIR (e.g. "data") would otherwise
    # resolve against the repo root and the worker would open an empty
    # database and never find the source tree.
    env["SMARTOAI_DATA_DIR"] = str(runtime_data_dir(APP_DIR).resolve())
    cmd = [
        python, str(SWARM_ENGINE),
        "--chat", chat["id"],
        "--source", str(source.resolve()),
        "--size", str(chosen),
        "--model", model_id,
        "--base", api_base or "",
        "--instruction", str(instruction or "")[:2000],
        "--connector", connector["id"] if connector else "",
        "--power", power,
    ]
    if requeue:
        cmd.append("--requeue")
    elif retry_errors:
        cmd.append("--retry-errors")
    try:
        log = log_path.open("a", encoding="utf-8")
        mode = "auto" if auto else "chosen"
        log.write(
            f"\n--- {time.strftime('%Y-%m-%d %H:%M:%S')} start {chosen} agent(s) ({mode})"
            f" + rules + AI{' + MCP ' + mcp_name if mcp_name else ''} ---\n"
        )
        log.flush()
        proc = subprocess.Popen(
            cmd, cwd=str(ROOT), env=env, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"Could not start: {exc}"}
    SWARM[chat["id"]] = proc
    worker = f" with {connector['name']}" if connector else ""
    message = (
        f"{shape['explain']} " if auto else f"{chosen} real agent(s) started (the machine can run {cap}). "
    )
    if route:
        message += f"Combined pass: rules + AI model{worker}. Power: {power}. Rules, findings and patches are real."
    else:
        message += ("Keyless pass: rules + deep analysis across the full roster. "
                    "No API key is needed. Findings and patches are real.")
    if connector and auto_mcp:
        message += " Your connected MCP server joined the pass."
    if connector and connector_kind == "mcp":
        message += f" MCP: {connector['name']}."
    return {"ok": True, "message": message, "size": chosen, "auto": auto,
            "combined": True, "mcp": mcp_name, "shape": shape,
            "swarm": store.swarm_state(chat["id"])}

def autopilot_loop() -> None:
    """Server-side loop that keeps enabled chats scanning around the clock.

    It runs inside the app server, not in the browser. Closing the page or
    signing out does not stop it. If the server restarts, saved schedules are
    loaded from SQLite and the next pass starts again.
    """
    while True:
        try:
            now = time.time()
            for row in store.autopilot_enabled():
                chat_id = row["chat_id"]
                interval = max(1, min(1440, int(row["interval_min"] or 60)))
                due = row["next_run_at"] is None or float(row["next_run_at"]) <= now
                alive = _swarm_alive(chat_id)
                if due:
                    if alive:
                        store.autopilot_mark(chat_id, "running", now + 300)
                        continue
                    # Do not repeat work that just happened: while the upload
                    # scan/pipeline is running, wait for it; and if a swarm
                    # pass finished moments ago (for example one the user
                    # started by hand), keep the schedule instead of launching
                    # a redundant pass that overwrites its run record.
                    chat_doc = load_chat(chat_id) or {}
                    if ((chat_doc.get("run") or {}).get("status") == "running"):
                        store.autopilot_mark(chat_id, "waiting for the current scan to finish", now + 60)
                        continue
                    last_finish = _last_swarm_finish(chat_id)
                    if last_finish and now - last_finish < 600:
                        store.autopilot_mark(
                            chat_id,
                            "previous pass just finished; next at the scheduled interval",
                            last_finish + interval * 60,
                        )
                        continue
                    if not _chat_sources(chat_id).is_dir():
                        store.autopilot_mark(chat_id, "waiting for source", now + max(60, interval * 30))
                        continue
                    result = _launch_swarm(
                        chat_id, int(row["size"] or 0), row["connector_id"] or "",
                        skill_text(str(row.get("skill") or "general"), row["instruction"] or ""),
                        requeue=True,
                    )
                    if result.get("ok"):
                        time.sleep(0.8)
                        worker_proc = SWARM.get(chat_id)
                        if worker_proc is None or worker_proc.poll() is not None:
                            store.autopilot_mark(
                                chat_id, "worker stopped at once; check the model or worker settings",
                                now + max(300, interval * 60), started=True,
                            )
                            print(f"[autopilot] {chat_id}: worker stopped at once", flush=True)
                        else:
                            store.autopilot_mark(chat_id, "started", now + interval * 60, started=True)
                            print(f"[autopilot] {chat_id}: pass started", flush=True)
                    else:
                        store.autopilot_mark(
                            chat_id, "could not start: " + str(result.get("error") or "unknown"),
                            now + max(300, interval * 60),
                        )
                        print(f"[autopilot] {chat_id}: {result.get('error')}", flush=True)
                elif row["last_status"] in {"started", "running"} and not alive:
                    # The worker exited between checks. A finished pass is
                    # normal — wait the full interval before the next one. Only
                    # a worker that actually died gets restarted straight away.
                    run_status = str((store.swarm_state(chat_id).get("run") or {}).get("status") or "")
                    if run_status == "done":
                        store.autopilot_mark(
                            chat_id, "waiting for the next pass", now + interval * 60,
                        )
                        print(f"[autopilot] {chat_id}: pass done, next in {interval} min", flush=True)
                    else:
                        store.autopilot_reschedule(chat_id, now)
                        print(f"[autopilot] {chat_id}: worker died, restarting", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[autopilot] loop error: {exc}", flush=True)
        AUTOPILOT_WAKE.wait(10.0)
        AUTOPILOT_WAKE.clear()


# ---------------------------------------------------------------------- http


# Static files change only when a developer edits them, so each one is read
# and packed once. After that a request is a dict lookup, not a disk read.
_STATIC_CACHE: dict[str, tuple[tuple[float, int], str, bytes, bytes, str]] = {}


def _static_entry(path: Path):
    try:
        info = path.stat()
    except OSError:
        return None
    stamp = (info.st_mtime, info.st_size)
    key = str(path)
    cached = _STATIC_CACHE.get(key)
    if cached and cached[0] == stamp:
        return cached[1], cached[2], cached[3], cached[4]
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    ctype, _ = mimetypes.guess_type(str(path))
    etag = '"' + hashlib.sha256(raw).hexdigest()[:16] + '"'
    packed = gzip.compress(raw, 6) if len(raw) > 1024 else raw
    entry = (etag, raw, packed, ctype or "application/octet-stream")
    _STATIC_CACHE[key] = (stamp, *entry)
    return entry


def _delete_account_data(uid: str) -> None:
    """Remove every chat, source tree, swarm folder and connector of one account."""
    for summary in chat_summaries(uid):
        chat_id = str(summary.get("id") or "")
        if not valid_id(chat_id):
            continue
        try:
            stop_scan(chat_id)
        except Exception:  # noqa: BLE001
            pass
        try:
            _kill_swarm(chat_id)
        except Exception:  # noqa: BLE001
            pass
        chat_path(chat_id, uid).unlink(missing_ok=True)
        shutil.rmtree(_chat_sources(chat_id, uid), ignore_errors=True)
        _maybe_drop_guest(uid)
        shutil.rmtree(SWARM_DIR / chat_id, ignore_errors=True)
        store.init()
        store.autopilot_delete(chat_id)
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            for table in ("swarm_runs", "swarm_agents", "swarm_tasks", "swarm_findings", "activity"):
                db.execute(f"DELETE FROM {table} WHERE chat_id = ?", (chat_id,))
    for row in connectors.list_connectors(uid):
        connectors.delete_connector(row["id"], uid)
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        db.execute("DELETE FROM activity WHERE user_id = ?", (uid,))
    _CHAT_SUMMARY_CACHE["at"] = 0.0


# Wave 24: release marker surfaced on /healthz and /api/stats.
APP_VERSION = "1.0.0"


class Handler(BaseHTTPRequestHandler):
    server_version = "Smartoai"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    # Per-socket-operation idle timeout. 20s aborted legit multi-GB uploads
    # on slow links; 120s still stops a stalled/slowloris socket.
    timeout = 120

    def version_string(self) -> str:
        return "Smartoai"

    def setup(self) -> None:
        super().setup()
        try:
            self.request.settimeout(20)
        except OSError:
            pass

    def handle(self) -> None:
        # A hard cap on active connections stops a flood from starting
        # thousands of threads. Above the cap the server answers 503 fast.
        if not REQUEST_SLOTS.acquire(blocking=False):
            try:
                self._json(HTTPStatus.SERVICE_UNAVAILABLE, {
                    "ok": False, "error": "The server is busy. Try again in a moment.",
                })
            except Exception:  # noqa: BLE001
                pass
            return
        try:
            super().handle()
        finally:
            REQUEST_SLOTS.release()

    def log_message(self, fmt: str, *args) -> None:  # noqa: A002
        pass

    # -- helpers
    def _security_headers(self, html: bool = False) -> None:
        """Hardening headers for every answer. The pages use no inline script."""
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header("X-DNS-Prefetch-Control", "off")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if (self.headers.get("X-Forwarded-Proto") or "").lower() == "https" or \
                (env_value("PUBLIC_URL") or "").startswith("https://"):
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; "
                "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'",
            )
        else:
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

    def _with_vid(self, cookies: list[str] | None) -> list[str]:
        """Attach a fresh visitor id cookie when this request minted one."""
        out = list(cookies or [])
        pending = getattr(self, "_pending_vid", None)
        if pending and not any(c.startswith(VISITOR_COOKIE + "=") for c in out):
            out.append(self._cookie_header(VISITOR_COOKIE, pending))
            try:
                if not contexts.is_guest():
                    store.note_visit(pending, urlsplit(self.path).path)
            except Exception:  # noqa: BLE001
                pass
        return out

    def _json(self, status: HTTPStatus | int, payload, cookies: list[str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json")
        self._security_headers(html=False)
        # A big chat with many findings is sent many times while a scan runs.
        if len(body) > 1024 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            body = gzip.compress(body, 5)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for cookie in self._with_vid(cookies):
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _server_error(self, exc: Exception) -> None:
        """Log the real error on the server with secrets masked, and send only
        a safe generic message to the browser."""
        try:
            detail = f"{type(exc).__name__}: {exc}"
            detail = re.sub(r"(sk-[A-Za-z0-9_-]{6,}|vg_[A-Za-z0-9_-]{6,}|AKIA[0-9A-Z]{8,})",
                            lambda m: m.group(0)[:4] + "…", detail)
            print(f"smartoai: request failed: {detail}", flush=True)
        except Exception:  # noqa: BLE001
            pass
        try:
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {
                "ok": False,
                "error": "Something went wrong on the server. Try again. If it keeps failing, check the server log.",
            })
        except Exception:  # noqa: BLE001
            pass

    def _read_raw_body(self, cap: int) -> bytes:
        """Read the request body once, so a keep-alive connection is never
        corrupted by an unread body leaking into the next request."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > cap:
            return b""
        try:
            return self.rfile.read(length)
        except Exception:  # noqa: BLE001
            return b""

    def _body(self) -> dict:
        raw = getattr(self, "_raw_body", None)
        if raw is None:
            raw = self._read_raw_body(MAX_JSON_BODY)
            self._raw_body = raw
        if not raw:
            return {}
        try:
            data = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    def _form(self) -> dict:
        """Apple sends its callback as a form, not JSON."""
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        fields = parse_qs(raw.decode("utf-8", "replace"))
        return {key: values[0] for key, values in fields.items() if values}

    # -- session helpers
    def _cookie(self, name: str) -> str | None:
        raw = self.headers.get("Cookie") or ""
        found: dict[str, str] = {}
        for part in raw.split(";"):
            key, _, value = part.strip().partition("=")
            if key and key not in found:
                found[key] = unquote(value)
        if name in found:
            return found[name]
        legacy = LEGACY_COOKIES.get(name)
        return found.get(legacy) if legacy else None

    def _cookie_header(self, name: str, value: str, age: int = COOKIE_AGE) -> str:
        secure = ""
        if (self.headers.get("X-Forwarded-Proto") or "").lower() == "https" or \
                (env_value("PUBLIC_URL") or "").startswith("https://"):
            secure = "; Secure"
        return f"{name}={quote(value)}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}"

    def _base(self) -> str:
        public = (env_value("PUBLIC_URL") or "").strip().rstrip("/")
        if public.startswith(("http://", "https://")):
            return public
        host = self.headers.get("Host") or "localhost:3000"
        if not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,200}", host):
            host = "localhost:3000"
        proto = (self.headers.get("X-Forwarded-Proto") or "").lower() or (
            "http" if host.startswith("localhost") or host.startswith("127.") else "https"
        )
        if proto not in {"http", "https"}:
            proto = "https"
        return f"{proto}://{host}"

    def _same_origin(self) -> bool:
        """Block a state-changing request that comes from another site.

        The browser's Fetch Metadata header is the strongest signal and it
        still works behind a reverse proxy that rewrites the Host header.
        """
        site = (self.headers.get("Sec-Fetch-Site") or "").lower()
        if site == "cross-site":
            return False
        if site in {"same-origin", "none"}:
            return True
        origin = self.headers.get("Origin")
        if not origin:
            # A browser always sends Origin on a cross-origin POST. A same-site
            # POST (for example from a sibling subdomain) must prove its origin.
            return site != "same-site"
        if origin == "null":
            return False
        allowed: set[str] = set()
        for header in ("Host", "X-Forwarded-Host"):
            value = (self.headers.get(header) or "").split(",")[0].strip()
            if value:
                allowed.add(value)
        public = (env_value("PUBLIC_URL") or "").strip().rstrip("/")
        if public:
            allowed.add(urlsplit(public).netloc)
        owner = urlsplit(origin)
        return owner.scheme in {"http", "https"} and owner.netloc.lower() in {a.lower() for a in allowed}

    def _user(self) -> dict | None:
        """Who is asking. A signed-in session always wins. Without one, each
        browser gets its own isolated identity: the owner's own browsers
        keep the operator account of this installation, and every
        other browser gets a private guest identity.

        Guests are fully ephemeral: their row lives in the shared
        in-memory database, their chats and uploads in a per-guest temp
        tree, and no visit/activity analytics are recorded for them.
        Nothing a guest does is ever saved to the persistent store, can
        never be read by anyone else, and is destroyed with the process.
        """
        user = store.session_user(self._cookie(SESSION_COOKIE))
        if user and user.get("provider") == "guest":
            # A session should never belong to a guest identity; ignore it.
            user = None
        if user:
            contexts.set_current(user["id"], False)
            return user
        vid = self._vid()
        if vid and vid in store.operator_vids():
            user = store.local_user()
            contexts.set_current(user["id"], False)
            return user
        contexts.set_current(None, True)
        guest = dict(store.guest_user(vid or ""))
        guest["is_guest"] = True
        contexts.set_current(guest["id"], True)
        try:
            contexts.GUESTS.get_or_create(guest["id"])
        except Exception:  # noqa: BLE001
            pass
        _sweep_guests()
        return guest

    def _vid(self) -> str | None:
        """The visitor id of this browser. A browser without one is given a
        fresh id, and the id is set on the response, so API-first clients
        keep a stable identity too."""
        vid = self._cookie(VISITOR_COOKIE)
        if vid:
            return vid
        pending = getattr(self, "_pending_vid", None)
        if pending:
            return pending
        vid = uuid.uuid4().hex
        self._pending_vid = vid
        return vid

    def _uid(self) -> str | None:
        user = self._user()
        return user["id"] if user else None

    def _owned_chat(self, chat_id: str) -> dict | None:
        # No session means no chat. Never pass None to load_chat here: that
        # would turn the owner check off and open every account's chats.
        uid = self._uid()
        if not uid:
            return None
        return load_chat(chat_id, uid)

    def _owned_connector(self, cid: str) -> dict | None:
        row = connectors.get_connector(cid)
        uid = self._uid()
        if row is None or not uid or str(row.get("owner_id") or "") != uid:
            return None
        return row

    def _bearer_user(self) -> dict | None:
        head = self.headers.get("Authorization") or ""
        if not head.lower().startswith("bearer "):
            return None
        return store.token_verify(head.split(" ", 1)[1].strip())

    def _rate_ok(self, limit: int, window: float = 60.0, scope: str = "") -> bool:
        """Shared fixed-window limiter in SQLite, so it survives restarts and
        works across server processes. A proxy header is trusted only when the
        operator turns it on (SMARTOAI_TRUST_PROXY=1). The right-most hop is
        used, because a client can forge the left-most X-Forwarded-For value."""
        if env_value("RATE_LIMIT", "1") == "0":
            return True
        ip = self.client_address[0] if self.client_address else "?"
        if env_value("TRUST_PROXY") == "1":
            hops = [h.strip() for h in (self.headers.get("X-Forwarded-For") or "").split(",") if h.strip()]
            if hops:
                ip = hops[-1]
        try:
            allowed, _retry = store.rate_hit(f"http:{scope or 'all'}:{ip}", int(limit), float(window))
            return allowed
        except Exception:  # noqa: BLE001
            return True

    def _rate_user(self, limit: int, window: float = 60.0, scope: str = "user") -> bool:
        uid = self._uid()
        if uid:
            try:
                allowed, _retry = store.rate_hit(f"user:{scope}:{uid}", int(limit), float(window))
                return allowed
            except Exception:  # noqa: BLE001
                return True
        return self._rate_ok(limit, window, scope)

    def _step_up(self) -> bool:
        """Require a valid 2FA code for an important action when 2FA is on."""
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
            return False
        ok, reason = store.twofa_verify(uid, self.headers.get("X-2FA-Code"))
        if ok:
            return True
        message = ("Enter your 2FA code to continue." if reason == "missing"
                   else "That 2FA code is not correct, or it was already used. Try the next code.")
        self._json(HTTPStatus.FORBIDDEN, {
            "ok": False, "error": message, "code": "two_factor_required",
            "two_factor_invalid": reason != "missing",
        })
        return False

    def _connector_payload(self) -> dict:
        return self._connectors_payload()

    def _redirect(self, url: str, cookies: list[str] | None = None) -> None:
        self.send_response(HTTPStatus.FOUND)
        self.send_header("Location", url)
        self._security_headers(html=False)
        self.send_header("Cache-Control", "no-store")
        for cookie in cookies or []:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- pages and accounts
    def _page(self, path: str) -> None:
        """``/`` is the landing page; ``/app`` opens the console at once.

        There is no sign-in wall: every browser gets an identity the moment
        the page opens (its own private guest account unless it belongs to
        the operator), so Get Started drops straight into a working app and
        no two visitors share data.
        """
        # Wave 24: _serve records the visit (guests included) and sets the
        # visitor cookie, so counting lives in exactly one place.
        cookies: list[str] = []
        if path == "/app":
            self._serve("index.html", cookies)
            return
        self._serve("landing.html", cookies)

    def _serve(self, name: str, cookies: list[str] | None = None) -> None:
        candidate = STATIC_DIR / name
        entry = _static_entry(candidate)
        if entry is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": f"{name} is not there"})
            return
        etag, raw, packed, ctype = entry
        # Wave 24: every HTML page view counts — guests included. The vid
        # cookie keeps one browser = one visitor, so the landing counter
        # shows real totals. A cookie already in the list (or clearing
        # _pending_vid) stops _with_vid from recording a second count.
        cookies = list(cookies or [])
        try:
            _vid = self._cookie(VISITOR_COOKIE) or uuid.uuid4().hex
            if not any(c.startswith(VISITOR_COOKIE + "=") for c in cookies):
                cookies.append(self._cookie_header(VISITOR_COOKIE, _vid))
            store.note_visit(_vid, urlsplit(self.path).path)
            self._pending_vid = None
        except Exception:  # noqa: BLE001 - counting must never break serving
            pass
        same = self.headers.get("If-None-Match") == etag
        gzip_ok = "gzip" in (self.headers.get("Accept-Encoding") or "") and len(raw) > 1024
        body = b"" if same else (packed if gzip_ok else raw)
        self.send_response(HTTPStatus.NOT_MODIFIED if same else HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self._security_headers(html=(ctype or "").startswith("text/html"))
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-cache")
        if gzip_ok and not same:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        for cookie in self._with_vid(cookies):
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _auth_ip(self) -> str:
        ip = self.client_address[0] if self.client_address else "?"
        if env_value("TRUST_PROXY") == "1":
            hops = [h.strip() for h in (self.headers.get("X-Forwarded-For") or "").split(",") if h.strip()]
            if hops:
                ip = hops[-1]
        return ip

    def _email_auth(self, action: str) -> None:
        """Create or sign in a real email + password account.

        Every field is required, including age. Passwords are stored only as
        salted scrypt hashes. Attempts are rate-limited per client address and
        per account in shared SQLite storage. When 2FA is on, a valid code or
        backup code is required before a session is made.
        """
        body = self._body()
        ip = self._auth_ip()
        email_guess = str(body.get("email") or "").strip().lower()[:254]
        acct_hash = hashlib.sha256(email_guess.encode("utf-8")).hexdigest()[:24]
        allowed, retry = store.rate_hit(f"auth:{action}:{ip}", 10, 300)
        if not allowed:
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {
                "ok": False, "error": f"Too many tries. Wait {retry} seconds and try again.",
            })
            return
        if email_guess:
            allowed, retry = store.rate_hit(f"auth:{action}-account:{acct_hash}", 5, 3600)
            if not allowed:
                self._json(HTTPStatus.TOO_MANY_REQUESTS, {
                    "ok": False, "error": f"Too many tries for this account. Wait {retry} seconds and try again.",
                })
                return
        if action == "register":
            clean, problem = check_email_signup(body)
            if clean is None:
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": problem, "field": "form"})
                return
            if store.email_account(clean["email"]) is not None:
                self._json(HTTPStatus.CONFLICT, {
                    "ok": False, "error": "An account with this email already exists. Sign in instead.",
                })
                return
            try:
                user = store.create_email_user(clean["email"], clean["name"], clean["password"], clean["age"])
            except Exception:  # noqa: BLE001
                self._json(HTTPStatus.CONFLICT, {
                    "ok": False, "error": "An account with this email already exists. Sign in instead.",
                })
                return
        else:
            email = email_guess
            password = str(body.get("password") or "")
            if not email or not password:
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Type your email and password."})
                return
            row = store.email_account(email)
            if row is None or not store.verify_password(password, row["password_hash"]):
                # One generic message, so it does not tell which part was wrong.
                self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Email or password is not correct."})
                return
            user = store._user(row) or {}  # noqa: SLF001
            ok2, reason = store.twofa_verify(user["id"], body.get("two_factor_code") or body.get("code"))
            if not ok2:
                message = ("Enter your 6-digit 2FA code or a backup code." if reason == "missing"
                           else "That 2FA code is not correct, or it was already used.")
                self._json(HTTPStatus.UNAUTHORIZED, {
                    "ok": False, "error": message, "two_factor_required": True,
                })
                return
        token = store.create_session(user["id"])
        vid = store.note_visit(self._cookie(VISITOR_COOKIE), "/welcome")
        jars = [
            self._cookie_header(SESSION_COOKIE, token),
            self._cookie_header(VISITOR_COOKIE, vid),
        ]
        store.activity_add(user["id"], "", "account",
                           "Email account created." if action == "register" else "Signed in with email.")
        self._json(HTTPStatus.OK, {"ok": True, "user": user, "next": "/app?signin=1"}, cookies=jars)

    def _account_password(self) -> None:
        """Set a password on an account that has none (the operator and guest
        identities), or change an existing one. A change signs out every
        other session of the account."""
        user = self._user()
        if user is None:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._rate_user(6, 300, "account-password"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many password changes. Wait a few minutes."})
            return
        body = self._body()
        current = str(body.get("current_password") or "")
        new = str(body.get("new_password") or "")
        uid = user["id"]
        with store.conn() as db:
            stored = db.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()
        has_password = bool(stored and stored["password_hash"])
        if has_password:
            ok, problem = store.change_password(uid, current, new)
        else:
            ok, problem = store.set_password(uid, new)
        if not ok:
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": problem})
            return
        token = store.create_session(uid)
        store.activity_add(uid, "", "account", "Password set or changed; other sessions signed out.")
        self._json(
            HTTPStatus.OK,
            {"ok": True, "user": store.session_user(token)},
            cookies=[self._cookie_header(SESSION_COOKIE, token)],
        )

    def _report_finding(self) -> None:
        """Mark one of this account's findings as a false positive, or take
        the mark back. The report is rebuilt so the counts stay honest."""
        body = self._body()
        chat_id = str(body.get("chat_id") or "")
        finding_id = str(body.get("finding_id") or "")
        chat = self._owned_chat(chat_id)
        if chat is None:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
            return
        if not re.fullmatch(r"vuln-\d{1,6}", finding_id):
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "unknown finding"})
            return
        marked = bool(body.get("false_positive"))
        note = str(body.get("note") or "")[:400]
        changed = False
        for item in chat.get("findings") or []:
            if item.get("id") == finding_id:
                item["false_positive"] = marked
                item["false_positive_note"] = note if marked else ""
                if marked:
                    item["verification"] = "false-positive"
                    item["verification_note"] = "Marked as a false positive by the account owner." + (
                        f" Reason: {note}" if note else "")
                else:
                    item["verification"] = "unverified"
                    item["verification_note"] = "The false-positive mark was removed; run verification again."
                changed = True
                break
        if not changed:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown finding"})
            return
        save_chat(chat)
        try:
            report_engine.build_report(chat_id, user_id=self._uid())
        except Exception:  # noqa: BLE001
            pass
        self._json(HTTPStatus.OK, {"ok": True, "finding_id": finding_id, "false_positive": marked})

    def _oauth_callback(self, vendor: str, form: dict) -> None:
        """Come back from Google or Apple with a code, and open a session."""
        query = parse_qs(urlsplit(self.path).query)

        def field(name: str) -> str:
            return str(form.get(name) or (query.get(name) or [""])[0] or "")

        state = field("state")
        if not store.oauth_state_take(state):
            self._redirect("/welcome?auth=expired")
            return
        if field("error"):
            self._redirect("/welcome?auth=denied")
            return
        code = field("code")
        if not code:
            self._redirect("/welcome?auth=nocode")
            return
        try:
            profile = auth.finish(vendor, self._base(), code)
        except Exception:  # noqa: BLE001
            self._redirect("/welcome?auth=failed")
            return
        if vendor == "apple":
            raw_user = field("user")
            if raw_user:
                try:
                    info = json.loads(raw_user)
                    name_info = info.get("name") if isinstance(info, dict) else None
                    if isinstance(name_info, dict):
                        first = str(name_info.get("firstName") or "").strip()
                        last = str(name_info.get("lastName") or "").strip()
                        if not profile.get("name"):
                            profile["name"] = f"{first} {last}".strip()
                    if not profile.get("email") and isinstance(info, dict):
                        profile["email"] = str(info.get("email") or "")
                except (TypeError, ValueError):
                    pass
        user = store.upsert_user(
            profile["provider"], profile["subject"], profile["email"],
            profile["name"], profile["avatar"],
        )
        token = store.create_session(user["id"])
        self._redirect("/app?signin=1", [self._cookie_header(SESSION_COOKIE, token)])

    # -- swarm and autopilot
    def _start_swarm(self) -> None:
        body = self._body()
        chat_id = str(body.get("chat_id") or "")
        chat = self._owned_chat(chat_id)
        if chat is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
            return
        if not self._rate_user(10, 60, "swarm-start"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many swarm starts. Wait a minute."})
            return
        if not self._step_up():
            return
        size = body.get("size")
        if size is None or size == "":
            size = 0
        retry = bool(body.get("retry_errors"))
        result = _launch_swarm(
            chat_id, size, str(body.get("connector_id") or ""),
            str(body.get("instruction") or ""), requeue=not retry, retry_errors=retry,
        )
        if result.get("ok"):
            uid = self._uid()
            store.bump_use(uid)
            store.activity_add(uid, chat_id, "swarm",
                               f"{'Failed tasks retried' if retry else 'Combined pass started'}: {(result.get('size'))} agent(s), rules + AI"
                               + (f" + MCP {result.get('mcp')}" if result.get("mcp") else "") + ".")
        self._json(HTTPStatus.OK, result)

    def _stop_swarm(self) -> None:
        body = self._body()
        chat_id = str(body.get("chat_id") or "")
        if not valid_id(chat_id) or self._owned_chat(chat_id) is None:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "unknown chat"})
            return
        _kill_swarm(chat_id)
        store.init()
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            db.execute(
                "UPDATE swarm_runs SET status = 'stopped', stopped_at = ?, note = ? WHERE chat_id = ?",
                (time.time(), "The swarm was stopped.", chat_id),
            )
            db.execute(
                "UPDATE swarm_agents SET status = 'stopped', heartbeat = 0 WHERE chat_id = ?",
                (chat_id,),
            )
        # A person pressed Stop, so the autopilot must not start it again.
        store.autopilot_pause(chat_id, "paused by you")
        store.activity_add(self._uid(), chat_id, "swarm", "Swarm stopped. Autopilot paused.")
        self._json(HTTPStatus.OK, {"ok": True, "swarm": store.swarm_state(chat_id)})

    def _autopilot_save(self) -> None:
        body = self._body()
        chat_id = str(body.get("chat_id") or "")
        if self._owned_chat(chat_id) is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
            return
        if not self._step_up():
            return
        enabled = bool(body.get("enabled"))
        try:
            interval = int(float(body.get("interval_min") or 60))
        except (TypeError, ValueError):
            interval = 60
        try:
            size = int(float(body.get("size") or 0))
        except (TypeError, ValueError):
            size = 0
        interval = max(1, min(1440, interval))
        size = max(0, min(64, size))
        connector_id = str(body.get("connector_id") or "").strip()
        if connector_id and self._owned_connector(connector_id) is None:
            self._json(HTTPStatus.OK, {"ok": False, "error": "Pick a connected worker from your own account."})
            return
        if connector_id:
            row = connectors.get_connector(connector_id)
            if row["kind"] not in {"agent", "mcp", "http"}:
                self._json(HTTPStatus.OK, {"ok": False, "error": "Pick a worker that can review code."})
                return
            if not connectors.connector_ready(row):
                self._json(HTTPStatus.OK, {
                    "ok": False, "error": f"{row['name']} has no API key. Add a key in MCP first.",
                })
                return
        skill = str(body.get("skill") or "general").strip()
        if skill not in SKILL_BY_ID:
            skill = "general"
        auto = store.autopilot_set(
            chat_id, enabled=enabled, interval_min=interval, size=size,
            instruction=str(body.get("instruction") or "")[:2000], connector_id=connector_id,
            skill=skill,
        )
        store.activity_add(self._uid(), chat_id, "autopilot",
                           "Autopilot on." if enabled else "Autopilot off.")
        if enabled:
            AUTOPILOT_WAKE.set()
        self._json(HTTPStatus.OK, {
            "ok": True, "autopilot": auto, "swarm": store.swarm_state(chat_id),
        })

    def _apply_fix(self) -> None:
        """The user said yes to a fix or to all fixes.

        ``auto_solve: true`` lets the server pick a worker: a connected MCP
        first, then a free coding agent installed on this machine (OpenCode,
        Muse Code, Crush, Goose). If no worker is there, it says why and lists
        the free options instead of changing files.
        """
        body = self._body()
        chat_id = str(body.get("chat_id") or "")
        chat = self._owned_chat(chat_id)
        if chat is None:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
            return
        if not self._rate_user(10, 60, "fix"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many fix requests. Wait a minute."})
            return
        if body.get("approve") is not True:
            self._json(HTTPStatus.BAD_REQUEST, {
                "ok": False, "error": "Fixes only run after you agree. Send approve: true.",
            })
            return
        if not self._step_up():
            return
        if not _chat_sources(chat_id).is_dir():
            self._json(HTTPStatus.OK, {"ok": False, "error": "Add the source code first."})
            return
        ids = body.get("finding_ids")
        if isinstance(ids, list):
            ids = [int(x) for x in ids if str(x).isdigit()][:500]
        else:
            ids = None
        uid = self._uid()
        auto_solve = bool(body.get("auto_solve"))
        connector_id = str(body.get("connector_id") or "").strip()
        solver_note = ""
        if auto_solve and (not connector_id or connector_id.startswith("free:")):
            preferred = connector_id[5:] if connector_id.startswith("free:") else ""
            row, solver_note = _auto_solver_connector(uid or "", preferred)
            if row is None:
                store.activity_add(uid, chat_id, "fix", "Self-solve needs a worker: " + solver_note)
                self._json(HTTPStatus.OK, {
                    "ok": False, "need_worker": True, "error": solver_note,
                    "solvers": _solvers(uid),
                })
                return
            connector_id = str(row["id"])
        if connector_id:
            row = self._owned_connector(connector_id)
            if row is None or row.get("kind") not in {"agent", "mcp", "http"}:
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Pick a worker from your own account."})
                return
            if not connectors.connector_ready(row):
                self._json(HTTPStatus.OK, {"ok": False, "error": f"{row['name']} has no API key. Add one in MCP first."})
                return
            if not solver_note:
                solver_note = f"Worker: {row['name']}."
        else:
            # Continue with the same worker that found the bugs, if it is an MCP
            # server, wrapper or coding agent of this account.
            store.init()
            with store.conn() as db:
                run_row = db.execute("SELECT connector FROM swarm_runs WHERE chat_id = ?", (chat_id,)).fetchone()
            if run_row and run_row["connector"]:
                row = self._owned_connector(str(run_row["connector"]))
                if row and row.get("kind") in {"agent", "mcp", "http"} and connectors.connector_ready(row):
                    connector_id = str(row["id"])
                    solver_note = f"Same worker that found the bugs: {row['name']}."
        result = apply_approved_fixes(chat_id, ids, connector_id, active_route(uid))
        cfix = result.get("connector_fix") or {}
        parts = [
            f"Solve pass finished. Approved findings checked: {result.get('checked', 0)}; "
            f"verified: {result.get('verified', 0)}; patched: {result.get('patched', 0)}; "
            f"need a person: {result.get('manual', 0)}."
        ]
        if solver_note:
            parts.append(solver_note)
        if cfix.get("ran"):
            changed = cfix.get("changed") or []
            rejected = cfix.get("rejected") or []
            parts.append(
                f"Worker {cfix.get('name') or 'worker'} changed {len(changed)} file(s)"
                + (f" ({', '.join(str(x) for x in changed[:20])})" if changed else "")
                + (f", put back {len(rejected)} with syntax errors ({', '.join(str(x) for x in rejected[:20])})" if rejected else "")
                + "."
            )
            if cfix.get("error"):
                parts.append(f"Worker message: {str(cfix.get('error'))[:300]}")
        elif connector_id:
            parts.append("The worker did not run, or there was no fix line for it to apply.")
        else:
            parts.append("The built-in line fixer ran; no external worker was used.")
        text = " ".join(parts)[:4000]
        chat.setdefault("messages", []).append({
            "role": "agent", "text": text, "ts": time.time(), "kind": "fix_result",
        })
        save_chat(chat)
        store.activity_add(uid, chat_id, "fix", text[:500])
        store.bump_use(uid)
        self._json(HTTPStatus.OK, {"ok": True, "result": result, "report": text,
                                  "swarm": store.swarm_state(chat_id), "solvers": _solvers(uid)})

    # -- security and 2FA
    def _security_payload(self, uid: str | None) -> dict:
        user = self._user() if uid else None
        settings = load_settings(uid) if uid else {}
        return {
            "ok": True,
            "two_factor": store.twofa_status(uid),
            "key_alerts": bool(settings.get("key_alerts", True)),
            "alerts": store.alert_list(uid, 50) if uid else [],
            "unread": store.alert_unread(uid),
            "account": {
                "name": (user or {}).get("name") or "",
                "email": (user or {}).get("email") or "",
                "provider": (user or {}).get("provider") or "",
                "age": (user or {}).get("age") or 0,
            },
            "database": {
                "engine": "SQLite", "private": True, "file_mode": "600", "dir_mode": "700",
                "ownership": "Every chat, connector, setting, token and alert is filtered by owner_id.",
                "rls": "SQLite has no native row-level security. The app enforces owner checks on every query and database triggers refuse empty owners or owner changes. The database file is never served.",
            },
        }

    def _twofa_setup(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
            return
        if not self._rate_user(10, 300, "twofa"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many 2FA changes. Wait a few minutes."})
            return
        if store.twofa_status(uid).get("enabled") and not self._step_up():
            return
        user = self._user() or {}
        try:
            secret = store.twofa_setup(uid)
        except ValueError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return
        self._json(HTTPStatus.OK, {
            "ok": True, "secret": secret,
            "otpauth": twofa.otpauth_url(secret, user.get("email") or user.get("name") or "account"),
            "manual_entry": secret, "digits": twofa.DIGITS, "period": twofa.STEP,
            "message": "Add this secret to your authenticator app, then type the 6 digit code to turn 2FA on.",
        })

    def _twofa_enable(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
            return
        if not self._rate_user(10, 300, "twofa"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many 2FA tries. Wait a few minutes."})
            return
        body = self._body()
        ok, codes, message = store.twofa_enable(uid, str(body.get("code") or ""))
        if not ok:
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": message})
            return
        store.activity_add(uid, "", "security", "Two-factor authentication turned on.")
        payload = self._security_payload(uid)
        payload.update({"backup_codes": codes, "message": message})
        self._json(HTTPStatus.OK, payload)

    def _twofa_disable(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
            return
        if not self._rate_user(10, 300, "twofa"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many 2FA tries. Wait a few minutes."})
            return
        if not self._step_up():
            return
        store.twofa_disable(uid)
        store.activity_add(uid, "", "security", "Two-factor authentication turned off.")
        self._json(HTTPStatus.OK, self._security_payload(uid))

    def _security_settings(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
            return
        if not self._step_up():
            return
        body = self._body()
        settings = load_settings(uid)
        if "key_alerts" in body:
            settings["key_alerts"] = bool(body.get("key_alerts"))
            store.settings_set(uid, settings)
            store.activity_add(uid, "", "security",
                               "Key-leak alerts turned " + ("on." if settings["key_alerts"] else "off."))
        self._json(HTTPStatus.OK, self._security_payload(uid))

    def _alerts_read(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.OK, {"ok": True, "alerts": [], "unread": 0})
            return
        body = self._body()
        alert_id = body.get("id")
        try:
            alert_id = int(alert_id) if alert_id not in (None, "") else None
        except (TypeError, ValueError):
            alert_id = None
        store.alert_mark_read(uid, alert_id)
        self._json(HTTPStatus.OK, self._security_payload(uid))

    # -- connectors
    def _connectors_payload(self) -> dict:
        payload = connectors.catalog()
        uid = self._uid()
        # With no account, show the catalog only. Never list every account's
        # connectors or runs.
        if not uid:
            payload["connectors"] = []
            payload["runs"] = []
            payload["mcp"] = []
            return payload
        payload["connectors"] = connectors.list_connectors(uid)
        payload["runs"] = connectors.list_runs(12, uid)
        # The UI calls these "MCP" items. Only MCP rows go in this short list.
        payload["mcp"] = [c for c in payload["connectors"] if c.get("kind") in {"mcp", "http"}]
        return payload

    def _target_creds_save(self) -> None:
        body = self._body()
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._rate_user(10, 60, "target-creds"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many sign-in changes. Wait a minute."})
            return
        if not self._step_up():
            return
        username = str(body.get("username") or "").strip()[:200]
        secret = str(body.get("secret") or "")[:500]
        label = str(body.get("label") or "").strip()[:120]
        if not username or not secret:
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Both the sign-in username/email and its password are required."})
            return
        store.save_target_creds(uid, username, secret, label)
        store.activity_add(uid, "", "target-creds", "Saved a target-app sign-in for authenticated-surface scans.")
        self._json(HTTPStatus.OK, {"ok": True, **store.target_creds_status(uid)})

    def _target_creds_delete(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._step_up():
            return
        store.delete_target_creds(uid)
        self._json(HTTPStatus.OK, {"ok": True, "configured": False})

    def _connector_add(self) -> None:
        body = self._body()
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._rate_user(20, 60, "connector-add"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many connector changes. Wait a minute."})
            return
        if not self._step_up():
            return
        cid = str(body.get("id") or "").strip()
        if cid and self._owned_connector(cid) is None:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "That connector is not in your account."})
            return
        try:
            connector = connectors.save_connector(body, owner_id=uid)
        except connectors.ConnectorError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return
        test = connectors.test_connector(connector["id"])
        store.activity_add(uid, "", "mcp" if connector.get("kind") == "mcp" else "connector",
                           f"Added {connector['name']} ({connector.get('kind')}). Status: {connector.get('status')}.")
        payload = self._connectors_payload()
        payload.update({"ok": bool(test.get("ok")), "connector": test.get("connector") or connector, "test": test})
        self._json(HTTPStatus.OK, payload)

    def _connector_test(self) -> None:
        if not self._uid():
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._rate_user(30, 60, "connector-test"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many connector tests. Wait a minute."})
            return
        if not self._step_up():
            return
        cid = str(self._body().get("id") or "").strip()
        if self._owned_connector(cid) is None:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "That connector is not in your account."})
            return
        try:
            test = connectors.test_connector(cid)
        except connectors.ConnectorError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
            return
        payload = self._connectors_payload()
        payload.update({"ok": bool(test.get("ok")), "connector": test.get("connector"), "test": test})
        self._json(HTTPStatus.OK, payload)

    def _connector_delete(self) -> None:
        if not self._uid():
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._step_up():
            return
        cid = str(self._body().get("id") or "").strip()
        if not connectors.delete_connector(cid, self._uid()):
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "That connector is not in your account."})
            return
        payload = self._connectors_payload()
        payload.update({"ok": True})
        self._json(HTTPStatus.OK, payload)

    def _connector_run(self) -> None:
        if not self._uid():
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._rate_user(30, 60, "connector-run"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many connector runs. Wait a minute."})
            return
        if not self._step_up():
            return
        body = self._body()
        cid = str(body.get("id") or "").strip()
        chat = self._owned_chat(str(body.get("chat_id") or ""))
        if chat is None:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
            return
        row = self._owned_connector(cid)
        if row is None:
            self._json(HTTPStatus.OK, {"ok": False, "error": "Pick a connector from your own account first."})
            return
        if not row["enabled"]:
            self._json(HTTPStatus.OK, {"ok": False, "error": f"{row['name']} is turned off."})
            return
        prompt = str(body.get("prompt") or "").strip()
        tool = str(body.get("tool") or "").strip()
        args = body.get("args")
        if row["kind"] == "mcp":
            if args in (None, ""):
                args = {}
            if isinstance(args, str):
                try:
                    args = json.loads(args.strip() or "{}")
                except json.JSONDecodeError:
                    self._json(HTTPStatus.OK, {
                        "ok": False,
                        "error": 'The tool arguments must be valid JSON. For example: {"path": "{source}"}',
                    })
                    return
            if not isinstance(args, dict):
                self._json(HTTPStatus.OK, {"ok": False, "error": "Tool arguments must be a JSON object."})
                return
            if not tool:
                self._json(HTTPStatus.OK, {"ok": False, "error": "Pick a tool from the MCP server first."})
                return
        elif not prompt:
            self._json(HTTPStatus.OK, {"ok": False, "error": "Write what you want the connector to do."})
            return
        source = _chat_sources(chat["id"], str(chat.get("owner_id") or ""))
        result = connectors.run_on_chat(cid, chat["id"], source, prompt, tool=tool, args=args)
        name = str(result.get("connector") or row["name"])
        if result.get("ok") or result.get("output"):
            parts = []
            if row["kind"] == "mcp":
                parts.append(f"**{name}** ran the tool `{tool}`.")
            else:
                parts.append(f"**{name}** answered:")
            output = str(result.get("output") or "").strip()
            if output:
                cut = len(output) > 4000
                parts.append(output[:4000] + ("\n… (cut here; the full output is in the MCP panel.)" if cut else ""))
            changed = result.get("changed") or []
            if changed:
                parts.append("Changed files in the working copy: " + ", ".join(str(x) for x in changed[:20]))
            text = "\n\n".join(parts)
        else:
            text = f"**{name}** could not finish: {result.get('error') or 'no answer'}"
        chat.setdefault("messages", []).append({
            "role": "agent" if result.get("ok") or result.get("output") else "system",
            "text": text[:7000], "ts": time.time(), "kind": "connector", "connector": cid,
        })
        save_chat(chat)
        uid = self._uid()
        store.bump_use(uid)
        store.activity_add(uid, chat["id"], "mcp" if row["kind"] == "mcp" else "connector",
                           f"Ran {name}" + (f" tool {tool}" if row["kind"] == "mcp" else "") + ".")
        result["message"] = text[:7000]
        result["chat_id"] = chat["id"]
        result["connector_id"] = cid
        payload = self._connectors_payload()
        payload.update(result)
        self._json(HTTPStatus.OK, payload)

    # -- routes
    def do_GET(self) -> None:  # noqa: N802
        _tok = contexts.set_current(None, False)
        try:
            self._do_GET()
        finally:
            contexts.CURRENT_USER_ID.reset(_tok[0])
            contexts.CURRENT_GUEST.reset(_tok[1])

    def _do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        try:
            if not self._rate_ok(1800):
                self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Too many requests. Try again in a minute."})
                return
            if path in {"/", "/app", "/welcome"}:
                self._page(path)
                return
            if path in {"/privacy", "/terms", "/guide"}:
                self._serve({"/privacy": "privacy.html", "/terms": "terms.html", "/guide": "guide.html"}[path])
                return
            if path == "/license":
                lic = ROOT / "LICENSE"
                if not lic.is_file():
                    self._json(HTTPStatus.NOT_FOUND, {"error": "The license file is not there."})
                    return
                self._send_text("LICENSE", lic.read_text(encoding="utf-8"), "text/plain; charset=utf-8", inline=True)
                return
            if path == "/agent_wrapper.py":
                wrapper = APP_DIR / "agent_wrapper.py"
                if not wrapper.is_file():
                    self._json(HTTPStatus.NOT_FOUND, {"error": "The wrapper file is not there."})
                    return
                self._send_text("agent_wrapper.py", wrapper.read_text(encoding="utf-8"),
                                "text/x-python; charset=utf-8")
                return
            if path == "/healthz":
                self._json(HTTPStatus.OK, {
                    "ok": True, "version": APP_VERSION, "time": time.time(), "db": store.DB_PATH.is_file(),
                    "autopilot": autopilot_alive(), "cloud": cloud.configured(),
                    "swarm_cap": swarm_cap(),
                })
                return
            if path == "/api/bootstrap":
                user = self._user()
                if user is None:
                    self._json(HTTPStatus.UNAUTHORIZED, {
                        "ok": False, "error": "Sign in first.", "signin": "/app",
                    })
                    return
                flags = store.user_flags(user)
                uid = user["id"]
                self._json(
                    HTTPStatus.OK,
                    {
                        "chats": chat_summaries(uid),
                        "settings": public_settings(uid),
                        "providers": PROVIDERS,
                        "preflight": preflight(uid),
                        "me": user,
                        "identity": me_payload(user)["identity"],
                        "agents": [{"id": a["id"], "name": a["name"], "role": a["role"]}
                                   for a in agent_pipeline.AGENTS],
                        "counts": {"agents": agent_pipeline.AGENT_COUNT,
                                   "lenses": agent_pipeline._lens_count(),
                                   "rules": agent_pipeline._rule_count()},
                        "show_rating": flags["show_rating"],
                        "needs_key": needs_key(uid),
                        "two_factor": store.twofa_status(uid),
                        "alerts_unread": store.alert_unread(uid),
                        "key_alerts": bool(load_settings(uid).get("key_alerts", True)),
                        "mcp": _mcp_ready(uid),
                        "swarm_cap": swarm_cap(),
                        "roster": _roster(),
                        "skills": SKILLS,
                        "cloud": cloud.status(),
                        "auth": auth.configured(),
                        "features": {
                            "isolation": True, "combined": True, "fix_consent": True,
                            "auto_agents": True, "preview_tab": True, "api_tokens": True,
                            "per_account_keys": True, "autopilot_skills": True,
                            "specialists": _roster_count(),
                            "subagents": _subagent_count(),
                            "email_accounts": True, "power_profiles": True,
                        },
                        "subagents": _subagent_count(),
                        "version": "preview",
                    },
                )
                return
            if path == "/api/stats":
                payload = dict(store.stats())
                # True counts only, computed live from the engines that run:
                # the pipeline agents, the detection lenses and the static rules.
                payload["agents"] = agent_pipeline.AGENT_COUNT
                payload["lenses"] = agent_pipeline._lens_count()
                payload["rules"] = agent_pipeline._rule_count()
                # Wave 13: one live count per specialist lane + sandbox proofs.
                for _key, _mod_name in (("legal_checks", "legal_review"),
                                        ("slop_checks", "slop_review"),
                                        ("test_checks", "test_review"),
                                        ("build_checks", "build_review"),
                                        ("idea_checks", "idea_review")):
                    try:
                        _mod = __import__(_mod_name)
                        payload[_key] = _mod.check_count()
                    except Exception:  # noqa: BLE001
                        payload[_key] = 0
                try:
                    import poc_runner as _poc
                    payload["poc_rules"] = len(_poc.PROBES)
                except Exception:  # noqa: BLE001
                    payload["poc_rules"] = 0
                try:
                    import redteam as _rt_stats
                    payload["redteam_probes"] = len(_rt_stats._FINDING_META)
                except Exception:  # noqa: BLE001
                    payload["redteam_probes"] = 0
                payload["specialists"] = agent_pipeline.AGENT_COUNT
                payload["local_model"] = True
                try:
                    import swarm_engine as _swarm_mod  # noqa: PLC0415
                    _swarm_mod.ensure_specialists()
                    payload["swarm_agents"] = len(_swarm_mod.AGENT_ROSTER)
                    payload["swarm_subagents"] = len(_swarm_mod.SUBAGENTS)
                except Exception:  # noqa: BLE001
                    payload["swarm_agents"] = 0
                    payload["swarm_subagents"] = 0
                payload["max_upload_bytes"] = MAX_UPLOAD
                payload["version"] = APP_VERSION
                self._json(HTTPStatus.OK, payload)
                return
            if path == "/api/agents":
                query = parse_qs(urlsplit(self.path).query)
                chat_id = str((query.get("chat_id") or [""])[0]) or None
                uid = self._uid()
                if chat_id and self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                self._json(HTTPStatus.OK, agent_pipeline.agent_overview(uid, chat_id))
                return
            if path == "/api/agents/live":
                query = parse_qs(urlsplit(self.path).query)
                chat_id = str((query.get("chat_id") or [""])[0])
                if not valid_id(chat_id) or self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                live = agent_pipeline.live_status(chat_id)
                chat = load_chat(chat_id, self._uid()) or {}
                self._json(HTTPStatus.OK, {"live": live, "agent_run": chat.get("agent_run")})
                return
            if path.startswith("/api/report/"):
                rest = path[len("/api/report/"):]
                parts = rest.split("/")
                chat_id = parts[0]
                if not valid_id(chat_id) or self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                uid = self._uid()
                try:
                    built = report_engine.build_report(chat_id, user_id=uid)
                except ValueError:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                except Exception as exc:  # noqa: BLE001
                    self._server_error(exc)
                    return
                if len(parts) > 1 and parts[1] == "md":
                    markdown = Path(built["markdown_path"]).read_text(encoding="utf-8")
                    self._send_text("security-report.md", markdown, "text/markdown; charset=utf-8")
                    return
                self._json(HTTPStatus.OK, {"ok": True, "report": built})
                return
            if path == "/api/connectors":
                self._json(HTTPStatus.OK, self._connectors_payload())
                return
            if path == "/api/target-creds":
                uid = self._uid()
                if not uid:
                    self._json(HTTPStatus.OK, {"configured": False, "detail": "Open the app first."})
                    return
                _tc = store.target_creds_status(uid)
                _tc["ok"] = True
                self._json(HTTPStatus.OK, _tc)
                return
            if path == "/api/backend/supabase":
                uid = self._uid()
                if not uid:
                    self._json(HTTPStatus.OK, {"configured": False, "has_key": False,
                                               "detail": "Open the app first."})
                    return
                self._json(HTTPStatus.OK, supabase_backend.public_status(uid))
                return
            if path == "/api/auth/me":
                self._json(HTTPStatus.OK, me_payload(self._user()))
                return
            if path == "/api/security":
                self._json(HTTPStatus.OK, self._security_payload(self._uid()))
                return
            if path == "/api/dashboard":
                self._json(HTTPStatus.OK, _dashboard(self._uid()))
                return
            if path == "/api/activity":
                q = parse_qs(urlsplit(self.path).query)
                chat_id = q.get("chat", [""])[0]
                if chat_id and self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                try:
                    limit = int(q.get("limit", ["50"])[0])
                except ValueError:
                    limit = 50
                self._json(HTTPStatus.OK, {"activity": store.activity_list(self._uid(), chat_id or None, limit)})
                return
            if path == "/api/tokens":
                if not self._uid():
                    self._json(HTTPStatus.OK, {"tokens": []})
                    return
                self._json(HTTPStatus.OK, {"tokens": store.token_list(self._uid() or "")})
                return
            if path == "/api/swarm/plan":
                q = parse_qs(urlsplit(self.path).query)
                chat_id = q.get("chat", [""])[0]
                if self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                self._json(HTTPStatus.OK, _project_shape(chat_id))
                return
            if path in {"/api/swarm/report.md", "/api/swarm/patches.diff", "/api/swarm/sarif", "/api/swarm/fix-prompt"}:
                chat_id = parse_qs(urlsplit(self.path).query).get("chat", [""])[0]
                if not valid_id(chat_id) or self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": "unknown chat"})
                    return
                if path.endswith("report.md"):
                    self._send_text("swarm-report.md", swarm_report_text(chat_id), "text/markdown; charset=utf-8")
                elif path.endswith("patches.diff"):
                    self._send_text("swarm-patches.diff", swarm_patches_text(chat_id), "text/plain; charset=utf-8")
                elif path.endswith("fix-prompt"):
                    self._send_text("fix-prompt.md", swarm_fix_prompt_text(chat_id), "text/markdown; charset=utf-8")
                else:
                    self._send_text("vigil.sarif", swarm_sarif_text(chat_id), "application/sarif+json; charset=utf-8")
                return
            if path == "/api/auth/providers":
                self._json(HTTPStatus.OK, {**auth.configured(), "email": True})
                return
            if path in {"/api/auth/google/start", "/api/auth/apple/start"}:
                vendor = "google" if "google" in path else "apple"
                if not auth.configured().get(vendor):
                    self._json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": f"{vendor.title()} sign-in is not set up yet."},
                    )
                    return
                base = self._base()
                state = auth.new_state()
                store.oauth_state_save(state)
                self._redirect(auth.start_url(vendor, base, state))
                return
            if path in {"/api/auth/google/callback", "/api/auth/apple/callback"}:
                self._oauth_callback("google" if "google" in path else "apple", {})
                return
            if path == "/api/swarm":
                chat_id = parse_qs(urlsplit(self.path).query).get("chat", [""])[0]
                if not valid_id(chat_id) or self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": "unknown chat"})
                    return
                state = store.swarm_state(chat_id)
                state["max_agents"] = swarm_cap()
                state["auto"] = _project_shape(chat_id)
                state["mcp_ready"] = _mcp_ready(self._uid())
                state["combined"] = bool((state.get("run") or {}).get("combined"))
                state["roster"] = _roster()
                state["roster_count"] = _roster_count()
                state["subagent_count"] = _subagent_count()
                state["skills"] = SKILLS
                state["solvers"] = _solvers(self._uid())
                state["floor"] = _agent_floor(state)
                self._json(HTTPStatus.OK, state)
                return
            if path == "/api/preflight":
                self._json(HTTPStatus.OK, preflight(self._uid(), wait=True))
                return
            match = re.fullmatch(r"/api/chats/([a-f0-9]{12})", path)
            if match:
                chat = self._owned_chat(match.group(1))
                if chat is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                else:
                    self._json(HTTPStatus.OK, chat)
                return
            match = re.fullmatch(r"/api/chats/([a-f0-9]{12})/(fixes\.diff|FIXES\.md|report\.md)", path)
            if match:
                if self._owned_chat(match.group(1)) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                self._download(match.group(1), match.group(2))
                return
            match = re.fullmatch(r"/api/chats/([a-f0-9]{12})/(scores|fix-prompt)", path)
            if match:
                chat = self._owned_chat(match.group(1))
                if chat is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                import scorecard as _scorecard  # noqa: PLC0415
                _scores = _scorecard.compute_scores(chat.get("findings") or [])
                if match.group(2) == "scores":
                    self._json(HTTPStatus.OK, _scores)
                else:
                    _prompt = _scorecard.build_fix_prompt(chat, _scores)
                    self._json(HTTPStatus.OK, {"prompt": _prompt, "chars": len(_prompt),
                                                "findings": _scores["total_findings"]})
                return
            self._static(path)
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._server_error(exc)

    def do_POST(self) -> None:  # noqa: N802
        _tok = contexts.set_current(None, False)
        try:
            self._do_POST()
        finally:
            contexts.CURRENT_USER_ID.reset(_tok[0])
            contexts.CURRENT_GUEST.reset(_tok[1])

    def _do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        try:
            if not self._rate_ok(360):
                self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Too many requests. Try again in a minute."})
                return
            is_callback = path in {"/api/auth/google/callback", "/api/auth/apple/callback"}
            if not is_callback and not self._same_origin():
                self._json(HTTPStatus.FORBIDDEN, {"error": "This request came from another site, so it was refused."})
                return
            is_upload = path.endswith("/upload")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if not is_upload and length > MAX_JSON_BODY:
                self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "The request body is larger than 1 MB."})
                return
            # Consume the body now. A route that answers without reading its
            # body would otherwise corrupt this keep-alive connection and the
            # next request on it would fail with a bad-request error.
            if not is_upload and not is_callback:
                self._raw_body = self._read_raw_body(MAX_JSON_BODY)
            if path in {"/api/auth/google/callback", "/api/auth/apple/callback"}:
                self._oauth_callback("google" if "google" in path else "apple", self._form())
                return
            if path in {"/api/auth/register", "/api/auth/login"}:
                self._email_auth("register" if path.endswith("register") else "login")
                return
            if path == "/api/agents/run":
                body = self._body()
                chat_id = str(body.get("chat_id") or "")
                if not valid_id(chat_id) or self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
                    return
                if not self._rate_user(12, 300, "agent-run"):
                    self._json(HTTPStatus.TOO_MANY_REQUESTS,
                               {"ok": False, "error": "Too many agent runs. Wait a few minutes."})
                    return
                result = agent_pipeline.start_pipeline(chat_id, user_id=self._uid())
                status = HTTPStatus.OK if result.get("ok") else HTTPStatus.CONFLICT
                self._json(status, result)
                return
            if path == "/api/report/enhance":
                body = self._body()
                chat_id = str(body.get("chat_id") or "")
                if not valid_id(chat_id) or self._owned_chat(chat_id) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
                    return
                if not self._rate_user(6, 300, "report-enhance"):
                    self._json(HTTPStatus.TOO_MANY_REQUESTS,
                               {"ok": False, "error": "Too many AI report requests. Wait a few minutes."})
                    return
                result = report_engine.enhance_with_ai(chat_id, self._uid())
                status = HTTPStatus.OK if result.get("ok") else HTTPStatus.BAD_REQUEST
                self._json(status, result)
                return
            if path == "/api/report/finding":
                self._report_finding()
                return
            if path == "/api/account/password":
                self._account_password()
                return
            if path == "/api/guest/leave":
                # Wave 20: a guest who leaves (tab pagehide beacon) loses
                # everything at once — chats, uploads, run dirs, activity
                # rows — and the visitor cookie is expired so the next
                # visit starts as a brand-new guest who can see none of it.
                # Signed-in accounts calling this get a harmless ok.
                _leave_uid = self._uid()
                _was_guest = contexts.is_guest_user(_leave_uid)
                if _was_guest:
                    for _s in chat_summaries(_leave_uid):
                        _cid = _s.get("id")
                        if not _cid:
                            continue
                        stop_scan(_cid)
                        _kill_swarm(_cid)
                        chat_path(_cid, _leave_uid).unlink(missing_ok=True)
                        shutil.rmtree(_chat_sources(_cid, _leave_uid), ignore_errors=True)
                        shutil.rmtree(SWARM_DIR / _cid, ignore_errors=True)
                        store.init()
                        with store._LOCK, store.conn() as db:  # noqa: SLF001
                            for _tbl in ("swarm_runs", "swarm_agents", "swarm_tasks", "swarm_findings"):
                                db.execute(f"DELETE FROM {_tbl} WHERE chat_id = ?", (_cid,))
                            db.execute("DELETE FROM activity WHERE chat_id = ?", (_cid,))
                    try:
                        with store._LOCK, store.conn() as db:  # noqa: SLF001
                            db.execute("DELETE FROM activity WHERE user_id = ?", (_leave_uid,))
                    except Exception:  # noqa: BLE001
                        pass
                    _CHAT_SUMMARY_CACHE["at"] = 0.0
                    contexts.GUESTS.discard(_leave_uid)
                self._json(
                    HTTPStatus.OK,
                    {"ok": True, "guest_wiped": _was_guest},
                    cookies=[self._cookie_header(VISITOR_COOKIE, "", 0)] if _was_guest else None,
                )
                return
            if path == "/api/auth/logout":
                store.drop_session(self._cookie(SESSION_COOKIE))
                self._json(
                    HTTPStatus.OK,
                    {"ok": True, "user": None},
                    cookies=[self._cookie_header(SESSION_COOKIE, "", 0)],
                )
                return
            if path == "/api/v1/scan":
                user = self._bearer_user()
                if user is None:
                    self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Use a valid bearer token."})
                    return
                body = self._body()
                chat_id = str(body.get("chat_id") or "")
                if load_chat(chat_id, user["id"]) is None:
                    self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
                    return
                result = _launch_swarm(
                    chat_id, body.get("size") or 0, str(body.get("connector_id") or ""),
                    str(body.get("instruction") or ""), requeue=True,
                )
                if result.get("ok"):
                    store.activity_add(user["id"], chat_id, "api", "Scan started from the API token.")
                self._json(HTTPStatus.OK if result.get("ok") else HTTPStatus.BAD_REQUEST, result)
                return
            if path == "/api/rating":
                user = self._user()
                if user is None:
                    self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
                    return
                try:
                    stars = int(self._body().get("stars") or 0)
                except (TypeError, ValueError):
                    stars = 0
                if stars < 1 or stars > 5:
                    self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Pick a whole number from 1 to 5."})
                    return
                store.rate(user["id"], stars)
                fresh = self._user()
                payload = me_payload(fresh)
                payload.update({"ok": True, "stars": stars, "stats": store.stats()})
                self._json(HTTPStatus.OK, payload)
                return
            if path == "/api/rating/dismiss":
                user = self._user()
                store.dismiss_rating(user["id"] if user else None)
                self._json(HTTPStatus.OK, {"ok": True, **me_payload(self._user())})
                return
            if path == "/api/account/delete":
                user = self._user()
                if user is None:
                    self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
                    return
                if not self._rate_user(5, 3600, "account-delete"):
                    self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many account requests. Wait a while."})
                    return
                body = self._body()
                if str(body.get("confirm") or "") != "DELETE":
                    self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Type DELETE to confirm account deletion."})
                    return
                if not self._step_up():
                    return
                _delete_account_data(user["id"])
                store.delete_account(user["id"])
                self._json(
                    HTTPStatus.OK,
                    {"ok": True, "user": None},
                    cookies=[self._cookie_header(SESSION_COOKIE, "", 0)],
                )
                return
            if path == "/api/tokens":
                uid = self._uid()
                if not uid:
                    self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
                    return
                if not self._rate_user(10, 60, "tokens"):
                    self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many token changes. Wait a minute."})
                    return
                if not self._step_up():
                    return
                made = store.token_create(uid, str(self._body().get("name") or "CI token")[:60])
                store.activity_add(uid, "", "token", f"Created API token {made['name']}.")
                self._json(HTTPStatus.OK, {"ok": True, "token": made, "tokens": store.token_list(uid)})
                return
            if path == "/api/tokens/revoke":
                uid = self._uid()
                if not uid:
                    self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
                    return
                if not self._rate_user(20, 60, "tokens"):
                    self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many token changes. Wait a minute."})
                    return
                if not self._step_up():
                    return
                tid = str(self._body().get("id") or "")
                ok = store.token_revoke(uid, tid)
                self._json(HTTPStatus.OK, {"ok": ok, "tokens": store.token_list(uid)})
                return
            if path == "/api/security/twofa/setup":
                self._twofa_setup()
                return
            if path == "/api/security/twofa/enable":
                self._twofa_enable()
                return
            if path == "/api/security/twofa/disable":
                self._twofa_disable()
                return
            if path == "/api/security/settings":
                self._security_settings()
                return
            if path == "/api/security/alerts/read":
                self._alerts_read()
                return
            if path == "/api/swarm/start":
                self._start_swarm()
                return
            if path == "/api/swarm/stop":
                self._stop_swarm()
                return
            if path == "/api/swarm/fix":
                self._apply_fix()
                return
            if path == "/api/autopilot":
                self._autopilot_save()
                return
            if path == "/api/connectors":
                self._connector_add()
                return
            if path == "/api/backend/supabase":
                self._supabase_save()
                return
            if path == "/api/backend/supabase/test":
                self._supabase_test()
                return
            if path == "/api/backend/supabase/sync":
                self._supabase_sync()
                return
            if path == "/api/connectors/test":
                self._connector_test()
                return
            if path == "/api/connectors/run":
                self._connector_run()
                return
            if path == "/api/target-creds":
                self._target_creds_save()
                return
            if path == "/api/target-creds/delete":
                self._target_creds_delete()
                return
            if path == "/api/connectors/delete":
                self._connector_delete()
                return
            if path == "/api/cloud/sync":
                chat = self._owned_chat(str(self._body().get("chat_id") or ""))
                if chat is None:
                    self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
                    return
                if contexts.is_guest_user(str(chat.get("owner_id") or "")):
                    self._json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Guest data is never saved or synced. Sign in to use cloud sync."})
                    return
                result = cloud.sync_source(chat["id"], _chat_sources(chat["id"], str(chat.get("owner_id") or "")))
                self._json(HTTPStatus.OK, result)
                return
            if path == "/api/chats":
                uid = self._uid()
                if not uid:
                    self._json(HTTPStatus.UNAUTHORIZED, {"error": "Open the app first."})
                    return
                mine = [c for c in chat_summaries(uid) if c.get("id")]
                if len(mine) >= MAX_CHATS_PER_USER:
                    self._json(HTTPStatus.TOO_MANY_REQUESTS, {
                        "error": f"This account has {len(mine)} chats, the limit. Delete old chats first.",
                    })
                    return
                body = self._body()
                title = str(body.get("title") or "").strip()[:80] or "New scan"
                _focus_raw = str(body.get("focus") or "").strip().lower()
                _focus = _focus_raw if _focus_raw in agent_pipeline.FOCUS_IDS else None
                if _focus == "merge":
                    _focus = None  # Merge — Overall is the full pipeline
                _idea_raw = body.get("idea") if isinstance(body.get("idea"), dict) else {}
                _idea = {k: str(_idea_raw.get(k) or "").strip()[:limit]
                         for k, limit in (("name", 60), ("problem", 400), ("audience", 240),
                                          ("monetisation", 240), ("competitors", 300),
                                          ("differentiation", 300), ("purpose", 300),
                                          ("priority", 300))}
                _idea = {k: v for k, v in _idea.items() if v} or None
                chat = new_chat(title=title, owner_id=uid, focus=_focus, idea=_idea)
                store.activity_add(uid, chat["id"], "chat", "New scan chat created.")
                self._json(HTTPStatus.OK, chat)
                return
            if path == "/api/settings":
                self._save_settings()
                return
            if path == "/api/engine/install":
                user = self._user()
                if user is None:
                    self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Sign in first."})
                    return
                if not self._rate_user(1, 600, "engine-install"):
                    self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "The engine install can run once every 10 minutes."})
                    return
                if not self._step_up():
                    return
                install_engine()
                self._json(HTTPStatus.OK, preflight(self._uid(), wait=True))
                return
            if path == "/api/provider/test":
                self._test_provider()
                return
            match = re.fullmatch(r"/api/chats/([a-f0-9]{12})/(upload|message|stop|rename)", path)
            if match:
                chat_id, action = match.group(1), match.group(2)
                chat = self._owned_chat(chat_id)
                if chat is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                if action == "upload":
                    self._upload(chat)
                elif action == "message":
                    self._message(chat)
                elif action == "stop":
                    self._json(HTTPStatus.OK, {"ok": stop_scan(chat_id), "chat": self._owned_chat(chat_id)})
                else:
                    self._rename(chat)
                return
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._server_error(exc)

    def do_PATCH(self) -> None:  # noqa: N802
        self.do_POST()

    def do_DELETE(self) -> None:  # noqa: N802
        _tok = contexts.set_current(None, False)
        try:
            self._do_DELETE()
        finally:
            contexts.CURRENT_USER_ID.reset(_tok[0])
            contexts.CURRENT_GUEST.reset(_tok[1])

    def _do_DELETE(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        self._raw_body = self._read_raw_body(MAX_JSON_BODY)
        # Its own bucket: sharing "http:all" with GET/POST would let ordinary
        # page polling (limit 1800/min) lock out deletions after 120 requests.
        if not self._rate_ok(120, 60, "delete"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Too many requests. Try again in a minute."})
            return
        if not self._same_origin():
            self._json(HTTPStatus.FORBIDDEN, {"error": "This request came from another site, so it was refused."})
            return
        if not self._step_up():
            return
        match = re.fullmatch(r"/api/chats/([a-f0-9]{12})", path)
        if not match:
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
            return
        chat_id = match.group(1)
        uid = self._uid()
        if self._owned_chat(chat_id) is None:
            self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "unknown chat"})
            return
        stop_scan(chat_id)
        _kill_swarm(chat_id)
        chat_path(chat_id, uid).unlink(missing_ok=True)
        shutil.rmtree(_chat_sources(chat_id, uid), ignore_errors=True)
        _maybe_drop_guest(uid)
        shutil.rmtree(SWARM_DIR / chat_id, ignore_errors=True)
        store.init()
        store.autopilot_delete(chat_id)
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            for table in ("swarm_runs", "swarm_agents", "swarm_tasks", "swarm_findings"):
                db.execute(f"DELETE FROM {table} WHERE chat_id = ?", (chat_id,))
            db.execute("DELETE FROM activity WHERE chat_id = ?", (chat_id,))
        _CHAT_SUMMARY_CACHE["at"] = 0.0
        store.activity_add(uid, "", "chat", "A scan chat and its files were deleted.")
        self._json(HTTPStatus.OK, {"ok": True, "chats": chat_summaries(uid)})

    # -- handlers
    def _supabase_save(self) -> None:
        """Save or clear this account's own Supabase backend configuration."""
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._rate_user(20, 60, "supabase-save"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many changes. Wait a minute."})
            return
        if not self._step_up():
            return
        ok, why = supabase_backend.save_config(uid, self._body())
        store.activity_add(uid, "", "backend",
                           "Supabase backend updated." if ok else "Supabase backend change refused.")
        self._json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
                   {"ok": ok, "detail": why, "status": supabase_backend.public_status(uid)})

    def _supabase_test(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "detail": "Open the app first."})
            return
        if not self._rate_user(10, 60, "supabase-test"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "detail": "Too many tests. Wait a minute."})
            return
        if not self._step_up():
            return
        self._json(HTTPStatus.OK, supabase_backend.test_connection(uid))

    def _supabase_sync(self) -> None:
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Open the app first."})
            return
        if not self._rate_user(6, 300, "supabase-sync"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many syncs. Wait a few minutes."})
            return
        if not self._step_up():
            return
        result = supabase_backend.sync_account(uid)
        store.activity_add(uid, "", "backend",
                           "Supabase sync finished." if result.get("ok") else "Supabase sync failed.")
        self._json(HTTPStatus.OK if result.get("ok") else HTTPStatus.BAD_REQUEST, result)

    def _save_settings(self) -> None:
        """Save the AI key and model for the signed-in account only."""
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "Open the app first."})
            return
        if not self._rate_user(20, 60, "settings"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Too many settings changes. Wait a minute."})
            return
        if not self._step_up():
            return
        body = self._body()
        pid = str(body.get("provider") or "").strip()
        if pid not in PROVIDER_BY_ID:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "unknown provider"})
            return
        model = str(body.get("model") or "").strip() or PROVIDER_BY_ID[pid]["default_model"]
        api_key = body.get("api_key")
        if api_key is not None and len(str(api_key)) > 1000:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "The API key is too long."})
            return
        remove_key = bool(body.get("remove_key"))
        if len(model) > 200:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "The model name is too long."})
            return
        api_base = str(body.get("api_base") or "").strip()[:500]
        settings = load_settings(uid)
        entry = settings["providers"].get(pid) or {}
        entry["model"] = model
        if remove_key:
            entry.pop("api_key", None)
        elif api_key is not None and str(api_key).strip():
            entry["api_key"] = str(api_key).strip()
        # Only a local server needs a base URL. Saving one on a cloud provider
        # would send its key to the wrong host, so it is refused outright.
        if api_base and not PROVIDER_BY_ID[pid].get("needs_base"):
            self._json(HTTPStatus.BAD_REQUEST,
                       {"error": "This provider does not use a custom base URL. Its key always goes to the provider's own endpoint."})
            return
        if PROVIDER_BY_ID[pid].get("needs_base"):
            if api_base:
                if not re.match(r"^https?://[A-Za-z0-9.\-:/\[\]_]+$", api_base):
                    self._json(HTTPStatus.BAD_REQUEST, {"error": "The base URL must start with http:// or https:// and hold no spaces."})
                    return
                ok_url, why = safe_provider_base(api_base, PROVIDER_BY_ID[pid]["kind"])
                if not ok_url:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": why})
                    return
            entry["api_base"] = api_base
        else:
            entry.pop("api_base", None)
        settings["providers"][pid] = entry
        settings["active"] = pid
        mode = str(body.get("scan_mode") or "").strip()
        if mode in {"quick", "standard", "deep"}:
            settings["scan_mode"] = mode
        engine = str(body.get("engine") or "").strip()
        if engine in {"auto", "host", "local"}:
            settings["engine"] = engine
        power = str(body.get("power") or "").strip()
        if power in {"saver", "balanced", "max"}:
            settings["power"] = power
        try:
            budget = float(body.get("max_budget"))
            if 0 < budget <= 100_000:
                settings["max_budget"] = budget
        except (TypeError, ValueError):
            pass
        store.settings_set(uid, settings)
        store.activity_add(uid, "", "provider", f"Saved AI provider {pid} for this account.")
        self._json(
            HTTPStatus.OK,
            {"settings": public_settings(uid), "preflight": preflight(uid, wait=True)},
        )

    def _test_provider(self) -> None:
        """Send one small request so the user knows the key works."""
        uid = self._uid()
        if not uid:
            self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "detail": "Open the app first."})
            return
        if not self._rate_user(10, 60, "provider-test"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "detail": "Too many connection tests. Wait a minute."})
            return
        if not self._step_up():
            return
        body = self._body()
        pid = str(body.get("provider") or "").strip()
        if pid not in PROVIDER_BY_ID:
            self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "detail": "unknown provider"})
            return
        provider = PROVIDER_BY_ID[pid]
        model = str(body.get("model") or "").strip() or provider["default_model"]
        prefix = provider["prefix"]
        model_id = model if (not prefix or model.startswith(prefix)) else prefix + model
        typed = str(body.get("api_key") or "").strip()
        saved = (load_settings(uid).get("providers", {}).get(pid) or {})
        api_key = typed or saved.get("api_key") or None
        api_base = str(body.get("api_base") or saved.get("api_base") or "").strip() or None
        if provider.get("needs_key") and not api_key:
            self._json(HTTPStatus.OK, {"ok": False, "detail": "Add an API key first."})
            return
        if provider["kind"] != "local":
            api_base = None
        if api_base:
            ok_url, why = safe_provider_base(api_base, provider["kind"])
            if not ok_url:
                self._json(HTTPStatus.OK, {"ok": False, "detail": why})
                return

        # The LiteLLM client lives in the Strix interpreter, not in the one that
        # runs this small server, so the check runs in a child process.
        python = python_binary() or "python3"
        env = dict(os.environ)
        env.update({
            "STRIX_TEST_MODEL": model_id,
            "STRIX_TEST_KEY": api_key or "",
            "STRIX_TEST_BASE": api_base or "",
        })
        env.pop("LLM_API_BASE", None)
        try:
            probe = subprocess.run(
                [python, str(APP_DIR / "provider_test.py")],
                capture_output=True, text=True, timeout=90, check=False, env=env,
            )
            line = (probe.stdout or "").strip().splitlines()
            result = json.loads(line[-1]) if line else {}
            if not isinstance(result, dict) or "ok" not in result:
                result = {
                    "ok": False,
                    "detail": (probe.stderr or probe.stdout or "no answer").strip()[:400],
                }
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "detail": str(exc)[:400]}
        # Remember the connection status for this account so the settings
        # page can show whether the provider is actually reachable.
        try:
            settings = load_settings(uid)
            entry = settings["providers"].get(pid) or {}
            entry["last_test"] = {"ok": bool(result.get("ok")),
                                  "detail": str(result.get("detail") or "")[:200],
                                  "at": time.time()}
            settings["providers"][pid] = entry
            store.settings_set(uid, settings)
        except Exception:  # noqa: BLE001
            pass
        self._json(HTTPStatus.OK, result)

    def _rename(self, chat: dict) -> None:
        body = self._body()
        title = str(body.get("title") or "").strip()[:80]
        if title:
            chat["title"] = title
        if "target" in body:
            target, problem = clean_target(body.get("target"))
            if problem:
                self._json(HTTPStatus.BAD_REQUEST, {"error": problem})
                return
            chat["target"] = target
        save_chat(chat)
        self._json(HTTPStatus.OK, chat)

    def _message(self, chat: dict) -> None:
        body = self._body()
        text = str(body.get("text") or "").strip()
        target, problem = clean_target(body.get("target"))
        if problem:
            self._json(HTTPStatus.BAD_REQUEST, {"error": problem})
            return
        if not text:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "empty message"})
            return
        if target:
            chat["target"] = target
        chat.setdefault("messages", []).append(
            {"role": "user", "text": text, "ts": time.time(), "target": target or None}
        )
        save_chat(chat)

        result = start_scan(chat["id"], text, target or None)
        fresh = load_chat(chat["id"]) or chat
        if result.get("ok"):
            user = self._user()
            store.bump_use(user["id"] if user else None)
            store.activity_add(user["id"] if user else None, chat["id"], "scan", "Scan requested in chat.")
        if not result.get("ok"):
            reason = result.get("reason")
            if reason == "provider":
                note = (
                    "I need an AI provider before I can start. Open Settings and pick one "
                    "(or a local server such as Ollama), then send your message again."
                )
            elif reason == "target":
                note = (
                    "Attach the source code first, or type a URL, domain or IP as the target."
                )
            elif reason == "no-uv":
                note = (
                    "The engine is not installed yet. Click Install in the setup panel, "
                    "then send your message again."
                )
            else:
                note = "The scan could not start."
            fresh.setdefault("messages", []).append(
                {"role": "agent", "text": note, "ts": time.time(), "kind": "hint"}
            )
            save_chat(fresh)
        self._json(HTTPStatus.OK, load_chat(chat["id"]))

    def _upload(self, chat: dict) -> None:
        if (chat.get("run") or {}).get("status") == "running":
            self._json(HTTPStatus.CONFLICT, {"error": "a scan is running"})
            return
        if not self._rate_user(30, 60, "upload"):
            self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Too many uploads. Wait a minute."})
            return
        raw_name = self.headers.get("X-Filename") or "upload.bin"
        full_name = unquote(raw_name)
        name = Path(full_name).name or "upload.bin"
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "empty upload"})
            return
        if length > MAX_UPLOAD:
            limit = MAX_UPLOAD // (1024**3)
            self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": f"file is larger than {limit} GB"})
            return
        tmp_dir = DATA_DIR / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        # Production guard: never start a giant upload the disk cannot hold.
        try:
            if shutil.disk_usage(tmp_dir).free < length:
                self._json(HTTPStatus.INSUFFICIENT_STORAGE,
                           {"error": "not enough disk space on the server for an upload this size"})
                return
        except OSError:
            pass
        tmp = tmp_dir / f"{chat['id']}-{uuid.uuid4().hex[:8]}-{name}"
        if not UPLOAD_SLOTS.acquire(blocking=False):
            self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "The upload queue is full. Try again in a moment."})
            return
        # Write the body straight to disk, one part at a time. A multi-GB
        # upload must never sit in memory, or the app slows for every user.
        remaining = length
        try:
            with tmp.open("wb") as out:
                while remaining > 0:
                    chunk = self.rfile.read(min(UPLOAD_CHUNK, remaining))
                    if not chunk:
                        break
                    out.write(chunk)
                    remaining -= len(chunk)
            if remaining:
                raise ValueError(f"the upload stopped {remaining} bytes short")
            dest = _chat_sources(chat["id"], str(chat.get("owner_id") or chat.get("user_id") or ""))
            added = extract_upload(tmp, dest, full_name or name)
        except Exception as exc:  # noqa: BLE001
            self._json(HTTPStatus.BAD_REQUEST, {"error": f"could not unpack {name}: {exc}"})
            return
        finally:
            tmp.unlink(missing_ok=True)
            UPLOAD_SLOTS.release()
        add_source_files(chat, added)
        if not chat.get("target"):
            chat["target"] = chat["source"]["path"]
        source = chat["source"] or {}
        blocked = added.get("blocked") or []
        warnings = added.get("warnings") or []
        text = f"Added {name}. The workspace now holds {source.get('files', 0)} file(s)."
        if int(added.get("files") or 0) == 0 and not blocked:
            text = f"{name} held no usable file, so nothing was added."
        if blocked:
            text += (f" Blocked {len(blocked)} unsafe file(s): "
                     + "; ".join(f"{b.get('path')} ({b.get('reason')})" for b in blocked[:6])
                     + (" …" if len(blocked) > 6 else "") + ".")
        if warnings:
            text += (f" Warning: {len(warnings)} file(s) hold active HTML/SVG markup and are kept as text, "
                     "never served or run: " + "; ".join(str(w.get("path")) for w in warnings[:5]) + ".")
        uid = self._uid()
        leak = leakguard.inspect(uid or "", chat["id"], dest)
        if leak.get("revoked_keys") or leak.get("revoked_tokens"):
            bits = [f"saved {k['provider']} key {k['key']} from {k['path']}:{k['line']}" for k in leak.get("revoked_keys") or []]
            bits += [f"API token {t['name']} ({t['prefix']}…) from {t['path']}:{t['line']}" for t in leak.get("revoked_tokens") or []]
            text += " SECURITY: a leaked key was found in the upload and revoked at once: " + "; ".join(bits[:6]) + ". Open Security for the reason and next steps."
        elif leak.get("alerts"):
            text += f" Security check made {leak['alerts']} warning(s). Open Security to see them."
        chat.setdefault("messages", []).append(
            {"role": "system", "text": text[:4000], "ts": time.time()}
        )
        save_chat(chat)
        user = self._user()
        store.bump_use(user["id"] if user else None)
        store.activity_add(user["id"] if user else None, chat["id"], "upload", text[:500])
        if cloud.configured() and not contexts.is_guest():
            threading.Thread(
                target=cloud.sync_source, args=(chat["id"], dest), name=f"cloud-{chat['id'][:6]}", daemon=True
            ).start()
        # Upload starts the scan on its own: the moment source code lands in
        # the workspace the agents begin, and the 24/7 schedule is armed so
        # passes keep coming without anyone watching.
        auto_note = ""
        if int(added.get("files") or 0) > 0:
            try:
                store.autopilot_set(
                    chat["id"], enabled=True, interval_min=60, size=0,
                    instruction="Autonomous white hat sweep: find every vulnerability, loophole, bug and security hole, then propose fixes.",
                    connector_id="", skill="general",
                )
            except Exception:  # noqa: BLE001
                pass
            try:
                result = start_scan(
                    chat["id"],
                    "Full autonomous security sweep of the uploaded code. Find every vulnerability, "
                    "loophole, bug, error and security hole. Rank by severity, prove each finding, "
                    "and propose the exact fix.",
                    None,
                )
                if result.get("ok"):
                    auto_note = " A full security sweep has already started."
                else:
                    reason = str(result.get("reason") or "")
                    auto_note = (
                        " The sweep is queued and will start when the engine is ready."
                        if reason in {"no-uv", "provider"} else ""
                    )
            except Exception as exc:  # noqa: BLE001
                auto_note = f" The sweep could not start right now: {exc}"
        if auto_note:
            fresh = load_chat(chat["id"]) or chat
            fresh.setdefault("messages", []).append(
                {"role": "system", "text": auto_note.strip(), "ts": time.time()}
            )
            save_chat(fresh)
            chat = fresh
        self._json(HTTPStatus.OK, chat)

    # -- static
    def _send_text(self, filename: str, text: str, ctype: str = "text/plain; charset=utf-8",
                   inline: bool = False) -> None:
        body = (text or "").encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        kind = "inline" if inline else "attachment"
        self.send_header("Content-Disposition", f'{kind}; filename="{filename}"')
        self._security_headers(html=ctype.startswith("text/html"))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _download(self, chat_id: str, name: str) -> None:
        """Send a report or patch file from the run that belongs to this chat."""
        chat = load_chat(chat_id, self._uid())
        if chat is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "no run for this chat"})
            return
        if name not in {"fixes.diff", "FIXES.md", "report.md"}:
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown file"})
            return
        run_name = str((chat.get("run") or {}).get("run_name") or "")
        if re.fullmatch(r"[A-Za-z0-9._-]{1,160}", run_name) and run_name not in {".", ".."}:
            runs_base = _runs_base(str(chat.get("owner_id") or ""))
            run_dir = (runs_base / run_name).resolve()
            if runs_base.resolve() in run_dir.parents:
                path = run_dir / name
                if path.is_file():
                    self._send_text(name, path.read_text(encoding="utf-8", errors="replace"))
                    return
        # Pipeline-only runs (incl. focused crew scans) keep their report
        # under reports/<chat_id>/report.md instead of an engine run dir.
        if name == "report.md":
            try:
                reports_root = report_engine._reports_root()
            except Exception:  # noqa: BLE001
                reports_root = None
            if reports_root is not None:
                cand = (reports_root / chat_id / name).resolve()
                if reports_root.resolve() in cand.parents and cand.is_file():
                    self._send_text(name, cand.read_text(encoding="utf-8", errors="replace"))
                    return
        if not run_name:
            self._json(HTTPStatus.NOT_FOUND, {"error": "no run for this chat"})
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": f"{name} is not in this run"})

    def _static(self, path: str) -> None:
        rel = unquote(path).lstrip("/") or "index.html"
        if rel.endswith("/"):
            rel += "index.html"
        # Never answer a probe for a dotfile, env file, database or backup
        # with the app page. It gets a plain 404.
        parts = rel.split("/")
        if any(part.startswith(".") for part in parts) or rel.lower().endswith(
                (".db", ".sqlite", ".env", ".py", ".json", ".log", ".bak", ".map")):
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        root = STATIC_DIR.resolve()
        candidate = (root / rel).resolve()
        if root != candidate and root not in candidate.parents:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if not candidate.is_file():
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        entry = _static_entry(candidate)
        if entry is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not readable"})
            return
        etag, raw, packed, ctype = entry
        # Answer 304 on a repeat visit, so a second load sends no body at all.
        html = (ctype or "").startswith("text/html")
        # Wave 24: HTML documents count as page visits (assets do not);
        # pages always revalidate, other static assets cache for an hour.
        _cache = "no-cache" if html else "public, max-age=3600"
        _minted_vid = None
        if html:
            try:
                _vid_now = self._cookie(VISITOR_COOKIE)
                if not _vid_now:
                    _vid_now = uuid.uuid4().hex
                    _minted_vid = _vid_now
                store.note_visit(_vid_now, path)
                self._pending_vid = None  # already counted; stop _with_vid double-count
            except Exception:  # noqa: BLE001 - counting must never break serving
                _minted_vid = None
        if self.headers.get("If-None-Match") == etag:
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self._security_headers(html=html)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", _cache)
            if _minted_vid:
                self.send_header("Set-Cookie", self._cookie_header(VISITOR_COOKIE, _minted_vid))
            self.end_headers()
            return
        gzip_ok = "gzip" in (self.headers.get("Accept-Encoding") or "") and len(raw) > 1024
        body = packed if gzip_ok else raw
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self._security_headers(html=html)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", _cache)
        if _minted_vid:
            self.send_header("Set-Cookie", self._cookie_header(VISITOR_COOKIE, _minted_vid))
        if gzip_ok:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _prepare_runtime() -> None:
    """Create the data folders and database before the first request.

    The seeded starter workspace was removed by request: a fresh install
    starts empty and every assessment in the app is one its owner created.
    """
    for folder in (CHATS_DIR, SOURCES_DIR, SWARM_DIR):
        folder.mkdir(parents=True, exist_ok=True)
    store.init()
    prune_empty_chats()


_WSGI_BOOTED = False
_WSGI_LOCK = threading.Lock()


def _wsgi_boot() -> None:
    global _WSGI_BOOTED
    if _WSGI_BOOTED:
        return
    with _WSGI_LOCK:
        if _WSGI_BOOTED:
            return
        if os.environ.get("VERCEL"):
            # Vercel sits in front of the function and sets a clean X-Forwarded-For.
            os.environ.setdefault("SMARTOAI_TRUST_PROXY", "1")
        _prepare_runtime()
        _WSGI_BOOTED = True


def _wsgi_request(environ: dict, start_response):
    """Run one request through the real stdlib Handler, so Vercel (WSGI) and
    the normal server share the same routes, checks and security headers."""
    method = (environ.get("REQUEST_METHOD") or "GET").upper()
    raw_uri = environ.get("RAW_URI") or environ.get("REQUEST_URI") or ""
    if raw_uri:
        path = raw_uri
    else:
        path = quote(environ.get("PATH_INFO") or "/", safe="/:@!$&'()*+,;=-._~%")
        query = environ.get("QUERY_STRING") or ""
        if query and "?" not in path:
            path = f"{path}?{query}"
    headers = Message()
    for key, value in environ.items():
        if key.startswith("HTTP_") and value:
            name = "-".join(part.capitalize() for part in key[5:].split("_"))
            headers.add_header(name, str(value))
        elif key in {"CONTENT_TYPE", "CONTENT_LENGTH"} and value:
            headers.add_header(key.replace("_", "-").title(), str(value))
    handler = object.__new__(Handler)
    handler.command = method
    handler.path = path
    handler.request_version = "HTTP/1.1"
    handler.requestline = f"{method} {path} HTTP/1.1"
    handler.client_address = (str(environ.get("REMOTE_ADDR") or "127.0.0.1"), 0)
    handler.server = None
    handler.headers = headers
    handler.rfile = environ.get("wsgi.input") or io.BytesIO(b"")
    handler.wfile = io.BytesIO()
    handler.close_connection = True
    do = getattr(handler, f"do_{method}", None)
    if callable(do):
        do()
    else:
        handler.send_error(HTTPStatus.NOT_IMPLEMENTED, "Unsupported method")
    raw = handler.wfile.getvalue()
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        start_response("500 Internal Server Error", [("Content-Type", "text/plain")])
        return [b"Server error"]
    status = lines[0].split(b" ", 2)[1:]
    status_text = b" ".join(status).decode("latin-1") or "500 Internal Server Error"
    out_headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        key, sep, value = line.partition(b":")
        if sep:
            out_headers.append((key.decode("latin-1").strip(), value.decode("latin-1").strip()))
    start_response(status_text, out_headers)
    return [body]


def _wsgi_app(environ: dict, start_response):
    try:
        _wsgi_boot()
        return _wsgi_request(environ, start_response)
    except Exception as exc:  # noqa: BLE001
        detail = re.sub(r"(sk-[A-Za-z0-9_-]{6,}|vg_[A-Za-z0-9_-]{6,}|AKIA[0-9A-Z]{8,})",
                        lambda m: m.group(0)[:4] + "...", f"{type(exc).__name__}: {exc}")
        print(f"smartoai: wsgi request failed: {detail}", flush=True)
        payload = b'{"ok":false,"error":"Something went wrong on the server. Try again."}'
        start_response("500 Internal Server Error", [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(payload))),
            ("Cache-Control", "no-store"),
        ])
        return [payload]


# Vercel (and other WSGI hosts) look for a top-level ``app`` callable.
app = _wsgi_app


def main() -> None:
    parser = argparse.ArgumentParser(description="Smartoai.code app server (Apache-2.0, open-source foundation).")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--no-autopilot", action="store_true",
                        help="Do not start the 24/7 autopilot loop.")
    args = parser.parse_args()

    _prepare_runtime()

    if args.no_autopilot or env_value("AUTOPILOT") == "0":
        print("smartoai: autopilot is off for this start", flush=True)
    else:
        store.autopilot_resume()
        threading.Thread(target=autopilot_loop, name=AUTOPILOT_THREAD_NAME, daemon=True).start()
        print("smartoai: autopilot is on", flush=True)

    # Warm the setup checks before the first browser request, so the page opens
    # with the checks already in place.
    threading.Thread(target=lambda: preflight(None, wait=True), name="warmup", daemon=True).start()

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        request_queue_size = 2048

    httpd = Server((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f"smartoai: http://{args.host}:{args.port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
