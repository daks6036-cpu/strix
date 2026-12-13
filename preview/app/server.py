"""Strix Chat - a local app front end for the real Strix pentest engine.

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
import hashlib
import json
import mimetypes
import os
import re
import shutil
import signal
import subprocess
import tarfile
import threading
import time
import uuid
import zipfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

APP_DIR = Path(__file__).resolve().parent
ROOT = APP_DIR.parent.parent
STATIC_DIR = APP_DIR / "static"
LOCAL_ENGINE = APP_DIR / "local_engine.py"
DATA_DIR = APP_DIR / "data"
CHATS_DIR = DATA_DIR / "chats"
SOURCES_DIR = DATA_DIR / "sources"
SETTINGS_PATH = DATA_DIR / "settings.json"
RUNS_DIR = ROOT / "strix_runs"

MAX_UPLOAD = 8 * 1024 * 1024 * 1024  # 8 GiB per file
MAX_UNPACKED_FILES = 300_000
MAX_UNPACKED_BYTES = 16 * 1024 * 1024 * 1024  # stop a zip bomb at 16 GiB
UPLOAD_CHUNK = 1024 * 1024
SKIP_PARTS = {".git", "node_modules", "__MACOSX", ".venv", "venv", "dist", "build", ".next"}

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


def load_settings() -> dict:
    settings = _read_json(SETTINGS_PATH, {})
    if not isinstance(settings, dict):
        settings = {}
    settings.setdefault("active", None)
    settings.setdefault("providers", {})
    settings.setdefault("scan_mode", "quick")
    settings.setdefault("max_budget", 10)
    settings.setdefault("engine", "auto")
    return settings


def public_settings() -> dict:
    """Settings safe for the browser: keys are never sent back."""
    settings = load_settings()
    saved = {}
    for pid, entry in settings.get("providers", {}).items():
        if not isinstance(entry, dict):
            continue
        saved[pid] = {
            "model": entry.get("model") or "",
            "api_base": entry.get("api_base") or "",
            "has_key": bool(entry.get("api_key")),
        }
    return {
        "active": settings.get("active"),
        "providers": saved,
        "scan_mode": settings.get("scan_mode", "quick"),
        "max_budget": settings.get("max_budget", 10),
        "engine": settings.get("engine", "auto"),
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


def active_route() -> tuple[str, str, str | None, str | None] | None:
    """(model_id, provider_id, api_key, api_base) for the active provider."""
    settings = load_settings()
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


def chat_path(chat_id: str) -> Path:
    return CHATS_DIR / f"{chat_id}.json"


def valid_id(chat_id: str) -> bool:
    return bool(re.fullmatch(r"[a-f0-9]{12}", chat_id))


def load_chat(chat_id: str) -> dict | None:
    if not valid_id(chat_id):
        return None
    data = _read_json(chat_path(chat_id), None)
    return data if isinstance(data, dict) else None


def save_chat(chat: dict) -> None:
    chat["updated_at"] = time.time()
    _write_json(chat_path(chat["id"]), chat)


def chat_summaries() -> list[dict]:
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
                    "title": data.get("title") or "New scan",
                    "updated_at": data.get("updated_at") or 0,
                    "target": data.get("target") or (data.get("source") or {}).get("path"),
                    "files": int((data.get("source") or {}).get("files") or 0),
                    "status": run.get("status") or "idle",
                    "findings": len(data.get("findings") or []),
                }
            )
    items.sort(key=lambda item: item["updated_at"], reverse=True)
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
        path.unlink(missing_ok=True)
        shutil.rmtree(SOURCES_DIR / path.stem, ignore_errors=True)


def new_chat(title: str = "New scan") -> dict:
    chat = {
        "id": uuid.uuid4().hex[:12],
        "title": title,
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


def extract_upload(path: Path, dest: Path, name: str | None = None) -> dict:
    """Unpack an upload into the chat workspace.

    Returns the number of files and bytes written, so the caller can update the
    counters without a second walk of a very large tree.
    """
    dest.mkdir(parents=True, exist_ok=True)
    written = 0
    total = 0
    names: list[str] = []

    def take(name: str, size: int) -> bool:
        return written < MAX_UNPACKED_FILES and total + size <= MAX_UNPACKED_BYTES

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                rel = _safe_rel(info.filename)
                if not rel or info.is_dir() or not take(rel, info.file_size):
                    continue
                (dest / rel).parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, (dest / rel).open("wb") as out:
                    shutil.copyfileobj(src, out, UPLOAD_CHUNK)
                written += 1
                total += info.file_size
                if len(names) < 400:
                    names.append(rel)
        return {"files": written, "bytes": total, "names": names}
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
                with src, (dest / rel).open("wb") as out:
                    shutil.copyfileobj(src, out, UPLOAD_CHUNK)
                written += 1
                total += member.size
                if len(names) < 400:
                    names.append(rel)
        return {"files": written, "bytes": total, "names": names}
    # A plain file. A folder upload keeps its relative path, so the tree stays.
    rel = _safe_rel(name or path.name) or Path(name or path.name).name
    (dest / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(path), dest / rel)
    return {"files": 1, "bytes": (dest / rel).stat().st_size, "names": [rel]}


def refresh_source(chat: dict) -> None:
    """Add the files of one upload to the chat counters, with no second walk."""
    dest = SOURCES_DIR / chat["id"]
    source = chat.get("source") or {}
    files = [str(n) for n in (source.get("names") or [])]
    try:
        chat["source"] = {
            "path": str(dest.relative_to(ROOT)),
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
        "path": str((SOURCES_DIR / chat["id"]).relative_to(ROOT)),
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
        value = {"ok": False, "detail": "The Strix dependencies are not installed yet."}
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
                else "The Strix dependencies are missing or old. Click Install.",
            }
        except Exception:
            value = {"ok": False, "detail": "The host backend did not answer."}
    _HOST_CACHE.update({"at": now, "value": value})
    return value


def run_mode() -> str:
    """``sandbox``, ``host`` (full agent, no Docker) or ``local`` (fallback)."""
    if docker_check()["ok"]:
        return "sandbox"
    wanted = load_settings().get("engine", "auto")
    if wanted == "local":
        return "local"
    if host_check()["ok"]:
        return "host"
    return "local"


def _preflight_now() -> dict:
    route = active_route()
    mode = run_mode()
    engine_ok = python_binary() is not None and LOCAL_ENGINE.is_file() or engine_binary() is not None
    checks = [
        {
            "id": "engine",
            "label": "Strix engine",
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
                "host": "No Docker. The full Strix agent runs on this machine in an isolated "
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
_PREFLIGHT: dict = {"at": 0.0, "value": None, "busy": False}


def _refresh_preflight() -> None:
    if _PREFLIGHT["busy"]:
        return
    _PREFLIGHT["busy"] = True

    def worker() -> None:
        try:
            value = _preflight_now()
            _PREFLIGHT.update({"at": time.time(), "value": value})
        except Exception:  # noqa: BLE001
            pass
        finally:
            _PREFLIGHT["busy"] = False

    threading.Thread(target=worker, name="preflight", daemon=True).start()


def preflight(wait: bool = False) -> dict:
    """The cached setup state. A stale answer is still better than a wait."""
    cached = _PREFLIGHT["value"]
    fresh = cached is not None and time.time() - _PREFLIGHT["at"] < PREFLIGHT_TTL
    if fresh and not wait:
        return cached
    if cached is None or wait:
        value = _preflight_now()
        _PREFLIGHT.update({"at": time.time(), "value": value})
        return value
    _refresh_preflight()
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


def run_snapshot() -> set[str]:
    if not RUNS_DIR.is_dir():
        return set()
    return {p.name for p in RUNS_DIR.iterdir() if p.is_dir()}


def start_scan(chat_id: str, instruction: str, target: str | None) -> dict:
    chat = load_chat(chat_id)
    if chat is None:
        raise ValueError("unknown chat")
    if (chat.get("run") or {}).get("status") == "running":
        raise ValueError("a scan is already running in this chat")

    mode = run_mode()
    route = active_route()
    if route is None and mode != "local":
        return {"ok": False, "reason": "provider"}

    source = chat.get("source") or {}
    chosen = (target or "").strip() or source.get("path") or ""
    if not chosen:
        return {"ok": False, "reason": "target"}

    settings = load_settings()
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

    if mode in {"sandbox", "host"}:
        # A long file must not be judged from its first page.
        instruction = (
            instruction
            + "\n\nRead every file fully, including large files. If a tool shows only the"
            " start of a large file, read the rest in parts before you report."
        )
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
        cmd = [
            python, str(LOCAL_ENGINE),
            "--source", chosen,
            "--run-dir", str(RUNS_DIR / run_name),
            "--instruction", instruction,
        ]

    before = run_snapshot()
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
            _finish(chat_id, 1, f"could not start the engine: {exc}", None)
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
                _probe_run(chat_id, before)
        code = proc.wait()
        _probe_run(chat_id, before)
        with LOCK:
            LIVE.pop(chat_id, None)
        _finish(chat_id, code, None, before)

    threading.Thread(target=worker, name=f"scan-{chat_id}", daemon=True).start()
    return {"ok": True}


def _findings_sig(findings: list[dict]) -> tuple:
    """A cheap value that changes when a finding or its patch changes."""
    return tuple(
        (f.get("id"), f.get("severity"), f.get("fix_status"), len(f.get("fix_diff") or ""))
        for f in findings
    )


def _probe_run(chat_id: str, before: set[str]) -> None:
    """Find the run directory the engine created and copy its results in."""
    new_dirs = [p for p in run_snapshot() - before if (p and (RUNS_DIR / p).is_dir())]
    if not new_dirs:
        return
    newest = max((RUNS_DIR / name for name in new_dirs), key=lambda p: p.stat().st_mtime)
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


def _finish(chat_id: str, code: int, error: str | None, before: set[str] | None) -> None:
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
    etag = '"' + hashlib.sha1(raw).hexdigest()[:16] + '"'
    packed = gzip.compress(raw, 6) if len(raw) > 1024 else raw
    entry = (etag, raw, packed, ctype or "application/octet-stream")
    _STATIC_CACHE[key] = (stamp, *entry)
    return entry


class Handler(BaseHTTPRequestHandler):
    server_version = "StrixChat/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A002
        pass

    # -- helpers
    def _json(self, status: HTTPStatus | int, payload) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        # A big chat with many findings is sent many times while a scan runs.
        if len(body) > 1024 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            body = gzip.compress(body, 5)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    # -- routes
    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        try:
            if path == "/api/bootstrap":
                self._json(
                    HTTPStatus.OK,
                    {
                        "chats": chat_summaries(),
                        "settings": public_settings(),
                        "providers": PROVIDERS,
                        "preflight": preflight(),
                        "version": "preview",
                    },
                )
                return
            if path == "/api/preflight":
                self._json(HTTPStatus.OK, preflight(wait=True))
                return
            match = re.fullmatch(r"/api/chats/([a-f0-9]{12})", path)
            if match:
                chat = load_chat(match.group(1))
                if chat is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                else:
                    self._json(HTTPStatus.OK, chat)
                return
            match = re.fullmatch(r"/api/chats/([a-f0-9]{12})/(fixes\.diff|FIXES\.md|report\.md)", path)
            if match:
                self._download(match.group(1), match.group(2))
                return
            self._static(path)
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        try:
            if path == "/api/chats":
                prune_empty_chats()
                chat = new_chat()
                self._json(HTTPStatus.OK, chat)
                return
            if path == "/api/settings":
                self._save_settings()
                return
            if path == "/api/engine/install":
                install_engine()
                self._json(HTTPStatus.OK, preflight(wait=True))
                return
            if path == "/api/provider/test":
                self._test_provider()
                return
            match = re.fullmatch(r"/api/chats/([a-f0-9]{12})/(upload|message|stop|rename)", path)
            if match:
                chat_id, action = match.group(1), match.group(2)
                chat = load_chat(chat_id)
                if chat is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown chat"})
                    return
                if action == "upload":
                    self._upload(chat)
                elif action == "message":
                    self._message(chat)
                elif action == "stop":
                    self._json(HTTPStatus.OK, {"ok": stop_scan(chat_id), "chat": load_chat(chat_id)})
                else:
                    self._rename(chat)
                return
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    def do_PATCH(self) -> None:  # noqa: N802
        self.do_POST()

    def do_DELETE(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        match = re.fullmatch(r"/api/chats/([a-f0-9]{12})", path)
        if not match:
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
            return
        chat_id = match.group(1)
        stop_scan(chat_id)
        chat_path(chat_id).unlink(missing_ok=True)
        shutil.rmtree(SOURCES_DIR / chat_id, ignore_errors=True)
        self._json(HTTPStatus.OK, {"ok": True, "chats": chat_summaries()})

    # -- handlers
    def _save_settings(self) -> None:
        body = self._body()
        pid = str(body.get("provider") or "").strip()
        if pid not in PROVIDER_BY_ID:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "unknown provider"})
            return
        model = str(body.get("model") or "").strip() or PROVIDER_BY_ID[pid]["default_model"]
        api_key = body.get("api_key")
        api_base = str(body.get("api_base") or "").strip()
        settings = load_settings()
        entry = settings["providers"].get(pid) or {}
        entry["model"] = model
        if api_key is not None and str(api_key).strip():
            entry["api_key"] = str(api_key).strip()
        # Only a local server needs a base URL. Saving one on a cloud provider
        # would send its key to the wrong host.
        if PROVIDER_BY_ID[pid].get("needs_base"):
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
        try:
            budget = float(body.get("max_budget"))
            if budget > 0:
                settings["max_budget"] = budget
        except (TypeError, ValueError):
            pass
        _write_json(SETTINGS_PATH, settings)
        self._json(
            HTTPStatus.OK,
            {"settings": public_settings(), "preflight": preflight(wait=True)},
        )

    def _test_provider(self) -> None:
        """Send one small request so the user knows the key works."""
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
        saved = (load_settings().get("providers", {}).get(pid) or {})
        api_key = typed or saved.get("api_key") or None
        api_base = str(body.get("api_base") or saved.get("api_base") or "").strip() or None
        if provider.get("needs_key") and not api_key:
            self._json(HTTPStatus.OK, {"ok": False, "detail": "Add an API key first."})
            return
        if provider["kind"] != "local":
            api_base = None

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
        self._json(HTTPStatus.OK, result)

    def _rename(self, chat: dict) -> None:
        body = self._body()
        title = str(body.get("title") or "").strip()[:80]
        if title:
            chat["title"] = title
        if "target" in body:
            chat["target"] = str(body.get("target") or "").strip()
        save_chat(chat)
        self._json(HTTPStatus.OK, chat)

    def _message(self, chat: dict) -> None:
        body = self._body()
        text = str(body.get("text") or "").strip()
        target = str(body.get("target") or "").strip()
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
        tmp = tmp_dir / f"{chat['id']}-{uuid.uuid4().hex[:8]}-{name}"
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
            dest = SOURCES_DIR / chat["id"]
            added = extract_upload(tmp, dest, full_name or name)
        except Exception as exc:  # noqa: BLE001
            self._json(HTTPStatus.BAD_REQUEST, {"error": f"could not unpack {name}: {exc}"})
            return
        finally:
            tmp.unlink(missing_ok=True)
        add_source_files(chat, added)
        if not chat.get("target"):
            chat["target"] = chat["source"]["path"]
        source = chat["source"] or {}
        text = f"Added {name}. The workspace now holds {source.get('files', 0)} file(s)."
        if int(added.get("files") or 0) == 0:
            text = f"{name} held no usable file, so nothing was added."
        chat.setdefault("messages", []).append(
            {"role": "system", "text": text, "ts": time.time()}
        )
        save_chat(chat)
        self._json(HTTPStatus.OK, chat)

    # -- static
    def _download(self, chat_id: str, name: str) -> None:
        """Send a report or patch file from the run that belongs to this chat."""
        chat = load_chat(chat_id)
        if chat is None or not chat.get("run") or not chat["run"].get("run_name"):
            self._json(HTTPStatus.NOT_FOUND, {"error": "no run for this chat"})
            return
        run_dir = RUNS_DIR / str(chat["run"]["run_name"])
        path = run_dir / name
        if not path.is_file():
            self._json(HTTPStatus.NOT_FOUND, {"error": f"{name} is not in this run"})
            return
        body = path.read_text(encoding="utf-8", errors="replace").encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _static(self, path: str) -> None:
        rel = unquote(path).lstrip("/") or "index.html"
        if rel.endswith("/"):
            rel += "index.html"
        root = STATIC_DIR.resolve()
        candidate = (root / rel).resolve()
        if root != candidate and root not in candidate.parents:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if not candidate.is_file():
            candidate = root / "index.html"
        if not candidate.is_file():
            self._json(HTTPStatus.NOT_FOUND, {"error": "not built"})
            return
        entry = _static_entry(candidate)
        if entry is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not readable"})
            return
        etag, raw, packed, ctype = entry
        # Answer 304 on a repeat visit, so a second load sends no body at all.
        if self.headers.get("If-None-Match") == etag:
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            return
        gzip_ok = "gzip" in (self.headers.get("Accept-Encoding") or "") and len(raw) > 1024
        body = packed if gzip_ok else raw
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-cache")
        if gzip_ok:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    parser = argparse.ArgumentParser(description="Strix Chat app server.")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()

    for folder in (CHATS_DIR, SOURCES_DIR):
        folder.mkdir(parents=True, exist_ok=True)
    prune_empty_chats()

    # Warm the setup checks before the first browser request, so the page opens
    # with the checks already in place.
    threading.Thread(target=lambda: preflight(wait=True), name="warmup", daemon=True).start()

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f"strix chat: http://{args.host}:{args.port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
