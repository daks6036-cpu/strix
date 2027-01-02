# SPDX-License-Identifier: Apache-2.0
"""Smartoai.code connectors - plug real AI coding agents, MCP servers and custom tools in.

Three kinds of connector, all real:

* ``agent`` - a command line AI coding agent (Claude Code, Codex, Antigravity
  and more, or any custom command). Smartoai.code runs it on a working copy of the
  chat source, so it can read and edit the code. Arguments are passed as a
  list, never through a shell.
* ``mcp`` - a Model Context Protocol server over stdio. Smartoai.code starts the
  server, lists its tools and calls them.
* ``http`` - any HTTP endpoint. Smartoai.code sends the task as JSON and reads the
  answer.

Secrets (environment values, tokens and header values) stay on this machine.
``public_connector`` removes them before the browser sees a row.

Each test and each run is recorded in ``connector_runs``. A connector that is
not installed is marked ``missing``; Smartoai.code never pretends it is ready.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from envcompat import env_value, runtime_data_dir

import store

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = runtime_data_dir(APP_DIR)
RUNS_DIR = DATA_DIR / "connectors" / "runs"
MAX_OUTPUT = 60_000
MAX_DETAIL = 500
SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next", "staged", "patched"}
ID_RE = re.compile(r"^[a-f0-9]{12}$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HEADER_KEY_RE = re.compile(r"^[A-Za-z0-9-]+$")

# The catalog. ``args`` is a list, so a prompt with quotes, spaces or shell
# symbols stays one argument. ``{prompt}`` is the task and ``{source}`` is the
# folder with the chat code. If ``{prompt}`` is not in ``args``, the prompt is
# sent on standard input.
PRESETS: list[dict] = [
    {
        "preset": "claude-code", "kind": "agent", "name": "Claude Code", "maker": "Anthropic",
        "description": "Anthropic's coding agent. It reads the code and edits the working copy.",
        "command": "claude", "args": ["-p", "{prompt}", "--output-format", "text", "--permission-mode", "acceptEdits"],
        "key_env": ["ANTHROPIC_API_KEY"],
        "version_args": ["--version"], "install": "npm install -g @anthropic-ai/claude-code",
        "auth": "Smartoai.code sends your API key as ANTHROPIC_API_KEY.",
        "docs": "https://code.claude.com/docs/en/headless",
    },
    {
        "preset": "codex", "kind": "agent", "name": "OpenAI Codex", "maker": "OpenAI",
        "description": "Codex CLI in non-interactive mode. It works in the working copy.",
        "command": "codex", "args": ["exec", "--skip-git-repo-check", "--sandbox", "workspace-write", "{prompt}"],
        "key_env": ["OPENAI_API_KEY"],
        "version_args": ["--version"], "install": "npm install -g @openai/codex",
        "auth": "Smartoai.code sends your API key as OPENAI_API_KEY.",
        "docs": "https://developers.openai.com/codex/cli/reference",
    },
    {
        "preset": "antigravity", "kind": "agent", "name": "Google Antigravity", "maker": "Google",
        "description": "Antigravity CLI in headless print mode. The command is agy.",
        "command": "agy", "alt_commands": ["antigravity"], "args": ["-p", "{prompt}", "--mode", "accept-edits"],
        "key_env": ["GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTIGRAVITY_API_KEY"],
        "version_args": ["--version"], "install": "Install Antigravity CLI from https://antigravity.google/docs/cli",
        "auth": "Smartoai.code sends your API key as GEMINI_API_KEY, GOOGLE_API_KEY and ANTIGRAVITY_API_KEY.",
        "docs": "https://antigravity.google/docs/cli/headless",
    },
    {
        "preset": "gemini-cli", "kind": "agent", "name": "Gemini CLI", "maker": "Google",
        "description": "Gemini CLI in non-interactive mode. It can edit files in the working copy.",
        "command": "gemini", "args": ["-p", "{prompt}", "--approval-mode", "auto_edit"],
        "key_env": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "version_args": ["--version"], "install": "npm install -g @google/gemini-cli",
        "auth": "Smartoai.code sends your API key as GEMINI_API_KEY and GOOGLE_API_KEY.",
        "docs": "https://geminicli.com/docs/cli/cli-reference",
    },
    {
        "preset": "cursor-agent", "kind": "agent", "name": "Cursor Agent", "maker": "Cursor",
        "description": "Cursor's command line agent in print mode.",
        "command": "cursor-agent", "alt_commands": ["agent"], "args": ["-p", "{prompt}", "--force"],
        "key_env": ["CURSOR_API_KEY"],
        "version_args": ["--version"], "install": "curl https://cursor.com/install -fsS | bash",
        "auth": "Smartoai.code sends your API key as CURSOR_API_KEY.",
        "docs": "https://cursor.com/docs/cli/reference/parameters",
    },
    {
        "preset": "copilot-cli", "kind": "agent", "name": "GitHub Copilot CLI", "maker": "GitHub",
        "description": "Copilot CLI in programmatic mode. It can use its tools on the working copy.",
        "command": "copilot", "args": ["-p", "{prompt}", "--allow-all-tools"],
        "key_env": ["GH_TOKEN", "GITHUB_TOKEN"],
        "version_args": ["--version"], "install": "npm install -g @github/copilot",
        "auth": "Smartoai.code sends your API key as GH_TOKEN and GITHUB_TOKEN.",
        "docs": "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-programmatic-reference",
    },
    {
        "preset": "opencode", "kind": "agent", "name": "OpenCode", "maker": "OpenCode",
        "description": "OpenCode in non-interactive run mode.",
        "command": "opencode", "args": ["run", "{prompt}"],
        "key_env": ["OPENCODE_API_KEY"], "key_optional": True,
        "version_args": ["--version"], "install": "npm install -g opencode-ai",
        "auth": "Smartoai.code sends your API key as OPENCODE_API_KEY. Add an environment line for your provider name too, for example OPENAI_API_KEY={api_key}.",
        "docs": "https://docs.opencode.ai/docs/cli/",
    },
    {
        "preset": "muse-code", "kind": "agent", "name": "Muse Code", "maker": "Meta",
        "description": "Meta's coding agent for the terminal and CI. Run one prompt to completion with muse exec.",
        "command": "muse", "args": ["exec", "--disable-approval", "{prompt}"],
        "key_env": ["META_API_KEY"], "key_optional": True,
        "version_args": ["--version"], "install": "curl -fsSL https://dev.meta.ai/install.sh | bash",
        "auth": "Smartoai.code sends your key as META_API_KEY, SMARTOAI_API_KEY and VIGIL_API_KEY.",
        "docs": "https://dev.meta.ai/docs/muse-code/extending",
    },
    {
        "preset": "aider", "kind": "agent", "name": "Aider", "maker": "Aider",
        "description": "Aider with one message. It edits files and makes no git commits.",
        "command": "aider", "args": ["--message", "{prompt}", "--yes-always", "--no-auto-commits", "--no-stream", "--no-pretty"],
        "key_env": ["OPENAI_API_KEY"],
        "version_args": ["--version"], "install": "python3 -m pip install aider-install && aider-install",
        "auth": "Smartoai.code sends your API key as OPENAI_API_KEY. For a Claude model, add an environment line: ANTHROPIC_API_KEY={api_key}.",
        "docs": "https://aider.chat/docs/",
    },
    {
        "preset": "goose", "kind": "agent", "name": "Goose", "maker": "Block",
        "description": "Goose in headless run mode.",
        "command": "goose", "args": ["run", "--text", "{prompt}", "--no-session", "--quiet"],
        "key_env": ["OPENAI_API_KEY"], "key_optional": True,
        "version_args": ["--version"], "install": "See https://goose-docs.ai/docs/getting-started/installation/",
        "auth": "Smartoai.code sends your API key as OPENAI_API_KEY. Add an environment line for another provider name, for example ANTHROPIC_API_KEY={api_key}.",
        "docs": "https://goose-docs.ai/",
    },
    {
        "preset": "amp", "kind": "agent", "name": "Amp", "maker": "Sourcegraph",
        "description": "Amp in execute mode.",
        "command": "amp", "args": ["-x", "{prompt}"],
        "key_env": ["AMP_API_KEY"],
        "version_args": ["--version"], "install": "npm install -g @sourcegraph/amp",
        "auth": "Smartoai.code sends your API key as AMP_API_KEY.",
        "docs": "https://ampcode.com/manual",
    },
    {
        "preset": "qwen-code", "kind": "agent", "name": "Qwen Code", "maker": "Alibaba",
        "description": "Qwen Code in non-interactive mode.",
        "command": "qwen", "args": ["-p", "{prompt}", "--approval-mode", "auto_edit"],
        "key_env": ["DASHSCOPE_API_KEY", "OPENAI_API_KEY"],
        "version_args": ["--version"], "install": "npm install -g @qwen-code/qwen-code",
        "auth": "Smartoai.code sends your API key as DASHSCOPE_API_KEY and OPENAI_API_KEY.",
        "docs": "https://github.com/QwenLM/qwen-code",
    },
    {
        "preset": "crush", "kind": "agent", "name": "Crush", "maker": "Charm",
        "description": "Crush in non-interactive run mode.",
        "command": "crush", "args": ["run", "--quiet", "{prompt}"],
        "key_env": [], "key_optional": True,
        "version_args": ["--version"], "install": "See https://github.com/charmbracelet/crush",
        "auth": "Smartoai.code sends your API key as SMARTOAI_API_KEY and VIGIL_API_KEY. Add an environment line for the name Crush wants, for example ANTHROPIC_API_KEY={api_key}.",
        "docs": "https://github.com/charmbracelet/crush",
    },
    # Database backends and custom HTTP services.
    {
        "preset": "supabase", "kind": "http", "name": "Supabase", "maker": "Supabase",
        "description": "Query your Supabase project database through its PostgREST REST API from agent passes.",
        "url": "https://YOUR-PROJECT-REF.supabase.co/rest/v1/YOUR_TABLE?select=*&limit=5",
        "auth": "Smartoai.code sends your key in the apikey and Authorization headers. Use the project's secret (service role) key; it stays server-side and is never shown again.",
        "docs": "https://supabase.com/docs/guides/api",
    },
    # Ready-made MCP plugins. They run over stdio and are started with npx, so
    # Node.js must be on the machine. Smartoai.code tests them for real; if npx or the
    # package is missing, the connector says so.
    {
        "preset": "mcp-filesystem", "kind": "mcp", "name": "MCP Filesystem", "maker": "Model Context Protocol",
        "description": "Read and edit files in the working copy through an MCP plugin. It can list, read, search and write files.",
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "{source}"],
        "key_env": [], "key_optional": True, "version_args": [], "install": "Install Node.js from https://nodejs.org",
        "auth": "This plugin needs no vendor key. Leave the key empty. Smartoai.code sends your key as SMARTOAI_API_KEY and VIGIL_API_KEY if you set one.",
        "docs": "https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem",
    },
    {
        "preset": "mcp-github", "kind": "mcp", "name": "MCP GitHub", "maker": "Model Context Protocol",
        "description": "Use GitHub tools through an MCP plugin: repositories, issues, pull requests and code search.",
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
        "key_env": ["GITHUB_PERSONAL_ACCESS_TOKEN"], "version_args": [],
        "install": "Install Node.js from https://nodejs.org",
        "auth": "Smartoai.code sends your key as GITHUB_PERSONAL_ACCESS_TOKEN and VIGIL_API_KEY. Use a GitHub token with only the scopes you need.",
        "docs": "https://github.com/modelcontextprotocol/servers/tree/main/src/github",
    },
    {
        "preset": "mcp-memory", "kind": "mcp", "name": "MCP Memory", "maker": "Model Context Protocol",
        "description": "A knowledge graph that lets agents keep notes across tasks, such as trust boundaries and data flows.",
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"],
        "key_env": [], "key_optional": True, "version_args": [], "install": "Install Node.js from https://nodejs.org",
        "auth": "This plugin needs no vendor key. Leave the key empty. Smartoai.code sends your key as SMARTOAI_API_KEY and VIGIL_API_KEY if you set one.",
        "docs": "https://github.com/modelcontextprotocol/servers/tree/main/src/memory",
    },
    {
        "preset": "mcp-thinking", "kind": "mcp", "name": "MCP Sequential Thinking", "maker": "Model Context Protocol",
        "description": "A structured step-by-step reasoning tool. It helps an agent plan a multi-step exploit or fix.",
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"],
        "key_env": [], "key_optional": True, "version_args": [], "install": "Install Node.js from https://nodejs.org",
        "auth": "This plugin needs no vendor key. Leave the key empty. Smartoai.code sends your key as SMARTOAI_API_KEY and VIGIL_API_KEY if you set one.",
        "docs": "https://github.com/modelcontextprotocol/servers/tree/main/src/sequentialthinking",
    },
    {
        "preset": "mcp-everything", "kind": "mcp", "name": "MCP Everything (free, no key)", "maker": "Model Context Protocol",
        "description": "A test server with echo, math and other sample tools. It needs no vendor key. Good to check an MCP setup.",
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-everything"],
        "key_env": [], "key_optional": True, "version_args": [],
        "install": "Install Node.js from https://nodejs.org",
        "auth": "Free. No vendor key is needed. The key field is optional.",
        "docs": "https://github.com/modelcontextprotocol/servers/tree/main/src/everything",
    },
    {
        "preset": "mcp-fetch", "kind": "mcp", "name": "MCP Fetch (free, no key)", "maker": "Model Context Protocol",
        "description": "Fetch a web page and turn it into Markdown for the agent. It needs no vendor key.",
        "command": "uvx", "args": ["mcp-server-fetch"],
        "key_env": [], "key_optional": True, "version_args": [],
        "install": "Install uv from https://docs.astral.sh/uv/",
        "auth": "Free. No vendor key is needed. The key field is optional.",
        "docs": "https://github.com/modelcontextprotocol/servers/tree/main/src/fetch",
    },
    {
        "preset": "mcp-playwright", "kind": "mcp", "name": "MCP Playwright (free, no key)", "maker": "Microsoft",
        "description": "Drive a real browser from the agent: open pages, click, fill forms and test a web app. No vendor key.",
        "command": "npx", "args": ["-y", "@playwright/mcp@latest", "--headless"],
        "key_env": [], "key_optional": True, "version_args": [],
        "install": "Install Node.js from https://nodejs.org, then run: npx playwright install chromium",
        "auth": "Free. No vendor key is needed. The key field is optional.",
        "docs": "https://github.com/microsoft/playwright-mcp",
    },
    {
        "preset": "mcp-context7", "kind": "mcp", "name": "MCP Context7 docs (free tier)", "maker": "Upstash",
        "description": "Look up current library and framework docs, so the agent does not guess an API. A free tier works without a key.",
        "command": "npx", "args": ["-y", "@upstash/context7-mcp"],
        "key_env": ["CONTEXT7_API_KEY"], "key_optional": True, "version_args": [],
        "install": "Install Node.js from https://nodejs.org",
        "auth": "A key is optional. Add a Context7 key for higher limits; Smartoai.code sends it as CONTEXT7_API_KEY.",
        "docs": "https://github.com/upstash/context7",
    },
    {
        "preset": "mcp-freebuff", "kind": "mcp", "name": "MCP Freebuff bridge (free)", "maker": "Freebuff community",
        "description": "Bridge to Freebuff Desktop and the Freebuff CLI on this machine. It can find projects, read threads, send a request and read files. Sign in to Freebuff first.",
        "command": "npx", "args": ["-y", "freebuff-mcp"],
        "key_env": [], "key_optional": True, "version_args": [],
        "install": "Install Freebuff from https://freebuff.com/cli or desktop, and sign in once.",
        "auth": "Free. Freebuff holds its own sign-in; no vendor key is needed here.",
        "docs": "https://github.com/Praket7/freebuff-mcp",
    },
]
PRESET_BY_ID = {item["preset"]: item for item in PRESETS}

KIND_LABEL = {"agent": "AI coding agent", "mcp": "MCP server", "http": "Custom HTTP connector"}


class ConnectorError(RuntimeError):
    """A connector problem with a message that is safe to show to the user."""


# ------------------------------------------------------------------ helpers


def valid_id(cid: str) -> bool:
    return bool(ID_RE.fullmatch(str(cid or "")))


def _clip(text: str, limit: int = MAX_OUTPUT) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... {len(text) - limit} more character(s) were cut."


def _parse_args(value) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    text = str(value or "").strip()
    if not text:
        return []
    try:
        return shlex.split(text)
    except ValueError as exc:
        raise ConnectorError(f"The arguments are not valid: {exc}") from exc


def _parse_env(value) -> dict[str, str]:
    if isinstance(value, dict):
        result = {}
        for key, val in value.items():
            key = str(key).strip()
            if not ENV_KEY_RE.fullmatch(key):
                raise ConnectorError(f"Environment name '{key}' is not valid. Use letters, numbers and _.")
            result[key] = str(val)
        return result
    result: dict[str, str] = {}
    for raw in str(value or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, val = line.partition("=")
        key = key.strip()
        if not sep or not ENV_KEY_RE.fullmatch(key):
            raise ConnectorError(f"Environment line '{line[:40]}' must look like KEY=value.")
        result[key] = val.strip()
    return result


def _parse_headers(value) -> dict[str, str]:
    if isinstance(value, dict):
        result = {}
        for key, val in value.items():
            key = str(key).strip()
            if not HEADER_KEY_RE.fullmatch(key):
                raise ConnectorError(f"Header name '{key}' is not valid.")
            result[key] = str(val)
        return result
    result: dict[str, str] = {}
    for raw in str(value or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, val = line.partition(":")
        key = key.strip()
        if not sep or not HEADER_KEY_RE.fullmatch(key):
            raise ConnectorError(f"Header line '{line[:40]}' must look like Name: value.")
        result[key] = val.strip()
    return result


def _int(value, default: int, low: int, high: int) -> int:
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        number = default
    return max(low, min(high, number))


def _secrets(cfg: dict) -> list[str]:
    values: list[str] = []
    env = cfg.get("env") or {}
    if isinstance(env, dict):
        values.extend(str(v) for v in env.values())
    token = str(cfg.get("token") or "")
    if token:
        values.append(token)
    api_key = str(cfg.get("api_key") or "")
    if api_key:
        values.append(api_key)
    headers = cfg.get("headers") or {}
    if isinstance(headers, dict):
        for key, val in headers.items():
            if key.lower() in {"authorization", "x-api-key", "api-key"} and val:
                values.append(str(val))
    return sorted({v for v in values if len(v) >= 4}, key=len, reverse=True)


def _redact(text: str, cfg: dict) -> str:
    text = str(text or "")
    for secret in _secrets(cfg):
        text = text.replace(secret, "***")
    return text


def _build_env(extra: dict | None, api_key: str | None = None,
               key_env: list[str] | None = None) -> dict[str, str]:
    """The environment for one connector process.

    The connector API key goes into the vendor's own names (``ANTHROPIC_API_KEY``
    and so on), into ``SMARTOAI_API_KEY`` and into the old ``VIGIL_API_KEY``
    alias. An environment value may hold
    ``{api_key}``, so an MCP server or a custom agent can get the key under the
    exact name it expects, for example ``GITHUB_TOKEN={api_key}``.
    """
    # Give the connector only the basics plus its own settings. The app's
    # private environment (S3 keys, public URL, database path and so on) stays
    # out of a third-party process.
    keep = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TMP", "TEMP",
            "SystemRoot", "ComSpec", "PATHEXT", "APPDATA", "LOCALAPPDATA", "USERPROFILE",
            "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")
    env = {name: os.environ[name] for name in keep if name in os.environ}
    env.update({"NO_COLOR": "1", "TERM": "dumb"})
    key = str(api_key or "")
    if key:
        for name in key_env or []:
            env[str(name)] = key
        env["SMARTOAI_API_KEY"] = key
        env["VIGIL_API_KEY"] = key
    for name, val in (extra or {}).items():
        env[str(name)] = str(val).replace("{api_key}", key)
    return env


def connector_key(row: dict) -> str:
    """The saved API key of a connector, or an empty string."""
    cfg = row.get("config") if isinstance(row, dict) else {}
    if not isinstance(cfg, dict):
        return ""
    return str(cfg.get("api_key") or cfg.get("token") or "").strip()


def key_optional(row: dict) -> bool:
    """True when this connector can run with no API key (free MCP servers)."""
    if not isinstance(row, dict):
        return False
    if row.get("kind") == "mcp":
        return True
    preset = _preset_for(row)
    return bool((preset or {}).get("key_optional"))


def connector_ready(row: dict) -> bool:
    """True when the connector has what it needs: a key, or no key needed."""
    return bool(connector_key(row)) or key_optional(row)


def key_env_names(row: dict) -> list[str]:
    preset = _preset_for(row)
    names = [str(n) for n in ((preset or {}).get("key_env") or [])]
    if row.get("kind") == "http":
        return ["Authorization: Bearer <key>"]
    return names + ["SMARTOAI_API_KEY", "VIGIL_API_KEY (old alias)"]


def _missing_key_message(row: dict) -> str:
    return (
        f"Add an API key for {row.get('name') or 'this connector'} first. "
        "Smartoai.code needs the key to run it."
    )


def resolve_command(cfg: dict, preset: dict | None) -> tuple[str | None, str]:
    """The full path of the connector command, or None and the first name."""
    wanted = str(cfg.get("command") or "").strip()
    if not wanted:
        wanted = str((preset or {}).get("command") or "").strip()
    if not wanted:
        return None, ""
    names = [wanted]
    if preset and wanted == preset.get("command"):
        names.extend(str(n) for n in preset.get("alt_commands") or [])
    for name in names:
        found = shutil.which(name)
        if found:
            return found, name
    return None, wanted


def _run_process(argv: list[str], cwd: Path, env: dict[str, str], input_text: str | None, timeout: int):
    """Run one process without a shell, with its own process group.

    Returns ``(returncode, stdout, stderr, timed_out)``.
    """
    try:
        proc = subprocess.Popen(
            argv, cwd=str(cwd), env=env,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise ConnectorError(f"The command '{argv[0]}' is not on this machine.") from exc
    except OSError as exc:
        raise ConnectorError(f"The command could not start: {exc}") from exc
    try:
        out, err = proc.communicate(input_text, timeout=timeout)
        return proc.returncode, out or "", err or "", False
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        out, err = proc.communicate()
        return 124, out or "", (err or "") + f"\nTimed out after {timeout} seconds.", True


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:  # noqa: BLE001
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    time.sleep(0.3)
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:  # noqa: BLE001
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass


# -------------------------------------------------------------------- rows


def _public(row, presets: dict | None = None) -> dict:
    # Rows can come from get_connector (parsed) or straight from SQLite (JSON
    # text). Accept both, or the list view would lose command, tools and URLs.
    raw_cfg = row["config"]
    if isinstance(raw_cfg, str):
        try:
            raw_cfg = json.loads(raw_cfg or "{}")
        except (TypeError, ValueError):
            raw_cfg = {}
    cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
    preset = (presets or PRESET_BY_ID).get(row["preset"]) or {}
    kind = row["kind"]
    raw_tools = row["tools"]
    if isinstance(raw_tools, str):
        try:
            raw_tools = json.loads(raw_tools or "[]")
        except (TypeError, ValueError):
            raw_tools = []
    tools = raw_tools if isinstance(raw_tools, list) else []
    env = cfg.get("env") or {}
    headers = cfg.get("headers") or {}
    return {
        "id": row["id"],
        "preset": row["preset"] or "",
        "name": row["name"],
        "kind": kind,
        "kind_label": KIND_LABEL.get(kind, kind),
        "description": row["description"] or "",
        "enabled": bool(row["enabled"]),
        "status": row["status"],
        "detail": row["detail"] or "",
        "tools": tools,
        "command": cfg.get("command") or "",
        "args": cfg.get("args") or [],
        "url": cfg.get("url") or "",
        "method": cfg.get("method") or "",
        "header_names": list(headers.keys()) if isinstance(headers, dict) else [],
        "env_keys": list(env.keys()) if isinstance(env, dict) else [],
        "has_secret": bool(env) or bool(cfg.get("api_key")) or bool(cfg.get("token")) or bool(cfg.get("headers")),
        "has_token": bool(cfg.get("token")),
        "has_key": bool(cfg.get("api_key") or cfg.get("token")),
        "key_optional": key_optional({**dict(row), "config": cfg}),
        "key_env": key_env_names({**dict(row), "config": cfg}) if isinstance(row, dict) else [],
        "timeout": int(cfg.get("timeout") or 180),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "last_used_at": row["last_used_at"],
        "install": preset.get("install") or "",
        "auth": preset.get("auth") or "",
        "docs": preset.get("docs") or "",
        "maker": preset.get("maker") or "",
    }


def _fetch_one(cid: str):
    if not valid_id(cid):
        return None
    with store.conn() as db:
        return db.execute("SELECT * FROM connectors WHERE id = ?", (cid,)).fetchone()


def get_connector(cid: str) -> dict | None:
    """Internal row for running code. It holds secrets. Never send it out."""
    row = _fetch_one(cid)
    if row is None:
        return None
    data = dict(row)
    try:
        data["config"] = json.loads(data.get("config") or "{}")
    except (TypeError, ValueError):
        data["config"] = {}
    if not isinstance(data["config"], dict):
        data["config"] = {}
    try:
        data["tools"] = json.loads(data.get("tools") or "[]")
    except (TypeError, ValueError):
        data["tools"] = []
    if not isinstance(data["tools"], list):
        data["tools"] = []
    return data


def list_connectors(owner_id: str | None = None) -> list[dict]:
    """List connectors. When ``owner_id`` is given, only that account's rows."""
    with store.conn() as db:
        if owner_id is None:
            rows = db.execute("SELECT * FROM connectors ORDER BY created_at DESC").fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM connectors WHERE owner_id = ? ORDER BY created_at DESC", (owner_id,)
            ).fetchall()
    return [_public(row) for row in rows]


def list_presets() -> list[dict]:
    return [
        {
            "preset": item["preset"], "kind": item["kind"], "name": item["name"],
            "maker": item.get("maker", ""), "description": item.get("description", ""),
            "command": item.get("command", ""), "args": item.get("args", []),
            "key_env": item.get("key_env", []),
            "key_optional": bool(item.get("key_optional")),
            "install": item.get("install", ""), "auth": item.get("auth", ""),
            "docs": item.get("docs", ""),
        }
        for item in PRESETS
    ]


def list_runs(limit: int = 12, owner_id: str | None = None) -> list[dict]:
    with store.conn() as db:
        if owner_id is None:
            rows = db.execute(
                "SELECT r.*, c.name AS connector_name, c.kind AS connector_kind"
                " FROM connector_runs r LEFT JOIN connectors c ON c.id = r.connector_id"
                " ORDER BY r.id DESC LIMIT ?", (min(max(int(limit), 1), 50),),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT r.*, c.name AS connector_name, c.kind AS connector_kind"
                " FROM connector_runs r LEFT JOIN connectors c ON c.id = r.connector_id"
                " WHERE r.owner_id = ? ORDER BY r.id DESC LIMIT ?",
                (owner_id, min(max(int(limit), 1), 50)),
            ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["ok"] = bool(item.get("ok"))
        item["output"] = _clip(item.get("output") or "", 2500)
        item["error"] = _clip(item.get("error") or "", 600)
        items.append(item)
    return items


def _log_run(cid: str, chat_id: str | None, action: str, ok: bool, duration: float,
             output: str, error: str) -> None:
    now = time.time()
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        owner = db.execute("SELECT owner_id FROM connectors WHERE id = ?", (cid,)).fetchone()
        db.execute(
            "INSERT INTO connector_runs(connector_id, chat_id, action, ok, duration, output, error, created_at, owner_id)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (cid, chat_id or "", action, 1 if ok else 0, round(duration, 2),
             _clip(output or "", MAX_OUTPUT), _clip(error or "", 2000), now,
             owner["owner_id"] if owner else ""),
        )
        db.execute("UPDATE connectors SET last_used_at = ? WHERE id = ?", (now, cid))


def _set_status(cid: str, status: str, detail: str, tools: list | None = None) -> None:
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        if tools is None:
            db.execute(
                "UPDATE connectors SET status = ?, detail = ?, updated_at = ? WHERE id = ?",
                (status, _clip(detail, MAX_DETAIL), time.time(), cid),
            )
        else:
            db.execute(
                "UPDATE connectors SET status = ?, detail = ?, tools = ?, updated_at = ? WHERE id = ?",
                (status, _clip(detail, MAX_DETAIL), json.dumps(tools), time.time(), cid),
            )


# ------------------------------------------------------------- save/delete


def save_connector(payload: dict, owner_id: str = "") -> dict:
    """Add a connector, or update one when ``id`` is given.

    On update, empty secret fields keep the saved value. That way a user can
    change the model or timeout without typing the token again.
    """
    store.init()
    cid = str(payload.get("id") or "").strip()
    old = get_connector(cid) if cid else None
    if cid and old is None:
        raise ConnectorError("That connector is not there. Reload the list.")
    preset_id = str(payload.get("preset") or (old or {}).get("preset") or "").strip()
    preset = PRESET_BY_ID.get(preset_id)
    if preset is None:
        preset_id = ""
    kind = str(payload.get("kind") or (old or {}).get("kind") or (preset or {}).get("kind") or "agent").strip()
    if kind not in KIND_LABEL:
        raise ConnectorError("Pick a connector type: agent, mcp or http.")
    if preset and preset["kind"] != kind:
        preset = None
        preset_id = ""
    old_cfg = (old or {}).get("config") or {}
    preset_args = list((preset or {}).get("args") or [])
    preset_cmd = (preset or {}).get("command") or ""

    name = str(payload.get("name") or "").strip()
    if not name:
        name = str((old or {}).get("name") or (preset or {}).get("name") or KIND_LABEL[kind])
    if len(name) > 80:
        raise ConnectorError("Use a shorter name (80 characters at most).")
    description = str(payload.get("description") or (old or {}).get("description")
                      or (preset or {}).get("description") or "").strip()[:300]
    timeout = _int(payload.get("timeout") or old_cfg.get("timeout"), 180 if kind != "mcp" else 120, 10, 600)

    # The API key is required for every connector, agent, MCP and HTTP alike.
    # On update an empty field keeps the saved key.
    typed_key = str(payload.get("api_key") or "").strip()
    if len(typed_key) > 500:
        raise ConnectorError("The API key is too long.")
    api_key = typed_key or str(old_cfg.get("api_key") or "").strip()
    if not api_key and kind == "http":
        api_key = str(old_cfg.get("token") or "").strip()
    if not api_key and not key_optional({"kind": kind, "preset": preset_id}):
        raise ConnectorError(
            "Add an API key for this connector. Smartoai.code needs the key to run it."
        )

    cfg: dict = {"timeout": timeout, "api_key": api_key}
    if kind in {"agent", "mcp"}:
        command = str(payload.get("command") or old_cfg.get("command") or preset_cmd or "").strip()
        if not command:
            raise ConnectorError("Add the command to start. For example: claude")
        if len(command) > 200 or "\n" in command:
            raise ConnectorError("The command must be one name or path, with no new line.")
        if "args" in payload:
            args = _parse_args(payload.get("args"))
        elif old_cfg.get("args") is not None:
            args = list(old_cfg.get("args") or [])
        else:
            args = list(preset_args)
        if len(args) > 40:
            raise ConnectorError("Use fewer arguments (40 at most).")
        cfg["command"] = command
        cfg["args"] = args[:40]
        if "env" in payload:
            parsed = _parse_env(payload.get("env"))
            cfg["env"] = parsed or dict(old_cfg.get("env") or {})
        else:
            cfg["env"] = dict(old_cfg.get("env") or {})
        if kind == "agent":
            cfg["version_args"] = list(
                (_preset_for(old or {"preset": preset_id}) or {}).get("version_args") or old_cfg.get("version_args") or []
            )
        if kind == "agent" and not any("{prompt}" in a for a in cfg["args"]):
            # No placeholder: the prompt goes to standard input.
            cfg["prompt_stdin"] = True
        # Keep extra fields that a future version or a user needs.
    else:  # http
        url = str(payload.get("url") or old_cfg.get("url") or "").strip()
        if len(url) > 1000:
            raise ConnectorError("The URL is too long.")
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ConnectorError("Add a full URL that starts with http:// or https://")
        host = (parts.hostname or "").lower().strip(".")
        if host in {"169.254.169.254", "metadata.google.internal", "metadata", "instance-data"} or host.endswith(".metadata.google.internal"):
            raise ConnectorError("That address is a cloud metadata endpoint. Smartoai.code will not send code there.")
        try:
            import ipaddress  # noqa: PLC0415
            import socket  # noqa: PLC0415
            for info in socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80),
                                           type=socket.SOCK_STREAM):
                raw_ip = info[4][0].split("%")[0]
                ip = ipaddress.ip_address(raw_ip)
                if ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                    raise ConnectorError("That address is reserved or link-local. Smartoai.code will not send code there.")
                if ip.is_private and not ip.is_loopback and env_value("ALLOW_PRIVATE_UPSTREAM") != "1":
                    raise ConnectorError("That address is on a private network. Smartoai.code will not send code there unless SMARTOAI_ALLOW_PRIVATE_UPSTREAM=1 is set.")
        except ConnectorError:
            raise
        except Exception:  # noqa: BLE001
            raise ConnectorError("That URL host could not be resolved. Check the URL.") from None
        method = str(payload.get("method") or old_cfg.get("method") or "POST").upper()
        if method not in {"POST", "GET", "PUT", "PATCH"}:
            method = "POST"
        token = str(payload.get("token") or "").strip()
        if not token and "token" in payload and payload.get("token") == "" and payload.get("clear_token"):
            token = ""
        elif not token:
            token = str(old_cfg.get("token") or "")
        if "headers" in payload:
            parsed_headers = _parse_headers(payload.get("headers"))
            headers = parsed_headers or dict(old_cfg.get("headers") or {})
        else:
            headers = dict(old_cfg.get("headers") or {})
        cfg.update({"url": url, "method": method, "token": token, "headers": headers})

    now = time.time()
    if old is None:
        cid = uuid.uuid4().hex[:12]
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            db.execute(
                "INSERT INTO connectors(id, preset, kind, name, description, enabled, config, status, detail,"
                " tools, created_at, updated_at, last_used_at, owner_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)",
                (cid, preset_id, kind, name, description, 1, json.dumps(cfg), "new", "", json.dumps([]),
                 now, now, owner_id or ""),
            )
    else:
        with store._LOCK, store.conn() as db:  # noqa: SLF001
            db.execute(
                "UPDATE connectors SET preset = ?, kind = ?, name = ?, description = ?, config = ?,"
                " status = 'new', detail = '', updated_at = ? WHERE id = ?",
                (preset_id, kind, name, description, json.dumps(cfg), now, cid),
            )
    row = get_connector(cid)
    return _public(row)


def _preset_for(row: dict) -> dict | None:
    return PRESET_BY_ID.get(str((row or {}).get("preset") or "")) if (row or {}).get("preset") else None


def delete_connector(cid: str, owner_id: str | None = None) -> bool:
    if not valid_id(cid):
        return False
    with store._LOCK, store.conn() as db:  # noqa: SLF001
        if owner_id is None:
            changed = db.execute("DELETE FROM connectors WHERE id = ?", (cid,)).rowcount
        else:
            changed = db.execute(
                "DELETE FROM connectors WHERE id = ? AND owner_id = ?", (cid, owner_id)
            ).rowcount
        if changed:
            db.execute("DELETE FROM connector_runs WHERE connector_id = ?", (cid,))
    return bool(changed)


# -------------------------------------------------------------------- tests


def _agent_test(row: dict, cfg: dict, preset: dict | None) -> tuple[bool, str, str]:
    if not connector_ready(row):
        return False, "error", _missing_key_message(row)
    exe, wanted = resolve_command(cfg, preset)
    if exe is None:
        hint = f" Install it: {preset['install']}" if preset and preset.get("install") else ""
        detail = f"The command '{wanted or 'agent'}' is not on this machine.{hint}"
        return False, "missing", _clip(detail, MAX_DETAIL)
    version_args = list(cfg.get("version_args") or (preset or {}).get("version_args") or [])
    if not version_args:
        return True, "connected", f"Command found: {exe}. API key saved."
    try:
        code, out, err, timed_out = _run_process(
            [exe, *version_args], DATA_DIR,
            _build_env(cfg.get("env"), connector_key(row), (preset or {}).get("key_env")), None, 20,
        )
    except ConnectorError as exc:
        return False, "error", _redact(str(exc), cfg)
    text = _redact((out or err).strip(), cfg)
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if (code == 0 or first) and not timed_out:
        return True, "connected", _clip(f"Command found: {exe}" + (f" ({first})" if first else ""), MAX_DETAIL)
    return False, "error", _clip(f"{wanted} answered with exit code {code}. {first or 'No output.'}", MAX_DETAIL)


def _http_test(cfg: dict) -> tuple[bool, str, str]:
    url = cfg.get("url") or ""
    headers = dict(cfg.get("headers") or {})
    token = str(cfg.get("api_key") or cfg.get("token") or "")
    if token and not any(k.lower() == "authorization" for k in headers):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as res:  # noqa: S310
            return True, "connected", _clip(f"The endpoint answered HTTP {res.status}.", MAX_DETAIL)
    except urllib.error.HTTPError as exc:
        code = exc.code
        if code == 405:
            return True, "connected", "The endpoint is reachable. It does not answer GET; it will get a POST on run."
        if code in {401, 403}:
            return False, "error", f"The endpoint answered HTTP {code}. Check the token or headers."
        return False, "error", f"The endpoint answered HTTP {code}."
    except Exception as exc:  # noqa: BLE001
        return False, "error", _clip(_redact(f"The endpoint did not answer: {exc}", cfg), MAX_DETAIL)


def test_connector(cid: str) -> dict:
    """Check that a connector is real and ready. Saves status and tools."""
    row = get_connector(cid)
    if row is None:
        raise ConnectorError("That connector is not there.")
    cfg = row["config"]
    kind = row["kind"]
    preset = _preset_for(row)
    ok = False
    status = "error"
    detail = ""
    tools = None
    try:
        if not connector_ready(row):
            detail = _missing_key_message(row)
        elif kind == "agent":
            ok, status, detail = _agent_test(row, cfg, preset)
        elif kind == "http":
            ok, status, detail = _http_test(cfg)
        else:
            try:
                tools, _ = _mcp_session(row, source_dir=None, tool=None, tool_args=None, timeout=min(int(cfg.get("timeout") or 90), 180))
                ok = True
                status = "connected"
                detail = f"The MCP server is ready. {len(tools)} tool(s) available."
            except ConnectorError as exc:
                message = _redact(str(exc), cfg)
                exe, wanted = resolve_command(cfg, preset)
                status = "missing" if exe is None else "error"
                detail = _clip(message, MAX_DETAIL)
                if exe is None and preset and preset.get("install"):
                    detail = _clip(f"{message} Install it: {preset['install']}", MAX_DETAIL)
    except Exception as exc:  # noqa: BLE001
        ok, status, detail = False, "error", _clip(_redact(str(exc), cfg), MAX_DETAIL)
    _set_status(cid, status, detail, tools)
    fresh = get_connector(cid)
    return {"ok": ok, "status": status, "detail": detail, "connector": _public(fresh),
            "tools": tools if tools is not None else fresh.get("tools") or []}


# ------------------------------------------------------------------ agents


def run_agent(cid: str, prompt: str, cwd: Path, chat_id: str | None = None,
              action: str = "run", log: bool = True) -> dict:
    """Run an AI coding agent connector on ``cwd``. Returns a result dict.

    This function never raises for a connector failure. The caller gets
    ``ok=False``, ``output`` and ``error`` to show or record.
    """
    started = time.time()
    row = get_connector(cid)
    if row is None:
        return {"ok": False, "output": "", "error": "That connector is not there.", "duration": 0.0, "connector": None}
    cfg = row["config"]
    preset = _preset_for(row)
    name = row["name"]
    if row["kind"] != "agent":
        return {"ok": False, "output": "", "error": f"{name} is not an agent connector.", "duration": 0.0, "connector": name}
    if not row["enabled"]:
        return {"ok": False, "output": "", "error": f"{name} is turned off.", "duration": 0.0, "connector": name}
    if not connector_ready(row):
        error = _missing_key_message(row)
        if log:
            _log_run(cid, chat_id, action, False, 0.0, "", error)
        return {"ok": False, "output": "", "error": error, "duration": 0.0, "connector": name}
    exe, wanted = resolve_command(cfg, preset)
    if exe is None:
        error = f"The command '{wanted or 'agent'}' is not on this machine."
        if log:
            _log_run(cid, chat_id, action, False, time.time() - started, "", error)
        return {"ok": False, "output": "", "error": error, "duration": round(time.time() - started, 2), "connector": name}
    args = [str(a) for a in cfg.get("args") or []]
    uses_prompt = any("{prompt}" in a for a in args)
    argv = [exe]
    for arg in args:
        argv.append(arg.replace("{prompt}", prompt).replace("{source}", str(cwd)))
    stdin_text = None if uses_prompt else prompt
    timeout = _int(cfg.get("timeout"), 180, 10, 600)
    try:
        env = _build_env(cfg.get("env"), connector_key(row), (preset or {}).get("key_env"))
        code, out, err, timed_out = _run_process(argv, cwd, env, stdin_text, timeout)
    except ConnectorError as exc:
        error = _redact(str(exc), cfg)
        if log:
            _log_run(cid, chat_id, action, False, time.time() - started, "", error)
        return {"ok": False, "output": "", "error": error, "duration": round(time.time() - started, 2), "connector": name}
    output = _clip((out or "").strip(), MAX_OUTPUT)
    stderr = _redact((err or "").strip(), cfg)
    duration = round(time.time() - started, 2)
    ok = code == 0 and not timed_out
    error = ""
    if timed_out:
        error = f"{name} timed out after {timeout} seconds."
    elif code != 0:
        error = f"{name} stopped with exit code {code}." + (f" {stderr[-600:]}" if stderr else "")
    elif not output and stderr:
        # Some agents write their answer to stderr only. Show it, do not hide it.
        output = _clip(stderr, MAX_OUTPUT)
    if log:
        _log_run(cid, chat_id, action, ok, duration, output, error)
    return {"ok": ok, "output": output, "error": error, "stderr": stderr[-2000:],
            "duration": duration, "connector": name, "command": wanted}


# -------------------------------------------------------------------- http


def _answer_text(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return text
    if isinstance(data, str):
        return data
    if isinstance(data, dict):
        for key in ("output", "text", "result", "content", "message", "answer", "reply"):
            if key in data:
                value = data[key]
                return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2)
    return json.dumps(data, ensure_ascii=False, indent=2)


def _http_call(row: dict, payload: dict, chat_id: str | None, action: str, log: bool = True) -> dict:
    started = time.time()
    cfg = row["config"]
    name = row["name"]
    if not connector_ready(row):
        error = _missing_key_message(row)
        if log:
            _log_run(row["id"], chat_id, action, False, 0.0, "", error)
        return {"ok": False, "output": "", "error": error, "duration": 0.0, "connector": name}
    url = cfg.get("url") or ""
    method = (cfg.get("method") or "POST").upper()
    headers = dict(cfg.get("headers") or {})
    token = str(cfg.get("api_key") or cfg.get("token") or "")
    if token and not any(k.lower() == "authorization" for k in headers):
        headers["Authorization"] = f"Bearer {token}"
    timeout = _int(cfg.get("timeout"), 180, 10, 600)
    body = {"prompt": payload.get("prompt") or "", "chat_id": chat_id or "",
            "source": payload.get("source") or "", "action": "security_review"}
    try:
        if method == "GET":
            query = urllib.parse.urlencode({"prompt": str(body["prompt"])[:6000], "chat_id": body["chat_id"]})
            sep = "&" if "?" in url else "?"
            req = urllib.request.Request(f"{url}{sep}{query}", headers=headers, method="GET")
        else:
            headers.setdefault("Content-Type", "application/json")
            req = urllib.request.Request(
                url, data=json.dumps(body).encode("utf-8"), headers=headers, method=method
            )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:  # noqa: S310
                status_code = res.status
                raw = res.read(MAX_OUTPUT * 4).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status_code = exc.code
            raw = (exc.read(MAX_OUTPUT) or b"").decode("utf-8", errors="replace")
        output = _clip(_answer_text(raw), MAX_OUTPUT)
        duration = round(time.time() - started, 2)
        ok = 200 <= status_code < 400
        error = "" if ok else f"{name} answered HTTP {status_code}." + (f" {_clip(output, 400)}" if output else "")
        if log:
            _log_run(row["id"], chat_id, action, ok, duration, output, _redact(error, cfg))
        return {"ok": ok, "output": output, "error": _redact(error, cfg), "duration": duration, "connector": name}
    except Exception as exc:  # noqa: BLE001
        duration = round(time.time() - started, 2)
        error = _clip(_redact(f"{name} did not answer: {exc}", cfg), 600)
        if log:
            _log_run(row["id"], chat_id, action, False, duration, "", error)
        return {"ok": False, "output": "", "error": error, "duration": duration, "connector": name}


# --------------------------------------------------------------------- mcp


def _mcp_spawn(row: dict, source_dir: Path | None):
    cfg = row["config"]
    preset = _preset_for(row)
    exe, wanted = resolve_command(cfg, preset)
    if exe is None:
        hint = f" Install it: {preset['install']}" if preset and preset.get("install") else ""
        raise ConnectorError(f"The command '{wanted or 'mcp server'}' is not on this machine.{hint}")
    base = source_dir if source_dir and Path(source_dir).is_dir() else DATA_DIR
    base.mkdir(parents=True, exist_ok=True)
    args = [str(a).replace("{source}", str(base)) for a in cfg.get("args") or []]
    try:
        proc = subprocess.Popen(
            [exe, *args], cwd=str(base),
            env=_build_env(cfg.get("env"), connector_key(row), (preset or {}).get("key_env")),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", bufsize=1, start_new_session=True,
        )
    except OSError as exc:
        raise ConnectorError(f"The MCP server could not start: {exc}") from exc
    lines: queue.Queue = queue.Queue(maxsize=8192)  # bounded: a chatty worker cannot OOM the reader
    errs: list[str] = []

    def read_out() -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                lines.put(line)
        except Exception:  # noqa: BLE001
            pass
        finally:
            lines.put(None)

    def read_err() -> None:
        try:
            assert proc.stderr is not None
            for line in proc.stderr:
                errs.append(line.rstrip())
                del errs[:-30]
        except Exception:  # noqa: BLE001
            pass

    threading.Thread(target=read_out, daemon=True).start()
    threading.Thread(target=read_err, daemon=True).start()
    return proc, lines, errs


def _mcp_send(proc: subprocess.Popen, message: dict) -> None:
    try:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()
    except (BrokenPipeError, OSError, ValueError) as exc:
        raise ConnectorError("The MCP server closed its input.") from exc


def _mcp_request(proc: subprocess.Popen, lines: queue.Queue, errs: list[str], rid: int,
                 method: str, params: dict, timeout: int) -> dict:
    _mcp_send(proc, {"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
    deadline = time.time() + timeout
    while True:
        remain = deadline - time.time()
        if remain <= 0:
            raise ConnectorError(f"The MCP server did not answer {method} in {timeout} seconds.")
        try:
            line = lines.get(timeout=min(0.5, remain))
        except queue.Empty:
            if proc.poll() is not None and lines.empty():
                tail = " | ".join(errs[-4:])
                raise ConnectorError("The MCP server stopped." + (f" {tail}" if tail else ""))
            continue
        if line is None:
            tail = " | ".join(errs[-4:])
            raise ConnectorError("The MCP server closed its output." + (f" {tail}" if tail else ""))
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict) or message.get("id") != rid:
            continue
        if "error" in message and isinstance(message["error"], dict):
            error = message["error"]
            raise ConnectorError(str(error.get("message") or "The MCP server returned an error.")[:400])
        result = message.get("result")
        return result if isinstance(result, dict) else {}


def _mcp_normalize_tools(result: dict) -> list[dict]:
    tools = []
    for raw in result.get("tools") or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        if not name:
            continue
        schema = raw.get("inputSchema") if isinstance(raw.get("inputSchema"), dict) else {}
        tools.append({
            "name": name[:120],
            "description": str(raw.get("description") or "").strip()[:300],
            "input_schema": schema,
        })
    return tools


def _mcp_text(result: dict) -> str:
    parts: list[str] = []
    for item in result.get("content") or []:
        if not isinstance(item, dict):
            continue
        kind = item.get("type")
        if kind == "text":
            parts.append(str(item.get("text") or ""))
        elif kind == "resource":
            resource = item.get("resource") or {}
            parts.append(str(resource.get("text") or resource.get("uri") or "[resource]"))
        elif kind == "image":
            parts.append("[image]")
        else:
            parts.append(json.dumps(item, ensure_ascii=False)[:500])
    if not parts and result.get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], ensure_ascii=False, indent=2))
    return "\n".join(parts).strip()


class MCPClient:
    """One live MCP server session: initialize, list tools, call tools, close.

    The swarm keeps one client open for a whole task, so the model can call
    several MCP tools one after another before it writes its findings.
    """

    def __init__(self, row: dict, source_dir: Path | None = None, timeout: int = 60):
        self.row = row
        self.cfg = row["config"]
        self.timeout = max(5, int(timeout))
        self.source = Path(source_dir) if source_dir and Path(source_dir).is_dir() else DATA_DIR
        self.proc, self.lines, self.errs = _mcp_spawn(row, self.source)
        self._rid = 0
        self.tools: list[dict] = []
        self.ready = False
        self.calls = 0

    def request(self, method: str, params: dict, timeout: int | None = None) -> dict:
        self._rid += 1
        return _mcp_request(self.proc, self.lines, self.errs, self._rid, method, params,
                            int(timeout or self.timeout))

    def initialize(self) -> "MCPClient":
        self.request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "Smartoai.code", "version": "1.0"},
        }, min(self.timeout, 60))
        _mcp_send(self.proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.ready = True
        return self

    def list_tools(self, timeout: int | None = None) -> list[dict]:
        listed = self.request("tools/list", {}, timeout)
        self.tools = _mcp_normalize_tools(listed)
        return self.tools

    def call_tool(self, name: str, args: dict | None = None,
                  timeout: int | None = None) -> dict:
        self.calls += 1
        result = self.request("tools/call", {"name": name, "arguments": args or {}}, timeout)
        return result if isinstance(result, dict) else {}

    def close(self) -> None:
        _stop_mcp(self.proc)

    def __enter__(self) -> "MCPClient":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def _mcp_session(row: dict, source_dir: Path | None, tool: str | None,
                 tool_args: dict | None, timeout: int) -> tuple[list[dict], dict | None]:
    """Start one MCP server, initialize, list tools, optionally call one tool."""
    cfg = row["config"]
    client = MCPClient(row, source_dir, timeout)
    try:
        client.initialize()
        tools = client.list_tools(timeout)
        called = None
        if tool:
            called = client.call_tool(tool, tool_args or {}, timeout)
        return tools, called
    except ConnectorError as exc:
        tail = " | ".join(client.errs[-3:])
        message = str(exc)
        if tail and tail not in message:
            message = f"{message} Server said: {tail}"
        raise ConnectorError(_clip(_redact(message, cfg), 600)) from exc
    finally:
        client.close()


def _stop_mcp(proc: subprocess.Popen) -> None:
    try:
        if proc.stdin:
            proc.stdin.close()
    except Exception:  # noqa: BLE001
        pass
    if proc.poll() is not None:
        return
    _kill_group(proc)
    try:
        proc.wait(timeout=2)
    except Exception:  # noqa: BLE001
        pass


def _fill_source(value, source: str, depth: int = 0):
    """Recursive walk with a hard depth cap, so nested tool args cannot
    exhaust the Python stack or call itself for ever."""
    if depth > 24:
        return value
    if isinstance(value, str):
        return value.replace("{source}", source)
    if isinstance(value, list):
        return [_fill_source(item, source, depth + 1) for item in value]
    if isinstance(value, dict):
        return {key: _fill_source(item, source, depth + 1) for key, item in value.items()}
    return value


def call_mcp_tool(cid: str, tool: str, args: dict | None, chat_id: str | None = None,
                  source_dir: Path | None = None, action: str = "tool", log: bool = True) -> dict:
    started = time.time()
    row = get_connector(cid)
    if row is None:
        return {"ok": False, "output": "", "error": "That connector is not there.", "duration": 0.0, "connector": None}
    name = row["name"]
    if row["kind"] != "mcp":
        return {"ok": False, "output": "", "error": f"{name} is not an MCP server.", "duration": 0.0, "connector": name}
    if not row["enabled"]:
        return {"ok": False, "output": "", "error": f"{name} is turned off.", "duration": 0.0, "connector": name}
    if not connector_ready(row):
        error = _missing_key_message(row)
        if log:
            _log_run(cid, chat_id, action, False, 0.0, "", error)
        return {"ok": False, "output": "", "error": error, "duration": 0.0, "connector": name}
    tool = str(tool or "").strip()
    cfg = row["config"]
    if not tool:
        error = "Pick a tool from the MCP server first."
        if log:
            _log_run(cid, chat_id, action, False, 0.0, "", error)
        return {"ok": False, "output": "", "error": error, "duration": 0.0, "connector": name}
    if args is None:
        args = {}
    if not isinstance(args, dict):
        error = "Tool arguments must be a JSON object, for example {\"path\": \"{source}\"}."
        if log:
            _log_run(cid, chat_id, action, False, 0.0, "", error)
        return {"ok": False, "output": "", "error": error, "duration": 0.0, "connector": name}
    source = str(source_dir) if source_dir and Path(source_dir).is_dir() else str(DATA_DIR)
    filled = _fill_source(args, source)
    timeout = _int(cfg.get("timeout"), 120, 10, 600)
    try:
        tools, called = _mcp_session(row, Path(source), tool, filled, timeout)
        duration = round(time.time() - started, 2)
        if called is None:
            raise ConnectorError("The MCP server returned no result.")
        output = _clip(_mcp_text(called), MAX_OUTPUT)
        ok = not bool(called.get("isError"))
        error = "" if ok else (output or f"{name} returned an error.")
        if log:
            _log_run(cid, chat_id, action, ok, duration, output, _redact(error, cfg))
        return {"ok": ok, "output": output, "error": _redact(error, cfg), "duration": duration,
                "connector": name, "tools": tools}
    except ConnectorError as exc:
        duration = round(time.time() - started, 2)
        error = _clip(_redact(str(exc), cfg), 600)
        if log:
            _log_run(cid, chat_id, action, False, duration, "", error)
        return {"ok": False, "output": "", "error": error, "duration": duration, "connector": name}


# ---------------------------------------------------------- working copies


def _ignore(_folder: str, names: list[str]) -> set[str]:
    return {name for name in names if name in SKIP}


def seed_workcopy(source: Path, work: Path) -> None:
    """Copy the source into ``work``. Files already in ``work`` stay, so an
    earlier agent fix is not lost when a swarm starts again."""
    work.mkdir(parents=True, exist_ok=True)
    for path in source.rglob("*"):
        if any(part in SKIP for part in path.relative_to(source).parts):
            continue
        rel = path.relative_to(source)
        target = work / rel
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(path, target)
        except OSError:
            continue


def _copy_tree(source: Path, dest: Path) -> None:
    def ignore(_folder: str, names: list[str]) -> set[str]:
        return {name for name in names if name in SKIP}
    shutil.copytree(source, dest, ignore=ignore, dirs_exist_ok=True)


def snapshot_tree(root: Path) -> dict[str, tuple]:
    """A cheap fingerprint of every file in a tree (size, mtime, hash)."""
    result: dict[str, tuple] = {}
    if not root.is_dir():
        return result
    count = 0
    for path in root.rglob("*"):
        if count >= 20_000:
            break
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP for part in rel.parts):
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        digest = None
        if stat.st_size <= 2_000_000:
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                digest = None
        result[str(rel)] = (stat.st_size, stat.st_mtime_ns, digest)
        count += 1
    return result


def changed_paths(before: dict[str, tuple], after: dict[str, tuple]) -> list[str]:
    changed = []
    for rel in sorted(set(before) | set(after)):
        if before.get(rel) != after.get(rel):
            changed.append(rel)
    return changed


def _text_diff(old_path: Path, new_path: Path, rel: str) -> str:
    try:
        old_size = old_path.stat().st_size if old_path.is_file() else 0
        new_size = new_path.stat().st_size if new_path.is_file() else 0
        if old_size > 500_000 or new_size > 500_000:
            return f"Binary or large file changed: {rel} ({old_size} -> {new_size} bytes).\n"
        old = old_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if old_size else []
        new = new_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if new_size else []
    except OSError as exc:
        return f"Could not read {rel}: {exc}\n"
    diff = list(difflib.unified_diff(old, new, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=1))
    return _clip("".join(diff), 4000)


def diff_trees(source: Path, work: Path) -> tuple[list[str], str]:
    """Files the connector changed in ``work``, and a unified diff for them."""
    before = snapshot_tree(source)
    after = snapshot_tree(work)
    changed = changed_paths(before, after)
    diffs = []
    for rel in changed[:40]:
        diffs.append(_text_diff(source / rel, work / rel, rel))
    return changed, _clip("\n".join(diffs), 9000)


def _first_changed_line(diff: str) -> int:
    match = re.search(r"@@ -\d+(?:,\d+)? \+(\d+)", diff)
    return int(match.group(1)) if match else 1


def _prune_runs(chat_id: str, keep: int = 4) -> None:
    base = RUNS_DIR / chat_id
    if not base.is_dir():
        return
    folders = sorted((p for p in base.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True)
    for old in folders[keep:]:
        shutil.rmtree(old, ignore_errors=True)


def run_on_chat(cid: str, chat_id: str, source_dir: Path, prompt: str,
                tool: str | None = None, args: dict | None = None) -> dict:
    """Use one connector on the chat source. This is the "Run" button path.

    For an agent connector, the work happens in a fresh copy of the chat
    source. The uploaded source is never changed here. The caller gets the
    output and the list of files the agent changed.
    """
    row = get_connector(cid)
    if row is None:
        return {"ok": False, "output": "", "error": "That connector is not there.", "duration": 0.0}
    name = row["name"]
    prompt = str(prompt or "").strip()
    if row["kind"] in {"agent", "http"} and not prompt:
        return {"ok": False, "output": "", "error": "Write what you want the connector to do.", "duration": 0.0}
    if row["kind"] == "agent":
        if not source_dir.is_dir():
            return {"ok": False, "output": "", "error": "Add the source code to this chat first.", "duration": 0.0}
        stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        work = RUNS_DIR / chat_id / stamp / "source"
        try:
            _copy_tree(source_dir, work)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "output": "", "error": f"The working copy could not be made: {exc}", "duration": 0.0}
        _prune_runs(chat_id)
        result = run_agent(cid, prompt, cwd=work, chat_id=chat_id, action="run")
        if result.get("ok") or result.get("output"):
            changed, diffs = diff_trees(source_dir, work)
        else:
            # A failed run may still have edited a file; report it, do not hide it.
            changed, diffs = diff_trees(source_dir, work)
        result["changed"] = changed
        result["diff"] = diffs
        return result
    if row["kind"] == "http":
        payload = {"prompt": prompt, "source": str(source_dir) if source_dir.is_dir() else ""}
        return _http_call(row, payload, chat_id, "run")
    result = call_mcp_tool(cid, tool or "", args or {}, chat_id=chat_id,
                           source_dir=source_dir if source_dir.is_dir() else None, action="tool")
    return result


# The public catalog used by the browser. The names are plain so the UI can
# render a type card without a switch in JavaScript.
def catalog() -> dict:
    return {
        "presets": list_presets(),
        "kinds": [{"id": key, "label": value} for key, value in KIND_LABEL.items()],
    }
