# SPDX-License-Identifier: Apache-2.0
"""Key-leak guard for Smartoai.code.

When source code is uploaded, this module looks for two things:

1. An exact match of this account's own saved provider API key, or a prefix
   of one of this account's own API tokens. These are revoked at once: the
   provider key is removed from the account settings, and the matching API
   token is marked revoked. A warning tells the user where the key was and
   why it was revoked.
2. Common hardcoded secret shapes (OpenAI, Anthropic, AWS, GitHub, Stripe and
   private key blocks). These raise a warning with a masked value and the
   file and line. The warning setting can be turned off per account.

No full secret is ever written to the database, an alert or a response.
"""

from __future__ import annotations

import re
from pathlib import Path

import store

MAX_FILES = 4000
MAX_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
TEXT_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".php",
    ".rb", ".go", ".java", ".kt", ".cs", ".rs", ".c", ".h", ".cpp", ".hpp", ".swift",
    ".sql", ".sh", ".bash", ".yml", ".yaml", ".json", ".env", ".conf", ".ini", ".toml",
    ".xml", ".html", ".htm", ".md", ".txt", ".tf", ".properties", ".pl", ".lua",
}
PATTERNS = [
    ("openai", "OpenAI-style API key", re.compile(r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}")),
    ("anthropic", "Anthropic-style API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("aws", "AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github", "GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("stripe", "Stripe live secret key", re.compile(r"sk_live_[A-Za-z0-9]{16,}")),
    ("private-key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("google", "Google API key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
]
VIGIL_TOKEN_RE = re.compile(r"\bvg_[A-Za-z0-9_-]{16,}\b")


def _mask(value: str) -> str:
    text = str(value or "")
    if len(text) <= 6:
        return (text[:2] + "…") if text else ""
    return text[:4] + "…" + text[-2:]

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.=]{12,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_ASSIGN_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|secret|password|passwd|pwd|client[_-]?secret|access[_-]?token|private[_-]?key)\b"
    r"(\s*[:=]\s*)([\x22'])([^\x22']{8,})([\x22'])")
_DB_URI_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^/\s\x22']{1,64}:)([^/\s\x22']{1,64})(@)")
_QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:api[_-]?key|access[_-]?token|token|password|secret|auth)=)([^&\s\x22']{8,})")


def mask_secrets(text: str) -> str:
    """Mask secret-shaped values in text destined for an AI prompt.

    Applied to finding evidence and to swarm code chunks before they are
    sent to any provider (ours or a user-connected worker): the provider
    still sees structure, assignments and line numbers, but no usable
    credential. Newlines are preserved, so line references stay accurate.
    """
    if not text:
        return text
    out = _PRIVATE_KEY_BLOCK_RE.sub(lambda m: "•••PRIVATE KEY BLOCK•••" + "\n" * m.group(0).count("\n"), text)
    for _name, _title, rx in PATTERNS:
        out = rx.sub(lambda m: _mask(m.group(0)), out)
    out = _BEARER_RE.sub("Bearer •••", out)
    out = _JWT_RE.sub(lambda m: _mask(m.group(0)), out)
    out = _ASSIGN_SECRET_RE.sub(
        lambda m: m.group(1) + m.group(2) + m.group(3) + _mask(m.group(4)) + m.group(5), out)
    out = _DB_URI_RE.sub(lambda m: m.group(1) + "•••" + m.group(3), out)
    out = _QUERY_SECRET_RE.sub(lambda m: m.group(1) + _mask(m.group(2)), out)
    return out


def _rel_files(root: Path):
    if not root.is_dir():
        return
    seen = 0
    for path in root.rglob("*"):
        if seen >= MAX_FILES:
            return
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(root)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            if path.suffix.lower() not in TEXT_EXT and path.name not in {".env", "Dockerfile"}:
                continue
            if path.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        seen += 1
        yield path, rel.as_posix()


def _find_line(text: str, needle: str) -> tuple[int, str]:
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number, line.strip()[:200]
    return 1, ""


def inspect(uid: str, chat_id: str, source_dir: Path) -> dict:
    """Check uploaded code for this account's own keys and common secrets."""
    if not uid or not source_dir.is_dir():
        return {"alerts": 0, "revoked_keys": [], "revoked_tokens": [], "scanned": 0}
    try:
        store.init()
    except Exception:  # noqa: BLE001
        pass
    settings = store.settings_get(uid)
    alerts_on = bool(settings.get("key_alerts", True))
    providers = settings.get("providers") if isinstance(settings.get("providers"), dict) else {}
    keys: list[tuple[str, str, str]] = []
    for pid, entry in providers.items():
        if not isinstance(entry, dict):
            continue
        raw = str(entry.get("api_key") or "").strip()
        if len(raw) >= 8:
            keys.append((pid, raw, str(entry.get("model") or "")))
    tokens = [t for t in store.token_list(uid) if not t.get("revoked")]
    alerts: list[dict] = []
    revoked_keys: list[dict] = []
    revoked_tokens: list[dict] = []
    seen: set[tuple] = set()
    scanned = 0

    def add_alert(kind: str, title: str, reason: str, severity: str = "high", path: str = "", line: int = 0):
        if not alerts_on:
            return
        sig = (kind, path, line, title)
        if sig in seen:
            return
        seen.add(sig)
        alert = store.alert_add(uid, chat_id, kind, title, reason, severity, path, line)
        alerts.append(alert)

    changed = False
    for path, rel in _rel_files(source_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        for pid, raw, model in keys:
            if raw in text:
                line, snippet = _find_line(text, raw)
                entry = providers.get(pid) or {}
                if isinstance(entry, dict) and entry.get("api_key"):
                    entry["api_key"] = ""
                    providers[pid] = entry
                    if settings.get("active") == pid:
                        settings["active"] = None
                    changed = True
                reason = (
                    f"The saved {pid} API key of this account was found in your uploaded code at "
                    f"{rel}:{line}. Smartoai.code removed the saved key from this account and "
                    f"turned off that provider, so the leaked key can no longer be used here. "
                    f"Key: {_mask(raw)}. Make a new key at {pid}, then save it in AI key. "
                    f"Remove the key from your code and from any Git history."
                )
                revoked_keys.append({"provider": pid, "path": rel, "line": line, "key": _mask(raw)})
                add_alert("key_revoked", f"Saved {pid} API key leaked in {rel}", reason, "critical", rel, line)
                store.activity_add(uid, chat_id, "security",
                                   f"Revoked saved {pid} key {_mask(raw)} after it was found in {rel}:{line}.")
        for match in VIGIL_TOKEN_RE.finditer(text):
            raw_token = match.group(0)
            for token in list(tokens):
                prefix = str(token.get("prefix") or "")
                if prefix and raw_token.startswith(prefix) and not token.get("revoked"):
                    if store.token_revoke(uid, str(token["id"])):
                        token["revoked"] = 1
                        line, _snippet = _find_line(text, raw_token)
                        revoked_tokens.append({"id": token["id"], "name": token["name"],
                                               "path": rel, "line": line, "prefix": prefix})
                        reason = (
                            f"Your Smartoai.code API token '{token.get('name')}' was found in your uploaded "
                            f"code at {rel}:{line}. The token was revoked at once so it cannot start scans "
                            f"or read chats. Create a new token in API tokens, and remove the token from "
                            f"your code and Git history. Token prefix: {prefix}…."
                        )
                        add_alert("token_revoked", f"API token revoked: leaked in {rel}",
                                  reason, "critical", rel, line)
                        store.activity_add(uid, chat_id, "security",
                                           f"Revoked API token {token.get('name')} after it was found in {rel}:{line}.")
        for kind, title, pattern in PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(0)
                line, _snippet = _find_line(text, value)
                add_alert("secret_in_code", f"{title} found in {rel}:{line}",
                          f"{title} {_mask(value)} is hardcoded in {rel}:{line}. Anyone with this code or "
                          f"build can read it. Revoke it at the provider, then move it to an environment "
                          f"variable or secret store.", "high", rel, line)
                break
            if len(alerts) >= 60:
                break
        if len(alerts) >= 60:
            break

    if changed:
        store.settings_set(uid, settings)
    return {"alerts": len(alerts), "revoked_keys": revoked_keys,
            "revoked_tokens": revoked_tokens, "scanned": scanned, "alerts_on": alerts_on,
            "alerts_list": alerts}
