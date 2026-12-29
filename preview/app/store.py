# SPDX-License-Identifier: Apache-2.0
"""Smartoai.code store - one SQLite database behind the counters, sign-in and swarm.

The database is a real file (``data/smartoai.db``), in WAL mode, so many readers
and writers can work at the same time. Nothing here is seeded: every row is
made by a real visit, a real sign-in, or a real agent task.

Tables:

* ``visitors``  - one row per browser that opened the site,
* ``visits``    - one row per page view,
* ``users``     - one row per account (email, Google or Apple),
* ``sessions``  - one row per signed-in browser,
* ``swarm_runs``/``swarm_agents``/``swarm_tasks``/``swarm_findings`` - the
  agent swarm (written by ``swarm_engine.py``).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
import uuid
from pathlib import Path

import contexts  # noqa: E402
from envcompat import env_value, runtime_data_dir

APP_DIR = Path(__file__).resolve().parent


def _resolve_db_path() -> Path:
    """Use ``SMARTOAI_DB`` (or the old ``VIGIL_DB``), else data/smartoai.db.

    A database from the old name (``vigil.db``) moves to ``smartoai.db`` on
    first start, so existing accounts and chats keep working.
    """
    override = (env_value("DB") or "").strip()
    if override:
        return Path(override).expanduser()
    data = runtime_data_dir(APP_DIR)
    new = data / "smartoai.db"
    old = data / "vigil.db"
    if not new.exists() and old.exists():
        try:
            old.rename(new)
            for suffix in ("-wal", "-shm"):
                side = Path(str(old) + suffix)
                if side.exists():
                    side.rename(Path(str(new) + suffix))
        except OSError:
            return old
    return new


DB_PATH = _resolve_db_path()

SEED_DIR = APP_DIR / "seed"

_LOCK = threading.Lock()
_READY = False
# The shared in-memory guest database is created by init() and held open
# here so the memory database survives for the life of the process. Its
# URI lives on the contexts module so conn() can route guest contexts to
# it without importing server code.
_MEMORY_KEEPALIVE = None


def ensure_seed() -> None:
    """Retired. The seeded starter workspace was removed by request; a fresh
    store now starts empty and only real, account-owned work appears."""
    return None


SCHEMA = """
CREATE TABLE IF NOT EXISTS visitors (
    vid TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS visits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vid TEXT,
    path TEXT,
    at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS visits_at ON visits(at);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    email TEXT,
    name TEXT,
    avatar TEXT,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    uses INTEGER NOT NULL DEFAULT 0,
    rating_dismissed INTEGER NOT NULL DEFAULT 0,
    password_hash TEXT,
    age INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS users_subject ON users(provider, subject);
CREATE TABLE IF NOT EXISTS ratings (
    user_id TEXT PRIMARY KEY,
    stars INTEGER NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS oauth_states (
    state TEXT PRIMARY KEY,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS swarm_runs (
    chat_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    size INTEGER NOT NULL,
    threads INTEGER NOT NULL DEFAULT 0,
    model TEXT,
    target TEXT,
    pid INTEGER,
    started_at REAL,
    stopped_at REAL,
    note TEXT,
    connector TEXT,
    connector_name TEXT
);
CREATE TABLE IF NOT EXISTS swarm_agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL,
    n INTEGER NOT NULL,
    status TEXT NOT NULL,
    task TEXT,
    files INTEGER NOT NULL DEFAULT 0,
    findings INTEGER NOT NULL DEFAULT 0,
    patches INTEGER NOT NULL DEFAULT 0,
    started_at REAL,
    heartbeat REAL,
    note TEXT
);
CREATE INDEX IF NOT EXISTS agents_chat ON swarm_agents(chat_id);
CREATE TABLE IF NOT EXISTS swarm_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL,
    path TEXT NOT NULL,
    chunk INTEGER NOT NULL DEFAULT 0,
    total INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL DEFAULT 'review',
    status TEXT NOT NULL DEFAULT 'new',
    agent INTEGER,
    created_at REAL NOT NULL,
    started_at REAL,
    done_at REAL,
    note TEXT
);
CREATE INDEX IF NOT EXISTS tasks_open ON swarm_tasks(chat_id, status);
CREATE TABLE IF NOT EXISTS swarm_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL,
    path TEXT NOT NULL,
    line INTEGER,
    severity TEXT,
    title TEXT,
    why TEXT,
    fix TEXT,
    status TEXT,
    agent INTEGER,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_chat ON swarm_findings(chat_id);
CREATE TABLE IF NOT EXISTS connectors (
    id TEXT PRIMARY KEY,
    preset TEXT,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    config TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'new',
    detail TEXT,
    tools TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    last_used_at REAL
);
CREATE TABLE IF NOT EXISTS connector_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    connector_id TEXT NOT NULL,
    chat_id TEXT,
    action TEXT NOT NULL,
    ok INTEGER NOT NULL,
    duration REAL,
    output TEXT,
    error TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS connector_runs_at ON connector_runs(id);
CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    chat_id TEXT,
    kind TEXT,
    text TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_user ON activity(user_id, id);
CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    name TEXT,
    prefix TEXT,
    token_hash TEXT NOT NULL UNIQUE,
    created_at REAL NOT NULL,
    last_used_at REAL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS api_tokens_user ON api_tokens(user_id);
CREATE TABLE IF NOT EXISTS autopilot (
    chat_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_min INTEGER NOT NULL DEFAULT 60,
    size INTEGER NOT NULL DEFAULT 4,
    instruction TEXT,
    connector_id TEXT,
    next_run_at REAL,
    last_run_at REAL,
    last_status TEXT,
    runs INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS user_settings (
    user_id TEXT PRIMARY KEY,
    data TEXT NOT NULL DEFAULT '{}',
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_cache (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS user_2fa (
    user_id TEXT PRIMARY KEY,
    secret TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    backup_codes TEXT NOT NULL DEFAULT '[]',
    last_step INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    enabled_at REAL
);

CREATE TABLE IF NOT EXISTS target_creds (
    owner_id TEXT PRIMARY KEY,
    username TEXT NOT NULL DEFAULT '',
    secret TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    chat_id TEXT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    reason TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'high',
    path TEXT,
    line INTEGER,
    created_at REAL NOT NULL,
    read_at REAL
);
CREATE INDEX IF NOT EXISTS alerts_user ON security_alerts(user_id, id);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agent_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'idle',
    input TEXT,
    output TEXT,
    log TEXT NOT NULL DEFAULT '[]',
    findings INTEGER NOT NULL DEFAULT 0,
    started_at REAL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS agent_runs_chat ON agent_runs(chat_id);
CREATE TABLE IF NOT EXISTS rate_limits (
    key TEXT PRIMARY KEY,
    started REAL NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS findings_line ON swarm_findings(chat_id, path, line);
CREATE INDEX IF NOT EXISTS tasks_claim ON swarm_tasks(chat_id, status, id);
"""


def _guest_conn() -> sqlite3.Connection:
    uri = contexts.MEMORY_DB_URI
    db = sqlite3.connect(uri, uri=True, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=MEMORY")
    db.execute("PRAGMA synchronous=OFF")
    db.execute("PRAGMA busy_timeout=15000")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    return db


def conn() -> sqlite3.Connection:
    """Open a connection to the app database.

    A guest request (contexts.CURRENT_GUEST) joins the shared in-memory
    database instead: every guest row exists only in this process's
    memory, can never be read by any other identity, and is destroyed
    with the process. Real accounts always use the persistent database.
    """
    if contexts.is_guest() and contexts.MEMORY_DB_URI:
        return _guest_conn()
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=15000")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    return db


def _migrate(db: sqlite3.Connection) -> None:
    """Add the columns/triggers older databases are missing (idempotent).

    Applied to the persistent database and to the ephemeral in-memory
    guest database alike, so guest queries see the same schema.
    """
    # A database made by an older version has no connector columns in
    # swarm_runs. Add them in place, so existing swarms keep their rows.
    columns = {row["name"] for row in db.execute("PRAGMA table_info(swarm_runs)")}
    for name, ddl in (("connector", "TEXT"), ("connector_name", "TEXT")):
        if name not in columns:
            db.execute(f"ALTER TABLE swarm_runs ADD COLUMN {name} {ddl}")
    user_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
    for name, ddl in (("uses", "INTEGER NOT NULL DEFAULT 0"),
                      ("rating_dismissed", "INTEGER NOT NULL DEFAULT 0"),
                      ("password_hash", "TEXT"), ("age", "INTEGER")):
        if name not in user_columns:
            db.execute(f"ALTER TABLE users ADD COLUMN {name} {ddl}")
    # Row-level ownership guards for SQLite. SQLite has no native RLS,
    # so triggers refuse rows with no owner and refuse owner changes.
    db.executescript("""
CREATE TRIGGER IF NOT EXISTS connectors_owner_insert BEFORE INSERT ON connectors
WHEN NEW.owner_id IS NULL OR NEW.owner_id = ''
BEGIN SELECT RAISE(ABORT, 'connectors need an owner'); END;
CREATE TRIGGER IF NOT EXISTS connectors_owner_update BEFORE UPDATE OF owner_id ON connectors
WHEN OLD.owner_id != '' AND NEW.owner_id != OLD.owner_id
BEGIN SELECT RAISE(ABORT, 'connector owner cannot change'); END;
CREATE TRIGGER IF NOT EXISTS api_tokens_owner_update BEFORE UPDATE OF user_id ON api_tokens
WHEN NEW.user_id != OLD.user_id
BEGIN SELECT RAISE(ABORT, 'api token owner cannot change'); END;
CREATE TRIGGER IF NOT EXISTS settings_owner_update BEFORE UPDATE OF user_id ON user_settings
WHEN NEW.user_id != OLD.user_id
BEGIN SELECT RAISE(ABORT, 'settings owner cannot change'); END;
CREATE TRIGGER IF NOT EXISTS alerts_owner_update BEFORE UPDATE OF user_id ON security_alerts
WHEN NEW.user_id != OLD.user_id
BEGIN SELECT RAISE(ABORT, 'alert owner cannot change'); END;
""")
    # Files next to the database must stay private too.
    try:
        for suffix in ("-wal", "-shm"):
            side = Path(str(DB_PATH) + suffix)
            if side.exists():
                os.chmod(side, 0o600)
    except OSError:
        pass
    # Owner columns isolate every chat and connector by account.
    for table in ("connectors", "connector_runs"):
        cols = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
        if "owner_id" not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''")
    run_cols = {row["name"] for row in db.execute("PRAGMA table_info(swarm_runs)")}
    for name, ddl in (("auto_size", "INTEGER NOT NULL DEFAULT 0"),
                      ("combined", "INTEGER NOT NULL DEFAULT 0"),
                      ("mcp_name", "TEXT"), ("power", "TEXT")):
        if name not in run_cols:
            db.execute(f"ALTER TABLE swarm_runs ADD COLUMN {name} {ddl}")
    find_cols = {row["name"] for row in db.execute("PRAGMA table_info(swarm_findings)")}
    for name, ddl in (("fixed_at", "REAL"), ("source", "TEXT"), ("old_text", "TEXT")):
        if name not in find_cols:
            db.execute(f"ALTER TABLE swarm_findings ADD COLUMN {name} {ddl}")
    agent_cols = {row["name"] for row in db.execute("PRAGMA table_info(swarm_agents)")}
    if "role" not in agent_cols:
        db.execute("ALTER TABLE swarm_agents ADD COLUMN role TEXT NOT NULL DEFAULT ''")
    auto_cols = {row["name"] for row in db.execute("PRAGMA table_info(autopilot)")}
    if "skill" not in auto_cols:
        db.execute("ALTER TABLE autopilot ADD COLUMN skill TEXT NOT NULL DEFAULT 'general'")


def init() -> None:
    global _READY, _MEMORY_KEEPALIVE
    if _READY:
        return
    if contexts.MEMORY_DB_URI is None:
        contexts.MEMORY_DB_URI = (
            f"file:strix-guest-{uuid.uuid4().hex[:12]}?mode=memory&cache=shared"
        )
    try:
        _MEMORY_KEEPALIVE = sqlite3.connect(
            contexts.MEMORY_DB_URI, uri=True, timeout=15)
        _MEMORY_KEEPALIVE.row_factory = sqlite3.Row
        _MEMORY_KEEPALIVE.execute("PRAGMA foreign_keys=ON")
        _MEMORY_KEEPALIVE.executescript(SCHEMA)
        _migrate(_MEMORY_KEEPALIVE)
        _MEMORY_KEEPALIVE.commit()
    except Exception:  # noqa: BLE001
        _MEMORY_KEEPALIVE = None
    with _LOCK:
        with conn() as db:
            db.executescript(SCHEMA)
            _migrate(db)
            try:
                DB_PATH.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(DB_PATH.parent, 0o700)
                if DB_PATH.exists():
                    os.chmod(DB_PATH, 0o600)
            except OSError:
                pass
    _READY = True


# ------------------------------------------------------------ user settings


def settings_get(user_id: str) -> dict:
    """The saved AI provider settings of one account only. Never shared."""
    if not user_id:
        return {}
    init()
    with conn() as db:
        row = db.execute("SELECT data FROM user_settings WHERE user_id = ?", (user_id,)).fetchone()
    if row is None:
        return {}
    try:
        data = json.loads(row["data"] or "{}")
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def settings_set(user_id: str, data: dict) -> None:
    if not user_id:
        return
    init()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO user_settings(user_id, data, updated_at) VALUES(?,?,?)"
            " ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
            (user_id, json.dumps(data or {}), time.time()),
        )


# ------------------------------------------------------------------- visitors


def note_visit(vid: str | None, path: str) -> str:
    """Count one page view. The caller keeps the ``vid`` cookie."""
    init()
    vid = vid or uuid.uuid4().hex
    now = time.time()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO visitors(vid, first_seen, last_seen, hits) VALUES(?,?,?,1) "
            "ON CONFLICT(vid) DO UPDATE SET last_seen=excluded.last_seen, hits=hits+1",
            (vid, now, now),
        )
        db.execute("INSERT INTO visits(vid, path, at) VALUES(?,?,?)", (vid, path[:200], now))
    _STATS["at"] = 0.0
    return vid


_STATS: dict = {"at": 0.0, "value": None}


def stats(force: bool = False) -> dict:
    """Real counters, read from the database. No value is made up.

    The result is held for a few seconds so a busy public page does not run
    ten count queries for every visitor. Every counter still comes from SQLite.
    """
    init()
    now = time.time()
    cached = _STATS["value"]
    if cached is not None and not force and now - _STATS["at"] < 3.0:
        return cached
    with conn() as db:
        one = lambda sql, args=(): db.execute(sql, args).fetchone()[0] or 0  # noqa: E731
        visitors = one("SELECT COUNT(*) FROM visitors")
        visits = one("SELECT COUNT(*) FROM visits")
        today = one("SELECT COUNT(*) FROM visits WHERE at >= ?", (now - 86400,))
        accounts = one("SELECT COUNT(*) FROM users")
        sign_ins = one("SELECT COUNT(*) FROM users WHERE provider != 'guest'")
        guests = one("SELECT COUNT(*) FROM users WHERE provider = 'guest'")
        active_now = one(
            "SELECT COUNT(*) FROM sessions WHERE last_seen >= ?", (now - 300,)
        )
        active_day = one(
            "SELECT COUNT(DISTINCT user_id) FROM sessions WHERE last_seen >= ?",
            (now - 86400,),
        )
        live_agents = one(
            "SELECT COUNT(*) FROM swarm_agents WHERE heartbeat >= ? AND status != 'stopped'",
            (now - 60,),
        )
        tasks_done = one("SELECT COUNT(*) FROM swarm_tasks WHERE status = 'done'")
        faults = one("SELECT COUNT(*) FROM swarm_findings")
        patches = one(
            "SELECT COUNT(*) FROM swarm_findings WHERE status IN ('patched','verified')"
        )
        rating_count, rating_avg = db.execute(
            "SELECT COUNT(*), COALESCE(AVG(stars), 0) FROM ratings"
        ).fetchone()
    result = {
        "visitors": visitors,
        "visits": visits,
        "visits_24h": today,
        "accounts": accounts,
        "sign_ins": sign_ins,
        "guests": guests,
        "active_now": active_now,
        "active_24h": active_day,
        "agents_live": live_agents,
        "tasks_done": tasks_done,
        "findings": faults,
        "patches": patches,
        "rating_count": int(rating_count or 0),
        "rating_avg": round(float(rating_avg or 0), 1),
        "server_time": now,
    }
    _STATS.update({"at": now, "value": result})
    return result


# ---------------------------------------------------------------- users/session


def _user(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    return {
        "id": row["id"],
        "provider": row["provider"],
        "email": row["email"] or "",
        "name": row["name"] or "",
        "avatar": row["avatar"] or "",
        "created_at": row["created_at"],
        "last_seen": row["last_seen"],
        "age": int(row["age"] or 0) if "age" in row.keys() else 0,
        "uses": int(row["uses"] or 0) if "uses" in row.keys() else 0,
        "rating_dismissed": bool(row["rating_dismissed"]) if "rating_dismissed" in row.keys() else False,
    }


# One fixed local account. There is no sign-in wall: every visitor is this
# operator, so chats, uploads and scans work the moment the page opens. The
# row lives in SQLite, so history and findings survive a restart.
LOCAL_SUBJECT = "local-operator"


def local_user() -> dict:
    """The always-signed-in local operator. Created on first use."""
    init()
    now = time.time()
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT * FROM users WHERE provider = 'local' AND subject = ?",
            (LOCAL_SUBJECT,),
        ).fetchone()
        if row is None:
            uid = uuid.uuid4().hex[:16]
            db.execute(
                "INSERT INTO users(id, provider, subject, email, name, avatar, created_at, last_seen)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (uid, "local", LOCAL_SUBJECT, "", "Operator", "", now, now),
            )
            row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        elif now - float(row["last_seen"] or 0) > 300:
            db.execute(
                "UPDATE users SET last_seen = ? WHERE id = ?", (now, row["id"])
            )
    return _user(row) or {}


def upsert_user(
    provider: str, subject: str, email: str = "", name: str = "", avatar: str = ""
) -> dict:
    """Make or refresh one account. A new row is a real sign-in."""
    init()
    now = time.time()
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT * FROM users WHERE provider = ? AND subject = ?", (provider, subject)
        ).fetchone()
        if row:
            db.execute(
                "UPDATE users SET email = COALESCE(NULLIF(?,''), email), "
                "name = COALESCE(NULLIF(?,''), name), "
                "avatar = COALESCE(NULLIF(?,''), avatar), last_seen = ? WHERE id = ?",
                (email, name, avatar, now, row["id"]),
            )
            uid = row["id"]
        else:
            uid = uuid.uuid4().hex[:16]
            db.execute(
                "INSERT INTO users(id, provider, subject, email, name, avatar, created_at, last_seen)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (uid, provider, subject, email, name, avatar, now, now),
            )
        row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return _user(row) or {}



# ---------------------------------------------------- per-browser identities

def meta_get(key: str) -> str | None:
    init()
    with conn() as db:
        row = db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else None


def meta_set(key: str, value: str) -> None:
    init()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO meta(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )


# The operator account is the owner of the seeded starter workspace. The
# browsers that existed before per-browser identities shipped keep that
# account; every new browser gets its own isolated guest account instead of
# sharing one. This cutoff is fixed at the moment the isolation shipped.
OPERATOR_VID_CUTOFF = 1798038000.0  # 2026-12-23 15:00 local, before this build


def operator_vids() -> set[str]:
    """Visitor ids that belong to the operator account (the owner's own
    browsers). Captured once from the visitor table, then held in meta so
    the answer never changes."""
    saved = meta_get("operator_vids")
    if saved is not None:
        return {v for v in saved.split(",") if v}
    init()
    with conn() as db:
        rows = db.execute(
            "SELECT vid FROM visitors WHERE first_seen < ?", (OPERATOR_VID_CUTOFF,)
        ).fetchall()
    vids = {str(r["vid"]) for r in rows}
    meta_set("operator_vids", ",".join(sorted(vids)))
    return vids


def guest_user(vid: str) -> dict:
    """The app's guest identity for one visitor (ephemeral).

    The caller sets the guest context first, so this row lives in the
    shared in-memory database — never the persistent one. A guest's
    chats, uploads and scan results exist only in this process's memory
    and are destroyed with the process; nothing a guest does is ever
    saved or readable by anyone else."""
    init()
    now = time.time()
    subject = str(vid)[:64] or uuid.uuid4().hex
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT * FROM users WHERE provider = 'guest' AND subject = ?", (subject,)
        ).fetchone()
        if row is None:
            uid = uuid.uuid4().hex[:16]
            db.execute(
                "INSERT INTO users(id, provider, subject, email, name, avatar, created_at, last_seen)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (uid, "guest", subject, "", "Guest", "", now, now),
            )
            row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        elif now - float(row["last_seen"] or 0) > 300:
            db.execute("UPDATE users SET last_seen = ? WHERE id = ?", (now, row["id"]))
    return _user(row) or {}


def set_password(user_id: str, password: str) -> tuple[bool, str]:
    """Give an account a password (or replace one). Every other session of
    the account is signed out, so a stolen session cannot survive the change."""
    init()
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return False, "Your password needs at least one letter and one number."
    if len(password) < 8 or len(password) > 128:
        return False, "Your password must be 8 to 128 characters."
    now = time.time()
    with _LOCK, conn() as db:
        row = db.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            return False, "Account not found."
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user_id))
        db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    return True, ""


def change_password(user_id: str, current: str, new: str) -> tuple[bool, str]:
    init()
    with conn() as db:
        row = db.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not row["password_hash"] or not verify_password(current, row["password_hash"]):
        return False, "The current password is not correct."
    return set_password(user_id, new)


def drop_other_sessions(user_id: str, keep_token: str | None) -> int:
    init()
    with _LOCK, conn() as db:
        if keep_token:
            cur = db.execute("DELETE FROM sessions WHERE user_id = ? AND token != ?", (user_id, keep_token))
        else:
            cur = db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    return cur.rowcount



# --------------------------------------------------------- email accounts

SCRYPT_N, SCRYPT_R, SCRYPT_P = 16384, 8, 1


def hash_password(password: str) -> str:
    """Salted scrypt hash. The clear password is never stored."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    try:
        algo, n, r, p, salt_hex, digest_hex = str(stored or "").split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(
            str(password).encode("utf-8"), salt=bytes.fromhex(salt_hex),
            n=int(n), r=int(r), p=int(p), dklen=len(bytes.fromhex(digest_hex)),
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def email_account(email: str) -> sqlite3.Row | None:
    """The email account row, with its password hash, or None."""
    init()
    with conn() as db:
        return db.execute(
            "SELECT * FROM users WHERE provider = 'email' AND subject = ?", (email,)
        ).fetchone()


def create_email_user(email: str, name: str, password: str, age: int = 0) -> dict:
    """Make one real email account. The caller has already checked the fields."""
    init()
    now = time.time()
    uid = uuid.uuid4().hex[:16]
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO users(id, provider, subject, email, name, avatar, created_at, last_seen, password_hash, age)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (uid, "email", email, email, name, "", now, now, hash_password(password), int(age or 0)),
        )
        row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    _STATS["at"] = 0.0
    return _user(row) or {}


def create_session(user_id: str) -> str:
    init()
    token = uuid.uuid4().hex + uuid.uuid4().hex
    now = time.time()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO sessions(token, user_id, created_at, last_seen) VALUES(?,?,?,?)",
            (token, user_id, now, now),
        )
    return token


def oauth_state_save(state: str) -> None:
    """Remember an OAuth state in SQLite so it works across workers and restarts."""
    if not state:
        return
    init()
    now = time.time()
    with _LOCK, conn() as db:
        db.execute("DELETE FROM oauth_states WHERE created_at < ?", (now - 600,))
        db.execute(
            "INSERT INTO oauth_states(state, created_at) VALUES(?,?)",
            (str(state)[:200], now),
        )


def oauth_state_take(state: str) -> bool:
    """Accept one state value once, inside ten minutes. A replay is refused."""
    if not state:
        return False
    init()
    now = time.time()
    key = str(state)[:200]
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT created_at FROM oauth_states WHERE state = ?", (key,)
        ).fetchone()
        db.execute("DELETE FROM oauth_states WHERE state = ?", (key,))
    return bool(row and now - float(row["created_at"] or 0) <= 600)


def session_user(token: str | None) -> dict | None:
    if not token:
        return None
    init()
    now = time.time()
    # Reads do not need the write lock: WAL lets many readers run at once.
    with conn() as db:
        row = db.execute("SELECT * FROM sessions WHERE token = ?", (token,)).fetchone()
        if row is None:
            return None
        # A session lives 30 days. An old one is removed on sight.
        if now - float(row["created_at"] or 0) > 30 * 24 * 3600:
            with _LOCK, conn() as wdb:
                wdb.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return None
        user = db.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        rating = db.execute(
            "SELECT stars FROM ratings WHERE user_id = ?", (row["user_id"],)
        ).fetchone()
        # A busy page must not write the database on every request. One touch
        # per minute is enough for "active now", and it keeps the server fast.
        if now - float(row["last_seen"] or 0) > 60:
            with _LOCK, conn() as wdb:
                wdb.execute("UPDATE sessions SET last_seen = ? WHERE token = ?", (now, token))
                wdb.execute("UPDATE users SET last_seen = ? WHERE id = ?", (now, row["user_id"]))
    data = _user(user) or {}
    data["rating"] = int(rating["stars"]) if rating else 0
    return data


# How many real uses a person does before Smartoai.code asks for a star rating.
RATE_AFTER = 3


def bump_use(user_id: str | None) -> None:
    """Count one real use of the app (a scan, an upload, a connector run)."""
    if not user_id:
        return
    init()
    with _LOCK, conn() as db:
        db.execute("UPDATE users SET uses = uses + 1 WHERE id = ?", (user_id,))


def rate(user_id: str, stars: int) -> dict:
    """Save one rating per account. A later rating replaces the old one."""
    init()
    stars = max(1, min(5, int(stars)))
    now = time.time()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO ratings(user_id, stars, created_at, updated_at) VALUES(?,?,?,?)"
            " ON CONFLICT(user_id) DO UPDATE SET stars = excluded.stars, updated_at = excluded.updated_at",
            (user_id, stars, now, now),
        )
    _STATS["at"] = 0.0
    return {"stars": stars}


# --------------------------------------------------------------- AI cache


def cache_get(key: str) -> str | None:
    """Cached model reply for an identical prompt. Saves free-tier credit."""
    init()
    with conn() as db:
        row = db.execute("SELECT value FROM ai_cache WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else None


def cache_set(key: str, value: str) -> None:
    init()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO ai_cache(key, value, at) VALUES(?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, at = excluded.at",
            (key, value, time.time()),
        )
        db.execute(
            "DELETE FROM ai_cache WHERE key IN (SELECT key FROM ai_cache ORDER BY at DESC LIMIT -1 OFFSET 4000)"
        )


def dismiss_rating(user_id: str | None) -> None:
    if not user_id:
        return
    init()
    with _LOCK, conn() as db:
        db.execute("UPDATE users SET rating_dismissed = 1 WHERE id = ?", (user_id,))


def user_flags(user: dict | None) -> dict:
    """What the app needs to know about rating and first-time setup."""
    if not user:
        return {"show_rating": False, "rating": 0}
    uses = int(user.get("uses") or 0)
    rating = int(user.get("rating") or 0)
    show = uses >= RATE_AFTER and not rating and not user.get("rating_dismissed")
    return {"show_rating": bool(show), "rating": rating}


def delete_account(user_id: str | None) -> None:
    """Remove the account, its sessions and its rating. Chats stay on disk."""
    if not user_id:
        return
    init()
    with _LOCK, conn() as db:
        db.execute("DELETE FROM ratings WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM user_settings WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM api_tokens WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM user_2fa WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM target_creds WHERE owner_id = ?", (user_id,))
        db.execute("DELETE FROM security_alerts WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))


def drop_session(token: str | None) -> None:
    if not token:
        return
    init()
    with _LOCK, conn() as db:
        db.execute("DELETE FROM sessions WHERE token = ?", (token,))


# --------------------------------------------------------------- rate limits


def rate_hit(key: str, limit: int, window: float) -> tuple[bool, int]:
    """Shared fixed-window limiter in SQLite. Works across restarts and workers.

    Returns ``(allowed, retry_after_seconds)``. The database is the source of
    truth, so two server processes see the same counters.
    """
    init()
    now = time.time()
    bucket = str(key or "")[:300]
    if not bucket:
        return True, 0
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT started, hits FROM rate_limits WHERE key = ?", (bucket,)
        ).fetchone()
        if row is None or now - float(row["started"] or 0) >= window:
            db.execute(
                "INSERT INTO rate_limits(key, started, hits) VALUES(?,?,1)"
                " ON CONFLICT(key) DO UPDATE SET started = excluded.started, hits = 1",
                (bucket, now),
            )
            # Keep the table small. Old rows cannot block anyone again.
            if secrets.randbelow(200) == 0:
                db.execute("DELETE FROM rate_limits WHERE started < ?", (now - 86400,))
            return True, 0
        hits = int(row["hits"] or 0)
        if hits >= limit:
            return False, max(1, int(window - (now - float(row["started"] or 0))))
        db.execute("UPDATE rate_limits SET hits = hits + 1 WHERE key = ?", (bucket,))
        return True, 0


# ------------------------------------------------------------------- 2FA


def twofa_status(user_id: str | None) -> dict:
    if not user_id:
        return {"enabled": False, "pending": False, "backup_codes_left": 0}
    init()
    with conn() as db:
        row = db.execute("SELECT * FROM user_2fa WHERE user_id = ?", (user_id,)).fetchone()
    if row is None:
        return {"enabled": False, "pending": False, "backup_codes_left": 0}
    try:
        codes = json.loads(row["backup_codes"] or "[]")
    except (TypeError, ValueError):
        codes = []
    return {"enabled": bool(row["enabled"]), "pending": not bool(row["enabled"]),
            "backup_codes_left": len(codes) if isinstance(codes, list) else 0}


def twofa_setup(user_id: str) -> str:
    """Create a new pending secret for this account. Replaces an old pending one."""
    import twofa  # noqa: PLC0415

    init()
    with conn() as db:
        row = db.execute("SELECT enabled FROM user_2fa WHERE user_id = ?", (user_id,)).fetchone()
    if row and row["enabled"]:
        raise ValueError("Two-factor authentication is already on. Turn it off first to set it up again.")
    secret = twofa.new_secret()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO user_2fa(user_id, secret, enabled, backup_codes, last_step, created_at, enabled_at)"
            " VALUES(?,?,0,'[]',0,?,NULL) ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret,"
            " enabled = 0, backup_codes = '[]', last_step = 0, created_at = excluded.created_at",
            (user_id, secret, time.time()),
        )
    return secret


def twofa_enable(user_id: str, code: str) -> tuple[bool, list[str], str]:
    import twofa  # noqa: PLC0415

    init()
    with conn() as db:
        row = db.execute("SELECT * FROM user_2fa WHERE user_id = ?", (user_id,)).fetchone()
    if row is None:
        return False, [], "Start two-factor setup first."
    if row["enabled"]:
        return False, [], "Two-factor authentication is already on."
    step = twofa.match_step(str(row["secret"]), code)
    if step is None:
        return False, [], "That code is not correct. Check your authenticator app and try again."
    plain, hashed = twofa.new_backup_codes()
    with _LOCK, conn() as db:
        db.execute(
            "UPDATE user_2fa SET enabled = 1, backup_codes = ?, last_step = ?, enabled_at = ? WHERE user_id = ?",
            (json.dumps(hashed), step, time.time(), user_id),
        )
    return True, plain, "Two-factor authentication is on."


def twofa_verify(user_id: str | None, code: str | None) -> tuple[bool, str]:
    """Check a 2FA code or a backup code for an important action or login."""
    import twofa  # noqa: PLC0415

    if not user_id:
        return False, "no-user"
    state = twofa_status(user_id)
    if not state["enabled"]:
        return True, "not-enabled"
    given = str(code or "").strip()
    if not given:
        return False, "missing"
    init()
    with conn() as db:
        row = db.execute("SELECT * FROM user_2fa WHERE user_id = ?", (user_id,)).fetchone()
    if row is None or not row["enabled"]:
        return True, "not-enabled"
    step = twofa.match_step(str(row["secret"]), given)
    if step is not None:
        if step <= int(row["last_step"] or 0):
            return False, "reused"
        with _LOCK, conn() as db:
            db.execute("UPDATE user_2fa SET last_step = ? WHERE user_id = ?", (step, user_id))
        return True, "totp"
    try:
        codes = json.loads(row["backup_codes"] or "[]")
    except (TypeError, ValueError):
        codes = []
    if isinstance(codes, list):
        ok, remaining = twofa.use_backup_code(codes, given)
        if ok:
            with _LOCK, conn() as db:
                db.execute("UPDATE user_2fa SET backup_codes = ? WHERE user_id = ?",
                           (json.dumps(remaining), user_id))
            return True, "backup"
    return False, "invalid"


def twofa_disable(user_id: str) -> None:
    init()
    with _LOCK, conn() as db:
        db.execute("DELETE FROM user_2fa WHERE user_id = ?", (user_id,))


# ---------------------------------------------------------- security alerts


def alert_add(user_id: str, chat_id: str | None, kind: str, title: str, reason: str,
              severity: str = "high", path: str = "", line: int = 0) -> dict:
    init()
    now = time.time()
    with _LOCK, conn() as db:
        cur = db.execute(
            "INSERT INTO security_alerts(user_id, chat_id, kind, title, reason, severity, path, line, created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (user_id, chat_id or "", kind[:40], title[:200], reason[:1500], severity[:20],
             str(path or "")[:400], int(line or 0), now),
        )
        alert_id = int(cur.lastrowid)
    return {"id": alert_id, "kind": kind[:40], "title": title[:200], "reason": reason[:1500],
            "severity": severity[:20], "path": str(path or "")[:400], "line": int(line or 0),
            "chat_id": chat_id or "", "created_at": now, "read_at": None}


def alert_list(user_id: str | None, limit: int = 50) -> list[dict]:
    if not user_id:
        return []
    init()
    limit = max(1, min(200, int(limit)))
    with conn() as db:
        rows = db.execute(
            "SELECT * FROM security_alerts WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def alert_unread(user_id: str | None) -> int:
    if not user_id:
        return 0
    init()
    with conn() as db:
        row = db.execute(
            "SELECT COUNT(*) FROM security_alerts WHERE user_id = ? AND read_at IS NULL", (user_id,)
        ).fetchone()
    return int(row[0] or 0)


def alert_mark_read(user_id: str, alert_id: int | None = None) -> None:
    if not user_id:
        return
    init()
    with _LOCK, conn() as db:
        if alert_id is None:
            db.execute("UPDATE security_alerts SET read_at = ? WHERE user_id = ? AND read_at IS NULL",
                       (time.time(), user_id))
        else:
            db.execute("UPDATE security_alerts SET read_at = ? WHERE user_id = ? AND id = ?",
                       (time.time(), user_id, int(alert_id)))


# ------------------------------------------------------------------ swarm read


def swarm_state(chat_id: str) -> dict:
    init()
    now = time.time()
    with conn() as db:
        run = db.execute("SELECT * FROM swarm_runs WHERE chat_id = ?", (chat_id,)).fetchone()
        auto = db.execute("SELECT * FROM autopilot WHERE chat_id = ?", (chat_id,)).fetchone()
        agents = db.execute(
            "SELECT * FROM swarm_agents WHERE chat_id = ? ORDER BY n", (chat_id,)
        ).fetchall()
        counts = {}
        for row in db.execute(
            "SELECT status, COUNT(*) FROM swarm_tasks WHERE chat_id = ? GROUP BY status",
            (chat_id,),
        ):
            counts[row[0]] = row[1]
        findings = db.execute(
            "SELECT * FROM swarm_findings WHERE chat_id = ? ORDER BY id DESC LIMIT 200",
            (chat_id,),
        ).fetchall()
        live = 0
        for row in agents:
            if row["heartbeat"] and now - row["heartbeat"] < 60 and row["status"] != "stopped":
                live += 1
    return {
        "chat_id": chat_id,
        "now": now,
        "autopilot": dict(auto) if auto else None,
        "run": dict(run) if run else None,
        "agents": [dict(row) for row in agents],
        "agents_live": live,
        "tasks": {
            "new": counts.get("new", 0),
            "running": counts.get("running", 0),
            "done": counts.get("done", 0),
            "error": counts.get("error", 0),
        },
        "findings": [dict(row) for row in findings],
        "patched": sum(1 for row in findings if row["status"] in {"patched", "verified"}),
        "verified": sum(1 for row in findings if row["status"] == "verified"),
    }


# ------------------------------------------------------------------ autopilot


def autopilot_get(chat_id: str) -> dict | None:
    init()
    with conn() as db:
        row = db.execute("SELECT * FROM autopilot WHERE chat_id = ?", (chat_id,)).fetchone()
    return dict(row) if row else None


def autopilot_set(chat_id: str, *, enabled: bool, interval_min: int, size: int,
                  instruction: str, connector_id: str, skill: str = "general") -> dict:
    """Save the 24/7 schedule of one chat. It lives in SQLite, so a server
    restart does not lose it."""
    init()
    now = time.time()
    interval = max(1, min(1440, int(interval_min or 60)))
    # 0 means Auto: the swarm sizes itself from the source tree. Only an
    # explicit request pins a number of agents.
    agents = max(0, min(128, int(size or 0)))
    next_run = now if enabled else None
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO autopilot(chat_id, enabled, interval_min, size, instruction, connector_id,"
            " next_run_at, last_status, runs, created_at, updated_at, skill)"
            " VALUES(?,?,?,?,?,?,?,?,0,?,?,?)"
            " ON CONFLICT(chat_id) DO UPDATE SET enabled=excluded.enabled,"
            " interval_min=excluded.interval_min, size=excluded.size, instruction=excluded.instruction,"
            " connector_id=excluded.connector_id, next_run_at=excluded.next_run_at,"
            " last_status=excluded.last_status, skill=excluded.skill, updated_at=excluded.updated_at",
            (chat_id, 1 if enabled else 0, interval, agents, instruction[:2000], connector_id,
             next_run, "on" if enabled else "paused", now, now, (skill or "general")[:40]),
        )
    return autopilot_get(chat_id) or {}


def swarm_active_chats() -> list[str]:
    """Chats with a live or starting swarm, used to cap parallel work per account."""
    init()
    with conn() as db:
        rows = db.execute(
            "SELECT chat_id FROM swarm_runs WHERE status IN ('running', 'starting')"
        ).fetchall()
    return [row["chat_id"] for row in rows]


def autopilot_due(now: float | None = None) -> list[dict]:
    init()
    now = time.time() if now is None else now
    with conn() as db:
        rows = db.execute(
            "SELECT * FROM autopilot WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?)"
            " ORDER BY next_run_at", (now,),
        ).fetchall()
    return [dict(row) for row in rows]


def autopilot_enabled() -> list[dict]:
    init()
    with conn() as db:
        rows = db.execute("SELECT * FROM autopilot WHERE enabled = 1 ORDER BY chat_id").fetchall()
    return [dict(row) for row in rows]


def autopilot_mark(chat_id: str, status: str, next_run_at: float | None,
                   started: bool = False) -> None:
    now = time.time()
    with _LOCK, conn() as db:
        if started:
            db.execute(
                "UPDATE autopilot SET last_status = ?, next_run_at = ?, last_run_at = ?,"
                " runs = runs + 1, updated_at = ? WHERE chat_id = ?",
                (status[:300], next_run_at, now, now, chat_id),
            )
        else:
            db.execute(
                "UPDATE autopilot SET last_status = ?, next_run_at = ?, updated_at = ? WHERE chat_id = ?",
                (status[:300], next_run_at, now, chat_id),
            )


def autopilot_reschedule(chat_id: str, when: float) -> None:
    """The worker died. Let the loop start a fresh pass now."""
    with _LOCK, conn() as db:
        db.execute("UPDATE autopilot SET next_run_at = ?, updated_at = ? WHERE chat_id = ?",
                   (when, time.time(), chat_id))


def autopilot_pause(chat_id: str, status: str = "paused") -> None:
    with _LOCK, conn() as db:
        db.execute(
            "UPDATE autopilot SET enabled = 0, next_run_at = NULL, last_status = ?, updated_at = ?"
            " WHERE chat_id = ?", (status[:300], time.time(), chat_id),
        )


def autopilot_resume() -> None:
    """On server start, every enabled schedule runs its next pass soon."""
    with _LOCK, conn() as db:
        # Older builds stored the "size or 4" default even when the caller
        # asked for Auto. Nothing in the app lets a person pin 4 agents here,
        # so those rows go back to Auto (0).
        db.execute("UPDATE autopilot SET size = 0 WHERE size = 4")
        db.execute("UPDATE autopilot SET next_run_at = ?, updated_at = ? WHERE enabled = 1",
                   (time.time(), time.time()))


def autopilot_delete(chat_id: str) -> None:
    with _LOCK, conn() as db:
        db.execute("DELETE FROM autopilot WHERE chat_id = ?", (chat_id,))


# ------------------------------------------------------------------ activity


def activity_add(user_id: str | None, chat_id: str | None, kind: str, text: str) -> None:
    """One real event for the activity feed. Nothing is added unless work ran."""
    if contexts.is_guest():
        return  # guests are ephemeral: no activity is ever recorded for them
    init()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO activity(user_id, chat_id, kind, text, created_at) VALUES(?,?,?,?,?)",
            (user_id or "", chat_id or "", kind[:40], text[:500], time.time()),
        )


def activity_list(user_id: str | None, chat_id: str | None = None, limit: int = 50) -> list[dict]:
    if not user_id:
        return []
    init()
    limit = max(1, min(200, int(limit)))
    with conn() as db:
        if chat_id:
            rows = db.execute(
                "SELECT * FROM activity WHERE user_id = ? AND chat_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, chat_id, limit),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM activity WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
    return [dict(row) for row in rows]


# --------------------------------------------------------------- API tokens


def token_create(user_id: str, name: str = "") -> dict:
    """Make one API token for CI. Only its hash is stored; the full value is
    shown once, at creation."""
    import hashlib
    import secrets

    init()
    raw = "vg_" + secrets.token_urlsafe(32)
    tid = uuid.uuid4().hex[:12]
    now = time.time()
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO api_tokens(id, user_id, name, prefix, token_hash, created_at) VALUES(?,?,?,?,?,?)",
            (tid, user_id, (name or "CI token")[:60], raw[:10], digest, now),
        )
    return {"id": tid, "name": (name or "CI token")[:60], "prefix": raw[:10], "token": raw,
            "created_at": now}


def token_list(user_id: str) -> list[dict]:
    if not user_id:
        return []
    init()
    with conn() as db:
        rows = db.execute(
            "SELECT id, name, prefix, created_at, last_used_at, revoked FROM api_tokens"
            " WHERE user_id = ? ORDER BY created_at DESC", (user_id,)
        ).fetchall()
    return [dict(row) for row in rows]


def token_verify(raw: str) -> dict | None:
    """Return the account behind a valid bearer token, or None."""
    import hashlib

    raw = (raw or "").strip()
    if not raw.startswith("vg_"):
        return None
    init()
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    now = time.time()
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT user_id FROM api_tokens WHERE token_hash = ? AND revoked = 0", (digest,)
        ).fetchone()
        if row is None:
            return None
        db.execute("UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?", (now, digest))
        user = db.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
    return _user(user) if user else None


def token_revoke(user_id: str, tid: str) -> bool:
    if not user_id or not tid:
        return False
    init()
    with _LOCK, conn() as db:
        changed = db.execute(
            "UPDATE api_tokens SET revoked = 1 WHERE id = ? AND user_id = ?", (tid, user_id)
        ).rowcount
    return bool(changed)


# ------------------------------------------------------- target-app sign-in
# Credentials an account owner saves for THEIR OWN app so scans can analyse
# the authenticated surface (object-level access behind the sign-in wall).
# Stored only server-side for that account; the secret is never returned to
# the browser after saving and never appears in reports.


def save_target_creds(owner_id: str, username: str, secret: str, label: str = "") -> None:
    with _LOCK, conn() as db:
        db.execute(
            "INSERT INTO target_creds (owner_id, username, secret, label, updated_at)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(owner_id) DO UPDATE SET username = excluded.username,"
            " secret = excluded.secret, label = excluded.label,"
            " updated_at = excluded.updated_at",
            (owner_id, username, secret, label, time.time()))


def target_creds_status(owner_id: str) -> dict:
    """Public status only - never the secret itself."""
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT username, label, updated_at FROM target_creds WHERE owner_id = ?",
            (owner_id,)).fetchone()
    if not row:
        return {"configured": False}
    return {"configured": True, "username": row["username"], "label": row["label"],
            "updated_at": row["updated_at"]}


def target_creds_present(owner_id: str) -> bool:
    with _LOCK, conn() as db:
        row = db.execute(
            "SELECT 1 FROM target_creds WHERE owner_id = ? LIMIT 1",
            (owner_id,)).fetchone()
    return row is not None


def delete_target_creds(owner_id: str) -> None:
    with _LOCK, conn() as db:
        db.execute("DELETE FROM target_creds WHERE owner_id = ?", (owner_id,))
