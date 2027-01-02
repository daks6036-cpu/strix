"""Request-scoped routing for ephemeral guest sessions.

Strix treats guests differently from accounts: a guest's chats, uploads
and scan findings live only in memory for that one visit — nothing is
written to the persistent database or the chats/sources directories, and
the data can never be used by, or shown to, anyone else. When the
process stops they are gone entirely.

This small module carries the *current request's* guest identity (a
ContextVar) plus the path roots a guest's files live under. ``store``,
``server`` and ``agents`` consult it whenever they open a database
connection or resolve a chats/sources directory:

- the database is a shared-cache in-memory SQLite database that exists
  only for this process (created lazily by ``store.init``),
- chat files and upload trees sit under a per-guest temporary directory
  that is deleted when the guest's last chat is removed.

The context is propagated into the agents pipeline thread explicitly with
``contextvars.copy_context``; the swarm worker is a separate process, so
guests are kept on the in-process agents pipeline (enforced in
``server.launch_swarm``) rather than the swarm subprocess.
"""
from __future__ import annotations

import contextvars
import shutil
import threading
import time
from pathlib import Path

# Set by server._user() for the current request when the caller is a guest.
CURRENT_USER_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "strix_current_user", default=None)
CURRENT_GUEST: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "strix_current_guest", default=False)
# The shared-cache memory database URI the guest stores live in. Set once
# by store.init() before any guest request runs.
MEMORY_DB_URI: str | None = None
# Guest file trees: {guest user_id: (chats_dir_str, sources_dir_str)}. A
# guest's chats and uploads exist only under these per-guest roots.
_GUEST_DIRS: dict[str, tuple[str, str]] = {}
_GUEST_DIRS_LOCK = threading.Lock()


def set_current(user_id: str | None, guest: bool = False) -> contextvars.Token:
    t1 = CURRENT_USER_ID.set(user_id)
    t2 = CURRENT_GUEST.set(bool(guest))
    return (t1, t2)  # type: ignore[return-value]


def set_guest_dirs(user_id: str, chats_dir: str, sources_dir: str) -> None:
    with _GUEST_DIRS_LOCK:
        _GUEST_DIRS[user_id] = (chats_dir, sources_dir)


def drop_guest_dirs(user_id: str | None) -> tuple[str, str] | None:
    if not user_id:
        return None
    with _GUEST_DIRS_LOCK:
        return _GUEST_DIRS.pop(user_id, None)


def guest_dirs(user_id: str | None) -> tuple[str, str] | None:
    if not user_id:
        return None
    with _GUEST_DIRS_LOCK:
        return _GUEST_DIRS.get(user_id)


def is_guest() -> bool:
    return bool(CURRENT_GUEST.get())


def is_guest_user(user_id: str | None) -> bool:
    return GUESTS.is_guest(user_id)


def is_guest_user(user_id: str | None) -> bool:
    return GUESTS.is_guest(user_id)


def is_guest_user(user_id: str | None) -> bool:
    return GUESTS.is_guest(user_id)


def current_user_id() -> str | None:
    return CURRENT_USER_ID.get()


def chats_dir_for(owner_id: str | None, fallback: str) -> str:
    """The chats directory for ``owner_id`` (guest dirs for guests)."""
    found = guest_dirs(owner_id)
    return found[0] if found else fallback


def sources_dir_for(owner_id: str | None, fallback: str) -> str:
    found = guest_dirs(owner_id)
    return found[1] if found else fallback


def _guest_root(user_id: str | None) -> Path | None:
    found = guest_dirs(user_id)
    return Path(found[0]).parent if found else None


def guest_runs_dir(user_id: str | None) -> Path | None:
    root = _guest_root(user_id)
    return root / "runs" if root is not None else None


def guest_reports_dir(user_id: str | None) -> Path | None:
    root = _guest_root(user_id)
    return root / "reports" if root is not None else None


class GuestSession:
    """A guest's lifetime. Owns the temp directory holding its chat JSON
    files and uploaded sources; ``close()`` destroys both trees.

    Chat JSON files are keyed by chat id, which every code path resolves
    against the chats directory recorded here, so a guest's files never
    touch the persistent directories.
    """

    def __init__(self, user_id: str, root: Path) -> None:
        self.user_id = user_id
        self.root = Path(root)
        self.chats = self.root / "chats"
        self.sources = self.root / "sources"
        self.created = time.time()
        self.last_seen = time.time()
        self.chats.mkdir(parents=True, exist_ok=True)
        self.sources.mkdir(parents=True, exist_ok=True)
        set_guest_dirs(user_id, str(self.chats), str(self.sources))

    def close(self) -> None:
        drop_guest_dirs(self.user_id)
        try:
            shutil.rmtree(self.root, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass


class GuestStore:
    """Registry of live guest sessions (one per guest user id)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, GuestSession] = {}

    def get_or_create(self, user_id: str) -> GuestSession:
        with self._lock:
            session = self._sessions.get(user_id)
            if session is not None:
                session.last_seen = time.time()
                return session
            import tempfile

            root = Path(tempfile.mkdtemp(prefix="strix-guest-"))
            session = GuestSession(user_id, root)
            self._sessions[user_id] = session
            return session

    def discard(self, user_id: str | None) -> None:
        if not user_id:
            return
        with self._lock:
            session = self._sessions.pop(user_id, None)
        if session is not None:
            session.close()

    def sweep(self, max_idle_seconds: float) -> int:
        """Destroy guest sessions idle longer than the limit (backstop for
        guests who left without the beacon — closed tab, dead battery).
        Returns how many sessions were closed."""
        now = time.time()
        stale = []
        with self._lock:
            for uid, session in list(self._sessions.items()):
                seen = getattr(session, "last_seen", session.created)
                if now - seen > max_idle_seconds:
                    stale.append(uid)
        for uid in stale:
            self.discard(uid)
        return len(stale)

    def is_guest(self, user_id: str | None) -> bool:
        if not user_id:
            return False
        with self._lock:
            return user_id in self._sessions

    def forget(self, user_id: str | None) -> None:
        """Drop a guest's session without destroying files (dirs already
        registered means get_or_create would collide; used after close)."""
        if not user_id:
            return
        with self._lock:
            self._sessions.pop(user_id, None)


GUESTS = GuestStore()


def run_in_guest_context(user_id: str, fn, *args, **kwargs):
    """Run ``fn`` with the guest contextvars set (used for the agents
    pipeline thread, which must inherit the request's context)."""
    token = set_current(user_id, True)
    try:
        return fn(*args, **kwargs)
    finally:
        CURRENT_USER_ID.reset(token[0])
        CURRENT_GUEST.reset(token[1])
