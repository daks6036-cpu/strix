"""A local sandbox backend for hosts without Docker.

Strix runs its agents inside a sandbox. The default backend is Docker, which
gives the agent a Kali container with the full toolset. On a host that has no
Docker daemon, the agents SDK still provides a sandbox that runs commands on the
host in an isolated temporary workspace
(:class:`agents.sandbox.sandboxes.unix_local.UnixLocalSandboxClient`). This
module registers that as the ``unix_local`` Strix backend through the public
:func:`strix.runtime.backends.register_backend` hook, adapting the manifest the
session manager builds.

The adapter keeps the isolation boundary the SDK builds: commands run in a fresh
temporary directory, and host source trees are materialised into it as
``LocalDir`` entries (copied in, not bind-mounted read-write from their original
location), rather than pointing the agent at the user's live tree.

Isolation caveat: ``unix_local`` executes as the host user with the host's tools.
It is meant for code review on a workstation, not for testing untrusted targets.
Live web targets should use the Docker backend, which the web console selects
whenever Docker is reachable.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

BACKEND_NAME = "unix_local"
_WORKSPACE_ROOT = "/workspace"

# Where a local (Docker-less) session materialises the workspace on this host.
# The engine names sources as ``/workspace/<subdir>`` because that is where a
# container puts them; a local session has no such path, so the console tells the
# agent where its sources really are instead of letting it explore a directory
# that does not exist.
_CONSOLE_WORKSPACE_ROOT = "/tmp/strix-webconsole"  # noqa: S108 - per-run temp root, 0o700


def _source_grants(entries: dict[Any, Any]) -> tuple[Any, ...]:
    """Path grants letting the sandbox read each host source tree.

    The manifest applier resolves a ``LocalDir`` against the process working
    directory and refuses anything outside it unless a grant names it. The
    session manager hands us host paths (a cloned repo, a mounted working
    directory) that live outside this process's cwd, so each one is granted
    explicitly, read-only: the agent reads the source, and writes go to its own
    sandbox workspace instead of the user's tree.
    """
    from agents.sandbox import SandboxPathGrant

    grants: list[Any] = []
    seen: set[str] = set()
    for entry in entries.values():
        src = getattr(entry, "src", None)
        if src is None:
            continue
        path = Path(src).expanduser().resolve()
        if not path.exists() or str(path) in seen:
            continue
        seen.add(str(path))
        grants.append(SandboxPathGrant(path=str(path), read_only=True))
    return tuple(grants)


def _remap_manifest(manifest: Any) -> Any:
    """Point a repo manifest's workspace root at a temp dir, keeping its entries.

    The session manager builds ``{"<subdir>": LocalDir(src=<host path>)}`` with
    ``/workspace`` as the root, which only means something inside a container.
    The local sandbox session copies entries under ``manifest.root``, so giving
    it a fresh temporary root materialises each source tree there and the agent's
    ``/workspace/<subdir>`` paths resolve inside the sandbox, not on the host.
    """
    import tempfile

    base = Path(_CONSOLE_WORKSPACE_ROOT)
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    root = tempfile.mkdtemp(prefix="run-", dir=base)
    update: dict[str, Any] = {
        "root": root,
        # Host-only identity the local session refuses to provision.
        "users": [],
        "groups": [],
        "extra_path_grants": _source_grants(getattr(manifest, "entries", {}) or {}),
    }
    try:
        return manifest.model_copy(update=update, deep=True)
    except Exception:
        logger.warning("Could not remap manifest for the local sandbox", exc_info=True)
        return manifest


async def _unix_local_backend(
    *,
    image: str,  # noqa: ARG001 - the local sandbox has no image to choose
    manifest: Any,
    exposed_ports: tuple[int, ...],  # noqa: ARG001 - no ports to expose
    bind_mounts: list[dict[str, Any]] | None = None,  # noqa: ARG001
) -> tuple[Any, Any]:
    """Bring up a session backed by the host, for a Docker-less machine."""
    from agents.sandbox.sandboxes.unix_local import (
        UnixLocalSandboxClient,
        UnixLocalSandboxClientOptions,
    )

    client = UnixLocalSandboxClient()
    options = UnixLocalSandboxClientOptions()
    session = await client.create(manifest=_remap_manifest(manifest), options=options)
    # ``create`` builds the session; ``start`` materialises the manifest into
    # the workspace, exactly as the Docker backend does.
    await session.start()
    logger.info(
        "Local sandbox session ready (root=%s)", getattr(session.state.manifest, "root", "?")
    )
    return client, session


_REGISTERED = False


def ensure_registered() -> None:
    """Register the local backend once, before any sandbox session is created."""
    global _REGISTERED  # noqa: PLW0603 - process-wide one-time registration
    if _REGISTERED:
        return
    from strix.runtime.backends import register_backend

    register_backend(BACKEND_NAME, _unix_local_backend, supports_bind_mounts=False)
    _REGISTERED = True
    logger.info("Registered sandbox backend: %s", BACKEND_NAME)


def workspace_root_for(session: Any) -> Path | None:
    """The host directory backing a local session, for reporting to the user."""
    root = getattr(getattr(getattr(session, "state", None), "manifest", None), "root", None)
    if not isinstance(root, str) or not root:
        return None
    if root == _WORKSPACE_ROOT:
        return None
    return Path(root)


def agent_workspace_root() -> str | None:
    """The directory a local session exposes to the agent, if one was created.

    The most recent session root is the one the running scan uses. ``None`` means
    the workspace is where a container puts it (``/workspace``), which is the only
    value OpenSandbox and the Docker backend ever see.
    """
    base = Path(_CONSOLE_WORKSPACE_ROOT)
    if not base.is_dir():
        return None
    roots = sorted(
        (path for path in base.iterdir() if path.is_dir()), key=lambda path: path.stat().st_mtime
    )
    return str(roots[-1]) if roots else None


__all__ = [
    "BACKEND_NAME",
    "agent_workspace_root",
    "ensure_registered",
    "workspace_root_for",
]
