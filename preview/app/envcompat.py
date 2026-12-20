# SPDX-License-Identifier: Apache-2.0
"""Environment names for Smartoai.code, with old Vigil names as aliases.

Every setting now uses the ``SMARTOAI_`` prefix. The old ``VIGIL_`` name of
the same setting still works, so an existing deployment keeps its settings.
A value with the new name wins when both are set.
"""

from __future__ import annotations

import os
from pathlib import Path

NEW_PREFIX = "SMARTOAI_"
OLD_PREFIX = "VIGIL_"


def env_value(name: str, default: str = "") -> str:
    """Read ``SMARTOAI_<name>``, then ``VIGIL_<name>``, then ``default``."""
    key = str(name or "").strip().lstrip("_").upper()
    for prefix in (NEW_PREFIX, OLD_PREFIX):
        value = os.environ.get(prefix + key)
        if value is not None and value != "":
            return value
    return default


def env_int(name: str, default: int, low: int | None = None, high: int | None = None) -> int:
    try:
        number = int(float(env_value(name, str(default))))
    except (TypeError, ValueError):
        number = default
    if low is not None:
        number = max(low, number)
    if high is not None:
        number = min(high, number)
    return number


def env_bool(name: str, default: bool = False) -> bool:
    raw = env_value(name, "1" if default else "0").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def runtime_data_dir(app_dir: Path) -> Path:
    """Return the folder for mutable data: database, chats, uploads, settings.

    ``SMARTOAI_DATA_DIR`` wins. On Vercel the code folder is read-only, so the
    default becomes ``/tmp/smartoai-data``. Everywhere else it stays next to
    the app, as before.
    """
    override = (env_value("DATA_DIR") or "").strip()
    if override:
        return Path(override).expanduser()
    if (os.environ.get("VERCEL") or "").strip() in {"1", "true"}:
        return Path("/tmp/smartoai-data")
    return Path(app_dir) / "data"
