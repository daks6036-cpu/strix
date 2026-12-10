"""Run the web console on Python 3.11 when installed dependencies require 3.12.

Why this exists
---------------
Strix requires Python 3.12+ (see ``pyproject.toml``), and its own source uses
3.12 syntax. The web console is developed and deployed here on a host that only
ships Python 3.11 and cannot download a 3.12 interpreter, because this
environment's network policy does not serve CPython builds or GitHub release
assets.

Two *installed dependency* packages use 3.12-only syntax (``caido-server-auth``
uses ``type`` aliases; ``caido-sdk-client`` uses PEP 695 generics), and pip
refuses to install them on 3.11 because they declare ``Requires-Python >= 3.12``.
This module rewrites just those installed files, in place, so the engine can be
exercised and the console served.

It is a development shim, not part of the product: on a supported interpreter it
does nothing, and every rewrite is reported. A rewrite that would not compile is
skipped rather than written, so the install is never corrupted.

Usage::

    python -m strix.interface.webconsole._py311_compat --check
    python -m strix.interface.webconsole._py311_compat --apply
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path


# PEP 695 generic parameters on a def/class: ``def f[T](`` / ``class C[T]:``
_GENERIC_DEF_RE = re.compile(
    r"^(?P<indent>\s*)(?P<prefix>(?:async\s+)?)(?P<kind>def|class)\s+"
    r"(?P<name>\w+)\[(?P<params>[^\]]+)\]"
)
_TYPE_ALIAS_RE = re.compile(r"^type\s+(\w+)\s*=\s*(.+)$", re.M)
_PEP695_HINT_RE = re.compile(r"^\s*(?:async\s+)?(?:def|class)\s+\w+\[|^\s*type\s+\w+\s*=", re.M)

_PACKAGES = ("caido_server_auth", "caido_sdk_client")

# Strix's own source uses PEP 695 generics in three tool modules. The product
# targets Python 3.12, where that is correct; on 3.11 those three files cannot
# even be imported, which breaks the proxy and web-search tool modules. They are
# listed explicitly (never discovered) so the shim cannot touch anything else.
_STRIX_SOURCE_FILES = (
    "strix/tools/proxy/tools.py",
    "strix/tools/proxy/caido_api.py",
    "strix/tools/web_search/tool.py",
)


def _needs_rewrite(path: Path) -> bool:
    """True when a file does not parse as-is and uses 3.12-only syntax."""
    try:
        ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        text = path.read_text(encoding="utf-8", errors="replace")
        return bool(_PEP695_HINT_RE.search(text))
    return False


def _rewrite_type_aliases(text: str) -> tuple[str, int]:
    """``type X = T`` becomes the equivalent module-level ``X = T``."""
    return _TYPE_ALIAS_RE.subn(r"\1 = \2", text)


def _rewrite_generics(text: str) -> tuple[str, int]:
    """``def f[T](x: T)`` becomes ``def f(x: T)`` plus a module-level ``TypeVar``.

    Only the module-level ``def``/``class`` form is handled, which is what the
    installed packages use. Constraints and bounds on the parameter list are
    dropped along with the parameter list itself; the parameters stay usable by
    their bare names.
    """
    out: list[str] = []
    typevars: list[tuple[str, str]] = []
    changed = 0
    for line in text.splitlines():
        match = _GENERIC_DEF_RE.match(line)
        if not match:
            out.append(line)
            continue
        params = [
            part.strip().split(":", 1)[0].strip() for part in match.group("params").split(",")
        ]
        params = [part for part in params if part]
        if not params:
            out.append(line)
            continue
        tail = line[match.end() :]
        out.append(
            f"{match.group('indent')}{match.group('prefix')}{match.group('kind')} "
            f"{match.group('name')}{tail}"
        )
        typevars.extend((param, match.group("name")) for param in params)
        changed += 1
    if not changed:
        return text, 0

    unique: dict[str, str] = {}
    for param, owner in typevars:
        if re.fullmatch(r"[A-Za-z_]\w*", param) and param not in unique:
            unique[param] = owner

    # The ``TypeVar`` declarations must follow every import, or the rewrite would
    # introduce an E402 (and, for a module that later imports lazily, shadow the
    # name before its definition). Merge into an existing ``from typing import``
    # line when there is one, then insert the declarations after the last import.
    typing_at = next(
        (
            index
            for index, line in enumerate(out)
            if line.startswith("from typing import ") and "TypeVar" not in line
        ),
        None,
    )
    declarations: list[str] = []
    if typing_at is not None:
        names = out[typing_at][len("from typing import ") :]
        merged = sorted({name.strip() for name in names.split(",")} | {"TypeVar"})
        out[typing_at] = f"from typing import {', '.join(merged)}"
    else:
        declarations.append("from typing import TypeVar")

    insert_at = 0
    for index, line in enumerate(out):
        if line.startswith(("import ", "from ")):
            insert_at = index + 1

    body = [f'{p} = TypeVar("{p}")' for p in unique]
    rewritten = "\n".join([*out[:insert_at], *declarations, "", *body, "", *out[insert_at:]]) + "\n"
    return rewritten, changed


def patch_file(path: Path, *, apply: bool) -> str | None:
    """Describe what would change in ``path``, or None when nothing needs to."""
    if not path.is_file() or not _needs_rewrite(path):
        return None
    text = path.read_text(encoding="utf-8")
    rewritten, aliases = _rewrite_type_aliases(text)
    rewritten, generics = _rewrite_generics(rewritten)
    if not aliases and not generics:
        return None
    try:
        compile(rewritten, str(path), "exec")
    except SyntaxError as exc:
        print(f"  ! {path}: rewrite would not compile ({exc.msg}); left untouched", file=sys.stderr)
        return None
    if apply:
        path.write_text(rewritten, encoding="utf-8")
    return f"{path}: {aliases} type alias(es), {generics} generic def(s)"


def _package_locations() -> list[Path]:
    """Directories of the target packages, found without importing them.

    Importing is exactly what fails on 3.11 (the packages do not parse), so the
    search uses the interpreter's import path instead: a directory that contains
    the package's ``__init__.py``. Editable installs and ``--user`` installs are
    both covered because every ``sys.path`` entry is searched.
    """
    locations: list[Path] = []
    for name in _PACKAGES:
        for entry in sys.path:
            candidate = Path(entry or ".") / name
            if (candidate / "__init__.py").is_file():
                locations.append(candidate.resolve())
                break
    return locations


def _targets() -> list[Path]:
    targets: list[Path] = []
    for location in _package_locations():
        targets.extend(sorted(location.rglob("*.py")))
    strix_root = Path(__file__).resolve().parents[2].parent
    targets.extend(path for name in _STRIX_SOURCE_FILES if (path := strix_root / name).is_file())
    return targets


def _interpreter_is_new_enough(version: object) -> bool:
    """Whether the running interpreter can parse the sources unaided.

    Kept out of :func:`main` so a type checker pinned to 3.12 does not treat the
    3.11 path as dead code.
    """
    info = getattr(version, "version_info", None)
    return tuple(info[:2]) >= (3, 12) if info is not None else False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m strix.interface.webconsole._py311_compat",
        description="Make 3.12-only installed dependencies parse on Python 3.11.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Report files that need a rewrite.")
    mode.add_argument("--apply", action="store_true", help="Rewrite the files in place.")
    args = parser.parse_args(argv)

    if _interpreter_is_new_enough(sys):
        print("Python 3.12 or newer: nothing to do.")
        return 0

    changes = [note for path in _targets() if (note := patch_file(path, apply=args.apply))]
    if not changes:
        print("No rewrite needed in the installed dependencies.")
        return 0
    verb = "Rewrote" if args.apply else "Would rewrite"
    for note in changes:
        print(f"{verb} {note}")
    if not args.apply:
        print("\nRe-run with --apply to write the changes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
