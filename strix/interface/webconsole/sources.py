"""Accept source code into a scan without copying it by hand.

The engine's white-box mode wants a *directory*: it mounts it into the sandbox,
tells the agent the tree is there, and asks it to find loopholes in the code. A
browser cannot hand over a directory, and a single file is often all a user has
(paste one controller, one ``.env``, one frontend bundle). So this module turns
uploads and pasted text into a real directory the engine already understands:

- ``.zip`` / ``.jar`` / ``.whl`` / ``.tar`` / ``.tar.gz`` / ``.tgz`` archives are
  extracted into a fresh staging directory;
- pasted, or uploaded, single files are written into that directory, keeping
  their original name so the agent can see what it is.

Everything lands under one staging root inside ``strix_runs/`` so a scan can be
started from the console with no host path typed at all, and so the engine's
own mount checks see a normal project directory.

Safety: an upload is untrusted input. Extraction refuses absolute paths,
``..`` traversal (zip-slip), symlinks and device entries, and applies entry-count
and uncompressed-size limits so a small archive cannot expand into the machine's
disk. Text is written as bytes, never interpreted.
"""

from __future__ import annotations

import io
import logging
import re
import shutil
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

# An upload from a chat UI is source code, not a dataset. 64 MB compressed is
# already a large repository; the uncompressed cap and entry count stop a
# compression bomb from filling the disk.
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 20_000
MAX_PASTED_CHARS = 400_000

STAGING_DIRNAME = "uploads"
_ARCHIVE_SUFFIXES = (".zip", ".jar", ".whl", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".txz")

# Extensions the console recognises as "this is code I can review". The list is
# deliberately wide: the point is to tell an operator their upload was accepted
# as source, not to gate what the agent may read.
CODE_SUFFIXES = frozenset(
    {
        # web frontend / backend
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".vue",
        ".svelte",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".html",
        ".htm",
        ".hbs",
        ".ejs",
        ".pug",
        # servers and general-purpose
        ".py",
        ".pyi",
        ".rb",
        ".php",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".cs",
        ".fs",
        ".vb",
        ".swift",
        ".m",
        ".mm",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".cxx",
        ".hh",
        ".ex",
        ".exs",
        ".erl",
        ".hrl",
        ".clj",
        ".cljs",
        ".dart",
        ".lua",
        ".pl",
        ".pm",
        ".r",
        ".jl",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".bat",
        ".sql",
        ".graphql",
        ".gql",
        ".proto",
        ".thrift",
        # config that leaks or gates access
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".properties",
        ".xml",
        ".gradle",
        ".tf",
        ".tfvars",
        ".dockerfile",
        ".lock",
        ".pem",
        ".key",
        # docs that describe the app
        ".md",
        ".mdx",
        ".rst",
        ".txt",
        # archives that are really source bundles
        ".zip",
        ".tgz",
    }
)

_CODE_FILENAMES = frozenset(
    {
        "dockerfile",
        "makefile",
        "rakefile",
        "gemfile",
        "procfile",
        "vagrantfile",
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "composer.json",
        "requirements.txt",
        "pyproject.toml",
        "go.mod",
        "cargo.toml",
        "pom.xml",
        "build.gradle",
        ".env",
        ".env.example",
        ".env.local",
        ".gitignore",
        ".htaccess",
        "nginx.conf",
        "caddyfile",
    }
)


class UploadError(ValueError):
    """An upload the console refuses; the message is shown to the operator."""


def looks_like_code(filename: str) -> bool:
    """Whether a name is source code the console will accept as a file target."""
    name = Path(filename).name
    lowered = name.lower()
    if lowered in _CODE_FILENAMES:
        return True
    # ``.env.production``, ``.env.local`` and friends carry secrets; accept them.
    if lowered.startswith(".env"):
        return True
    suffix = Path(lowered).suffix
    if suffix in CODE_SUFFIXES:
        return True
    # ``foo.tar.gz``: only the last suffix is seen by Path.suffix.
    return any(lowered.endswith(extra) for extra in _ARCHIVE_SUFFIXES)


def is_archive(filename: str) -> bool:
    lowered = Path(filename).name.lower()
    return any(lowered.endswith(suffix) for suffix in _ARCHIVE_SUFFIXES)


def safe_filename(filename: str) -> str:
    """A single, harmless path component for an uploaded name.

    The browser sends ``C:\\Users\\me\\app.zip`` or ``../../etc/passwd`` for
    some clients; only the last component is kept and anything that is not a
    plain name character is replaced. The result is never empty.
    """
    name = filename.replace("\\", "/").split("/")[-1].strip()
    name = re.sub(r"[\x00-\x1f\x7f]", "", name)
    name = re.sub(r"[^A-Za-z0-9._@+-]", "-", name).lstrip(".")
    if not name or name in {".", ".."}:
        return "upload"
    return name[:120]


def staging_root(base_dir: Path) -> Path:
    root = base_dir / STAGING_DIRNAME
    root.mkdir(parents=True, exist_ok=True)
    return root


def _new_job_dir(base_dir: Path) -> Path:
    """A fresh directory per upload batch, so two sessions never share files."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    token = f"{int((time.time() % 1) * 1_000_000):06d}"
    path = staging_root(base_dir) / f"src-{stamp}-{token}"
    path.mkdir(parents=True, exist_ok=False)
    return path


def _assert_inside(base: Path, candidate: Path) -> None:
    try:
        candidate.resolve().relative_to(base.resolve())
    except ValueError as exc:
        raise UploadError(
            f"The archive contains an entry outside the extraction folder ({candidate})."
        ) from exc


def _extract_zip(data: bytes, dest: Path) -> int:
    written = 0
    total = 0
    try:
        bundle = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise UploadError("That file is not a readable zip archive.") from exc
    with bundle:
        entries = bundle.infolist()
        if len(entries) > MAX_ARCHIVE_ENTRIES:
            raise UploadError(f"The archive has too many entries ({len(entries)}).")
        for entry in entries:
            target = dest / entry.filename
            _assert_inside(dest, target)
            # Symlinks are stored as a mode bit; extracting one would let the
            # archive point the agent at files outside the workspace.
            mode = (entry.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                logger.warning("Skipping symlink in upload: %s", entry.filename)
                continue
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += entry.file_size
            if total > MAX_EXTRACTED_BYTES:
                raise UploadError("The archive expands past the size limit.")
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(entry) as source, target.open("wb") as sink:
                shutil.copyfileobj(source, sink, length=256 * 1024)
            written += 1
    return written


def _extract_tar(data: bytes, dest: Path) -> int:
    written = 0
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as bundle:
            members = bundle.getmembers()
            if len(members) > MAX_ARCHIVE_ENTRIES:
                raise UploadError(f"The archive has too many entries ({len(members)}).")
            for member in members:
                target = dest / member.name
                _assert_inside(dest, target)
                if member.issym() or member.islnk():
                    logger.warning("Skipping link in upload: %s", member.name)
                    continue
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    logger.warning("Skipping special file in upload: %s", member.name)
                    continue
                total += member.size
                if total > MAX_EXTRACTED_BYTES:
                    raise UploadError("The archive expands past the size limit.")
                source = bundle.extractfile(member)
                if source is None:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with source, target.open("wb") as sink:
                    shutil.copyfileobj(source, sink, length=256 * 1024)
                written += 1
    except tarfile.TarError as exc:
        raise UploadError("That file is not a readable tar archive.") from exc
    return written


def _single_root(dest: Path) -> Path:
    """Collapse ``repo/`` wrappers so the mounted tree starts at the code.

    A GitHub zip contains one top-level folder; keeping it would make the agent's
    paths one level deeper than the user expects and hide the project name.
    """
    children = [child for child in dest.iterdir() if not child.name.startswith(".")]
    if len(children) == 1 and children[0].is_dir():
        inner = list(children[0].iterdir())
        if inner:
            return children[0]
    return dest


def save_upload(
    *,
    base_dir: Path,
    filename: str,
    data: bytes,
    text: str | None = None,
) -> dict[str, Any]:
    """Store one upload and report what was found.

    Returns ``{"path", "kind", "files", "display"}`` where ``kind`` is
    ``archive``, ``code`` or ``note``. ``path`` is the directory a scan should
    target: an extracted tree for an archive, the file itself for a single file.
    """
    if len(data) > MAX_UPLOAD_BYTES:
        raise UploadError(
            f"'{filename}' is {len(data) // (1024 * 1024)} MB; the limit is "
            f"{MAX_UPLOAD_BYTES // (1024 * 1024)} MB."
        )
    name = safe_filename(filename)
    job = _new_job_dir(base_dir)

    if is_archive(name):
        if not data:
            raise UploadError(f"'{filename}' is empty.")
        workers = (
            _extract_tar
            if name.lower().endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".txz"))
            else _extract_zip
        )
        count = workers(data, job)
        if count == 0:
            raise UploadError(f"'{filename}' contained no files.")
        root = _single_root(job)
        return {
            "path": str(root),
            "kind": "archive",
            "files": count,
            "display": f"{name} ({count} file{'s' if count != 1 else ''})",
        }

    # A single file: either uploaded bytes or pasted text. Both are written
    # verbatim next to each other so one scan can cover several files.
    if text is not None:
        body = text.encode("utf-8", "replace")
        if len(text) > MAX_PASTED_CHARS:
            raise UploadError(f"Pasted text is longer than {MAX_PASTED_CHARS:,} characters.")
        if not body:
            raise UploadError("There is nothing to save: the pasted text is empty.")
        name = safe_filename(filename or "pasted.txt")
    else:
        body = data
        if not body:
            raise UploadError(f"'{filename}' is empty.")

    kind = "code" if looks_like_code(name) else "note"
    target = job / name
    target.write_bytes(body)
    return {
        "path": str(target),
        "kind": kind,
        "files": 1,
        "display": name,
    }


def ingest_uploads(
    *,
    base_dir: Path,
    files: list[dict[str, Any]],
    pasted: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Store a batch of uploads into one directory and return the scan target.

    Files are grouped so a scan sees them together: archives are extracted next
    to each other and loose files are written beside the extracted trees, which
    is what a reviewer with "here is the repo plus one config file" actually
    means.
    """
    if not files and not pasted:
        raise UploadError("No files were uploaded.")

    job = _new_job_dir(base_dir)
    saved: list[dict[str, Any]] = []
    code_files = 0
    extracted = 0

    for entry in files:
        name = safe_filename(str(entry.get("filename") or "upload"))
        raw = entry.get("data") or b""
        if not isinstance(raw, (bytes, bytearray)):
            raise UploadError(f"'{name}' arrived in an unusable form.")
        payload = bytes(raw)
        if len(payload) > MAX_UPLOAD_BYTES:
            raise UploadError(
                f"'{name}' is {len(payload) // (1024 * 1024)} MB; the limit is "
                f"{MAX_UPLOAD_BYTES // (1024 * 1024)} MB."
            )
        if is_archive(name):
            if not payload:
                raise UploadError(f"'{name}' is empty.")
            count = (
                _extract_tar(payload, job)
                if name.lower().endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".txz"))
                else _extract_zip(payload, job)
            )
            extracted += count
            saved.append({"name": name, "kind": "archive", "files": count})
            continue
        if not payload:
            raise UploadError(f"'{name}' is empty.")
        (job / name).write_bytes(payload)
        if looks_like_code(name):
            code_files += 1
        saved.append(
            {"name": name, "kind": "code" if looks_like_code(name) else "note", "files": 1}
        )

    for index, entry in enumerate(pasted or [], start=1):
        text = str(entry.get("text") or "")
        if not text.strip():
            continue
        if len(text) > MAX_PASTED_CHARS:
            raise UploadError(f"Pasted text is longer than {MAX_PASTED_CHARS:,} characters.")
        name = safe_filename(str(entry.get("filename") or f"pasted-{index}.txt"))
        (job / name).write_bytes(text.encode("utf-8", "replace"))
        if looks_like_code(name):
            code_files += 1
        saved.append(
            {"name": name, "kind": "code" if looks_like_code(name) else "note", "files": 1}
        )

    if not saved:
        raise UploadError("No files were uploaded.")

    root = _single_root(job) if extracted and not code_files else job
    total_files = sum(int(item["files"]) for item in saved)
    return {
        "path": str(root),
        "files": total_files,
        "entries": saved,
        "display": _describe(saved, total_files),
        "has_archives": bool(extracted),
    }


def _describe(saved: list[dict[str, Any]], total_files: int) -> str:
    archives = [item for item in saved if item["kind"] == "archive"]
    loose = [item for item in saved if item["kind"] != "archive"]
    parts: list[str] = []
    if archives:
        names = ", ".join(str(item["name"]) for item in archives[:3])
        parts.append(f"{names} ({total_files} file{'s' if total_files != 1 else ''})")
    if loose:
        names = ", ".join(str(item["name"]) for item in loose[:3])
        more = "" if len(loose) <= 3 else f" +{len(loose) - 3}"
        parts.append(f"{names}{more}")
    return " · ".join(parts) or f"{total_files} file(s)"


__all__ = [
    "CODE_SUFFIXES",
    "MAX_PASTED_CHARS",
    "MAX_UPLOAD_BYTES",
    "UploadError",
    "ingest_uploads",
    "is_archive",
    "looks_like_code",
    "safe_filename",
    "save_upload",
    "staging_root",
]
