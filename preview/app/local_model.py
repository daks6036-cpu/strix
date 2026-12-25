"""Local source model: offline statistical analysis of the uploaded code.

No API key, no network, no downloaded weights. This is a small deterministic
model whose features are computed from the source itself, designed to catch
what line-based rules structurally cannot see:

- **Taint spread (security):** request data assigned to a variable on one
  line and reaching a dangerous sink (query, exec, innerHTML, file read,
  fetch, redirect...) up to 15 lines later. The flow rules match same-line
  source->sink shapes; this follows the variable.
- **Duplicated blocks (slop):** 6-line normalised shingles (string/number
  literals masked) that repeat across files or inside one file - copy-pasted
  generated filler that no per-line rule can recognise.
- **High-entropy strings (security hint):** long quoted literals whose
  Shannon entropy and character-class mix look like a hardcoded secret the
  pattern rules did not match (custom formats, encodings, split secrets).

Findings carry the same evidence shape as the other reviewers (file, line,
snippet) and are attributed like any other finding. Everything is computed
fresh from the upload in front of us; nothing is seeded or downloaded.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

import local_engine

MODEL_INFO = {
    "name": "local-source-model",
    "offline": True,
    "needs_api_key": False,
    "features": ["taint-spread", "duplicated-block", "high-entropy-string"],
}

_SOURCE = re.compile(
    r"(?:\breq\.(?:body|query|params|headers|cookies)\b"
    r"|\brequest\.(?:json|args|values|form|data|cookies|headers)\b"
    r"|\blocation\.(?:search|hash|href)\b|\bdocument\.URL\b|\bwindow\.name\b"
    r"|\bevent\.data\b|\bgetParameter\s*\()")
_SINK = re.compile(
    r"(?:\.query\s*\(|\.execute\s*\(|\.executemany\s*\(|\bcursor\.execute\s*\("
    r"|\bexec(?:Sync)?\s*\(|\bexecFile\s*\(|\bspawn\s*\("
    r"|\.innerHTML\s*=|\.outerHTML\s*=|\beval\s*\(|new\s+Function\s*\("
    r"|\breadFile(?:Sync)?\s*\(|\bsendFile\s*\(|\bfetch\s*\(|\baxios(?:\.\w+)?\s*\("
    r"|\bredirect\s*\(|\bos\.system\s*\(|\bsubprocess\.(?:call|run|Popen)\s*\("
    r"|\brender_template_string\s*\()")
_SINK_WORDS = (
    "query", "execute", "exec", "innerHTML", "outerHTML", "eval", "readFile",
    "sendFile", "fetch", "axios", "redirect", "system", "subprocess",
    "render_template_string", "Function",
)
_ASSIGN = re.compile(r"\b([A-Za-z_$][\w$]*)\s*=\s*([^\n]{0,160})$")
_DESTRUCTURE = re.compile(r"\{\s*([^}]{1,120})\}\s*=\s*(?:req|request)\.(?:body|query|params)\b")
_STRING_LIT = re.compile(r"'([^'\n]{24,})'|\"([^\"\n]{24,})\"")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _finding(dimension, stype, severity, title, detail, remediation, rel, line_no, snippet):
    return {
        "dimension": dimension, "type": stype, "severity": severity,
        "title": title, "detail": detail, "remediation": remediation,
        "file": rel, "line": line_no, "snippet": (snippet or "")[:180].strip(),
    }


def _taint_spread(rel: str, lines: list[str]) -> list[dict]:
    """Request-sourced variables that reach a sink within the next lines."""
    out: list[dict] = []
    tainted: dict[str, int] = {}  # var name -> assignment line (1-based)
    for idx, line in enumerate(lines):
        dm = _DESTRUCTURE.search(line)
        if dm:
            for name in re.findall(r"[A-Za-z_$][\w$]*", dm.group(1)):
                if name not in ("true", "false", "null", "undefined"):
                    tainted[name] = idx + 1
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "#", "/*", "*")):
            continue
        m = _ASSIGN.search(line)
        if m and _SOURCE.search(m.group(2)):
            tainted[m.group(1)] = idx + 1
    reported: set[tuple[str, int]] = set()
    for name, assign_line in sorted(tainted.items(), key=lambda kv: kv[1]):
        if len(out) >= 3:
            break
        word = re.compile(r"\b" + re.escape(name) + r"\b")
        for j in range(assign_line, min(len(lines), assign_line + 15)):
            sink_line = lines[j]
            s = sink_line.lstrip()
            if s.startswith(("//", "#", "/*", "*")):
                continue
            if _SINK.search(sink_line) and word.search(sink_line):
                key = (name, j + 1)
                if key in reported:
                    continue
                reported.add(key)
                out.append(_finding(
                    "security", "taint-spread", "medium",
                    "Request data reaches a dangerous sink through a variable",
                    f"`{name}` is assigned from the request at line {assign_line} and used in a {next((w for w in _SINK_WORDS if w in sink_line), 'sink')} call at line {j + 1}. Line-based rules miss this because source and sink are on different lines - this is the classic injection/data-flow shape.",
                    "Validate and allow-list the value at assignment, or bind it as a parameter at the sink; never interpolate request data into queries, commands, HTML or paths.",
                    rel, j + 1, sink_line))
                break
    return out


def _normalised(line: str) -> str:
    s = line.strip().lower()
    s = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "STR", s)
    s = re.sub(r"\b\d+(?:\.\d+)?\b", "NUM", s)
    s = re.sub(r"\s+", " ", s)
    s = s.rstrip(".;!?")
    return s


def _duplicated_blocks(files: list[tuple[str, list[str]]]) -> list[dict]:
    """5-line normalised shingles that repeat somewhere in the tree."""
    seen: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for rel, lines in files:
        kept: list[tuple[str, int]] = []
        for i, raw in enumerate(lines, 1):
            s = raw.strip()
            if not s or s.startswith(("//", "#", "/*", "*", "<!--")):
                continue
            norm = _normalised(raw)
            if len(norm) >= 12:
                kept.append((norm, i))
        for k in range(0, max(0, len(kept) - 4)):
            window = kept[k:k + 5]
            joined = "\n".join(n for n, _ln in window)
            digest = hashlib.sha1(joined.encode("utf-8", "replace")).hexdigest()[:16]
            seen[digest].append((rel, window[0][1]))
    out: list[dict] = []
    for digest, hits in seen.items():
        if len(hits) < 2 or len(out) >= 6:
            continue
        first_rel, first_line = hits[0]
        for rel, line_no in hits[1:]:
            out.append(_finding(
                "slop", "duplicated-block", "low",
                "Block of ~5 lines duplicated from elsewhere in this upload",
                f"This block is a near-copy of the block at {first_rel}:{first_line} (string/number literals masked). Repeated blocks are copied filler: every copy is another place for the same bug to live.",
                "Extract the shared logic into one function/module and call it from both places.",
                rel, line_no, ""))
            if len(out) >= 6:
                break
    return out


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _entropy_strings(rel: str, lines: list[str]) -> list[dict]:
    out: list[dict] = []
    for idx, line in enumerate(lines):
        if len(out) >= 2:
            break
        for m in _STRING_LIT.finditer(line):
            secret = m.group(1) or m.group(2) or ""
            if _UUID.match(secret) or re.fullmatch(r"[0-9a-fA-F]+", secret):
                continue
            if secret.startswith(("http://", "https://")) or secret.count(" ") > 2:
                continue
            classes = sum([
                any(c.islower() for c in secret),
                any(c.isupper() for c in secret),
                any(c.isdigit() for c in secret),
                any(not c.isalnum() for c in secret),
            ])
            if classes >= 3 and _entropy(secret) >= 4.4:
                snippet = line.strip()
                out.append(_finding(
                    "security", "high-entropy-string", "low",
                    "High-entropy string looks like a hardcoded secret",
                    "This long, random-looking literal has the statistical shape of a key/token rather than data. Pattern rules miss custom formats; entropy does not care about format.",
                    "If this is a credential, move it to the environment/secret store and rotate it. If it is a public identifier, leave a comment saying so.",
                    rel, idx + 1, snippet))
                break
    return out


def review(root: str | Path | None) -> dict:
    """Run the local source model over the tree at ``root``.

    Returns ``{"available", "files_examined", "findings", "by_feature"}``
    where findings carry a ``dimension`` of ``security`` or ``slop``.
    """
    empty = {"available": False, "files_examined": 0, "findings": [], "by_feature": {}}
    if root is None:
        return empty
    root = Path(root)
    if not root.is_dir():
        return empty
    findings: list[dict] = []
    per_file: list[tuple[str, list[str]]] = []
    total_files = 0
    for path in local_engine.source_files(root):
        text = local_engine.read_text(path)
        if not text:
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        total_files += 1
        lines = text.splitlines()
        per_file.append((rel, lines))
        findings.extend(_taint_spread(rel, lines))
        findings.extend(_entropy_strings(rel, lines))
    findings.extend(_duplicated_blocks(per_file))
    by_feature: dict[str, int] = {}
    for f in findings:
        by_feature[f["type"]] = by_feature.get(f["type"], 0) + 1
    return {
        "available": True,
        "files_examined": total_files,
        "findings": findings[:40],
        "by_feature": by_feature,
    }
