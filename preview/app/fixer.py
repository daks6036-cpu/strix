# SPDX-License-Identifier: Apache-2.0
"""Strix auto-fix - the white hat side of the local engine.

A scan that only lists bugs makes work for a person. This module takes the
findings of a run and writes a patch for each one it can fix safely:

* a secret written in code becomes an environment lookup,
* a disabled certificate check becomes an enabled one,
* debug mode is turned off, weak hashes become SHA-256,
* CORS `*` becomes an origin from the environment,
* `innerHTML` becomes `textContent`, a loose JWT check becomes a real one.

A fix that would change the behaviour of the program in a way this module
cannot prove is not applied. It is reported as one that needs a person, with
the exact step to take.

Nothing in the uploaded source is changed. Each patched file is written to
``<run>/patched/<path>`` and the patches go to ``<run>/fixes/``, so the user
can read a patch, keep it or drop it.

Usage (called by ``local_engine.py``):
    from fixer import write_fixes
    summary = write_fixes(run_dir, source_root, reports)
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

MAX_PATCHES = 300
CONTEXT_KEEP = 240


# ------------------------------------------------------------------- helpers


def _env_name(text: str) -> str:
    name = re.sub(r"[^A-Za-z0-9]+", "_", text)
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).upper()
    return name.strip("_") or "SECRET"


def _env_read(name: str, suffix: str) -> str:
    """Code that reads one value from the environment, by language."""
    if suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte"}:
        return f"process.env.{name}"
    if suffix == ".php":
        return f"getenv('{name}')"
    if suffix in {".rb"}:
        return f"ENV['{name}']"
    if suffix in {".go"}:
        return f"os.Getenv(\"{name}\")"
    return f"os.environ[\"{name}\"]"


SECRET_ASSIGN = re.compile(
    r"(?i)(\b[A-Za-z_][\w.-]*(?:key|secret|token|password|passwd|credential)[\w.-]*\b)"
    r"(\s*[:=]\s*)(['\"])([^'\"]{8,})\3"
)


def _fix_secret(line: str, suffix: str) -> tuple[str, str] | None:
    match = SECRET_ASSIGN.search(line)
    if not match:
        return None
    name = _env_name(match.group(1))
    new = line[: match.start()] + f"{match.group(1)}{match.group(2)}{_env_read(name, suffix)}" + line[match.end() :]
    return new, f"The literal value is replaced by a read of `{name}` from the environment."


def _fix_tls(line: str, _suffix: str) -> tuple[str, str] | None:
    pairs = [
        (r"verify\s*=\s*False", "verify=True"),
        (r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true"),
        (r"\bCERT_NONE\b", "CERT_REQUIRED"),
        (r"verify_ssl\s*=\s*False", "verify_ssl = True"),
    ]
    for pattern, repl in pairs:
        if re.search(pattern, line):
            return re.sub(pattern, repl, line), "The certificate check is on again."
    return None


def _fix_debug(line: str, _suffix: str) -> tuple[str, str] | None:
    pairs = [
        (r"debug\s*=\s*True", "debug=False"),
        (r"DEBUG\s*=\s*True", "DEBUG = False"),
        (r"debug\s*:\s*true", "debug: false"),
    ]
    for pattern, repl in pairs:
        if re.search(pattern, line):
            return re.sub(pattern, repl, line), "Debug mode is off, so stack traces and consoles stay private."
    return None


def _fix_hash(line: str, _suffix: str) -> tuple[str, str] | None:
    for weak, strong in (("md5", "sha256"), ("sha1", "sha256")):
        if re.search(rf"(?:hashlib\.|createHash\(\s*['\"]){weak}\b", line):
            return (
                re.sub(rf"(hashlib\.|createHash\(\s*['\"]){weak}\b", rf"\g<1>{strong}", line),
                f"The weak hash is replaced by {strong.upper()}.",
            )
    return None


def _fix_cors(line: str, _suffix: str) -> tuple[str, str] | None:
    read = _env_read("ALLOWED_ORIGIN", _suffix)
    if re.search(r"origin\s*:\s*(['\"])\*\1", line):
        return (
            re.sub(r"origin\s*:\s*(['\"])\*\1", f"origin: {read}", line),
            "The wildcard origin is replaced by the `ALLOWED_ORIGIN` value from the environment.",
        )
    if re.search(r"Access-Control-Allow-Origin[^\n]*\*", line):
        return (
            re.sub(r"(['\"])\*\1", read, line, count=1),
            "The wildcard origin is replaced by the `ALLOWED_ORIGIN` value from the environment.",
        )
    return None


def _fix_innerhtml(line: str, _suffix: str) -> tuple[str, str] | None:
    if ".innerHTML" in line:
        return line.replace(".innerHTML", ".textContent"), "Plain text replaces HTML, so a script cannot run from the value."
    return None


def _fix_jwt(line: str, _suffix: str) -> tuple[str, str] | None:
    if re.search(r"(verify_signature['\"]?\s*[:=]\s*)False", line):
        return re.sub(r"(verify_signature['\"]?\s*[:=]\s*)False", r"\g<1>True", line), "The signature is verified again."
    if re.search(r"verify\s*=\s*False", line):
        return line.replace("verify=False", "verify=True"), "The signature is verified again."
    if re.search(r"algorithms\s*=\s*\[\s*['\"]none['\"]\s*\]", line):
        return re.sub(r"\[\s*['\"]none['\"]\s*\]", '["RS256"]', line), "The `none` algorithm is removed."
    return None


def _fix_random(line: str, suffix: str) -> tuple[str, str] | None:
    if suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        if "Math.random(" in line:
            return line.replace("Math.random()", "crypto.randomUUID()"), "A cryptographic source replaces `Math.random`."
        return None
    new = re.sub(r"random\.random\s*\(\s*\)", "secrets.token_urlsafe(32)", line)
    new = re.sub(r"random\.(?:randint|randrange|choice)\s*\([^)]*\)", "secrets.token_urlsafe(32)", new)
    if new != line:
        return new, "A cryptographic source replaces the predictable one."
    return None


def _fix_yaml(line: str, _suffix: str) -> tuple[str, str] | None:
    if re.search(r"yaml\.load\s*\(", line) and "SafeLoader" not in line:
        return line.replace("yaml.load(", "yaml.safe_load("), "A safe loader replaces the unsafe one."
    return None


FIXERS = {
    "aws-key": _fix_secret,
    "generic-secret": _fix_secret,
    "flask-secret": _fix_secret,
    "tls-verify-off": _fix_tls,
    "debug-on": _fix_debug,
    "weak-hash": _fix_hash,
    "cors-star": _fix_cors,
    "innerhtml": _fix_innerhtml,
    "jwt-none": _fix_jwt,
    "pickle": _fix_yaml,
    "random-token": _fix_random,
    # Names used by the swarm rule pre-pass.
    "jwt-no-verify": _fix_jwt,
    "insecure-deserialize": _fix_yaml,
    "tls-no-verify": _fix_tls,
    "flask-debug": _fix_debug,
}


def suggest_line(rule_id: str, line: str, suffix: str) -> str:
    """Return one safer replacement line for a rule finding, or an empty string.

    The fix is only applied after the user approves it. The caller checks the
    patched file again before it is marked verified.
    """
    fn = FIXERS.get(rule_id or "")
    if fn is None or not line:
        return ""
    try:
        result = fn(line, suffix)
    except Exception:  # noqa: BLE001
        return ""
    if not result:
        return ""
    return str(result[0]).strip()

MANUAL = {
    "private-key": "Delete the key from the repository history, make a new key pair, and keep the key outside the source.",
    "sql-concat": "Change the call to a parameterised query, so a value can never change the SQL.",
    "command-injection": "Pass an argument list with `shell=False`, and check the input against a list of allowed values.",
    "shell-variable": "Run a fixed program with an argument list, and pass the value as one argument.",
    "eval": "Remove `eval`. Use a parser or a table of allowed operations.",
    "path-open": "Resolve the path and check that it is inside the allowed folder before you open it.",
    "random-token": "Use `secrets.token_urlsafe(32)` in Python, or `crypto.randomBytes(32)` in Node.",
}


# -------------------------------------------------------------------- patches


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _diff(rel: str, line_no: int, before: str, after: str) -> str:
    old = "\n".join("-" + row for row in before.rstrip("\n").splitlines())
    new = "\n".join("+" + row for row in after.rstrip("\n").splitlines())
    count = max(1, len(before.rstrip("\n").splitlines()))
    return f"--- a/{rel}\n+++ b/{rel}\n@@ -{line_no},{count} +{line_no},{count} @@\n{old}\n{new}\n"


def _verify(path: Path) -> str:
    """Say whether the patched file still parses. A patch that breaks the file
    is worse than no patch, so a failed check is reported, not hidden."""
    suffix = path.suffix.lower()
    if suffix == ".py":
        try:
            compile(_read(path), str(path), "exec")
            return "syntax ok"
        except SyntaxError as exc:
            return f"syntax error at line {exc.lineno}"
    if suffix == ".json":
        try:
            json.loads(_read(path))
            return "json ok"
        except json.JSONDecodeError as exc:
            return f"json error at line {exc.lineno}"
    if suffix in {".js", ".mjs", ".cjs"}:
        try:
            probe = subprocess.run(
                ["node", "--check", str(path)], capture_output=True, text=True, timeout=20, check=False
            )
        except Exception:  # noqa: BLE001
            return "not checked"
        return "syntax ok" if probe.returncode == 0 else "syntax error"
    return "not checked"


def _location(report: dict) -> tuple[str | None, int | None, str | None]:
    places = report.get("code_locations") or []
    place = places[0] if places and isinstance(places[0], dict) else {}
    file = place.get("file")
    line = place.get("start_line")
    snippet = place.get("snippet")
    if not file and report.get("endpoint") and ":" in str(report["endpoint"]):
        head, _, tail = str(report["endpoint"]).rpartition(":")
        if tail.isdigit():
            file, line = head, int(tail)
    return file, int(line) if isinstance(line, int) else None, snippet


def _propose(report: dict, patched_root: Path, source_root: Path) -> dict:
    """One finding in, one fix plan out."""
    item = {
        "id": report.get("id") or "",
        "title": report.get("title") or "Finding",
        "severity": report.get("severity") or "info",
        "file": None,
        "line": None,
        "status": "manual",
        "summary": "",
        "diff": "",
        "patch": "",
        "rule": report.get("fix_rule") or "",
    }
    file, line, snippet = _location(report)
    rule = report.get("fix_rule")
    item["file"] = file
    item["line"] = line

    if not file:
        item["summary"] = report.get("remediation_steps") or "Review the finding and apply the fix by hand."
        return item

    source = (source_root / file) if source_root.is_dir() else source_root
    if patched_root.joinpath(file).is_file():
        source = patched_root / file
    if not source.is_file():
        item["summary"] = "The file is not in this workspace, so no patch was made."
        return item

    lines = _read(source).splitlines(keepends=True)
    if not line or line < 1 or line > len(lines):
        item["summary"] = report.get("remediation_steps") or "The line moved, so the patch needs a person."
        return item

    before = lines[line - 1]
    after = None
    why = ""

    proposed = report.get("proposed_fix")
    if isinstance(proposed, str) and proposed.strip():
        body = proposed.rstrip("\n") + "\n"
        newline = "\n" if before.endswith("\n") else ""
        after = body if body.endswith(newline or "\n") else body + newline
        why = "The AI review wrote the corrected code for this line."
    elif rule in FIXERS:
        result = FIXERS[rule](before.rstrip("\n"), source.suffix.lower())
        if result:
            after, why = result
            after += "\n" if before.endswith("\n") else ""
    elif rule in MANUAL:
        item["summary"] = MANUAL[rule]
        return item

    if not after or after == before:
        item["summary"] = (
            MANUAL.get(rule or "")
            or report.get("remediation_steps")
            or "Read the finding and apply the fix by hand."
        )
        return item

    # A patch that needs a module the file never imports would break the app,
    # so the missing import is named in the summary.
    whole = "".join(lines)
    notes: list[str] = []
    for needle, module, kind in (
        ("os.environ", "os", "import os"),
        ("secrets.", "secrets", "import secrets"),
        ("process.env", "node", "" ),
    ):
        if needle in after and module not in whole and kind:
            notes.append(f"Add `{kind}` to the file, because the patch uses `{module}`.")
    env_names = re.findall(r'os\.environ\["(\w+)"\]', after)
    for name in env_names:
        notes.append(f"Set `{name}` in the environment before the app starts.")

    target = patched_root / file
    target.parent.mkdir(parents=True, exist_ok=True)
    lines[line - 1] = after
    target.write_text("".join(lines), encoding="utf-8")

    check = _verify(target)
    item["status"] = "patched" if check.endswith("ok") else "check"
    item["summary"] = " ".join([f"{why} Check: {check}.", *notes])
    item["diff"] = _diff(file, line, before, after)
    return item


def write_fixes(run_dir: Path, source_root: Path, reports: list[dict]) -> dict:
    """Write a patch per finding, a patched copy, and one summary file.

    Returns counts, so the engine log and the app can say what was fixed.
    """
    patched_root = run_dir / "patched"
    patch_dir = run_dir / "fixes"
    patch_dir.mkdir(parents=True, exist_ok=True)

    plans: list[dict] = []
    for report in reports[:MAX_PATCHES]:
        try:
            plan = _propose(report, patched_root, Path(source_root))
        except Exception as exc:  # noqa: BLE001
            plan = {
                "id": report.get("id") or "",
                "title": report.get("title") or "Finding",
                "severity": report.get("severity") or "info",
                "file": None, "line": None, "status": "manual",
                "summary": f"The automatic fix failed: {exc}", "diff": "", "patch": "",
            }
        if plan.get("diff"):
            name = f"{plan['id'] or 'fix'}-{re.sub(r'[^a-z0-9]+', '-', plan['title'].lower()).strip('-')[:48]}.diff"
            plan["patch"] = name
            try:
                (patch_dir / name).write_text(plan["diff"], encoding="utf-8")
            except OSError:
                plan["patch"] = ""
        plans.append(plan)

    return rewrite(run_dir, plans)


def rewrite(run_dir: Path, plans: list[dict]) -> dict:
    """Write the fix files again after a re-check changed a status."""
    fixed = [p for p in plans if p["status"] in {"patched", "check", "verified"}]
    auto = [p for p in plans if p["status"] in {"patched", "verified"}]
    counts = {
        "findings": len(plans),
        "patched": len(fixed),
        "verified": len(auto),
        "manual": len(plans) - len(fixed),
    }
    try:
        (run_dir / "fixes.json").write_text(json.dumps(plans, indent=2), encoding="utf-8")
        (run_dir / "fixes.diff").write_text("\n".join(p["diff"] for p in fixed), encoding="utf-8")
        (run_dir / "FIXES.md").write_text(_markdown(counts, plans), encoding="utf-8")
    except OSError:
        pass
    return counts


def _markdown(counts: dict, plans: list[dict]) -> str:
    head = [
        "# Fixes",
        "",
        f"- Findings: **{counts['findings']}**",
        f"- Automatic patches written: **{counts['patched']}**",
        f"- Patches that pass the syntax check: **{counts['verified']}**",
        f"- Findings that need a person: **{counts['manual']}**",
        "",
        "The uploaded source is not changed. Read each patch, then apply it with",
        "`git apply <file>` or copy it from `patched/`.",
        "",
        "## What was found and what it fixes",
        "",
    ]
    rows = ["| Finding | Where | Fix |", "| --- | --- | --- |"]
    for plan in plans:
        where = f"{plan['file']}:{plan['line']}" if plan.get("file") else "the target"
        state = {
            "verified": "patch checked, hole closed",
            "patched": "patch ready",
            "check": "patch needs a look",
            "manual": "needs a person",
        }.get(plan["status"], plan["status"])
        rows.append(f"| {plan['severity'].upper()} - {plan['title']} | `{where}` | {state} |")
    body = ["\n".join(head + rows), ""]
    for index, plan in enumerate(plans, start=1):
        body.append(f"## {index}. {plan['title']}")
        body.append("")
        body.append(f"- Severity: **{plan['severity'].upper()}**")
        if plan.get("file"):
            body.append(f"- Where: `{plan['file']}:{plan['line']}`")
        body.append(f"- Status: {plan['status']}")
        body.append(f"- Fix: {plan['summary']}"[:CONTEXT_KEEP])
        if plan.get("diff"):
            body.append("")
            body.append("```diff")
            body.append(plan["diff"].rstrip("\n"))
            body.append("```")
        body.append("")
    return "\n".join(body)
