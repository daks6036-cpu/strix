"""Idea-validation review over an uploaded source tree (the Spark agent).

Deterministic, evidence-backed checks about how clearly the upload explains
itself: is there a README, does it say what the product is in one line, who
it is for, what it does, how to run it, and is the project named and
licensed? These are product-clarity signals a reviewer (or a future
teammate) can verify from the files alone — no opinions about whether the
idea is *good*, only whether the upload explains what it is and who it is
for. Pass/issue/not-applicable/needs-review, same shapes as legal_review.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import local_engine

# --------------------------------------------------------------------------
# helpers (same shapes as legal_review)


def _collect(root: Path) -> dict[str, str]:
    texts: dict[str, str] = {}
    try:
        files = local_engine.source_files(root)
    except Exception:  # noqa: BLE001
        files = []
    for path in files:
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        texts[rel] = local_engine.read_text(path)
    extra_exts = {".md", ".markdown", ".rst", ".txt", ".toml", ".yaml", ".yml", ".json"}
    for path in root.rglob("*"):
        if len(texts) >= 6000:
            break
        if not path.is_file() or path.is_symlink():
            continue
        try:
            parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in local_engine.SKIP_DIRS for part in parts) or len(parts) > 4:
            continue
        name = path.name.lower()
        if path.suffix.lower() in extra_exts or name.startswith("license") or name.startswith("readme"):
            rel = "/".join(parts)
            if rel not in texts:
                texts[rel] = local_engine.read_text(path)
    return texts


def _check(cid: str, title: str, status: str, severity: str, detail: str,
           remediation: str = "", evidence: str = "") -> dict:
    return {
        "id": cid,
        "title": title,
        "status": status,
        "severity": severity if status == "issue" else "info",
        "detail": detail,
        "remediation": remediation,
        "evidence": evidence,
    }


def _manifest_data(texts: dict[str, str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if "package.json" in texts:
        try:
            out["package.json"] = json.loads(texts["package.json"])
        except Exception:  # noqa: BLE001
            out["package.json"] = {}
    for rel, text in texts.items():
        if rel.split("/")[-1].lower() == "pyproject.toml":
            m = re.search(r'^\s*name\s*=\s*"([^"]+)"', text, re.MULTILINE)
            d = re.search(r'^\s*description\s*=\s*"([^"]*)"', text, re.MULTILINE)
            lic = re.search(r'^\s*license\s*=\s*\{?\s*(?:text\s*=\s*)?"([^"]+)"', text, re.MULTILINE)
            out[rel] = {"name": m.group(1) if m else "", "description": d.group(1) if d else "",
                        "license": lic.group(1) if lic else ""}
            break
    return out


def _has(texts: dict[str, str], pattern: str, subset: list[str] | None = None) -> tuple[str, int] | None:
    rx = re.compile(pattern, re.IGNORECASE)
    for rel in (subset if subset is not None else sorted(texts)):
        m = rx.search(texts.get(rel, ""))
        if m:
            return rel, texts[rel].count("\n", 0, m.start()) + 1
    return None


# --------------------------------------------------------------------------
# the review


def review(root: Path | None) -> dict:
    """Run the idea-validation checks over ``root``; never raises."""
    if root is None or not Path(root).is_dir():
        return {"available": False, "files_examined": 0, "checks": [], "summary": {}}
    texts = _collect(Path(root))
    checks: list[dict] = []
    manifests = _manifest_data(texts)
    pkg = manifests.get("package.json") or {}
    pyproj_rel = next((r for r in manifests if r.endswith("pyproject.toml")), None)
    pyproj = manifests.get(pyproj_rel) or {} if pyproj_rel else {}

    readmes = [r for r in texts if re.match(r"(?i)readme(\.|$)", r.split("/")[-1])]
    readme_rel = sorted(readmes, key=lambda r: (r.count("/"), r))[0] if readmes else None
    readme = texts.get(readme_rel, "") if readme_rel else ""
    docs = [readme_rel] if readme_rel else []
    if not docs:
        docs = [r for r in sorted(texts) if r.lower().endswith((".md", ".rst", ".txt"))]

    # -- exists -------------------------------------------------------------------
    if readme_rel:
        checks.append(_check(
            "idea-no-readme", "A README introduces the project", "pass", "high",
            f"{readme_rel} is present, so a reviewer has a front door into the project.",
            "", readme_rel))
    else:
        checks.append(_check(
            "idea-no-readme", "A README introduces the project", "issue", "high",
            f"No README was found in this upload ({len(texts)} file(s) examined). A reviewer, "
            "user or future teammate landing here gets no explanation of what this is.",
            "Add a README.md: what it is, who it is for, and how to run it.", ""))

    # -- substantial ---------------------------------------------------------------
    if not readme_rel:
        checks.append(_check(
            "idea-thin-readme", "The README actually explains something", "not-applicable", "medium",
            "No README to measure (covered by the missing-README check).", "", ""))
    else:
        squished = re.sub(r"\s+", "", readme)
        n_lines = len([ln for ln in readme.splitlines() if ln.strip()])
        if len(squished) < 250 or n_lines < 6:
            checks.append(_check(
                "idea-thin-readme", "The README actually explains something", "issue", "medium",
                f"{readme_rel} is only {n_lines} non-empty line(s) — too thin to tell a reader "
                "what this product is or why it exists.",
                "Expand the README: one-line pitch, who it is for, main features, how to run it.",
                readme_rel))
        else:
            checks.append(_check(
                "idea-thin-readme", "The README actually explains something", "pass", "medium",
                f"{readme_rel} has {n_lines} non-empty lines of explanation.", "", readme_rel))

    # -- one-line description ---------------------------------------------------------
    desc_sources = []
    if str(pkg.get("description") or "").strip():
        desc_sources.append("package.json description")
    if str(pyproj.get("description") or "").strip():
        desc_sources.append(f"{pyproj_rel} description")
    head = "\n".join([ln for ln in readme.splitlines() if ln.strip()][:6]) if readme else ""
    if re.search(r"\b(is|helps|lets|turns|makes|gives|allows)\b.{0,80}\b(for|to|it|you|teams?|users?|developers?)\b", head, re.IGNORECASE):
        desc_sources.append("README opening lines")
    if desc_sources:
        checks.append(_check(
            "idea-no-description", "The product is described in one line", "pass", "medium",
            "A one-line description exists: " + ", ".join(desc_sources) + ".",
            "", desc_sources[0].split(" ")[0] if "package.json" in desc_sources[0] else (readme_rel or "")))
    else:
        checks.append(_check(
            "idea-no-description", "The product is described in one line", "issue", "medium",
            "Neither a manifest description (package.json/pyproject) nor a pitch sentence in the "
            "README's opening lines says what this product is — a reader must reverse-engineer "
            "the purpose from the code.",
            "Add a one-line description to package.json/pyproject.toml and under the README title.", ""))

    # -- audience -----------------------------------------------------------------------
    aud = _has(texts, r"\b(users?|customers?|clients?|teams?|developers?|founders?|students?|"
                      r"creators?|shoppers?|patients?|players?)\b[^.\n]{0,60}\b(for|who|will|can|to)\b"
                      r"|\b(built|made|designed|created) for\b|\baudience\b|\btarget (users?|customers?|audience)\b",
                 docs) or _has(texts, r"\bbuilt for\b|\baudience\b", docs)
    if readme_rel and aud:
        checks.append(_check(
            "idea-no-audience", "The intended audience is named", "pass", "low",
            f"The documentation names who this is for ({aud[0]}:{aud[1]}).", "", f"{aud[0]}:{aud[1]}"))
    elif not readme_rel and not docs:
        checks.append(_check(
            "idea-no-audience", "The intended audience is named", "not-applicable", "low",
            "No documentation in this upload to look for an audience statement.", "", ""))
    else:
        checks.append(_check(
            "idea-no-audience", "The intended audience is named", "issue", "low",
            "No documentation states who this product is for (no users/customers/teams/developers "
            "language near a 'for/who' framing), so the intended audience has to be guessed.",
            "Say who it is for in the README's opening paragraph ('Built for … who need …').", ""))

    # -- features --------------------------------------------------------------------------
    feat = _has(texts, r"(?im)^#{1,4}\s.*(features?|what it does|highlights?|capabilities|overview)"
                      r"|\bfeatures?\b\s*[:\-]", docs)
    if not docs:
        checks.append(_check(
            "idea-no-features", "Main features are listed", "not-applicable", "medium",
            "No documentation in this upload to look for a feature list.", "", ""))
    elif feat:
        checks.append(_check(
            "idea-no-features", "Main features are listed", "pass", "medium",
            f"A features/what-it-does section exists ({feat[0]}:{feat[1]}).", "", f"{feat[0]}:{feat[1]}"))
    else:
        checks.append(_check(
            "idea-no-features", "Main features are listed", "issue", "medium",
            "The documentation never lists what the product does (no features/what-it-does "
            "section), so its scope has to be inferred from the code.",
            "Add a short Features list to the README — the 3–7 things it actually does.", ""))

    # -- setup --------------------------------------------------------------------------------
    setup = _has(texts, r"getting started|\binstall(ation)?\b|quick ?start|run locally|"
                        r"npm (run|install)|pip install|docker compose|yarn dev|pnpm dev", None)
    # limit the "setup instructions" search to docs + manifests, not source comments
    setup_doc = _has(texts, r"getting started|\binstall(ation)?\b|quick ?start|run locally|"
                             r"npm (run|install)|pip install|docker compose|yarn dev|pnpm dev", docs)
    if setup_doc:
        checks.append(_check(
            "idea-no-setup", "Setup/run instructions exist", "pass", "medium",
            f"Documentation explains how to install/run it ({setup_doc[0]}:{setup_doc[1]}).",
            "", f"{setup_doc[0]}:{setup_doc[1]}"))
    elif setup and not docs:
        checks.append(_check(
            "idea-no-setup", "Setup/run instructions exist", "pass", "medium",
            "Setup instructions appear in the upload's text files.", "", setup[0]))
    else:
        checks.append(_check(
            "idea-no-setup", "Setup/run instructions exist", "issue", "medium",
            "Nothing in the documentation explains how to install or run this (no getting-started/"
            "install/quickstart instructions), so first contact dead-ends.",
            "Add a Getting started section: prerequisites, install, and the one run command.", ""))

    # -- license --------------------------------------------------------------------------------
    lic_files = [r for r in texts if re.match(r"(?i)licen[cs]e(\.|$)", r.split("/")[-1])]
    lic_decl = str(pkg.get("license") or pyproj.get("license") or "").strip()
    if lic_files:
        checks.append(_check(
            "idea-no-license", "The project is licensed", "pass", "low",
            f"A {lic_files[0]} file states the terms of reuse.", "", lic_files[0]))
    elif lic_decl:
        checks.append(_check(
            "idea-no-license", "The project is licensed", "pass", "low",
            f"The manifest declares a license ({lic_decl}).", "", "package.json" if pkg.get("license") else (pyproj_rel or "")))
    else:
        checks.append(_check(
            "idea-no-license", "The project is licensed", "issue", "low",
            "No LICENSE file and no license field in any manifest — by default nobody may legally "
            "reuse, modify or share this code, which quietly blocks contributors and users.",
            "Add a LICENSE file (MIT/Apache-2.0/…) or declare \"license\" in the manifest.", ""))

    # -- name -------------------------------------------------------------------------------------
    has_name = bool(str(pkg.get("name") or "").strip()) or bool(str(pyproj.get("name") or "").strip())
    has_heading = bool(re.search(r"(?m)^#\s+\S", readme or ""))
    if has_name or has_heading:
        checks.append(_check(
            "idea-no-name", "The project has a name", "pass", "low",
            "A project name is declared in a manifest (" + ("package.json" if pkg.get("name") else pyproj_rel or "manifest")
            + ") or as the README title.", "", readme_rel or ""))
    else:
        checks.append(_check(
            "idea-no-name", "The project has a name", "issue", "low",
            "No manifest declares a name and the README (if any) opens without a title heading — "
            "the project is anonymous in its own upload.",
            "Give the project a name in the manifest and as the README's # title.", ""))

    summary = {"pass": 0, "issue": 0, "needs-review": 0, "not-applicable": 0}
    for chk in checks:
        summary[chk["status"]] = summary.get(chk["status"], 0) + 1
    return {
        "available": bool(texts),
        "files_examined": len(texts),
        "checks": checks,
        "summary": summary,
    }
