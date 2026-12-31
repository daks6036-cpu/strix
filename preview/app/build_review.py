"""Build-quality review over an uploaded source tree (the Patch agent).

Deterministic, evidence-backed checks about how reproducibly the upload
builds and ships: is there CI at all, do CI actions pin versions, does the
package manifest carry a build/start script, is there a lockfile so installs
are reproducible, are Docker base images pinned instead of ``latest``, is a
runtime version pinned, and is there an ``.env.example`` when the code reads
environment variables.

Every check reports ``pass`` / ``issue`` / ``not-applicable`` /
``needs-review`` like the legal review. Absence findings always state what
was searched, so a fail is auditable from the upload itself.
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
    extra_exts = {".yml", ".yaml", ".toml", ".lock", ".example", ".sample", ".json"}
    for path in root.rglob("*"):
        if len(texts) >= 6000:
            break
        if not path.is_file() or path.is_symlink():
            continue
        try:
            parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in local_engine.SKIP_DIRS for part in parts) or len(parts) > 5:
            continue
        name = path.name.lower()
        interesting = (
            path.suffix.lower() in extra_exts
            or name in {"dockerfile", "jenkinsfile", ".env.example", ".env.sample",
                        "env.example", ".nvmrc", ".node-version", ".tool-versions"}
            or name.startswith("dockerfile")
        )
        if not interesting:
            continue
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


def _find_line(text: str, pattern: str) -> tuple[int, str] | None:
    rx = re.compile(pattern, re.IGNORECASE)
    m = rx.search(text)
    if not m:
        return None
    line_no = text.count("\n", 0, m.start()) + 1
    lines = text.splitlines()
    snippet = lines[line_no - 1].strip()[:180] if line_no <= len(lines) else ""
    return line_no, snippet


def _manifests(texts: dict[str, str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    cands = sorted((r for r in texts if r.split("/")[-1].lower() == "package.json"),
                   key=lambda r: (r.count("/"), r))
    if cands:
        try:
            out["package.json"] = json.loads(texts[cands[0]])
        except Exception:  # noqa: BLE001
            out["package.json"] = {}
    return out


# --------------------------------------------------------------------------
# the review


def review(root: Path | None) -> dict:
    """Run the build-quality checks over ``root``; never raises."""
    if root is None or not Path(root).is_dir():
        return {"available": False, "files_examined": 0, "checks": [], "summary": {}}
    texts = _collect(Path(root))
    checks: list[dict] = []
    manifests = _manifests(texts)
    pkg = manifests.get("package.json")
    has_code = any(re.search(r"\.(py|js|ts|tsx|jsx|go|rs|java|rb|php|cs|swift|kt)$", r)
                   for r in texts)
    n = len(texts)

    # -- CI exists ------------------------------------------------------------
    ci_files = [r for r in texts if r.startswith(".github/workflows/")
                and r.endswith((".yml", ".yaml"))]
    ci_other = [r for r in texts if r.split("/")[-1].lower() in
                {".gitlab-ci.yml", "azure-pipelines.yml", "jenkinsfile",
                 "bitbucket-pipelines.yml"} or r.startswith(".circleci/")]
    if not has_code and not ci_files and not ci_other:
        checks.append(_check(
            "build-no-ci", "No continuous integration configured",
            "not-applicable", "medium",
            "No recognisable source files were found, so build automation cannot be judged.",
            "", ""))
    elif ci_files or ci_other:
        where = (ci_files + ci_other)[0]
        checks.append(_check(
            "build-no-ci", "Continuous integration configured", "pass", "medium",
            f"CI configuration found ({where}); a pipeline exists to build and test every change.",
            "", where))
    else:
        checks.append(_check(
            "build-no-ci", "No continuous integration configured", "issue", "medium",
            f"No CI configuration found (.github/workflows, .gitlab-ci.yml, .circleci, "
            f"azure-pipelines.yml, Jenkinsfile were all looked for across {n} examined file(s)). "
            "Nothing builds or tests the code automatically on change.",
            "Add a small CI workflow (e.g. GitHub Actions) that installs from the lockfile "
            "and runs the test suite on every push and pull request.", ""))

    # -- CI actions pinned ------------------------------------------------------
    unpinned_hit = None
    for rel in ci_files:
        hit = _find_line(texts[rel], r"uses:\s*[\w./-]+@(main|master|latest)\b")
        if hit:
            unpinned_hit = (rel, hit[0], hit[1])
            break
    if not ci_files:
        checks.append(_check(
            "build-unpinned-ci-action", "CI actions pinned to versions",
            "not-applicable", "medium",
            "No GitHub Actions workflows in this upload, so action pinning cannot be judged.",
            "", ""))
    elif unpinned_hit:
        checks.append(_check(
            "build-unpinned-ci-action", "CI actions pinned to versions", "issue", "medium",
            f"A workflow references an action by a moving branch (all of main/latest), so a "
            f"workflow can change behaviour without any change in this repo: `{unpinned_hit[2]}`.",
            "Pin actions to a release tag or full commit SHA (e.g. actions/checkout@v4).",
            f"{unpinned_hit[0]}:{unpinned_hit[1]}"))
    else:
        checks.append(_check(
            "build-unpinned-ci-action", "CI actions pinned to versions", "pass", "medium",
            "Workflow actions reference release tags or commit SHAs, not moving branches.",
            "", ci_files[0]))

    # -- package.json scripts ----------------------------------------------------
    if pkg is None:
        for cid, title, sev in (
                ("build-no-build-script", "A build script is declared", "low"),
                ("build-no-start-script", "A start script is declared", "low"),
                ("build-no-engine-pin", "Runtime version is pinned", "low")):
            checks.append(_check(
                cid, title, "not-applicable", sev,
                "No package.json in this upload, so Node build/start/pin checks do not apply.",
                "", ""))
    else:
        scripts = pkg.get("scripts") or {}
        if isinstance(scripts.get("build"), str) and scripts["build"].strip():
            checks.append(_check(
                "build-no-build-script", "A build script is declared", "pass", "low",
                f"package.json declares scripts.build (`{str(scripts['build'])[:80]}`).",
                "", "package.json"))
        else:
            checks.append(_check(
                "build-no-build-script", "A build script is declared", "issue", "low",
                "package.json has no scripts.build, so there is no standard command that "
                "produces a deployable build (CI and hosting platforms usually look for one).",
                "Add a \"build\" script that compiles/bundles the app, and use it in CI.", "package.json"))
        if isinstance(scripts.get("start"), str) and scripts["start"].strip():
            checks.append(_check(
                "build-no-start-script", "A start script is declared", "pass", "low",
                f"package.json declares scripts.start (`{str(scripts['start'])[:80]}`).",
                "", "package.json"))
        else:
            checks.append(_check(
                "build-no-start-script", "A start script is declared", "issue", "low",
                "package.json has no scripts.start, so hosts that run `npm start` cannot boot the app.",
                "Add a \"start\" script that runs the production server.", "package.json"))
        has_pin_file = any(r.split("/")[-1] in {".nvmrc", ".node-version", ".tool-versions"}
                           for r in texts)
        if isinstance(pkg.get("engines"), dict) and pkg["engines"]:
            checks.append(_check(
                "build-no-engine-pin", "Runtime version is pinned", "pass", "low",
                "package.json declares an engines range for the Node runtime.", "", "package.json"))
        elif has_pin_file:
            checks.append(_check(
                "build-no-engine-pin", "Runtime version is pinned", "pass", "low",
                "A .nvmrc/.node-version file pins the Node runtime for local and CI use."))
        else:
            checks.append(_check(
                "build-no-engine-pin", "Runtime version is pinned", "issue", "low",
                "Nothing pins the Node version (no engines field, .nvmrc or .node-version), so "
                "local, CI and production may silently run different Node versions.",
                "Add an \"engines\" field to package.json and/or commit a .nvmrc.", "package.json"))

    # -- lockfile -----------------------------------------------------------------
    lock_names = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "poetry.lock", "uv.lock"}
    locks = [r for r in texts if r.split("/")[-1].lower() in lock_names]
    manifests_seen = [r for r in texts if r.split("/")[-1].lower()
                      in {"package.json", "pyproject.toml"}]
    if not manifests_seen:
        checks.append(_check(
            "build-no-lockfile", "Dependencies are locked", "not-applicable", "medium",
            "No package.json or pyproject.toml in this upload, so lockfile state cannot be judged.",
            "", ""))
    elif locks:
        checks.append(_check(
            "build-no-lockfile", "Dependencies are locked", "pass", "medium",
            f"A lockfile is committed ({locks[0]}), so installs resolve to the same versions everywhere.",
            "", locks[0]))
    else:
        checks.append(_check(
            "build-no-lockfile", "Dependencies are locked", "issue", "medium",
            "A dependency manifest exists but no lockfile (package-lock.json / yarn.lock / "
            "pnpm-lock.yaml / poetry.lock / uv.lock) was found, so every install can resolve "
            "different dependency versions than the last.",
            "Generate and commit the lockfile (npm install / yarn / pnpm install / poetry lock), "
            "and install with --frozen-lockfile/--locked in CI.", manifests_seen[0]))

    # -- Docker bases pinned --------------------------------------------------------
    dockerfiles = [r for r in texts if r.split("/")[-1].lower().startswith("dockerfile")
                   or r.split("/")[-1].lower().endswith("dockerfile.txt")]
    latest_hit = None
    for rel in dockerfiles:
        hit = _find_line(texts[rel], r"^\s*FROM\s+(?!scratch\b)([\w./-]+)(?::latest)?(?:\s|$)")
        if hit:
            line_text = hit[1]
            m = re.search(r"FROM\s+([\w./-]+)(?::([^\s]+))?", line_text, re.IGNORECASE)
            if m and (m.group(2) is None or m.group(2) == "latest"):
                # stage references (FROM builder) carry no registry path and no tag is fine
                if "/" in m.group(1) or "." in m.group(1) or m.group(2) == "latest":
                    latest_hit = (rel, hit[0], line_text)
                    break
    if not dockerfiles:
        checks.append(_check(
            "build-docker-latest", "Docker base images are pinned", "not-applicable", "medium",
            "No Dockerfile in this upload, so image pinning cannot be judged.", "", ""))
    elif latest_hit:
        checks.append(_check(
            "build-docker-latest", "Docker base images are pinned", "issue", "medium",
            f"A Dockerfile builds FROM an untagged or :latest base image, so rebuilds can silently "
            f"pick up a different base OS/runtime: `{latest_hit[2]}`.",
            "Pin base images to a specific version tag (or digest).", f"{latest_hit[0]}:{latest_hit[1]}"))
    else:
        checks.append(_check(
            "build-docker-latest", "Docker base images are pinned", "pass", "medium",
            "Dockerfiles use version-tagged base images.", "", dockerfiles[0]))

    # -- .env.example when env vars are read -----------------------------------------
    env_used = any(re.search(r"process\.env\.|os\.environ|os\.getenv\(|import\.meta\.env|dotenv",
                             t) for t in texts.values())
    env_example = [r for r in texts if r.split("/")[-1].lower()
                   in {".env.example", ".env.sample", "env.example", ".env.template"}]
    if not env_used:
        checks.append(_check(
            "build-env-example-missing", "Environment variables are documented", "not-applicable", "low",
            "No environment-variable reads were found in the examined files.", "", ""))
    elif env_example:
        checks.append(_check(
            "build-env-example-missing", "Environment variables are documented", "pass", "low",
            f"{env_example[0]} documents the expected environment variables.", "", env_example[0]))
    else:
        checks.append(_check(
            "build-env-example-missing", "Environment variables are documented", "issue", "low",
            "The code reads environment variables but no .env.example/.env.sample documents which "
            "ones are required, so a fresh setup has to guess (or crash) its way there.",
            "Commit a .env.example listing every required variable with placeholder values.", ""))

    summary = {"pass": 0, "issue": 0, "needs-review": 0, "not-applicable": 0}
    for chk in checks:
        summary[chk["status"]] = summary.get(chk["status"], 0) + 1
    return {
        "available": bool(texts),
        "files_examined": len(texts),
        "checks": checks,
        "summary": summary,
    }
