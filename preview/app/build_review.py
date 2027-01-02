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

    checks.extend(_wave13_build_checks(texts))
    checks.extend(_wave23_build_checks(texts))
    checks.extend(_wave24_build_checks(texts))

    summary = {"pass": 0, "issue": 0, "needs-review": 0, "not-applicable": 0}
    for chk in checks:
        summary[chk["status"]] = summary.get(chk["status"], 0) + 1
    return {
        "available": bool(texts),
        "files_examined": len(texts),
        "checks": checks,
        "summary": summary,
    }

# --------------------------------------------------------------------------
# Wave 13: 50 release-engineering checks (containers, CI, dependencies,
# deployment). Specs: (mode, id, title, severity, trigger, pattern, na,
# issue, pass, remediation). 'gate' = trigger needs the good pattern;
# 'bad' = trigger plus the offending pattern is the issue. Patterns match
# file contents first, then relative paths (for pin/dotfiles checks).
_W13_BUILD_SPECS = [
    ('gate', 'docker-runs-nonroot', 'Container image runs as a non-root user', 'medium', '(?m)^FROM\\s+|Dockerfile', '(?m)^USER\\s+(?!root\x08|0\x08)\\S+', 'No Dockerfile was found in this upload.', 'The Dockerfile at {ev} never switches to a non-root USER — the app runs as root in its container.', 'Dockerfile switches user at {ev2} (trigger at {ev}).', 'Add a dedicated non-root user and USER instruction before the entrypoint.'),
    ('gate', 'docker-healthcheck', 'Container image declares a HEALTHCHECK', 'low', '(?m)^FROM\\s+|Dockerfile', '(?m)^HEALTHCHECK\x08', 'No Dockerfile was found.', 'Dockerfile at {ev} declares no HEALTHCHECK, so orchestrators cannot tell a hung app from a healthy one.', 'HEALTHCHECK present at {ev2}.', 'Add HEALTHCHECK with a lightweight probe of a health endpoint.'),
    ('gate', 'docker-base-digest-pinned', 'Base images pinned by digest or exact version', 'medium', '(?m)^FROM\\s+', 'FROM\\s+\\S+@sha256:|FROM\\s+\\S+:\\d+\\.\\d+(?:\\.\\d+)?(?:-|\\b)', 'No Dockerfile base image was found.', 'Base image at {ev} uses a floating tag; rebuilds can silently change under you.', 'Base image pinned at {ev2}.', 'Pin base images by @sha256 digest (or exact patch version) and bump deliberately.'),
    ('gate', 'dockerignore-present', 'A .dockerignore keeps junk out of the image', 'low', 'Dockerfile', '\\.dockerignore', 'No Dockerfile was found.', 'Dockerfile at {ev} but no .dockerignore — .git, node_modules and local secrets ride into the build context.', '.dockerignore present at {ev2}.', 'Commit a .dockerignore excluding VCS, dependency folders, tests and local env files.'),
    ('gate', 'docker-multi-stage', 'Multi-stage build keeps build tools out of the runtime image', 'low', '(?m)^FROM\\s+', '(?m)^FROM\\s+\\S+.*(?:\\n.*)*?^FROM\\s+', 'No Dockerfile was found.', 'Single-stage Dockerfile at {ev}: compilers and package caches ship to production.', 'Multi-stage build detected at {ev2}.', 'Split into builder + runtime stages; copy only the built artefacts into the final image.'),
    ('gate', 'docker-manifest-first-cache', 'Dependencies install before the full source copy (layer cache)', 'medium', 'COPY\\s+\\.\\s+\\.', 'COPY\\s+["\']?(package\\.json|requirements[^\\s"\']*|pyproject\\.toml|go\\.mod|Gemfile|Cargo\\.toml|pom\\.xml|build\\.gradle)', 'No whole-tree COPY was found.', 'The Dockerfile copies the whole tree at {ev} before installing dependencies, busting the layer cache on every source change.', 'Manifest-first copy found at {ev2}.', 'Copy only dependency manifests and install first, then copy the source.'),
    ('gate', 'docker-minimal-base', 'Minimal base image variant (alpine/slim/distroless)', 'low', '(?m)^FROM\\s+', 'FROM\\s+\\S+(-alpine|-slim|distroless)', 'No Dockerfile found.', 'Base image at {ev} is a full-fat variant; minimal bases shrink attack surface and pull time.', 'Minimal base variant at {ev2}.', 'Prefer -alpine/-slim/distroless bases where the runtime allows.'),
    ('bad', 'docker-secrets-baked', 'Secrets are not baked into the image', 'high', 'Dockerfile', 'COPY\\s+\\.?env\\b|ARG\\s+\\w*(SECRET|TOKEN|KEY|PASSWORD)|ENV\\s+\\w*(SECRET|PASSWORD)\\s*=', 'No Dockerfile was found.', 'Secret material enters the image at {ev} — image layers are forever, secrets in them are leaked forever.', 'Dockerfile at {ev} shows no secret COPY/ARG/ENV pattern.', 'Inject secrets at runtime (env/secret mounts), never via COPY or build ARG.'),
    ('gate', 'compose-readonly-rootfs', 'Compose services run a read-only root filesystem', 'low', 'docker-compose|compose\\.ya?ml|:2099|readOnlyRootFilesystem', 'readOnlyRootFilesystem:\\s*true|read_only:\\s*true', 'No compose/Kubernetes manifests were found.', 'Container manifests at {ev} with no read-only root filesystem setting.', 'Read-only rootfs configured at {ev2}.', 'Set readOnlyRootFilesystem (and tmpfs where needed) so containers cannot write outside explicit mounts.'),
    ('gate', 'ci-on-pull-requests', 'CI runs on pull requests', 'medium', '\\.github/workflows/|\\.gitlab-ci|azure-pipelines|Jenkinsfile|circleci', 'pull_request|merge_request|changeRequest|workflow_dispatch', 'No CI configuration was found.', 'CI exists at {ev} but never triggers on pull/merge requests — broken code merges green.', 'PR-triggered CI at {ev2}.', 'Trigger the workflow on pull_request so every change is built and tested pre-merge.'),
    ('gate', 'ci-runs-tests', 'CI actually runs the test suite', 'high', '\\.github/workflows/|\\.gitlab-ci|azure-pipelines|Jenkinsfile|circleci', 'pytest|npm (run )?test|yarn test|pnpm test|jest|vitest|go test|mvn (test|verify)|gradle\\w* test|rspec|cargo test|phpunit|dotnet test|ctest|tox', 'No CI configuration was found.', 'CI at {ev} builds/packages but never runs a test command found anywhere in the upload.', 'Test command found in CI at {ev2}.', 'Run the real test suite in CI on every push/PR; a pipeline without tests is ceremony.'),
    ('gate', 'ci-caches-dependencies', 'CI caches dependencies between runs', 'low', '\\.github/workflows/|\\.gitlab-ci|azure-pipelines|Jenkinsfile|circleci', 'actions/cache|cache:\\s|cache_key|setup-(node|python|java|go).{0,80}cache|restore-keys|ccache', 'No CI configuration was found.', 'CI at {ev} reinstalls all dependencies from scratch every run — slow pipelines invite skipped runs.', 'Dependency caching at {ev2}.', 'Cache package-manager stores keyed on the lockfile hash.'),
    ('bad', 'ci-continue-on-error', 'CI steps do not swallow failures with continue-on-error', 'medium', '\\.github/workflows/|\\.gitlab-ci|azure-pipelines|Jenkinsfile', 'continue-on-error:\\s*true|allow_failure:\\s*true|\\|\\|\\s*true|fail\\s+on[-_ ]?error:\\s*false', 'No CI configuration was found.', 'Failure-swallowing config at {ev}: red steps report green, so broken builds merge.', 'CI at {ev} shows no continue-on-error/allow_failure pattern.', 'Remove blanket continue-on-error; only allow failure on explicitly informational steps.'),
    ('gate', 'ci-matrix-coverage', 'CI tests a version/environment matrix', 'low', '\\.github/workflows/|\\.gitlab-ci', 'matrix:|strategy:\\s*\\n\\s*matrix|parallel:|axes:', 'No CI matrix-capable configuration was found.', 'Single-configuration CI at {ev}: version-specific breakage ships unnoticed.', 'Matrix configuration at {ev2}.', 'Test the supported OS/runtime matrix in CI.'),
    ('gate', 'ci-fail-fast', 'Matrix jobs fail fast', 'low', 'matrix:|strategy:', 'fail-fast:\\s*(true|False)', 'No CI matrix was found.', 'Matrix at {ev} without an explicit fail-fast choice — default behaviour wastes runner minutes or hides flakiness signals.', 'fail-fast set at {ev2}.', 'Set fail-fast explicitly (usually true) so one dead leg stops the matrix.'),
    ('gate', 'ci-builds-container', 'CI builds the container image', 'medium', 'Dockerfile', 'docker build|build-push-action|buildah|kaniko|docker compose build', 'No Dockerfile was found.', 'A Dockerfile exists but CI at {ev} never builds it — broken images are discovered at deploy time.', 'Image build found at {ev2}.', 'Build (and scan) the image in CI on every change.'),
    ('gate', 'buildkit-remote-cache', 'Container builds use a shared layer cache', 'low', 'docker build|build-push-action|buildx', 'cache-from|cache-to|buildx|registry.*cache|gha.*cache|mode=max', 'No container build step was found.', 'Image builds at {ev} with no cache-from/to — every CI run rebuilds every layer.', 'Build cache configured at {ev2}.', 'Use buildx with registry/GHA layer caching (mode=max on export).'),
    ('gate', 'ci-lint-gate', 'CI runs a linter/formatter check', 'medium', '\\.github/workflows/|\\.gitlab-ci|azure-pipelines|Jenkinsfile', 'eslint|prettier\\s+--check|ruff|flake8|pylint|golangci|ktlint|detekt|shellcheck|swiftlint|clippy|rubocop|stylelint|xo\\b|biome', 'No CI configuration was found.', 'CI at {ev} has no linter/formatter step — style and simple bugs reach review by eyeball.', 'Lint step at {ev2}.', 'Gate merges on the linter/formatter check.'),
    ('gate', 'ci-security-scanning', 'CI runs security scanning (SAST/SCA/container)', 'medium', '\\.github/workflows/|\\.gitlab-ci|azure-pipelines|Jenkinsfile', 'codeql|trivy|grype|snyk|semgrep|bandit|gosec|osv-scanner|hadolint|checkov|tfsec|dependabot|audit', 'No CI configuration was found.', 'CI at {ev} runs no security scanner found in the upload.', 'Security scanning at {ev2}.', 'Add SAST + dependency/container scanning to CI and fail on high findings.'),
    ('bad', 'ci-deploy-on-prs', 'Deploys never run from pull requests', 'high', 'deploy|kubectl apply|helm upgrade|terraform apply|serverless deploy|fly deploy|vercel deploy', '(on:\\s*\\[?[^^\\n]{0,60}pull_request|pull_request:\\s*\\n\\s*(branches|types))', 'No deploy step was found.', 'Deploy wiring tied to pull-request events appears at {ev} — unreviewed code reaching production.', 'Deploy step at {ev} is not PR-triggered.', 'Deploy only from protected branches/tags after merge.'),
    ('gate', 'ci-job-timeouts', 'CI jobs declare timeouts', 'low', '\\.github/workflows/|.gitlab-ci', 'timeout-minutes|timeout:\\s*\\d|job.{0,20}timeout', 'No CI configuration was found.', 'CI jobs at {ev} have no timeouts — a hung job burns runners until the platform kills it.', 'Timeouts configured at {ev2}.', 'Set timeout-minutes per job (and slightly higher for deploy jobs).'),
    ('gate', 'ci-concurrency-guards', 'CI concurrency guards prevent duplicate runs', 'low', '\\.github/workflows/', 'concurrency:', 'No GitHub Actions workflows were found.', 'Workflows at {ev} lack concurrency guards; rapid pushes queue redundant runs.', 'Concurrency guard at {ev2}.', 'Add concurrency groups with cancel-in-progress for PR workflows.'),
    ('gate', 'ci-artifact-retention', 'Uploaded CI artefacts set retention', 'low', 'upload-artifact|upload:', 'retention-days', 'No CI artefact uploads were found.', 'Artefacts uploaded at {ev} with no retention-days — storage grows unbounded and old binaries linger.', 'Retention configured at {ev2}.', 'Set retention-days on every artefact upload.'),
    ('gate', 'ci-failure-artefacts', 'Failures upload debugging artefacts', 'low', 'upload-artifact', 'if:\\s*.*failure\\(\\)|if:\\s*[\'\\"]?failure', 'No CI artefact uploads were found.', 'Artefact uploads at {ev} never attach on failure, so flaky red runs leave no evidence.', 'Failure-triggered upload at {ev2}.', 'Add an if: failure() upload for logs/screenshots/traces.'),
    ('gate', 'frozen-lockfile-installs', 'CI installs honour the lockfile exactly', 'medium', '\\.github/workflows/|\\.gitlab-ci|Jenkinsfile|azure-pipelines', 'npm ci\\b|pnpm install --frozen|yarn install --frozen|--frozen-lockfile|pip install[^\\n]*(--require-hashes|-r\\s*\\S*lock)|uv sync --frozen|poetry install --no-update|bundle install --frozen|composer install --no-interaction', 'No CI configuration was found.', 'CI at {ev} installs without a frozen/exact lockfile install — CI tests different code than production runs.', 'Frozen install at {ev2}.', 'Use the frozen lockfile install mode in CI (npm ci, --frozen-lockfile, ...).'),
    ('gate', 'exact-version-pins', 'Application dependencies use exact versions', 'low', 'package\\.json', '"[\\w@/-]+":\\s*"\\d+\\.\\d+\\.\\d+"', 'No package.json was found.', 'package.json at {ev} floats versions with ^/~ ranges and no exact pins found.', 'Exact pins at {ev2}.', 'Pin application (direct) dependencies exactly; leave transitives to the lockfile.'),
    ('gate', 'dependency-update-automation', 'Dependency updates are automated', 'low', 'package\\.json|requirements\\.txt|pyproject\\.toml|go\\.mod|Gemfile|Cargo\\.toml|composer\\.json', 'dependabot|renovate', 'No dependency manifests were found.', 'Manifests at {ev} with no Dependabot/Renovate automation found — updates (and security patches) wait for a human to remember.', 'Update automation at {ev2}.', 'Enable Dependabot or Renovate for all manifests.'),
    ('gate', 'runtime-version-files', 'Runtime versions pinned in version files', 'low', 'package\\.json|pyproject\\.toml|requirements\\.txt|Gemfile|go\\.mod', '\\.nvmrc|\\.node-version|\\.python-version|\\.tool-versions|\\.ruby-version|runtime\\.txt', 'No runtime manifests were found.', 'Manifests at {ev} but no .nvmrc/.python-version/.tool-versions pinning the runtime for humans and CI alike.', 'Runtime pin file at {ev2}.', 'Commit version files (.nvmrc, .python-version, .tool-versions) next to the manifests.'),
    ('bad', 'vendored-deps-committed', 'Vendored dependency trees are not committed', 'medium', 'node_modules/|vendor/|__pycache__/', 'node_modules/|vendor/|__pycache__/', 'No vendored dependency paths were found.', 'Vendored paths ({ev}) are present in the upload — dependency trees belong in the lockfile, not the repo.', 'No vendored dependency paths detected.', 'Delete committed node_modules/vendor/__pycache__ and rely on lockfile installs.'),
    ('gate', 'deps-audit-in-ci', 'Dependency audit runs in CI', 'medium', '\\.github/workflows/|\\.gitlab-ci|azure-pipelines|Jenkinsfile', 'npm audit|pip-audit|osv-scanner|yarn audit|pnpm audit|bundler-audit|composer audit|cargo audit|govulncheck', 'No CI configuration was found.', 'CI at {ev} never audits dependencies for known vulnerabilities.', 'Dependency audit at {ev2}.', 'Run the ecosystem audit tool in CI and fail on critical/high advisories.'),
    ('gate', 'package-manager-pinned', 'Package manager version is pinned', 'low', 'package\\.json', '\\"packageManager\\"\\s*:', 'No package.json was found.', 'package.json at {ev} does not pin the package manager — corepack/CI may pick different majors per machine.', 'packageManager pinned at {ev2}.', 'Pin "packageManager" in package.json (corepack).'),
    ('gate', 'migrations-in-deploy', 'Database migrations run as part of deployment', 'medium', 'deploy|release\\.sh|Procfile|entrypoint|helm|kustomize', 'migrate|alembic upgrade|prisma migrate|db:migrate|flyway|liquibase|goose|knex migrate|sequelize db:migrate|typeorm migration', 'No deployment wiring was found.', 'Deploy wiring at {ev} never runs database migrations — schema drift meets production first.', 'Migration step at {ev2}.', 'Run migrations in the deploy pipeline (idempotent, gated, logged).'),
    ('gate', 'health-gated-rollout', 'Rollouts gate on health checks', 'medium', 'deploy|kubectl|helm upgrade|terraform apply|fly deploy|render deploy|railway up', 'health|wait-on|readyz|smoke test|curl[^\\n]*(health|ready)|rollout status', 'No deployment step was found.', 'Deploy steps at {ev} proceed without health verification — a broken release looks like a successful deploy.', 'Health gating at {ev2}.', 'Verify a health endpoint after deploy and auto-stop the rollout when it fails.'),
    ('gate', 'rollback-automation', 'Deployments define an automated rollback', 'medium', 'deploy|kubectl|helm|terraform apply|argo|flagger|fly deploy', 'rollback|rollout undo|revert|automatic rollback|argo rollouts|flagger', 'No deployment wiring was found.', 'Deploy at {ev} defines no rollback path — a bad release is fixed by hand, slowly, at 3am.', 'Rollback defined at {ev2}.', 'Automate rollback on failed health gates (helm/Argo/Flagger all support it).'),
    ('gate', 'canary-or-progressive-rollout', 'Progressive delivery (canary/blue-green) is wired', 'low', 'deploy|helm|kubectl|argo|kubernetes', 'canary|blue.?green|argo rollouts|flagger|progressive delivery|weight:\\s*\\d|traffic.*split', 'No deployment wiring was found.', 'Deploy at {ev} ships to 100% of traffic at once with no canary/blue-green stage found.', 'Progressive delivery at {ev2}.', 'Roll out progressively (canary or blue/green) with automatic promotion gates.'),
    ('gate', 'sbom-generated', 'A software bill of materials is generated', 'low', '\\.github/workflows/|\\.gitlab-ci|Dockerfile|release', 'syft|cyclonedx|sbom|spdx|attest-build-provenance|actions/attest', 'No CI/build/release wiring was found.', "Build/release at {ev} generates no SBOM (CycloneDX/SPDX) — incident response cannot answer 'are we affected?'.", 'SBOM generation at {ev2}.', 'Generate and attach an SBOM (Syft/CycloneDX) to every release.'),
    ('gate', 'image-signing', 'Container images are signed', 'low', 'docker build|build-push-action|container.*push|ghcr\\.io|ecr|gcr\\.io', 'cosign|sigstore|notary|notation sign|gpg.*--sign|attestations:', 'No image publishing step was found.', 'Images publish at {ev} unsigned — consumers cannot verify provenance.', 'Signing at {ev2}.', 'Sign images with cosign/Sigstore and verify at deploy.'),
    ('gate', 'automated-release-notes', 'Release notes are generated automatically', 'low', 'release|github\\.com/.*/releases|tag:', 'release-notes|generate_release_notes|conventional-changelog|release-please|standard-version|semantic-release', 'No release wiring was found.', 'Releases at {ev} rely on hand-written notes with no generation tooling found.', 'Release-note generation at {ev2}.', 'Generate release notes from commits/PRs (release-please, semantic-release, GitHub generated notes).'),
    ('gate', 'conventional-commits', 'Conventional commits drive versioning', 'low', 'semantic-release|release-please|standard-version|commitlint|commitizen|cz-|release', 'conventional|commitlint|commitizen|angular.*commit|feat:|fix:', 'No release/versioning wiring was found.', 'Release wiring at {ev} shows no conventional-commit enforcement found.', 'Conventional-commit tooling at {ev2}.', 'Enforce Conventional Commits (commitlint/CI check) so changelogs and versions are mechanical.'),
    ('gate', 'secret-scanning-in-ci', 'Secret scanning runs over the repo/CI', 'medium', '\\.github/workflows/|\\.gitlab-ci|pre-commit', 'gitleaks|trufflehog|detect-secrets|talisman|secret.*scan|pre-commit', 'No CI/pre-commit wiring was found.', 'CI at {ev} runs no secret scanner — a committed API key ships silently.', 'Secret scanning at {ev2}.', 'Scan commits and CI artefacts for secrets (gitleaks/trufflehog) on every push.'),
    ('bad', 'hardcoded-localhost-config', 'Localhost endpoints are not hardcoded in shipped config', 'medium', 'https?://(localhost|127\\.0\\.0\\.1)', 'https?://(localhost|127\\.0\\.0\\.1)(:\\d+)?[\\"\'\\s]', 'No hardcoded local endpoints were found.', "Localhost endpoint hardcoded at {ev} — shipped config pointing at the developer's machine.", 'Local endpoints appear at {ev} only in test/dev context (verify manually).', 'Move endpoints to environment/config; keep localhost defaults in .env.example only.'),
    ('bad', 'prod-sourcemaps', 'Production builds do not ship readable sourcemaps to everyone', 'low', 'webpack|vite\\.config|rollup|next\\.config|angular\\.json', 'devtool:\\s*[\'\\"][^\'\\"]*source-map|\\"sourcemap\\":\\s*true|sourcemaps:\\s*true', 'No frontend build configuration was found.', 'Build config at {ev} emits inline/full sourcemaps for production — your source, gift-wrapped.', 'Build config at {ev} shows no production sourcemap pattern.', 'Disable sourcemaps in production (or upload privately to the error tracker only).'),
    ('gate', 'static-asset-caching', 'Static assets get long-lived cache headers', 'low', 'nginx|vercel\\.json|netlify\\.toml|_headers|cloudflare|firebase\\.json|next\\.config|vite\\.config', 'cache-control|cacheControl|maxAge|immutable|cacheHeaders|headers?\\[', 'No hosting/static configuration was found.', 'Hosting config at {ev} sets no cache headers for static assets — slow loads and revalidation storms.', 'Cache headers at {ev2}.', 'Serve fingerprinted assets with Cache-Control: immutable and long max-age.'),
    ('gate', 'compression-enabled', 'Response compression (gzip/brötli) is enabled', 'low', 'nginx|express|fastify|koa|next\\.config|vite\\.config|createServer|app\\.use\\(compression', 'gzip|brotli|compress', 'No server/hosting configuration was found.', 'Server/hosting at {ev} shows no compression (gzip/brötli) configured.', 'Compression at {ev2}.', 'Enable gzip/brotli at the proxy or framework for text responses.'),
    ('gate', 'graceful-shutdown', 'Servers handle SIGTERM gracefully', 'medium', '\\.listen\\(|serve\\(|run\\(|uvicorn|gunicorn|puma|hyper|http\\.Server|createServer', 'SIGTERM|graceful|gracefulShutdown|signal\\.SIGTERM|onShutdown|shutdown\\(', 'No server entrypoint pattern was found.', 'Server entrypoint at {ev} shows no SIGTERM/graceful-shutdown handling — deploys drop in-flight requests.', 'Shutdown handling at {ev2}.', 'Handle SIGTERM: stop accepting, drain connections, then exit.'),
    ('gate', 'container-resource-limits', 'Containers declare CPU/memory limits', 'low', 'docker-compose|compose\\.ya?ml|kind:\\s*(Deployment|StatefulSet)|helm', 'limits:|resources:|memory:|cpus:', 'No compose/Kubernetes manifests were found.', 'Container manifests at {ev} declare no resource limits — one noisy service starves the node.', 'Resource limits at {ev2}.', 'Set requests+limits (cpu/memory) on every workload.'),
    ('gate', 'compose-healthy-depends', 'Compose waits for healthy dependencies', 'low', 'docker-compose|compose\\.ya?ml', 'depends_on:[\\s\\S]{0,200}condition:\\s*service_healthy|service_healthy', 'No compose file was found.', 'Compose at {ev} starts dependents before their dependencies are healthy — classic cold-start race.', 'service_healthy gating at {ev2}.', 'Gate depends_on on condition: service_healthy and give each service a healthcheck.'),
    ('gate', 'helm-chart-present', 'Kubernetes deploys are packaged as a Helm chart', 'low', 'kind:\\s*(Deployment|StatefulSet)|kubectl apply|kustomization', 'Chart\\.yaml|helm (install|upgrade)|values\\.yaml', 'No Kubernetes manifests were found.', 'Raw manifests at {ev} with no Helm chart — environments drift by hand-editing YAML increasingly.', 'Helm packaging at {ev2}.', 'Package the deployment as a Helm chart (or Kustomize overlay) for repeatable environments.'),
    ('gate', 'terraform-remote-state', 'Terraform state is remote and locked', 'medium', 'provider\\s+\\"(aws|google|azurerm)\\"|resource\\s+\\"(aws_|google_|azurerm_)', 'backend\\s+\\"(s3|gcs|azurerm|http|kubernetes)\\"|terraform\\s*\\{[^}]*backend', 'No Terraform provider/resource code was found.', 'Terraform at {ev} keeps state local by default — state files hold secrets and cannot be shared or locked.', 'Remote backend at {ev2}.', 'Configure a remote backend (S3+GCS+lock) and keep state out of git.'),
    ('gate', 'browser-test-in-ci', 'Browser/e2e tests run in CI', 'low', 'playwright|cypress|puppeteer|webdriver|detox|selenium', 'playwright test|cypress run|puppeteer|webdriver|detox test|--project=|browsers:', 'No browser-test tooling was found.', 'Browser tests exist somewhere at {ev} but CI wiring to run them was not found — they rot locally.', 'Browser tests wired at {ev2}.', 'Run the e2e/browser suite in CI (headless) on every PR.'),
]


def _w13_find(pat: str, texts: dict[str, str]):
    import re as _re
    try:
        rx = _re.compile(pat, _re.IGNORECASE)
    except _re.error:
        return None
    for rel in sorted(texts):
        text = texts[rel]
        m = rx.search(text)
        if m:
            return rel, text.count("\n", 0, m.start()) + 1
    for rel in sorted(texts):
        if rx.search(rel):
            return rel, 1
    return None


def _w13_ev(hit) -> str:
    return f"{hit[0]}:{hit[1]}" if hit else ""


def _wave13_build_checks(texts: dict[str, str]) -> list[dict]:
    out: list[dict] = []
    for mode, cid, title, sev, trig, pat, na, issue, ok, rem in _W13_BUILD_SPECS:
        trig_hit = _w13_find(trig, texts)
        if not trig_hit:
            out.append(_check(cid, title, "not-applicable", "info", na))
            continue
        pat_hit = _w13_find(pat, texts)
        if mode == "gate" and pat_hit:
            det = ok.replace("{ev2}", _w13_ev(pat_hit)).replace("{ev}", _w13_ev(trig_hit))
            out.append(_check(cid, title, "pass", "info", det, "", _w13_ev(pat_hit)))
        elif mode == "bad" and not pat_hit:
            ev = _w13_ev(trig_hit)
            det = ok.replace("{ev2}", ev).replace("{ev}", ev)
            out.append(_check(cid, title, "pass", "info", det, "", ev))
        else:
            ev = _w13_ev(pat_hit or trig_hit)
            det = issue.replace("{ev2}", ev).replace("{ev}", ev)
            out.append(_check(cid, title, "issue", sev, det, rem, ev))
    return out


_W13_COUNT_CACHE = None


def check_count() -> int:
    """Number of checks this engine emits (measured on an empty tree once).

    Every check here emits exactly one verdict per review, so the count on an
    empty upload is the true size of the check catalogue.
    """
    global _W13_COUNT_CACHE
    if _W13_COUNT_CACHE is None:
        import tempfile as _tf
        with _tf.TemporaryDirectory() as _td:
            _W13_COUNT_CACHE = len(review(Path(_td)).get("checks") or [])
    return _W13_COUNT_CACHE


def _wave23_build_checks(texts):
    """Wave 23: floating dependency versions and Dockerfile layer order."""
    out = []
    floating: list[str] = []
    for rel in sorted(texts):
        txt = texts[rel] or ""
        base = rel.split("/")[-1]
        if base == "package.json":
            m = re.search(r'"(?:dependencies|devDependencies|peerDependencies)"\s*:\s*\{([^}]*)\}', txt, re.S)
            if m:
                for k, v in re.findall(r'"([^"]+)"\s*:\s*"([^"]+)"', m.group(1)):
                    if v.strip() in {"latest", "*", "x"}:
                        floating.append(f"{k}@{v.strip()}")
        elif base == "requirements.txt":
            bare = [ln.strip() for ln in txt.splitlines()
                    if ln.strip() and not ln.strip().startswith(("#", "-"))
                    and re.fullmatch(r"[A-Za-z0-9_.\-]+", ln.strip())]
            if len(bare) >= 3:
                floating.extend(bare[:5])
    if floating:
        out.append(_check(
            "build-floating-deps", "Dependencies float to unpinned versions", "issue", "low",
            "Floating/unpinned dependencies found (" + ", ".join(floating[:6]) + "). A lockfile (checked separately) helps, but 'latest', '*' and bare requirements mean any reinstall can silently change what ships.",
            "Pin versions (exact or tight ranges) and commit the lockfile.", ""))
    for rel in sorted(texts):
        if not rel.split("/")[-1].startswith("Dockerfile"):
            continue
        lines = (texts[rel] or "").splitlines()
        copy_idx = next((i for i, ln in enumerate(lines)
                         if re.match(r"\s*(COPY|ADD)\s+\.\s", ln)), None)
        inst_idx = next((i for i, ln in enumerate(lines)
                         if re.search(r"\b(pip3?\s+install|npm\s+(?:ci|install)|yarn\s+install|pnpm\s+install|apt-get\s+install|apk\s+add)\b", ln)), None)
        if copy_idx is not None and inst_idx is not None and copy_idx < inst_idx:
            out.append(_check(
                "build-docker-copy-order", "Full-context COPY before dependency install busts the build cache", "needs-review", "low",
                f"{rel}:{copy_idx + 1} copies the whole build context before dependencies install at line {inst_idx + 1}. Every source edit invalidates the cached dependency layer, making builds slow and non-reproducible in timing.",
                "Copy dependency manifests first and install, then copy the rest of the source.", f"{rel}:{copy_idx + 1}"))
            break
    return out


def _wave24_build_checks(texts):
    """Wave 24: TypeScript without a tsconfig silently skips type checking;
    a Dockerfile without HEALTHCHECK leaves orchestrators blind."""
    out = []
    has_ts = any(r.lower().endswith((".ts", ".tsx")) for r in texts)
    has_tsconfig = any(r.split("/")[-1].startswith("tsconfig") and r.lower().endswith(".json") for r in texts)
    if has_ts and not has_tsconfig:
        out.append(_check(
            "build-no-typecheck", "TypeScript project has no tsconfig", "issue", "low",
            "TypeScript sources are present but no tsconfig.json was found. Depending on the toolchain this means transpile-only builds with no type checking in the default path.",
            "Add a tsconfig.json and run tsc --noEmit in CI.", ""))
    for rel in sorted(texts):
        if rel.split("/")[-1].startswith("Dockerfile"):
            if not re.search(r"(?im)^\s*HEALTHCHECK\b", texts[rel] or ""):
                out.append(_check(
                    "build-docker-no-healthcheck", "Docker image has no HEALTHCHECK", "needs-review", "low",
                    f"{rel} defines no HEALTHCHECK, so orchestrators and Docker itself cannot tell a hung process from a healthy one.",
                    "Add a HEALTHCHECK that probes the app's health endpoint.", rel))
            break
    return out
