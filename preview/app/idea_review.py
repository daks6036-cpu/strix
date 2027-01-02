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


def review(root: Path | None, brief: dict | None = None) -> dict:
    """Run the idea-validation checks over ``root``; never raises.

    ``brief`` is the optional user-supplied idea brief from the scan form
    (``name``, ``problem``, ``audience``, ``monetisation``,
    ``competitors``, ``differentiation``). When present, Spark also checks
    brief-vs-repo consistency and runs a deterministic demand simulation
    (brief completeness + traction signals in the text); the result rides
    along as ``demand`` in the returned dict.
    """
    if root is None or not Path(root).is_dir():
        return {"available": False, "files_examined": 0, "checks": [], "summary": {},
                "demand": {}}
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

    checks.extend(_wave13_idea_checks(texts))
    brief_checks, demand = _wave14_idea_brief_checks(texts, brief)
    checks.extend(brief_checks)
    checks.extend(_wave21_idea_checks(texts))
    checks.extend(_wave23_idea_checks(texts))
    checks.extend(_wave24_idea_checks(texts))

    summary = {"pass": 0, "issue": 0, "needs-review": 0, "not-applicable": 0}
    for chk in checks:
        summary[chk["status"]] = summary.get(chk["status"], 0) + 1
    return {
        "available": bool(texts),
        "files_examined": len(texts),
        "checks": checks,
        "summary": summary,
        "demand": demand,
    }

def _wave14_idea_brief_checks(texts: dict[str, str], brief: dict | None) -> tuple[list[dict], dict]:
    """Spark wave-14: consume the user's idea brief + run the demand simulation.

    The brief is what the visitor typed when they picked Overall or Spark
    (problem, audience, monetisation, competitors, differentiation). Spark
    cross-checks it against the upload and scores demand with a transparent,
    deterministic rubric over brief completeness plus traction signals in
    the repo text — no web data is touched (the sandbox is offline), and the
    rubric is reported verbatim so the score can be argued with.
    """
    out: list[dict] = []
    brief = brief if isinstance(brief, dict) else {}

    def _f(key: str) -> str:
        return str(brief.get(key) or "").strip()

    name = _f("name")
    # Wave 19: the pre-start MCQ answers ride along in the brief — "purpose"
    # (what the app mainly does) stands in for the problem statement when no
    # free-text problem was typed, and "priority" states the launch priority.
    problem = _f("problem") or _f("purpose")
    purpose = _f("purpose")
    priority = _f("priority")
    audience = _f("audience")
    money = _f("monetisation") or _f("monetization")
    rivals = _f("competitors")
    edge = _f("differentiation")
    if not any([name, problem, audience, money, rivals, edge, purpose, priority]):
        out.append(_check(
            "idea-brief-missing", "An idea brief was supplied for the demand check",
            "needs-review", "medium",
            "No idea brief accompanied this scan, so Spark judged the repo alone. "
            "Picking Overall or Spark with a short brief (the problem, who it's for, "
            "how it makes money, who already competes) turns this from a README "
            "review into a real demand simulation.",
            "Re-run with an idea brief: problem, audience, monetisation, competitors, "
            "and what makes this different.", ""))
        return out, {"score": None, "brief_supplied": False, "signals": [],
                     "note": "no brief supplied — repo-only read"}

    corpus = ("\n".join(texts.values())[:400_000] + "\n" +
              " ".join([name, problem, audience, money, rivals, edge, purpose, priority])).lower()
    signals: list[str] = []

    if name:
        slug = re.sub(r"[^a-z0-9]+", "", name.lower())
        hay = re.sub(r"[^a-z0-9]+", "", corpus)
        if slug and len(slug) >= 3 and slug in hay:
            out.append(_check(
                "idea-brief-name-match", "The brief's app name matches the upload",
                "pass", "low",
                f"The brief names the app '{name}' and the upload uses the same name "
                "— pitch and repo agree.", "", ""))
            signals.append(f"name '{name}' matches the upload")
        else:
            out.append(_check(
                "idea-brief-name-match", "The brief's app name matches the upload",
                "issue", "medium",
                f"The brief calls the app '{name}', but that name never appears in "
                "the upload — pitch and repo disagree, which confuses reviewers, "
                "users and anyone trying to search for it.",
                "Align the brief and the repo name (or explain the rename in the README).", ""))

    if len(problem) >= 40:
        out.append(_check(
            "idea-brief-problem", "The brief states a concrete problem", "pass", "low",
            f"The brief describes the problem in {len(problem)} characters — enough "
            "specifics to simulate demand against.", "", ""))
        signals.append("problem stated concretely")
    elif problem:
        out.append(_check(
            "idea-brief-problem", "The brief states a concrete problem", "needs-review", "medium",
            "The problem is stated very thinly — a demand check needs the who-pays-where-it-hurts detail.",
            "Expand the problem statement: who's hurting, how often, what they do today instead.", ""))
    else:
        out.append(_check(
            "idea-brief-problem", "The brief states a concrete problem", "issue", "medium",
            "The brief never says what problem this solves — without a problem there is no demand to simulate.",
            "State the problem in the user's words (one or two sentences is plenty).", ""))

    if len(audience) >= 20:
        out.append(_check(
            "idea-brief-audience", "The brief names who this is for", "pass", "low",
            "The brief names a specific audience — market size and channels can be reasoned about.",
            "", ""))
        signals.append("audience named")
    elif audience:
        out.append(_check(
            "idea-brief-audience", "The brief names who this is for", "needs-review", "medium",
            "The audience is named too vaguely to size a market ('everyone' is not an audience).",
            "Narrow the audience: a slice small enough to reach this week.", ""))
    else:
        out.append(_check(
            "idea-brief-audience", "The brief names who this is for", "issue", "medium",
            "The brief never says who this is for — demand cannot be simulated for an unnamed market.",
            "Name the first audience (role + context, e.g. 'solo founders launching on Product Hunt').", ""))

    if money:
        out.append(_check(
            "idea-brief-monetisation", "The brief states how it makes money", "pass", "low",
            f"Monetisation is stated ('{money[:80]}') — pricing power can be sanity-checked.",
            "", ""))
        signals.append("monetisation stated")
    else:
        out.append(_check(
            "idea-brief-monetisation", "The brief states how it makes money", "needs-review", "medium",
            "No monetisation path in the brief — 'free forever' is a strategy only if it's said out loud with a reason.",
            "State the pricing model (free / freemium / paid) and the first paid conversion you expect.", ""))

    if rivals:
        out.append(_check(
            "idea-brief-competitors", "Competitor research was supplied", "pass", "low",
            "Competitors are named in the brief — the niche can be checked for crowding.",
            "", ""))
        signals.append("competitors researched")
    else:
        out.append(_check(
            "idea-brief-competitors", "Competitor research was supplied", "needs-review", "medium",
            "No competitor research in the brief — Spark cannot tell a blue ocean from a bloodbath.",
            "List the 2-3 closest alternatives users would pick instead, and why they'd switch.", ""))

    if edge:
        out.append(_check(
            "idea-brief-differentiation", "The brief states the edge", "pass", "low",
            "A differentiation claim is on the table and can be tested against the repo.",
            "", ""))
        signals.append("differentiation claimed")
    else:
        out.append(_check(
            "idea-brief-differentiation", "The brief states the edge", "needs-review", "low",
            "No differentiation stated — 'AI-powered' alone does not survive contact with an incumbent.",
            "Say the one thing this does that the named alternatives don't (or do 10x cheaper/faster).", ""))

    if priority:
        out.append(_check(
            "idea-brief-priority", "The brief states the launch priority", "pass", "low",
            f"Launch priority stated ('{priority[:80]}') — Spark weighs the rest of "
            "the read against what the team says matters most.",
            "", ""))
        signals.append("launch priority stated")

    traction_hits = re.findall(
        r"\b(waitlist|[\d][\d,.]*\s*(users|customers|signups|downloads|subscribers)|"
        r"\$[\d,.]+\s*(mrr|arr|revenue)|\$\d[\d,.]*k\s+(mrr|arr)|product\s*hunt|hacker\s*news|"
        r"featured\s+on|trending\s+on|#\d+\s+on)\b", corpus)
    if traction_hits:
        out.append(_check(
            "idea-demand-traction-signal", "Demand/traction evidence exists in the text",
            "pass", "low",
            "Traction language found in the brief/repo (" +
            "; ".join(sorted({h[0] for h in traction_hits}))[:120] +
            ") — real demand signals, not just hopes.", "", ""))
        signals.append("traction signal present in text")
    else:
        out.append(_check(
            "idea-demand-traction-signal", "Demand/traction evidence exists in the text",
            "needs-review", "low",
            "No traction evidence found anywhere in the brief or repo (users, waitlist, revenue, launches). "
            "That's fine pre-launch — but the demand simulation below then rests on the pitch alone.",
            "Add any real traction signal you have (waitlist count, beta users, launch reactions) to the brief.", ""))

    score = ((25 if len(problem) >= 40 else 10 if problem else 0) +
             (20 if len(audience) >= 20 else 8 if audience else 0) +
             (20 if money else 0) +
             (15 if rivals else 0) +
             (10 if edge else 0) +
             (10 if traction_hits else 0))
    demand = {
        "score": score,
        "brief_supplied": True,
        "signals": signals,
        "model": "deterministic rubric (problem 25, audience 20, monetisation 20, "
                 "competitor research 15, differentiation 10, traction evidence 10) "
                 "over the brief + repo text; sandbox is offline, no web market data",
        "note": "simulation, not a guarantee — argue with the rubric, then fix the gaps",
    }
    return out, demand


# --------------------------------------------------------------------------
# Wave 13: 48 product-clarity specs + 2 cross-file consistency checks.
# Specs: (mode, id, title, severity, trigger, pattern, na, issue, pass,
# remediation). 'gate' = trigger needs the good pattern; patterns match
# contents first, then relative paths.
_W13_IDEA_SPECS = [
    ('gate', 'readme-usage-example', 'README shows a usage example', 'medium', 'README', 'example|usage|quick ?start|try it|getting started', 'No README was found to look for examples in.', "README at {ev} shows no usage example or quick-start snippet (the fastest path to 'I get it').", 'Usage example evidence at {ev2}.', 'Add a copy-paste usage example within the first screen of the README.'),
    ('gate', 'readme-screenshots-demo', 'README shows screenshots or a live demo', 'medium', 'README', 'screenshot|demo|\\.gif|asciinema|live (app|demo|site)|try (it )?live|app\\.example\\.com|herokuapp|vercel\\.app|netlify\\.app|pages\\.dev', 'No README was found.', 'README at {ev} shows no screenshot, GIF or live-demo link — reviewers cannot see the product.', 'Visual/demo evidence at {ev2}.', 'Add 2-3 screenshots or a short demo GIF/video and link the live deployment.'),
    ('gate', 'readme-runtime-versions', 'README states required runtime versions', 'low', 'README', 'node\\s*>=?\\s*\\d|python\\s*>=?\\s*\\d|version\\s*(\\d+\\.\\d+)|requires?\\s*(node|python|go|java|ruby)|\\b(go|java|ruby|dotnet)\\s+\\d+\\.\\d+', 'No README was found.', 'README at {ev} states no runtime versions (Node >=18, Python 3.11, ...) — setup failures follow.', 'Runtime versions at {ev2}.', 'State exact minimum runtimes in the README (and pin them in version files).'),
    ('gate', 'readme-env-documented', 'README documents environment variables', 'medium', 'README|\\.env\\.example', 'environment variables|\\.env|env var|configuration variable|SECRET|API_KEY', 'No README or .env.example was found.', 'README at {ev} documents no environment variables, though config clearly matters.', 'Env documentation at {ev2}.', 'Document every required environment variable in the README (table: name, required, example).'),
    ('gate', 'readme-testing-instructions', 'README explains how to run the tests', 'medium', 'README', 'run(n|ning)? (the )?tests|npm (run )?test|pytest|go test|cargo test|test suite|make test', 'No README was found.', 'README at {ev} never says how to run the tests — contributors cannot verify changes.', 'Test instructions at {ev2}.', 'Add the exact test command(s) and what a green run looks like.'),
    ('gate', 'readme-deployment-guide', 'README covers deployment/production running', 'medium', 'README', 'deploy|production|docker compose up|docker-compose up|hosting|serverless|kubernetes|helm install', 'No README was found.', 'README at {ev} stops at local dev; nothing about deploying or running in production.', 'Deployment coverage at {ev2}.', 'Document production deployment (env, build, migrations, rollback pointer).'),
    ('gate', 'readme-problem-statement', 'README states the problem it solves', 'medium', 'README', 'problem|solves|solution|why (we|this|it)|struggl|pain point|tired of|wastes? (time|hours)', 'No README was found.', 'README at {ev} describes features but never the problem — why should anyone care?', 'Problem framing at {ev2}.', "Open with the problem in the user's words, then the product as the answer."),
    ('gate', 'readme-quickstart-time', 'README promises a fast time-to-first-success', 'low', 'README', 'minutes|quick ?start|get started in|up and running|in under|\\d+\\s*(min|minute|sec)', 'No README was found.', "README at {ev} gives no sense of how long setup takes (a '5-minute quickstart' line converts readers).", 'Time-to-value framing at {ev2}.', "State the quickstart time honestly ('running in ~2 minutes')."),
    ('gate', 'readme-example-output', 'README shows example output', 'low', 'README', 'example output|output:|```\\w*\\n.{0,60}->|=>|\\$\\s+\\w+.{0,40}\\n\\w', 'No README was found.', 'README at {ev} shows commands/claims but no example output proving what success looks like.', 'Example output at {ev2}.', 'Show real terminal/app output after the quickstart command.'),
    ('gate', 'readme-alternatives-compared', 'README positions against alternatives honestly', 'low', 'README', 'unlike|alternative|compared (to|with)|instead of|versus|works better|no more \\w+\\.? (tools|apps)', 'No README was found.', 'README at {ev} never positions against the alternatives users will compare it with.', 'Positioning evidence at {ev2}.', 'Name the status-quo alternatives and the honest difference (no disparagement needed).'),
    ('gate', 'readme-pricing-mentioned', 'README addresses pricing/access model', 'low', 'README', 'pricing|free tier|pro plan|subscription cost|open source.*free|free.{0,20}forever|paid plan|\\$\\d+/mo|per month', 'No README was found.', 'README at {ev} never says whether the product is free, freemium or paid — a top reader question.', 'Pricing/access evidence at {ev2}.', 'State the access/pricing model in one line (free, freemium tiers, pricing page link).'),
    ('gate', 'readme-contributing-linked', 'README links the contribution guide', 'medium', 'README', 'CONTRIBUTING|contribut(e|ing)|pull request|good first issue', 'No README was found.', 'README at {ev} never invites or explains how to contribute.', 'Contribution path at {ev2}.', 'Link CONTRIBUTING.md (or inline steps) from the README.'),
    ('gate', 'readme-roadmap-present', 'README or docs state a roadmap', 'low', 'README|docs/', 'roadmap|coming soon|planned|on the horizon|we.?re working on|future work', 'No README or docs folder was found.', 'No roadmap language found — returning users cannot tell where the product is headed.', 'Roadmap evidence at {ev2}.', 'Publish a short roadmap (planned/next/exploring) or link the project board.'),
    ('gate', 'readme-changelog-linked', 'README links release notes/changelog', 'low', 'README', "CHANGELOG|release notes|what'?s new|releases page|history", 'No README was found.', 'README at {ev} links no changelog/release notes — users cannot learn what changed.', 'Changelog link at {ev2}.', 'Link CHANGELOG.md or the releases page from the README.'),
    ('gate', 'readme-support-route', 'README states where to get help', 'medium', 'README', 'support|get help|issues|discussions|community|discord|slack|forum|contact us|help center', 'No README was found.', 'README at {ev} offers no support route — stuck users bounce silently.', 'Support route at {ev2}.', 'State the support channel(s) with response expectations.'),
    ('gate', 'readme-ci-badges', 'README shows CI/quality badges', 'low', 'README', 'shields\\.io|badge|build status|codecov|coverage badge|\\[CI\\]', 'No README was found.', 'README at {ev} carries no build/coverage badges — green/red health is invisible at a glance.', 'Badges at {ev2}.', 'Add CI/build and coverage badges to the README header.'),
    ('gate', 'readme-version-stated', 'README states the current version', 'low', 'README', 'version\\s*\\d|v\\d+\\.\\d+\\.\\d+|\\d+\\.\\d+\\.\\d+|latest release|current version', 'No README was found.', 'README at {ev} never states which version it describes.', 'Version stated at {ev2}.', 'State the current version (and keep it bumped with releases).'),
    ('gate', 'readme-architecture-overview', 'README/docs explain how it works', 'medium', 'README|docs/', 'architecture|how it works|system design|components|under the hood|data flow|internals', 'No README or docs folder was found.', 'No architecture/how-it-works explanation found at {ev}; the design must be reverse-engineered.', 'Architecture explanation at {ev2}.', 'Add a short architecture section (diagram + key components + data flow).'),
    ('gate', 'readme-troubleshooting', 'README/docs include troubleshooting or FAQ', 'medium', 'README|docs/', 'troubleshoot|\\bFAQ\\b|frequently asked|common (issue|problem|error)|if you (see|get)|error:|fix:|workaround', 'No README or docs folder was found.', 'No troubleshooting/FAQ found at {ev} — every user rediscovers the same failures in issues.', 'Troubleshooting at {ev2}.', 'Add troubleshooting/FAQ entries for the top failure modes found in issues.'),
    ('gate', 'readme-acknowledgements', 'README credits acknowledgements/dependencies', 'low', 'README', 'acknowledg|thanks to|credits|built (with|on)|powered by|contributors', 'No README was found.', 'README at {ev} credits nobody — dependencies and contributors are invisible (and unthanked).', 'Credits at {ev2}.', 'Credit contributors, foundations and key libraries.'),
    ('gate', 'readme-multiple-install-methods', 'README offers more than one install path', 'low', 'README', '(npm|pip|brew|apt|docker|go install|cargo install|gem install).{0,80}(npm|pip|brew|apt|docker|go install|cargo install|gem install)', 'No README was found.', 'README at {ev} shows a single install method; users on other stacks bounce.', 'Multiple install paths at {ev2}.', 'Offer the top 2-3 install routes for your audience (package managers, Docker, binary).'),
    ('gate', 'readme-upgrade-path', 'README/docs explain upgrading', 'low', 'README|docs/', 'upgrad|migration guide|migrate from|breaking change', 'No README or docs folder was found.', 'No upgrade/migration guidance found at {ev} — upgrading is guesswork for existing users.', 'Upgrade guidance at {ev2}.', 'Document how to upgrade (and any breaking-change migration steps).'),
    ('gate', 'readme-uninstall-steps', 'README explains how to remove/uninstall', 'low', 'README', 'uninstall|remove (it|the app|everything)|clean up|delete.{0,20}data (dir|folder)', 'No README was found.', 'README at {ev} never says how to uninstall/clean up — leaving is scarier than arriving.', 'Removal steps at {ev2}.', 'Document complete removal (including data directories and services).'),
    ('gate', 'readme-data-location', 'README states where user data lives', 'low', 'README|\\.env\\.example', 'data (dir|directory|folder|stored)|~/.|%APPDATA%|storage location|config (dir|file|directory)', 'No README or env example was found.', 'README at {ev} never says where data/config lives on disk.', 'Data-location evidence at {ev2}.', 'State config/data/log locations for each platform.'),
    ('gate', 'readme-config-documented', 'README documents configuration files/options', 'medium', 'README', 'configuration file|config file|\\.toml|\\.ya?ml.{0,30}config|settings.{0,30}(file|option)|configuration options|configuring', 'No README was found.', 'README at {ev} documents no configuration surface, though a config file clearly exists in the code.', 'Configuration docs at {ev2}.', 'Document the config file format with a fully-commented example.'),
    ('gate', 'readme-one-line-pitch', 'README opens with a one-line pitch', 'low', 'README', '(?m)^#{1,3}[^\\n]+\\n\\n[^\\n]{20,160}', 'No README was found.', 'README at {ev} opens without a crisp one-line pitch under the title (first-screen scan fails).', 'Opening pitch evidence at {ev2}.', 'Under the # Title, write one sentence: what it is, who it is for, why.'),
    ('gate', 'readme-versioning-scheme', 'Project states its versioning scheme', 'low', 'README|CHANGELOG|CONTRIBUTING', 'semantic version|semver|versioning scheme|following semver', 'No README/changelog/contributing docs were found.', 'No versioning scheme stated at {ev} — users cannot judge breaking-change risk.', 'Versioning scheme at {ev2}.', 'State the versioning policy (semver or other) in README/CONTRIBUTING.'),
    ('gate', 'manifest-author-field', 'Manifest names an author/maintainer', 'low', 'package\\.json|pyproject\\.toml|setup\\.py|Cargo\\.toml|go\\.mod|composer\\.json', '\\"author\\"|authors\\s*=|maintainers?\\s*=|author\\s*=', 'No standard manifest was found.', 'Manifest at {ev} names no author/maintainer.', 'Author evidence at {ev2}.', 'Add author/maintainer metadata to the manifest.'),
    ('gate', 'manifest-repository-url', 'Manifest links the source repository', 'low', 'package\\.json|pyproject\\.toml|setup\\.py|Cargo\\.toml|composer\\.json', '\\"repository\\"|homepage\\s*=|project-urls?|repository\\s*=', 'No standard manifest was found.', 'Manifest at {ev} links no repository/homepage.', 'Repository evidence at {ev2}.', 'Add repository/homepage URLs to the manifest metadata.'),
    ('gate', 'manifest-keywords-tags', 'Manifest carries keywords/tags for discovery', 'low', 'package\\.json|pyproject\\.toml|Cargo\\.toml|composer\\.json', '\\"keywords\\"|keywords\\s*=|\\"topics\\"', 'No searchable manifest was found.', 'Manifest at {ev} has no keywords/topics — package registries cannot surface it for search.', 'Keywords at {ev2}.', 'Add 3-8 accurate keywords/tags.'),
    ('gate', 'manifest-entrypoints', 'Manifest declares runnable entrypoints/scripts', 'medium', 'package\\.json|pyproject\\.toml|setup\\.py|Cargo\\.toml|go\\.mod', '\\"scripts\\"|\\"main\\"|\\"bin\\"|\\"exports\\"|\\[project\\.scripts\\]|entry_points|\\[\\[bin\\]\\]|cmd/', 'No standard manifest was found.', 'Manifest at {ev} declares no scripts/entrypoints — how users run it is undiscoverable from metadata.', 'Entrypoints at {ev2}.', 'Declare scripts/bin/entry points in the manifest.'),
    ('gate', 'manifest-homepage-or-docs', 'Manifest links documentation/homepage', 'low', 'package\\.json|pyproject\\.toml|Cargo\\.toml|composer\\.json', '\\"homepage\\"|documentation\\s*=|project-urls?', 'No standard manifest was found.', 'Manifest at {ev} links no homepage/documentation.', 'Docs/homepage link at {ev2}.', 'Link the docs/homepage URL in manifest metadata.'),
    ('gate', 'manifest-engines-runtime-spark', 'Manifest declares supported runtimes', 'low', 'package\\.json|pyproject\\.toml|Gemfile|go\\.mod', '\\"engines\\"|requires-python|\\"node\\"\\s*:|required_version|go\\s+\\d+\\.\\d+', 'No runtime manifest was found.', 'Manifest at {ev} declares no supported runtime versions (engines/requires-python).', 'Runtime support at {ev2}.', 'Declare supported runtimes in the manifest (engines / requires-python).'),
    ('gate', 'contributing-guide-file', 'A CONTRIBUTING guide exists', 'medium', 'README|docs/', 'CONTRIBUTING\\.md|docs/CONTRIBUTING|contribution guide|\\.github/CONTRIBUTING', 'No README/docs were found to anchor a contributing link.', 'No CONTRIBUTING guide found; contribution path at {ev} is undefined beyond a passing mention.', 'Contributing guide at {ev2}.', 'Add CONTRIBUTING.md: setup, tests, PR etiquette, style.'),
    ('gate', 'code-of-conduct-file', 'A code of conduct is published', 'low', 'README|docs/|\\.github/', 'CODE_OF_CONDUCT', 'No community surface was found.', 'No CODE_OF_CONDUCT found near {ev} — community spaces set norms late or never.', 'Code of conduct at {ev2}.', 'Adopt and publish a code of conduct (Contributor Covenant is the common default).'),
    ('gate', 'security-policy-file', 'A security policy/reporting path is published', 'medium', 'README|docs/|\\.github/', 'SECURITY\\.md|security policy|report.{0,30}vulnerab|responsible disclosure', 'No community surface was found.', 'No SECURITY.md or reporting policy found near {ev} — vulnerabilities get reported publicly by default.', 'Security policy at {ev2}.', 'Publish SECURITY.md with a private reporting address and response expectations.'),
    ('gate', 'changelog-file-present', 'A CHANGELOG file is maintained', 'low', 'README|package\\.json|pyproject\\.toml', 'CHANGELOG|HISTORY\\.md|CHANGES\\.md|NEWS\\.md', 'No README/manifest anchor was found.', 'No CHANGELOG/HISTORY file found; release history at {ev} has no durable home.', 'Changelog at {ev2}.', 'Maintain CHANGELOG.md (Keep a Changelog format) per release.'),
    ('gate', 'authors-or-codeowners', 'Maintainers are listed (AUTHORS/CODEOWNERS)', 'low', 'README|\\.github/', 'AUTHORS|CODEOWNERS|MAINTAINERS', 'No community surface was found.', 'No AUTHORS/CODEOWNERS/MAINTAINERS file near {ev} — ownership and review routing are tribal knowledge.', 'Ownership file at {ev2}.', 'Add CODEOWNERS (review routing) and/or AUTHORS/MAINTAINERS.'),
    ('gate', 'issue-templates-present', 'GitHub issue templates guide bug reports', 'low', '\\.github/|README', 'ISSUE_TEMPLATE|issue_template|bug_report|feature_request\\.md', 'No GitHub/community surface was found.', 'No issue templates found near {ev} — bug reports arrive without reproduction details.', 'Issue templates at {ev2}.', 'Add bug-report/feature-request issue templates.'),
    ('gate', 'pr-template-present', 'A pull-request template exists', 'low', '\\.github/|README', 'PULL_REQUEST_TEMPLATE|pull_request_template', 'No GitHub/community surface was found.', 'No PR template near {ev} — checklist items (tests, docs) get forgotten per-PR.', 'PR template at {ev2}.', 'Add a PR template with a short checklist.'),
    ('gate', 'support-file-present', 'A SUPPORT file routes help requests', 'low', 'README|docs/|\\.github/', 'SUPPORT\\.md|support file', 'No support surface was found.', 'No SUPPORT.md near {ev}; help requests land in the wrong channel.', 'Support file at {ev2}.', 'Add SUPPORT.md pointing to the right channels per question type.'),
    ('gate', 'funding-file-present', 'Funding/sponsorship is declared where applicable', 'low', 'README|\\.github/', 'FUNDING\\.yml|sponsor|github\\.com/sponsors|open collective|buymeacoffee|ko-fi', 'No community surface was found.', 'No funding declaration near {ev} — supporters cannot find how to help sustain the project.', 'Funding declaration at {ev2}.', 'Declare sponsorship channels (.github/FUNDING.yml + README line).'),
    ('gate', 'docs-folder-present', 'A docs/ tree exists for deeper documentation', 'low', 'README|package\\.json', 'docs/|documentation site|mkdocs|docusaurus|vitepress|gitbook|readthedocs', 'No README/manifest anchor was found.', 'No docs/ tree or docs-site tooling found; everything must fit the README at {ev}.', 'Docs tree/tooling at {ev2}.', 'Grow docs/ (or a docs site) beyond what fits the README.'),
    ('gate', 'api-reference-present', 'API reference documentation exists', 'medium', '@app\\.(get|post|put|delete|route)|app\\.(get|post|put|delete|use)\\(|router\\.|flask|fastapi', 'openapi|swagger|docs/api|api reference|api docs|redoc|scalar|api\\.html', 'No HTTP API surface was found.', 'API routes at {ev} with no OpenAPI/Swagger/API reference documentation found.', 'API docs at {ev2}.', 'Publish generated API docs (OpenAPI) next to the routes.'),
    ('gate', 'docker-quickstart-in-readme', 'Docker quickstart documented for containerised projects', 'medium', 'Dockerfile|docker-compose', 'docker (compose )?up|docker run|docker build|quick ?start.{0,40}docker|docker.{0,40}quick ?start', 'No container files were found.', 'Dockerfile/compose exists at {ev} but the README documents no docker quickstart.', 'Docker quickstart at {ev2}.', 'Document the 3-command Docker quickstart in the README.'),
    ('gate', 'cli-help-documented', 'CLI help/flags are documented beyond --help', 'low', 'argparse|click\\.|commander|yargs|clap\\(|cobra|cobra\\.Command', '--help|usage:|options:|flags|command line|CLI reference', 'No CLI framework usage was found.', 'CLI at {ev} with no flags/usage documentation found beyond built-in help.', 'CLI documentation at {ev2}.', 'Document commands/flags with examples in the README or a CLI reference.'),
    ('gate', 'success-metrics-stated', 'Success metrics/goals are stated', 'low', 'README|docs/', 'success (looks|metric)|goals?|north star|measure|kpi|targets?|vision', 'No README/docs were found.', "No goals/success measures found at {ev} — 'done' and 'working' stay undefined.", 'Goals/metrics at {ev2}.', 'State what success looks like (vision + measurable goals) for the project.'),
    ('gate', 'release-process-documented', 'Release process is documented for maintainers', 'medium', 'README|CONTRIBUTING', 'releas(e|ing).{0,30}(process|steps|guide|checklist)|how to release|version bump|npm publish|pypi|upload.*(pypi|registry)|tag.*release|cut a release', 'No README/CONTRIBUTING anchor was found.', "No release-process documentation found at {ev} — releases depend on one maintainer's memory.", 'Release process at {ev2}.', 'Document the release checklist (version bump, changelog, tag, publish) for maintainers.'),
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


def _wave13_idea_checks(texts: dict[str, str]) -> list[dict]:
    out: list[dict] = []
    for mode, cid, title, sev, trig, pat, na, issue, ok, rem in _W13_IDEA_SPECS:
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
    out.extend(_wave13_idea_consistency(texts))
    return out


def _wave13_idea_consistency(texts: dict[str, str]) -> list[dict]:
    """Cross-file clarity checks a human reviewer makes instinctively:
    does the project call itself the same name everywhere, and do the
    README's install commands match the manifests actually shipped?"""
    import json as _json
    import re as _re
    out: list[dict] = []
    rels = sorted(texts)
    readme = next((r for r in rels if _re.search(r"(?i)readme", r)), None)

    # --- declared name vs README usage -------------------------------------
    declared = ""
    declared_from = ""
    pkg = next((r for r in rels if r.rsplit("/", 1)[-1].lower() == "package.json"), None)
    if pkg:
        try:
            data = _json.loads(texts[pkg] or "{}")
            declared = str(data.get("name") or "").strip()
            declared_from = pkg
        except Exception:  # noqa: BLE001
            declared = ""
    if not declared:
        toml = next((r for r in rels if r.rsplit("/", 1)[-1].lower() == "pyproject.toml"), None)
        if toml:
            m = _re.search(r'(?m)^name\s*=\s*"([^"]+)"', texts.get(toml, ""))
            if m:
                declared, declared_from = m.group(1), toml
    if declared and readme:
        bare = declared.split("/")[-1].strip().lower()
        if bare and bare not in texts[readme].lower():
            out.append(_check(
                "name-consistency-readme", "Project name is used consistently in the README",
                "issue", "medium",
                f"The manifest at {declared_from} names the project '{declared}', but that name never appears in {readme}.",
                "Use the declared project name in the README title/intro (or fix the manifest name).",
                readme))
        else:
            out.append(_check(
                "name-consistency-readme", "Project name is used consistently in the README",
                "pass", "info",
                f"Declared name '{declared}' ({declared_from}) is used in {readme}.", "", readme))
    else:
        out.append(_check(
            "name-consistency-readme", "Project name is used consistently in the README",
            "not-applicable", "info",
            "No declared project name (package.json/pyproject) or no README to cross-check."))

    # --- README install commands vs shipped manifests -----------------------
    if readme:
        body = texts[readme]
        cmds = set(_re.findall(r"(?i)\b(npm|yarn|pnpm|pip3?|uv|poetry|cargo|go install|brew|gem)\b", body))
        manifests = {r.rsplit("/", 1)[-1].lower() for r in rels}
        expected = {
            "npm": {"package.json"}, "yarn": {"package.json"}, "pnpm": {"package.json"},
            "pip": {"requirements.txt", "pyproject.toml", "setup.py", "pipfile"},
            "pip3": {"requirements.txt", "pyproject.toml", "setup.py", "pipfile"},
            "uv": {"pyproject.toml", "uv.lock"}, "poetry": {"pyproject.toml", "poetry.lock"},
            "cargo": {"cargo.toml"}, "go install": {"go.mod"},
            "brew": {"brewfile", "homebrew"}, "gem": {"gemfile", "*.gemspec"},
        }
        mismatched = []
        for cmd in sorted(c for c in cmds if c in expected):
            wanted = expected[cmd]
            ok = any(w in manifests or (w == "*.gemspec" and any(m.endswith(".gemspec") for m in manifests)) for w in wanted)
            if not ok:
                mismatched.append(cmd)
        if mismatched:
            out.append(_check(
                "install-commands-match-manifests", "README install commands match shipped manifests",
                "issue", "medium",
                f"{readme} tells users to run {', '.join(mismatched)} commands, but no matching manifest ({', '.join(sorted(set().union(*[expected[c] for c in mismatched])))}) exists in this upload.",
                "Align the README install steps with the manifests actually shipped (or add the missing manifest).",
                readme))
        elif cmds:
            out.append(_check(
                "install-commands-match-manifests", "README install commands match shipped manifests",
                "pass", "info",
                f"Install commands in {readme} ({', '.join(sorted(cmds))}) match shipped manifests.", "", readme))
        else:
            out.append(_check(
                "install-commands-match-manifests", "README install commands match shipped manifests",
                "not-applicable", "info",
                f"{readme} shows no package-manager install commands to cross-check."))
    else:
        out.append(_check(
            "install-commands-match-manifests", "README install commands match shipped manifests",
            "not-applicable", "info",
            "No README was found to cross-check install commands against."))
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


_W21_BILLION_RX = re.compile(r"\b\d{1,3}(?:,\d{3}){3,}\b|\b\d{10,}\b")
_W21_SUPERIOR_RX = re.compile(r"(?i)\b\d+(?:\.\d+)?\s*x\s+better\s+than\b|\bworld'?s\s+(?:first|best|only)\b")


def _wave21_idea_checks(texts):
    """Wave 21: catch idea-stage figures that no lane covered before — bare
    billion-scale numbers used as market sizes with no source, and bare
    superiority superlatives ('10x better than everyone')."""
    out = []
    for rel, text in sorted(texts.items()):
        m = _W21_BILLION_RX.search(text or "")
        if m:
            line_no = (text or "").count("\n", 0, m.start()) + 1
            out.append(_check(
                "idea-unsourced-billion", "Billion-scale figure stated without a source", "issue", "medium",
                f"`{m.group(0)}` appears in {rel}:{line_no} with no citation. Billion-scale numbers in a pitch "
                "are usually TAMs copied from a headline; without the source (report, year, geography) nobody "
                "can tell whether they describe your market or someone else's.",
                "Cite the source, year and geography for every market figure, or replace it with your own bottom-up estimate.", f"{rel}:{line_no}"))
            break
    for rel, text in sorted(texts.items()):
        m = _W21_SUPERIOR_RX.search(text or "")
        if m:
            line_no = (text or "").count("\n", 0, m.start()) + 1
            out.append(_check(
                "idea-superiority-claim", "Unsupported superiority claim", "needs-review", "low",
                f"`{m.group(0)}` in {rel}:{line_no} claims clear superiority with no evidence attached. "
                "Buyers and investors discount these on sight; they also set a bar your own marketing must then meet.",
                "Replace the claim with the measured comparison (what, against whom, by how much, measured how).", f"{rel}:{line_no}"))
            break
    return out


_W23_PAYMENT_RX = re.compile(r"(?i)stripe|paypal|paddle|lemonsqueezy|braintree|adyen|razorpay|billing\.|checkout\.(?:com|session)")
_W23_ANALYTICS_RX = re.compile(r"(?i)gtag\s*\(|google-analytics|plausible|posthog|mixpanel|amplitude|segment\.|matomo|umami|fathom|clarity\.ms")
_W23_MONEY_RX = re.compile(r"(?i)\b(pricing|paid plan|subscription|monetis\w*|revenue|price per|per month|$/mo|£/mo|€/mo)\b")


def _wave23_idea_checks(texts):
    """Wave 23: can the idea be measured, and is the money story wired to a
    real payment path? Both are invention-stage blind spots."""
    out = []
    joined = "\n".join((texts.get(r) or "") for r in sorted(texts))
    if not _W23_ANALYTICS_RX.search(joined):
        out.append(_check(
            "idea-no-analytics", "Nothing measures whether the idea works", "issue", "medium",
            "No analytics instrumentation (gtag, Plausible, PostHog, Mixpanel, Segment, Matomo…) appears "
            "anywhere in the upload. Without measurement there is no way to learn whether anyone wants "
            "this, which feature matters, or when to pivot.",
            "Add privacy-respecting analytics and define the one metric that would prove (or kill) the idea.", ""))
    money = _W23_MONEY_RX.search(joined)
    if money and not _W23_PAYMENT_RX.search(joined):
        out.append(_check(
            "idea-monetisation-unbacked", "Money is mentioned but no payment path exists", "needs-review", "low",
            f"Monetisation language ({money.group(0)!r}) appears, but no payment integration "
            "(Stripe/PayPal/Paddle/…) was found. Pricing copy without a way to charge is a landing page, not a business.",
            "Wire a payment provider (even in test mode) or remove pricing claims until checkout exists.", ""))
    return out


_W24_FEEDBACK_RX = re.compile(r"(?i)support@|contact@|help@|feedback|intercom|crisp\.chat|zendesk|freshdesk|discord\.gg|community|help ?desk")
_W24_ALT_RX = re.compile(r"(?i)alternative to|competitors?|\bversus\b|\bvs\.?\b|instead of")
_W24_DIFF_RX = re.compile(r"(?i)unlike|different(?:ent)? (?:like|from|because)|our (?:edge|advantage|differentiator)|why (?:choose|us)|differentiat\w+")


def _wave24_idea_checks(texts):
    """Wave 24: is there a feedback loop, and is differentiation evidenced?"""
    out = []
    joined = "\n".join((texts.get(r) or "") for r in sorted(texts))
    if not _W24_FEEDBACK_RX.search(joined):
        out.append(_check(
            "idea-no-feedback-channel", "No way for users to reach you", "issue", "low",
            "No support/feedback channel (support address, help desk, chat widget, community) appears "
            "anywhere in the upload. Early users who hit problems silently churn instead of telling you why.",
            "Publish a monitored support/feedback channel before launch and answer it personally at first.", ""))
    alt = _W24_ALT_RX.search(joined)
    if alt and not _W24_DIFF_RX.search(joined):
        out.append(_check(
            "idea-competitor-parity", "Competitors named, differentiation not evidenced", "needs-review", "low",
            f"Competitor/alternative language ({alt.group(0)!r}) appears, but no concrete differentiation "
            "(what is unlike, better or different, and why) was found. 'Me too, but newer' is not a wedge.",
            "Name the one thing that is materially different and prove it (speed, price, workflow, integration).", ""))
    return out
