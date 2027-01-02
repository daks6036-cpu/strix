# SPDX-License-Identifier: Apache-2.0
"""Interface quality review for Smartoai.code.

The Legal agent asks "is this product allowed to ship?"; this module asks
"can people actually use it?" It statically checks the uploaded interface -
markup, components and stylesheets - for the basics that decide whether a
page is operable: alt text, labelled inputs, heading order, real links and
buttons, document titles, viewport, visible focus, reduced-motion respect
and landmark regions. Every check reports pass / issue / needs-review /
not-applicable with file evidence, exactly like legal_review, and issues
become findings attributed to the UI & Accessibility Review agent.

These are deliberately mechanical, high-confidence signals. Anything that
needs a human eye (true contrast ratios, focus order in the tab sequence)
is reported as needs-review context instead of a fabricated verdict.
"""

from __future__ import annotations

import re
from pathlib import Path

import local_engine

_MARKUP_EXTS = {".html", ".htm", ".tsx", ".jsx", ".vue", ".svelte", ".astro",
                ".ejs", ".hbs", ".twig", ".cshtml", ".razor", ".erb", ".php"}
_CSS_EXTS = {".css", ".scss", ".less"}
_SKIP_INPUT_TYPES = {"hidden", "submit", "button", "image", "reset"}


def _check(cid, title, status, severity, detail, remediation="", evidence=""):
    return {
        "id": cid, "title": title, "status": status, "severity": severity,
        "detail": detail, "remediation": remediation, "evidence": evidence,
    }


def _ln(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _ev(rel: str, text: str, pos: int) -> str:
    return f"{rel}:{_ln(text, pos)}"


def review(root: str | Path | None) -> dict:
    """Run the interface checks over the frontend files under ``root``."""
    if root is None:
        return {"available": False, "files_examined": 0, "checks": [],
                "summary": {"pass": 0, "issue": 0, "needs-review": 0, "not-applicable": 0},
                "note": "No source tree is attached to this scan."}
    root = Path(root)
    if not root.is_dir():
        return {"available": False, "files_examined": 0, "checks": [],
                "summary": {"pass": 0, "issue": 0, "needs-review": 0, "not-applicable": 0},
                "note": "The uploaded source is not available for a UI review."}

    markup: dict[str, str] = {}
    styles: dict[str, str] = {}
    for path in local_engine.source_files(root):
        suffix = path.suffix.lower()
        if suffix not in _MARKUP_EXTS and suffix not in _CSS_EXTS:
            continue
        text = local_engine.read_text(path)
        if not text:
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        if suffix in _MARKUP_EXTS:
            markup[rel] = text
        else:
            styles[rel] = text

    files_examined = len(markup) + len(styles)
    summary = {"pass": 0, "issue": 0, "needs-review": 0, "not-applicable": 0}
    if files_examined == 0:
        return {"available": False, "files_examined": 0, "checks": [], "summary": summary,
                "note": "No frontend (markup/CSS/component) files were found in this upload."}

    checks: list[dict] = []

    def add(*args) -> None:
        checks.append(_check(*args))

    # documents: markup files that are whole pages (have html/body/doctype)
    docs = {rel: t for rel, t in markup.items()
            if re.search(r"(?i)<html\b|<body\b|<!doctype", t)}
    # style haystacks for CSS-level checks: stylesheets + inline <style> blocks
    style_texts: dict[str, str] = dict(styles)
    for rel, t in markup.items():
        for i, m in enumerate(re.finditer(r"(?is)<style\b[^>]*>(.*?)</style>", t)):
            style_texts[f"{rel}#style{i}"] = m.group(1)

    # 1. images carry alt text -------------------------------------------------
    offenders = []
    imgs_seen = 0
    for rel in sorted(markup):
        text = markup[rel]
        for m in re.finditer(r"<img\b[^>]*>", text, re.I):
            imgs_seen += 1
            if not re.search(r"\balt\s*=", m.group(0), re.I):
                offenders.append((rel, text, m.start()))
    if offenders:
        rel, text, pos = offenders[0]
        add("img-alt-text", "Images have alt text", "issue", "medium",
            f"{len(offenders)} of {imgs_seen} <img> tag(s) have no alt attribute (first at {_ev(rel, text, pos)}). "
            "Screen readers announce nothing for them and broken images show no description.",
            "Add meaningful alt text to content images and alt=\"\" to purely decorative ones.",
            _ev(rel, text, pos))
    elif imgs_seen:
        add("img-alt-text", "Images have alt text", "pass", "info",
            f"All {imgs_seen} image(s) carry an alt attribute.")
    else:
        add("img-alt-text", "Images have alt text", "not-applicable", "info",
            "No <img> tags were found in the interface files.")

    # 2. form inputs have labels ----------------------------------------------
    input_offenders = []
    inputs_seen = 0
    for rel in sorted(markup):
        text = markup[rel]
        label_fors = set(re.findall(r"(?i)<label\b[^>]*\bfor\s*=\s*[\"']([^\"']+)[\"']", text))
        label_spans = [(m.start(), m.end()) for m in re.finditer(r"(?is)<label\b[^>]*>.*?</label>", text)]
        for m in re.finditer(r"<input\b[^>]*>", text, re.I):
            tag = m.group(0)
            tmatch = re.search(r"(?i)\btype\s*=\s*[\"']?([a-z]+)", tag)
            if tmatch and tmatch.group(1).lower() in _SKIP_INPUT_TYPES:
                continue
            inputs_seen += 1
            if re.search(r"\baria-(label|labelledby)\s*=", tag, re.I):
                continue
            idm = re.search(r"(?i)\bid\s*=\s*[\"']([^\"']+)[\"']", tag)
            if idm and idm.group(1) in label_fors:
                continue
            if any(start <= m.start() < end for start, end in label_spans):
                continue
            input_offenders.append((rel, text, m.start()))
    if input_offenders:
        rel, text, pos = input_offenders[0]
        add("form-input-labels", "Form inputs have associated labels", "issue", "medium",
            f"{len(input_offenders)} of {inputs_seen} input(s) have no label, aria-label or wrapping <label> "
            f"(first at {_ev(rel, text, pos)}); a placeholder is not a label.",
            "Give every input a <label for=\"its-id\"> (or an aria-label for icon-only fields) and describe errors next to the field.",
            _ev(rel, text, pos))
    elif inputs_seen:
        add("form-input-labels", "Form inputs have associated labels", "pass", "info",
            f"All {inputs_seen} input(s) are labelled (label element, wrapping label, or aria-label).")
    else:
        add("form-input-labels", "Form inputs have associated labels", "not-applicable", "info",
            "No form inputs were found in the interface files.")

    # 3. html lang attribute ----------------------------------------------------
    if docs:
        offenders = [(rel, t) for rel, t in sorted(docs.items())
                     if not re.search(r"(?is)<html\b[^>]*\blang\s*=", t)]
        if offenders:
            rel, text = offenders[0]
            m = re.search(r"(?i)<html\b", text)
            add("html-lang-attribute", "Documents declare their language (lang attribute)", "issue", "low",
                f"{len(offenders)} page(s) open <html> without lang= (first at {_ev(rel, text, m.start() if m else 0)}), "
                "so screen readers pronounce the text with the wrong voice and translation tools cannot help.",
                "Add lang=\"en\" (or the page's real language) to the <html> tag of every document.",
                _ev(rel, text, m.start() if m else 0))
        else:
            add("html-lang-attribute", "Documents declare their language (lang attribute)", "pass", "info",
                f"All {len(docs)} document(s) declare a lang attribute.")
    else:
        add("html-lang-attribute", "Documents declare their language (lang attribute)", "not-applicable", "info",
            "No full HTML documents were found (components/templates only).")

    # 4. heading structure -------------------------------------------------------
    skip_hit = None
    headings_seen = 0
    any_h1 = False
    for rel in sorted(markup):
        text = markup[rel]
        levels = [int(m.group(1)) for m in re.finditer(r"<h([1-6])\b", text, re.I)]
        headings_seen += len(levels)
        if 1 in levels:
            any_h1 = True
        prev = 0
        for m in re.finditer(r"<h([1-6])\b", text, re.I):
            lvl = int(m.group(1))
            if prev and lvl > prev + 1 and skip_hit is None:
                skip_hit = (rel, text, m.start(), prev, lvl)
            prev = lvl
    if skip_hit:
        rel, text, pos, prev, lvl = skip_hit
        add("heading-structure", "Heading hierarchy does not skip levels", "issue", "low",
            f"A heading jumps from h{prev} to h{lvl} at {_ev(rel, text, pos)}; heading gaps break screen-reader navigation and document outline.",
            "Use headings in order (h1 once per page, then h2, h3...) and style with CSS instead of picking levels for font size.",
            _ev(rel, text, pos))
    elif headings_seen and not any_h1:
        add("heading-structure", "Heading hierarchy does not skip levels", "needs-review", "info",
            "Headings exist but no <h1> was found in any file; a page should have one top-level heading naming its purpose.")
    elif headings_seen:
        add("heading-structure", "Heading hierarchy does not skip levels", "pass", "info",
            f"{headings_seen} heading(s) found with no skipped levels and an <h1> present.")
    else:
        add("heading-structure", "Heading hierarchy does not skip levels", "not-applicable", "info",
            "No headings were found in the interface files.")

    # 5. links go somewhere -------------------------------------------------------
    dead = []
    links_seen = 0
    for rel in sorted(markup):
        text = markup[rel]
        for m in re.finditer(r"href\s*=\s*[\"'](?:#|javascript:|/#)[\"']", text, re.I):
            dead.append((rel, text, m.start()))
        links_seen += len(re.findall(r"\bhref\s*=", text, re.I))
    if dead:
        rel, text, pos = dead[0]
        add("placeholder-links", "Links have real destinations", "issue", "medium",
            f"{len(dead)} placeholder link(s) (href='#', '/#' or javascript:) at {_ev(rel, text, pos)} and elsewhere; "
            "they dump keyboard/screen-reader users at the top of the page for no reason.",
            "Point anchors at real routes, or use a <button> when the action is script-only.",
            _ev(rel, text, pos))
    elif links_seen:
        add("placeholder-links", "Links have real destinations", "pass", "info",
            f"All {links_seen} link(s) point at real destinations.")
    else:
        add("placeholder-links", "Links have real destinations", "not-applicable", "info",
            "No links were found in the interface files.")

    # 6. clickable elements are real controls --------------------------------------
    click_offenders = []
    for rel in sorted(markup):
        text = markup[rel]
        for m in re.finditer(r"<(?:div|span)\b[^>]*\sonclick\s*=", text, re.I):
            # a role=button with tabindex is at least operable; still noted below via detail
            click_offenders.append((rel, text, m.start()))
    operable = [o for o in click_offenders
                if re.search(r"(?is)\brole\s*=\s*[\"']button[\"']", markup[o[0]][o[2]:o[2] + 300]) is None]
    if operable:
        rel, text, pos = operable[0]
        add("clickable-noninteractives", "Clickable elements are real buttons/links", "issue", "medium",
            f"{len(operable)} <div>/<span> element(s) carry onclick without button semantics (first at {_ev(rel, text, pos)}): "
            "not focusable, not keyboard-operable, invisible to assistive tech.",
            "Use <button> or <a>; if a div must stay, give it role=\"button\", tabindex=\"0\" and Enter/Space handlers.",
            _ev(rel, text, pos))
    elif click_offenders:
        add("clickable-noninteractives", "Clickable elements are real buttons/links", "needs-review", "info",
            f"{len(click_offenders)} clickable non-interactive element(s) carry role=\"button\"; verify they are fully keyboard-operable before shipping.")
    elif docs or markup:
        add("clickable-noninteractives", "Clickable elements are real buttons/links", "pass", "info",
            "No clickable <div>/<span> elements were found; actions use real controls.")
    else:
        add("clickable-noninteractives", "Clickable elements are real buttons/links", "not-applicable", "info",
            "No interface markup was found.")

    # 7. icon-only buttons have accessible names ------------------------------------
    button_offenders = []
    buttons_seen = 0
    for rel in sorted(markup):
        text = markup[rel]
        for m in re.finditer(r"<button\b([^>]*)>(.*?)</button>", text, re.I | re.S):
            buttons_seen += 1
            inner_text = re.sub(r"<[^>]*>", "", m.group(2)).strip()
            if inner_text:
                continue
            if re.search(r"\baria-(label|labelledby|hidden)\s*=", m.group(1), re.I):
                continue
            button_offenders.append((rel, text, m.start()))
    if button_offenders:
        rel, text, pos = button_offenders[0]
        add("icon-button-names", "Icon-only buttons have accessible names", "issue", "medium",
            f"{len(button_offenders)} of {buttons_seen} button(s) contain no text and no aria-label (first at {_ev(rel, text, pos)}); "
            "screen readers announce them as just 'button'.",
            "Add aria-label=\"Close\" (or a visually-hidden text span) to every icon-only button.",
            _ev(rel, text, pos))
    elif buttons_seen:
        add("icon-button-names", "Icon-only buttons have accessible names", "pass", "info",
            f"All {buttons_seen} button(s) have visible text or an accessible name.")
    else:
        add("icon-button-names", "Icon-only buttons have accessible names", "not-applicable", "info",
            "No <button> elements were found in the interface files.")

    # 8. document titles --------------------------------------------------------------
    if docs:
        offenders = []
        for rel, text in sorted(docs.items()):
            m = re.search(r"(?is)<title[^>]*>([^<]*)</title>", text)
            if not m or not m.group(1).strip():
                offenders.append(rel)
        if offenders:
            add("document-titles", "Every page has a <title>", "issue", "low",
                f"{len(offenders)} document(s) have no <title> (starting with {offenders[0]}): browser tabs, bookmarks and screen-reader page announcements all fall back to the URL.",
                "Give every routed page a unique, descriptive <title>.",
                f"{offenders[0]}:1")
        else:
            add("document-titles", "Every page has a <title>", "pass", "info",
                f"All {len(docs)} document(s) carry a title.")
    else:
        add("document-titles", "Every page has a <title>", "not-applicable", "info",
            "No full HTML documents were found (component/template files only).")

    # 9. viewport meta ------------------------------------------------------------------
    if docs:
        offenders = [rel for rel, text in sorted(docs.items())
                     if not re.search(r"(?i)<meta\b[^>]*name\s*=\s*[\"']viewport[\"']", text)]
        if offenders:
            add("viewport-meta", "Pages opt into mobile viewport scaling", "needs-review", "info",
                f"{len(offenders)} document(s) have no viewport meta (starting with {offenders[0]}); phones will render them at desktop width and force pinch-zoom.",
                "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"> to every document head.",
                f"{offenders[0]}:1")
        else:
            add("viewport-meta", "Pages opt into mobile viewport scaling", "pass", "info",
                f"All {len(docs)} document(s) declare a viewport.")
    else:
        add("viewport-meta", "Pages opt into mobile viewport scaling", "not-applicable", "info",
            "No full HTML documents were found (component/template files only).")

    # 10. visible focus styling ------------------------------------------------------------
    if style_texts:
        focus_hit = any(re.search(r":focus-visible|:focus\b", t) for t in style_texts.values())
        if focus_hit:
            add("focus-visible-styling", "Keyboard focus is visibly styled", "pass", "info",
                "Focus (:focus / :focus-visible) styling was found in the stylesheets or inline style blocks.")
        else:
            add("focus-visible-styling", "Keyboard focus is visibly styled", "needs-review", "info",
                "Stylesheets exist but no :focus/:focus-visible rules were found; keyboard users tab blind unless the browser default survives your resets.",
                "Style :focus-visible with a clear outline so keyboard position is always visible (and never outline:none without a replacement).")
    else:
        add("focus-visible-styling", "Keyboard focus is visibly styled", "not-applicable", "info",
            "No stylesheets or <style> blocks were found to check.")

    # 11. reduced-motion respect -------------------------------------------------------------
    if style_texts:
        if any("prefers-reduced-motion" in t for t in style_texts.values()):
            add("reduced-motion-support", "Animations respect prefers-reduced-motion", "pass", "info",
                "prefers-reduced-motion handling was found in the styles.")
        else:
            add("reduced-motion-support", "Animations respect prefers-reduced-motion", "needs-review", "info",
                "No prefers-reduced-motion handling was found in the styles; vestibular-sensitive users get every animation at full strength.",
                "Add a prefers-reduced-motion block that disables or shortens non-essential animation.")
    else:
        add("reduced-motion-support", "Animations respect prefers-reduced-motion", "not-applicable", "info",
            "No stylesheets or <style> blocks were found to check.")

    # 12. landmark regions ---------------------------------------------------------------------
    if docs:
        landmark = any(re.search(r"(?i)<(header|nav|main|footer)\b|\brole\s*=\s*[\"'](banner|navigation|main|contentinfo|search)[\"']", t)
                       for t in docs.values())
        if landmark:
            add("landmark-regions", "Pages use landmark regions (header/nav/main/footer)", "pass", "info",
                "Semantic landmark elements were found in the documents.")
        else:
            add("landmark-regions", "Pages use landmark regions (header/nav/main/footer)", "needs-review", "info",
                "No header/nav/main/footer landmarks were found in the documents; assistive tech loses its map of the page.",
                "Wrap content in <header>, <nav>, <main> and <footer> instead of nested generic <div>s.")
    else:
        add("landmark-regions", "Pages use landmark regions (header/nav/main/footer)", "not-applicable", "info",
            "No full HTML documents were found (component/template files only).")

    # 13b. touch target sizes (wave 24) -----------------------------------------------------
    _tt_hit = None
    _tt_rx = re.compile(r"(?i)(?:button|\.btn|input|select|textarea|\ba\b)[^{}]*\{[^}]*?(?:min-height|height)\s*:\s*(\d+)\s*px")
    for rel in sorted(style_texts):
        tm = _tt_rx.search(style_texts[rel])
        if tm and int(tm.group(1)) < 40:
            _tt_hit = (rel, style_texts[rel], tm.start(), tm.group(1))
            break
    if _tt_hit:
        rel, text, pos, _px = _tt_hit
        add("touch-target-size", "Interactive targets are at least ~40px", "issue", "low",
            f"Styles at {_ev(rel, text, pos)} size interactive elements to {_px}px — below the ~40px comfortable touch-target floor, which makes controls easy to mistap.",
            "Raise interactive element height to at least 40px (44px is the common guideline).", _ev(rel, text, pos))
    elif style_texts:
        add("touch-target-size", "Interactive targets are at least ~40px", "pass", "info",
            "No undersized interactive targets were found in the styles.")
    else:
        add("touch-target-size", "Interactive targets are at least ~40px", "not-applicable", "info",
            "No stylesheets or <style> blocks were found to check.")

    # 13. favicon present (wave 23) ---------------------------------------------------------
    if docs:
        if any(re.search(r"(?i)rel\s*=\s*[\"'](?:shortcut )?icon[\"']", tx) for tx in markup.values()):
            add("favicon-present", "Pages ship a favicon", "pass", "info",
                "A favicon link was found in the markup.")
        else:
            add("favicon-present", "Pages ship a favicon", "needs-review", "low",
                "No <link rel=\"icon\"> was found in any page: browsers fall back to /favicon.ico probes (extra 404s) and bookmarked/shared pages look unfinished.",
                "Add a favicon link (e.g. /favicon.png) to every page <head>.")
    else:
        add("favicon-present", "Pages ship a favicon", "not-applicable", "info",
            "No full HTML documents were found to check.")
    # 14. zoom not disabled (wave 23) -------------------------------------------------------
    zoom_hit = None
    for rel in sorted(docs):
        zm = re.search(r"(?i)(user-scalable\s*=\s*no|maximum-scale\s*=\s*1(?:\.0+)?\b[^0-9])", docs[rel])
        if zm:
            zoom_hit = (rel, docs[rel], zm.start())
            break
    if zoom_hit:
        rel, text, pos = zoom_hit
        add("zoom-not-disabled", "Pages allow pinch zoom", "issue", "medium",
            f"The viewport meta at {_ev(rel, text, pos)} disables or caps pinch zoom, blocking low-vision users from magnifying content (a WCAG failure).",
            "Remove user-scalable=no / maximum-scale=1 from the viewport meta.", _ev(rel, text, pos))
    elif docs:
        add("zoom-not-disabled", "Pages allow pinch zoom", "pass", "info",
            "No zoom-blocking viewport settings were found.")
    else:
        add("zoom-not-disabled", "Pages allow pinch zoom", "not-applicable", "info",
            "No full HTML documents were found to check.")

    for chk in checks:
        summary[chk["status"]] = summary.get(chk["status"], 0) + 1
    return {"available": True, "files_examined": files_examined, "checks": checks, "summary": summary}
