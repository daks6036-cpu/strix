"""Legal-readiness review over an uploaded source tree.

This module makes deterministic, evidence-backed observations about how an
application presents its legal obligations in code and content: whether a
privacy policy and terms exist and are linked where users sign up, whether
trackers wait for consent, whether users can delete their account and data,
whether payment terms state renewal/cancellation, whether marketing mail
carries an opt-out, whether a contact route exists, whether card or identity
documents are being stored, whether personal data lands in logs, and similar.

Every check reports one of four honest states:

- ``pass``            the upload contains the evidence the check looks for
- ``issue``           evidence of a gap was found in the source
- ``not-applicable``  the feature the check needs is not in this upload
- ``needs-review``    a human must confirm; static analysis cannot decide

Nothing here is legal advice. Presence of a page or a code path is reported
as found; absence is reported with the number of files searched. Wording is
deliberately generic so the same checks apply in any jurisdiction - where a
rule depends on where users live, the check says so and asks for review.
"""

from __future__ import annotations

import re
from pathlib import Path

import local_engine

# --------------------------------------------------------------------------
# small helpers


def _collect(root: Path) -> dict[str, str]:
    """Read the in-scope text files plus policy-style pages by name.

    ``local_engine.source_files`` already honours skip-dirs and size caps.
    Pages such as ``privacy.mdx`` are added by name because legal pages are
    often written in formats the code scanner does not treat as code.
    """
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
    extra_exts = {".mdx", ".md", ".txt", ".html", ".htm", ".json", ".rst"}
    for path in root.rglob("*"):
        if len(texts) >= 6000:
            break
        if not path.is_file() or path.is_symlink():
            continue
        try:
            parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in local_engine.SKIP_DIRS for part in parts):
            continue
        name = path.name.lower()
        if path.suffix.lower() not in extra_exts:
            continue
        if any(k in name for k in ("privacy", "terms", "refund", "legal", "gdpr", "cookie")):
            rel = "/".join(parts)
            if rel not in texts:
                texts[rel] = local_engine.read_text(path)
    return texts


def _hit(pattern: str, texts: dict[str, str], flags: int = re.IGNORECASE) -> tuple[str, int, str] | None:
    rx = re.compile(pattern, flags)
    for rel in sorted(texts):
        text = texts[rel]
        m = rx.search(text)
        if m:
            line_no = text.count("\n", 0, m.start()) + 1
            lines = text.splitlines()
            snippet = lines[line_no - 1].strip()[:180] if line_no <= len(lines) else ""
            return rel, line_no, snippet
    return None


def _any(pattern: str, texts: dict[str, str], flags: int = re.IGNORECASE) -> bool:
    return _hit(pattern, texts, flags) is not None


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


def _ev(hit: tuple[str, int, str] | None) -> str:
    return f"{hit[0]}:{hit[1]}" if hit else ""


# --------------------------------------------------------------------------
# signal patterns

_UI_EXTS = (".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte")
_TRACKER = (r"(googletagmanager\.com|\bgtag\b|fbq\s*\(|connect\.facebook\.net|"
             r"static\.hotjar\.com|hotjar|mixpanel|segment\.com|segment\.io|"
             r"fullstory|clarity\.ms|smartlook|logrocket)")
_REPLAY = r"(hotjar|fullstory|smartlook|logrocket|clarity\.ms)"
_CONSENT = (r"(cookie[^;\n]{0,30}(banner|consent|accept|preference)|consent[^;\n]{0,30}"
            r"(banner|mode|default|manager)|analytics_storage\s*['\"]?\s*[:=]\s*['\"]?denied|"
            r"accept\s+all|CookieConsent|cookie-consent|cookieconsent|onetrust|cookiebot|iubenda|termly)")
_ACCOUNTS = (r"(sign-?up|signup|createAccount|create-account|createUser|create_user|"
             r"CREATE TABLE\s+[`\"]?users|class\s+User\s*(?:\(|:)|userModel|passport\.|"
             r"next-auth|clerk|firebase\.auth|supabase\.auth|getServerSession|"
             r"req\.session|request\.session|bcrypt|argon2)")
_DELETE_ACCOUNT = (r"(deleteAccount|delete-account|deleteUser|deleteUserAccount|removeAccount|"
                   r"closeAccount|eraseAccount|deleteMyData|delete-my-data|"
                   r"account[^;\n]{0,30}deletion|DELETE\s+FROM\s+[`\"]?users|"
                   r"delete\s+from\s+users|right to erasure|data\s+erasure|"
                   r"/delete-account|delete_account)")
_EXPORT_DATA = (r"(exportMyData|export-my-data|exportData|downloadMyData|download-my-data|"
                r"export[^;\n]{0,25}(my data|your data|user data|account data)|"
                r"download[^;\n]{0,25}(my data|your data|account data)|data portability)")
_AGE = (r"(date of birth|dateOfBirth|birthdate|date_of_birth|\bDOB\b|age\s*(gate|verif|confirm|check)|"
        r"parental consent|verifiable parental|ageGate|years old|must be at least\s+\d+|"
        r"under\s+(13|16|18)|born on)")
_MAIL = (r"(nodemailer|sendMail|sendmail|smtplib|\bSMTP\b|sendgrid|mailgun|postmark|resend|"
         r"mailersend|ses\.send|transport\.send|send_email|sendEmail|send_message.*mail)")
_UNSUBSCRIBE = r"(unsubscribe|opt-?out|List-Unsubscribe|remove me from|stop receiving)"
_PAYMENTS = (r"(stripe|razorpay|paddle|paypal|paymentIntent|PaymentIntent|createCheckout|"
             r"checkout\s*session|billing\.|charge\.create|razorpay\.|/checkout|/pay\b)")
_BILLING_WORDS = (r"(cancel[^;\n]{0,40}(subscription|plan|membership|renew|auto)|auto-?renew|"
                  r"refund|money-?back|recurring[^;\n]{0,25}(charge|billing|payment)|"
                  r"renews\s+(automatically|monthly|yearly)|cancel anytime)")
_REFUND = r"refund"
_CONTACT = (r"(mailto:[A-Za-z0-9._%+-]+@|/(contact|support)\b|contact page|grievance officer|"
            r"\bimprint\b|[A-Za-z0-9._%+-]+@(support|hello|contact|help|team|legal|privacy|grievance)\.)")
_CARD_STORE = (r"(?i)\b(card_?number|credit_?card|cvv|cvc)\b[^;\n]{0,40}?\b"
               r"(varchar|text|integer|bigint|char\s*\(|models\.(?:CharField|IntegerField)|Column\s*\()")
_ID_DOC = (r"(?i)(passport|aadhaar|aadhar|driving[ -]?licen[cs]e|driver'?s[ -]?license|"
           r"national[ -]?id|government[ -]?id|identity[ -]?document)[^;\n]{0,60}"
           r"(upload|store|save|persist|file|image|document|attach)")
_ID_DOC_REV = (r"(?i)(upload|store|save)[^;\n]{0,60}(passport|aadhaar|aadhar|"
               r"driving[ -]?licen[cs]e|driver'?s[ -]?license|national[ -]?id|identity[ -]?document)")
_RETENTION = (r"(retention|retained for|kept for|auto-?delete|data[^;\n]{0,25}(deleted|removed) after|"
              r"purge[^;\n]{0,25}(old|expired|data|records)|\bTTL\b|time[- ]to[- ]live|"
              r"delete[^;\n]{0,25}after\s+\d+\s*(day|month|year))")
_SECURITY_CONTACT = (r"(security@|security contact|responsible disclosure|"
                     r"report[^;\n]{0,30}vulnerabilit|well-known/security\.txt)")
_AI_PROVIDER = (r"(openai|anthropic|claude|gemini|litellm|cohere|mistral|generativeai|"
                r"@ai-sdk|chat\.completions|messages\.create|boto3\.client\(\s*['\"]bedrock)")
_LOG_CALL = re.compile(r"(console\.(?:log|error|warn|info)|logger\.\w+|print\s*\(|log\.(?:info|debug|warning|error))")
_PII_IN_LOG = re.compile(r"(?i)\b(email|e-mail|phone|mobile|password|passwd|\botp\b|req\.body|request\.body|req\.json|request\.json)\b")


# --------------------------------------------------------------------------
# the review


def review(root: str | Path | None) -> dict:
    """Run every legal-readiness check over the source tree at ``root``.

    Returns ``{"available": bool, "files_examined": int, "summary": {...},
    "checks": [...]}``. Deterministic: same source, same result.
    """
    zeros = {"pass": 0, "issue": 0, "not-applicable": 0, "needs-review": 0}
    if root is None:
        return {"available": False, "files_examined": 0, "summary": dict(zeros), "checks": [],
                "note": "No source tree is attached to this scan."}
    root = Path(root)
    if not root.is_dir():
        return {"available": False, "files_examined": 0, "summary": dict(zeros), "checks": [],
                "note": "The uploaded source is not available for a legal review."}
    texts = _collect(root)
    n_files = len(texts)
    rels = list(texts)
    checks: list[dict] = []
    root_names: set[str] = set()
    try:
        for _p in root.iterdir():
            if _p.is_file():
                root_names.add(_p.name.lower())
    except OSError:
        pass

    def page_file(words: tuple[str, ...]) -> str | None:
        for rel in sorted(rels):
            name = rel.rsplit("/", 1)[-1].lower()
            folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
            if any(w in name for w in words) or any(w in folder for w in words):
                return rel
        return None

    def linked(word: str) -> tuple[str, int, str] | None:
        # A link in markup/code, or a file-convention route (pages/, app/).
        hit = _hit(r"href\s*=\s*\{?\s*['\"][^'\"]*" + word + r"|to\s*=\s*\{?\s*['\"][^'\"]*" + word +
                   r"|\]\([^)]*" + word + r"|['\"]/" + word + r"['\"]", texts)
        if hit:
            return hit
        for rel in rels:
            low = rel.lower()
            if (low.startswith(("pages/", "app/", "src/pages/", "src/app/")) and word in low):
                return rel, 1, rel
        return None

    has_ui = any(rel.lower().endswith(_UI_EXTS) for rel in rels) or _any(r"<html[\s>]", texts)

    accounts_hit = _hit(_ACCOUNTS, texts)
    account_file = next((r for r in rels if re.search(
        r"(?i)(auth|signup|sign-up|register|login|account|users?)", r)), None)
    has_accounts = bool(accounts_hit or account_file)

    # 1-2. privacy policy and terms: present, and linked where users act ----
    for cid, word, label in (("privacy-policy-linked", "privacy", "Privacy policy"),
                             ("terms-linked", "terms", "Terms of service")):
        page = page_file((word,)) if word == "privacy" else page_file(("terms", "tos"))
        route_hit = linked(word)
        if not has_ui and not page and not route_hit and not has_accounts:
            checks.append(_check(cid, f"{label} is linked for users", "not-applicable", "info",
                                 "No user interface was found in this upload, so there is nowhere a "
                                 "policy link would be shown.",
                                 f"If the product has an interface, publish a {label.lower()} page and link it from the footer and the sign-up screen."))
        elif page and route_hit:
            checks.append(_check(cid, f"{label} is linked for users", "pass", "info",
                                 f"{label} found at {page} and linked from {route_hit[0]}:{route_hit[1]}.",
                                 "", f"{page}"))
        elif page:
            checks.append(_check(cid, f"{label} is linked for users", "issue", "medium",
                                 f"A {label.lower()} page exists ({page}) but no link to it was found in the uploaded source.",
                                 f"Link the {label.lower()} from the footer, the sign-up/sign-in screens and checkout, where users can read it before agreeing.",
                                 f"{page}"))
        else:
            checks.append(_check(cid, f"{label} is linked for users", "issue", "medium",
                                 f"No {label.lower()} page or route found in {n_files} examined file(s).",
                                 f"Publish a {label.lower()} page, serve it at a stable URL, and link it from the footer and sign-up screens."))

    # 3. tracking waits for consent ------------------------------------------
    tracker_hit = _hit(_TRACKER, texts)
    consent_hit = _hit(_CONSENT, texts)
    replay_hit = _hit(_REPLAY, texts)
    if not tracker_hit:
        checks.append(_check("consent-before-tracking", "Tracking waits for user consent", "not-applicable", "info",
                             "No analytics or advertising tracker was found in the uploaded source.",
                             ""))
    elif consent_hit:
        checks.append(_check("consent-before-tracking", "Tracking waits for user consent", "pass", "info",
                             f"Tracker found at {tracker_hit[0]}:{tracker_hit[1]} and consent handling found at {consent_hit[0]}:{consent_hit[1]}.",
                             "Confirm the consent banner actually blocks the tracker until the user agrees - presence of code is not proof of blocking.",
                             _ev(consent_hit)))
    else:
        checks.append(_check("consent-before-tracking", "Tracking waits for user consent", "issue", "medium",
                             f"A tracker loads at {tracker_hit[0]}:{tracker_hit[1]} with no consent gating found anywhere in the upload.",
                             "Load analytics/advertising scripts only after the user consents (default-denied consent mode), and re-check region rules for where consent is required.",
                             _ev(tracker_hit)))

    # 3b. cookie policy when tracking or accounts exist ---------------------
    cookie_page = page_file(("cookie",))
    cookie_link = linked("cookie")
    if not tracker_hit and not has_accounts:
        checks.append(_check("cookie-policy-linked", "Cookie policy linked when tracking or accounts exist", "not-applicable", "info",
                             "No trackers or user accounts were found, so no cookie policy is expected in this upload."))
    elif cookie_page and cookie_link:
        checks.append(_check("cookie-policy-linked", "Cookie policy linked when tracking or accounts exist", "pass", "info",
                             f"Cookie policy found at {cookie_page} and linked from {cookie_link[0]}:{cookie_link[1]}.",
                             "", cookie_page))
    elif consent_hit:
        checks.append(_check("cookie-policy-linked", "Cookie policy linked when tracking or accounts exist", "pass", "info",
                             f"Consent/cookie-banner handling found at {consent_hit[0]}:{consent_hit[1]}"
                             + ("." if cookie_page else ", but no separate cookie policy page was found."),
                             "Also publish a cookie policy page listing the cookies you set, and link it from the banner and footer.",
                             _ev(consent_hit)))
    elif cookie_page:
        checks.append(_check("cookie-policy-linked", "Cookie policy linked when tracking or accounts exist", "issue", "low",
                             f"A cookie policy page exists ({cookie_page}) but no link to it was found in the upload.",
                             "Link the cookie policy from the footer and any consent banner.",
                             cookie_page))
    else:
        checks.append(_check("cookie-policy-linked", "Cookie policy linked when tracking or accounts exist", "issue", "medium",
                             "Tracking or accounts are present but no cookie policy page or consent banner was found anywhere in the upload.",
                             "Publish a cookie policy listing every cookie/tracker you set, link it from the footer, and gate non-essential cookies on consent.",
                             _ev(tracker_hit) or _ev(accounts_hit)))

    # 4-6. account lifecycle ---------------------------------------------------
    if not has_accounts:
        for cid, title, why in (
                ("account-deletion", "Users can delete their account and data", "no sign-up or user-account code"),
                ("data-export-review", "Users can export their data", "no sign-up or user-account code"),
                ("age-verification-review", "Age requirements handled for the audience", "no sign-up or user-account code")):
            checks.append(_check(cid, title, "not-applicable", "info",
                                 f"Not applicable: {why} was found in this upload."))
    else:
        where = _ev(accounts_hit) or (account_file or "")
        delete_hit = _hit(_DELETE_ACCOUNT, texts)
        if delete_hit:
            checks.append(_check("account-deletion", "Users can delete their account and data", "pass", "info",
                                 f"Account deletion path found at {delete_hit[0]}:{delete_hit[1]} (accounts evident from {where}).",
                                 "Confirm deletion also removes the user's uploaded files and third-party copies, not just the account row.",
                                 _ev(delete_hit)))
        else:
            checks.append(_check("account-deletion", "Users can delete their account and data", "issue", "high",
                                 f"Accounts are evident ({where}) but no account-deletion path was found in {n_files} file(s).",
                                 "Add a delete-account flow that removes the user row plus their stored files and derived data, and test it end to end.",
                                 where))
        export_hit = _hit(_EXPORT_DATA, texts)
        if export_hit:
            checks.append(_check("data-export-review", "Users can export their data", "pass", "info",
                                 f"Data export found at {export_hit[0]}:{export_hit[1]}.",
                                 "", _ev(export_hit)))
        else:
            checks.append(_check("data-export-review", "Users can export their data", "needs-review", "info",
                                 "Accounts exist but no data-export/download-your-data path was found. Whether one is legally required depends on where your users are.",
                                 "Decide whether to offer a data export, and record the decision with your privacy policy."))
        age_hit = _hit(_AGE, texts)
        if age_hit:
            checks.append(_check("age-verification-review", "Age requirements handled for the audience", "pass", "info",
                                 f"Age-related handling found at {age_hit[0]}:{age_hit[1]}.",
                                 "Confirm the mechanism matches your youngest audience and the rules where they live.",
                                 _ev(age_hit)))
        else:
            checks.append(_check("age-verification-review", "Age requirements handled for the audience", "needs-review", "info",
                                 "Accounts exist but no date-of-birth, age-gate or parental-consent signal was found. Requirements (for example verifiable parental consent for children in some jurisdictions) depend entirely on your audience.",
                                 "Confirm the minimum age for your product, and if children can use it, add a compliant age check and parental-consent flow."))

    # 7. marketing mail opt-out ------------------------------------------------
    mail_hit = _hit(_MAIL, texts)
    if not mail_hit:
        checks.append(_check("marketing-optout", "Marketing email carries an opt-out", "not-applicable", "info",
                             "No email-sending code was found in this upload."))
    else:
        unsub_hit = _hit(_UNSUBSCRIBE, texts)
        if unsub_hit:
            checks.append(_check("marketing-optout", "Marketing email carries an opt-out", "pass", "info",
                                 f"Mail sending found at {mail_hit[0]}:{mail_hit[1]} and an unsubscribe/opt-out mechanism at {unsub_hit[0]}:{unsub_hit[1]}.",
                                 "", _ev(unsub_hit)))
        else:
            checks.append(_check("marketing-optout", "Marketing email carries an opt-out", "issue", "medium",
                                 f"Mail sending found at {mail_hit[0]}:{mail_hit[1]} but no unsubscribe or opt-out mechanism anywhere in the upload.",
                                 "Add a working unsubscribe link and postal/sender identification to every marketing message, and honour opt-outs promptly.",
                                 _ev(mail_hit)))

    # 8-9. payments: billing clarity and refund/tax review ----------------------
    pay_hit = _hit(_PAYMENTS, texts)
    if not pay_hit:
        checks.append(_check("billing-terms-visible", "Renewal, cancellation and refunds stated near payment", "not-applicable", "info",
                             "No payment or checkout code was found in this upload."))
        checks.append(_check("refund-tax-review", "Refund policy and tax invoicing decided", "not-applicable", "info",
                             "No payment or checkout code was found in this upload."))
    else:
        bill_hit = _hit(_BILLING_WORDS, texts)
        if bill_hit:
            checks.append(_check("billing-terms-visible", "Renewal, cancellation and refunds stated near payment", "pass", "info",
                                 f"Payment code at {pay_hit[0]}:{pay_hit[1]}; billing terms wording (renewal/cancel/refund) found at {bill_hit[0]}:{bill_hit[1]}.",
                                 "Confirm the wording sits beside the pay button too, not only in a distant terms page.",
                                 _ev(bill_hit)))
        else:
            checks.append(_check("billing-terms-visible", "Renewal, cancellation and refunds stated near payment", "issue", "medium",
                                 f"Payment code found at {pay_hit[0]}:{pay_hit[1]} but no renewal, cancellation or refund wording anywhere in {n_files} file(s).",
                                 "State the price, when it renews, how to cancel before the next charge, and the refund policy on the checkout screen itself.",
                                 _ev(pay_hit)))
        refund_hit = _hit(_REFUND, texts)
        if refund_hit:
            checks.append(_check("refund-tax-review", "Refund policy and tax invoicing decided", "pass", "info",
                                 f"Refund wording found at {refund_hit[0]}:{refund_hit[1]}. Tax invoicing (for example GST invoices for sales in India) cannot be verified from source alone.",
                                 "Confirm invoices are issued correctly for every country you sell into.",
                                 _ev(refund_hit)))
        else:
            checks.append(_check("refund-tax-review", "Refund policy and tax invoicing decided", "needs-review", "info",
                                 f"Payment code found at {pay_hit[0]}:{pay_hit[1]} but no refund policy wording. Whether refunds are required, and how tax invoices must be issued, depends on your jurisdiction and product.",
                                 "Decide and publish a refund policy, and confirm your invoicing/tax documents for the countries you sell into."))

    # 10. contact route ---------------------------------------------------------
    contact_hit = _hit(_CONTACT, texts)
    if not has_ui and not has_accounts:
        checks.append(_check("contact-route", "Users can reach you (contact route)", "not-applicable", "info",
                             "No user interface or accounts in this upload, so there is no user-facing place a contact route would sit."))
    elif contact_hit:
        checks.append(_check("contact-route", "Users can reach you (contact route)", "pass", "info",
                             f"Contact route found at {contact_hit[0]}:{contact_hit[1]}.",
                             "", _ev(contact_hit)))
    else:
        checks.append(_check("contact-route", "Users can reach you (contact route)", "issue", "low",
                             f"A user-facing app with no contact page, support address or grievance route found in {n_files} file(s).",
                             "Publish a contact page (and, where required locally, a named grievance contact) and link it in the footer."))

    # 11. card numbers / identity documents stored ------------------------------
    card_hit = _hit(_CARD_STORE, texts) or _hit(_ID_DOC, texts) or _hit(_ID_DOC_REV, texts)
    if card_hit:
        checks.append(_check("sensitive-data-storage", "Card numbers and ID documents are not stored", "issue", "high",
                             f"Storage of card data or identity documents appears at {card_hit[0]}:{card_hit[1]}: {card_hit[2][:120]}",
                             "Do not store card numbers/CVV or scans of ID documents. Use a payment provider's hosted fields/tokenisation, and delete anything already collected that you do not strictly need.",
                             _ev(card_hit)))
    else:
        checks.append(_check("sensitive-data-storage", "Card numbers and ID documents are not stored", "pass", "info",
                             "No card-storage columns or identity-document upload/storage patterns were found in the examined files.",
                             ""))

    # 12. personal data in logs ---------------------------------------------------
    pii_evidence = ""
    pii_detail = ""
    saw_log = False
    for rel in sorted(texts):
        for line_no, line in enumerate(texts[rel].splitlines(), 1):
            if _LOG_CALL.search(line):
                saw_log = True
                if _PII_IN_LOG.search(line):
                    pii_evidence = f"{rel}:{line_no}"
                    pii_detail = line.strip()[:160]
                    break
        if pii_evidence:
            break
    if pii_evidence:
        checks.append(_check("pii-in-logs", "Personal data kept out of logs", "issue", "medium",
                             f"A log line appears to write personal data at {pii_evidence}: {pii_detail}",
                             "Log record ids instead of emails, phone numbers, passwords or whole request bodies; scrub sensitive fields before logging.",
                             pii_evidence))
    elif saw_log:
        checks.append(_check("pii-in-logs", "Personal data kept out of logs", "pass", "info",
                             "Log calls were found, but none of the examined lines carried email/phone/password or whole-request dumps.",
                             ""))
    else:
        checks.append(_check("pii-in-logs", "Personal data kept out of logs", "not-applicable", "info",
                             "No logging calls were found in the examined files."))

    # 13. retention writing -------------------------------------------------------
    retention_hit = _hit(_RETENTION, texts)
    if retention_hit:
        checks.append(_check("retention-review", "Data retention is written down", "pass", "info",
                             f"Retention/deletion wording found at {retention_hit[0]}:{retention_hit[1]}.",
                             "", _ev(retention_hit)))
    elif has_accounts or page_file(("privacy",)):
        checks.append(_check("retention-review", "Data retention is written down", "needs-review", "info",
                             "Accounts or a privacy page exist, but no retention period, auto-deletion or purge behaviour was found in the upload.",
                             "Write down how long each kind of personal data is kept and enforce it with scheduled deletion."))
    else:
        checks.append(_check("retention-review", "Data retention is written down", "not-applicable", "info",
                             "No accounts or privacy page in this upload, so no retention statement is expected here."))

    # 14. security contact ---------------------------------------------------------
    # 15b. documentation depth: the clauses users and regulators look for ----
    privacy_page = page_file(("privacy",))
    terms_page = page_file(("terms", "tos"))
    privacy_text = texts.get(privacy_page, "") if privacy_page else ""
    terms_text = texts.get(terms_page, "") if terms_page else ""

    if privacy_page:
        dated = re.search(r"(?i)(last (updated|revised)|effective (date|from)|updated on|version \d)[^\n]{0,60}?\d{4}", privacy_text)
        if dated:
            checks.append(_check("privacy-last-updated", "Privacy policy shows a last-updated date", "pass", "info",
                                 f"The privacy policy at {privacy_page} carries a date/version marker.",
                                 "", privacy_page))
        else:
            checks.append(_check("privacy-last-updated", "Privacy policy shows a last-updated date", "needs-review", "info",
                                 "The privacy policy has no visible last-updated/effective date, so users cannot tell which version they agreed to.",
                                 "Add a 'Last updated' date to the privacy policy and bump it whenever the policy changes.",
                                 privacy_page))
    elif has_accounts or has_ui:
        checks.append(_check("privacy-last-updated", "Privacy policy shows a last-updated date", "needs-review", "info",
                             "No privacy policy page was found, so its currency cannot be checked.",
                             "Publish the privacy policy with a visible last-updated date."))
    else:
        checks.append(_check("privacy-last-updated", "Privacy policy shows a last-updated date", "not-applicable", "info",
                             "No privacy policy or user-facing surface was found in this upload."))

    sub_hit = _hit(r"(?i)(sub-?processors?|third[- ]party (services|providers|vendors)|data processors?|service providers? (we use|list))", texts)
    if sub_hit:
        checks.append(_check("subprocessors-listed", "Third-party processors/subprocessors are named", "pass", "info",
                             f"Processor/subprocessor disclosure found at {_ev(sub_hit)}.", "", _ev(sub_hit)))
    elif has_accounts or tracker_hit:
        checks.append(_check("subprocessors-listed", "Third-party processors/subprocessors are named", "needs-review", "info",
                             "Accounts or tracking are present but nowhere names the third-party services that process user data (hosting, analytics, email, payments).",
                             "List your subprocessors in the privacy policy (name + purpose) and keep the list current."))
    else:
        checks.append(_check("subprocessors-listed", "Third-party processors/subprocessors are named", "not-applicable", "info",
                             "No accounts or tracking were found, so no processor list is expected in this upload."))

    if privacy_page:
        named = re.search(r"(?i)(privacy@|data protection officer|\bDPO\b|grievance|privacy contact|contact[^\n]{0,40}privacy)", privacy_text)
        if named:
            checks.append(_check("privacy-contact-named", "A privacy/data contact is named", "pass", "info",
                                 f"A privacy contact is named in {privacy_page}.", "", privacy_page))
        else:
            checks.append(_check("privacy-contact-named", "A privacy/data contact is named", "needs-review", "info",
                                 "The privacy policy names no contact for data questions or rights requests.",
                                 "Add a privacy contact (e.g. privacy@ address or a named DPO) to the privacy policy.",
                                 privacy_page))
    elif has_accounts:
        checks.append(_check("privacy-contact-named", "A privacy/data contact is named", "needs-review", "info",
                             "No privacy policy was found to name a data contact.",
                             "Name a privacy contact in the privacy policy."))
    else:
        checks.append(_check("privacy-contact-named", "A privacy/data contact is named", "not-applicable", "info",
                             "No privacy policy or accounts were found in this upload."))

    dpa_hit = _hit(r"(?i)(data processing agreement|\bDPA\b|processor agreement|data processing addendum)", texts)
    b2b_hit = _hit(r"(?i)(workspace|organisation|organization|team plan|enterprise plan|for businesses|business customers)", texts)
    if dpa_hit:
        checks.append(_check("dpa-available", "Data processing agreement mentioned (B2B)", "pass", "info",
                             f"A DPA/data-processing agreement is mentioned at {_ev(dpa_hit)}.", "", _ev(dpa_hit)))
    elif b2b_hit:
        checks.append(_check("dpa-available", "Data processing agreement mentioned (B2B)", "needs-review", "info",
                             "The product looks business-facing (workspaces/teams/organisations) but no DPA is mentioned anywhere.",
                             "Offer a data processing agreement for business customers and link it where admins sign up."))
    else:
        checks.append(_check("dpa-available", "Data processing agreement mentioned (B2B)", "not-applicable", "info",
                             "No business/workspace signals were found, so a DPA is not expected in this upload."))

    dns_hit = _hit(r"(?i)(do not sell|opt out of (the )?sale|your privacy choices|sale or sharing of (my|your) (personal|personal information))", texts)
    if dns_hit:
        checks.append(_check("do-not-sell-link", "'Do not sell' / privacy choices route present", "pass", "info",
                             f"A do-not-sell/privacy-choices route is present at {_ev(dns_hit)}.", "", _ev(dns_hit)))
    elif tracker_hit:
        checks.append(_check("do-not-sell-link", "'Do not sell' / privacy choices route present", "needs-review", "info",
                             "Trackers are present but no 'do not sell or share' / privacy-choices route was found - several US state laws require one when personal data is sold or shared for advertising.",
                             "Add a 'Your Privacy Choices' / 'Do Not Sell or Share' link that actually opts users out."))
    else:
        checks.append(_check("do-not-sell-link", "'Do not sell' / privacy choices route present", "not-applicable", "info",
                             "No trackers were found, so a do-not-sell route is not expected in this upload."))

    child_hit = _hit(r"(?i)(children'?s privacy|\bCOPPA\b|not directed at children|directed at children)", texts)
    if child_hit:
        checks.append(_check("children-privacy", "Children's privacy handled explicitly", "pass", "info",
                             f"Children's privacy is addressed at {_ev(child_hit)}.", "", _ev(child_hit)))
    elif has_accounts:
        checks.append(_check("children-privacy", "Children's privacy handled explicitly", "needs-review", "info",
                             "Accounts exist but nothing states whether children may use the service or how under-age users are handled.",
                             "State the minimum age in the terms and delete accounts discovered to be under-age."))
    else:
        checks.append(_check("children-privacy", "Children's privacy handled explicitly", "not-applicable", "info",
                             "No accounts were found, so a children's-privacy position is not expected in this upload."))

    a11y_hit = _hit(r"(?i)(accessibility statement|accessibility policy|\bWCAG\b|section 508|conformance level)", texts)
    if a11y_hit:
        checks.append(_check("accessibility-statement", "Accessibility statement present", "pass", "info",
                             f"An accessibility statement/conformance claim is present at {_ev(a11y_hit)}.", "", _ev(a11y_hit)))
    elif has_ui:
        checks.append(_check("accessibility-statement", "Accessibility statement present", "needs-review", "info",
                             "A public interface exists but no accessibility statement was found; many jurisdictions require one for public services.",
                             "Publish an accessibility statement (target standard, known limitations, feedback contact) and fix the gaps it admits."))
    else:
        checks.append(_check("accessibility-statement", "Accessibility statement present", "not-applicable", "info",
                             "No user interface was found in this upload."))

    pay_hit = _hit(_PAYMENTS, texts)
    renew_hit = _hit(r"(?i)(auto-?renew|renews (automatically|until cancelled|until you cancel)|cancel[^\n]{0,40}(anytime|at any time|before)|recurring (charge|billing|payment))", texts)
    if not pay_hit:
        checks.append(_check("auto-renewal-disclosure", "Auto-renewal/charging disclosed before purchase", "not-applicable", "info",
                             "No payment code was found, so no renewal disclosure is expected in this upload."))
    elif renew_hit:
        checks.append(_check("auto-renewal-disclosure", "Auto-renewal/charging disclosed before purchase", "pass", "info",
                             f"Renewal/cancellation terms are mentioned at {_ev(renew_hit)}.", "", _ev(renew_hit)))
    else:
        checks.append(_check("auto-renewal-disclosure", "Auto-renewal/charging disclosed before purchase", "needs-review", "info",
                             "Payments are wired up but nothing near them discloses auto-renewal or how to cancel - a common source of chargebacks and regulator complaints.",
                             "Disclose renewal, price changes and cancellation next to the buy/subscribe button, and repeat them in the confirmation email."))

    trial_hit = _hit(r"(?i)(free trial|trial period|start[^\n]{0,25}trial)", texts)
    if not trial_hit:
        checks.append(_check("trial-terms-disclosed", "Free-trial conversion terms disclosed", "not-applicable", "info",
                             "No free trial was found in this upload."))
    else:
        conv_hit = _hit(r"(?i)(trial[^\n]{0,90}(converts|will be charged|card (is )?required|no charge|ends unless|expire)|after (the |your )?trial|converts to (a )?(paid|premium))", texts)
        if conv_hit:
            checks.append(_check("trial-terms-disclosed", "Free-trial conversion terms disclosed", "pass", "info",
                                 f"Trial conversion terms are stated at {_ev(conv_hit)}.", "", _ev(conv_hit)))
        else:
            checks.append(_check("trial-terms-disclosed", "Free-trial conversion terms disclosed", "needs-review", "info",
                                 "A free trial exists but nothing states whether it converts to a paid plan, needs a card, or simply ends.",
                                 "State what happens when the trial ends - auto-convert, card charge, or expiry - next to the trial signup."))

    if terms_page:
        warr = re.search(r"(?i)(warrant|liability|as[- ]is|disclaim|\"as available\")", terms_text)
        if warr:
            checks.append(_check("warranty-liability-clause", "Warranty/liability position stated in terms", "pass", "info",
                                 f"Warranty/liability language found in {terms_page}.", "", terms_page))
        else:
            checks.append(_check("warranty-liability-clause", "Warranty/liability position stated in terms", "needs-review", "info",
                                 "The terms are silent on warranties and liability limits, leaving the default legal rules to fill the gap.",
                                 "State the warranty position and liability limits in the terms (have counsel review the wording).",
                                 terms_page))
    elif has_accounts:
        checks.append(_check("warranty-liability-clause", "Warranty/liability position stated in terms", "needs-review", "info",
                             "No terms page was found to state a warranty/liability position.",
                             "Publish terms that state the warranty and liability position."))
    else:
        checks.append(_check("warranty-liability-clause", "Warranty/liability position stated in terms", "not-applicable", "info",
                             "No terms page or accounts were found in this upload."))

    if terms_page:
        gov = re.search(r"(?i)(governed by|governing law|jurisdiction|courts of)", terms_text)
        if gov:
            checks.append(_check("governing-law-stated", "Governing law / jurisdiction stated", "pass", "info",
                                 f"Governing law/jurisdiction stated in {terms_page}.", "", terms_page))
        else:
            checks.append(_check("governing-law-stated", "Governing law / jurisdiction stated", "needs-review", "info",
                                 "The terms name no governing law or jurisdiction - disputes then start with a which-court fight.",
                                 "Add a governing-law and venue clause to the terms.",
                                 terms_page))
    elif has_accounts:
        checks.append(_check("governing-law-stated", "Governing law / jurisdiction stated", "needs-review", "info",
                             "No terms page states a governing law.",
                             "Publish terms naming the governing law and jurisdiction."))
    else:
        checks.append(_check("governing-law-stated", "Governing law / jurisdiction stated", "not-applicable", "info",
                             "No terms page or accounts were found in this upload."))

    ugc_hit = _hit(r"(?i)(upload your|post (a|your) (comment|photo|video|review|message)|user[- ]generated content|community guidelines|share your (work|content|photos?))", texts)
    if not ugc_hit:
        checks.append(_check("ugc-content-terms", "User-content licence/moderation terms present", "not-applicable", "info",
                             "No user-content features (posts/uploads/comments) were found in this upload."))
    elif terms_page and re.search(r"(?i)(licen[cs]e|ownership|you retain|grant (us|a|the)|content you (post|upload|submit))", terms_text):
        checks.append(_check("ugc-content-terms", "User-content licence/moderation terms present", "pass", "info",
                             f"Content licence/ownership terms found in {terms_page}.", "", terms_page))
    else:
        checks.append(_check("ugc-content-terms", "User-content licence/moderation terms present", "needs-review", "info",
                             "Users can publish content but the terms never say who owns it, what licence you get, or that you may moderate/remove it.",
                             "Add a user-content clause: ownership stays with the user, the licence you need to host/display it, and your right to remove unlawful content."))

    if terms_page:
        term = re.search(r"(?i)(terminat|suspend)[^\n]{0,80}(account|access|service)", terms_text)
        if term:
            checks.append(_check("termination-terms", "Account termination/suspension terms stated", "pass", "info",
                                 f"Termination/suspension terms found in {terms_page}.", "", terms_page))
        else:
            checks.append(_check("termination-terms", "Account termination/suspension terms stated", "needs-review", "info",
                                 "The terms never say when you may suspend or terminate an account, or what happens to data afterwards.",
                                 "State termination/suspension grounds and the data consequences in the terms.",
                                 terms_page))
    elif has_accounts:
        checks.append(_check("termination-terms", "Account termination/suspension terms stated", "needs-review", "info",
                             "No terms page states termination/suspension rights.",
                             "Publish terms covering account termination and post-termination data handling."))
    else:
        checks.append(_check("termination-terms", "Account termination/suspension terms stated", "not-applicable", "info",
                             "No terms page or accounts were found in this upload."))

    breach_hit = _hit(r"(?i)(data breach|breach notification|notify[^\n]{0,50}(regulator|authority|supervisory|72 ?hours)|72 ?hours?.{0,40}breach)", texts)
    if breach_hit:
        checks.append(_check("breach-notification-stated", "Breach-notification commitment stated", "pass", "info",
                             f"A breach-notification commitment is stated at {_ev(breach_hit)}.", "", _ev(breach_hit)))
    elif has_accounts:
        checks.append(_check("breach-notification-stated", "Breach-notification commitment stated", "needs-review", "info",
                             "User accounts exist but nothing states how you will notify users/regulators after a data breach (often a 72-hour duty).",
                             "State your breach-notification commitment and timeline in the privacy policy - and be able to meet it technically."))
    else:
        checks.append(_check("breach-notification-stated", "Breach-notification commitment stated", "not-applicable", "info",
                             "No accounts were found, so no breach-notification statement is expected in this upload."))

    # 15c. wave-2 depth checks: retention, rights, transfers, notices -------
    retention_hit = re.search(r"(?i)(retain|retention|stored for|keep)[^\n]{0,80}\d+\s*(day|week|month|year)", privacy_text or "") \
        or re.search(r"(?i)retention period", privacy_text or "")
    if retention_hit:
        checks.append(_check("data-retention-period", "Data retention period stated in the privacy policy", "pass", "info",
                             "The privacy policy states a concrete retention period for personal data.",
                             "", privacy_page))
    elif privacy_page or has_accounts:
        checks.append(_check("data-retention-period", "Data retention period stated in the privacy policy", "needs-review", "info",
                             "The privacy policy (or account system) exists but states no retention period, so users cannot tell how long their data is kept.",
                             "State how long each category of personal data is kept (and when it is deleted) in the privacy policy.",
                             privacy_page))
    else:
        checks.append(_check("data-retention-period", "Data retention period stated in the privacy policy", "not-applicable", "info",
                             "No privacy policy or user accounts were found, so no retention statement is expected."))

    rights_hit = _hit(r"(?i)(export[-_ ]?(my[-_ ]?data|data)|download[-_ ]?(my[-_ ]?data|data)|data[-_ ]?(export|access|portability)|access[-_ ]?request|data subject request)", texts)
    if rights_hit:
        checks.append(_check("data-rights-request-route", "Users have a route to access/export their data", "pass", "info",
                             f"A data access/export route is present at {_ev(rights_hit)}.", "", _ev(rights_hit)))
    elif has_accounts:
        checks.append(_check("data-rights-request-route", "Users have a route to access/export their data", "needs-review", "info",
                             "Accounts exist but no data access/export route (or instructions) was found in the upload.",
                             "Provide a self-service data download (and a monitored contact for access requests) and link it from the account area."))
    else:
        checks.append(_check("data-rights-request-route", "Users have a route to access/export their data", "not-applicable", "info",
                             "No user accounts were found, so no data-rights route is expected."))

    change_hit = re.search(r"(?i)(changes? to (these|this|the) (terms|policy)|notify you of (any )?(changes?|updates?)|material changes|we will (tell|inform|notify) you)", terms_text or "")
    if change_hit:
        checks.append(_check("terms-change-notice", "Users are told when terms/policy change", "pass", "info",
                             "The terms/policy commits to notifying users about changes.",
                             "", terms_page))
    elif terms_page:
        checks.append(_check("terms-change-notice", "Users are told when terms/policy change", "needs-review", "info",
                             "A terms page exists but promises no notice when the terms or policy change.",
                             "Commit in the terms to notifying users of material changes before they take effect.",
                             terms_page))
    else:
        checks.append(_check("terms-change-notice", "Users are told when terms/policy change", "not-applicable", "info",
                             "No terms page was found to check for a change-notice commitment."))

    transfer_hit = _hit(r"(?i)(standard contractual clauses|\bSCCs\b|adequacy decision|international (data )?transfers?|transfers? (to|outside)[^\n]{0,80}(countr|border|eea|outside))", texts)
    if transfer_hit:
        checks.append(_check("international-transfers", "International data transfers safeguarded", "pass", "info",
                             f"International transfer safeguards are mentioned at {_ev(transfer_hit)}.", "", _ev(transfer_hit)))
    elif has_accounts or tracker_hit:
        checks.append(_check("international-transfers", "International data transfers safeguarded", "needs-review", "info",
                             "Accounts/tracking are present but nowhere are cross-border transfers or their safeguards (adequacy, SCCs) addressed.",
                             "State where data is hosted and which transfer safeguards you rely on in the privacy policy."))
    else:
        checks.append(_check("international-transfers", "International data transfers safeguarded", "not-applicable", "info",
                             "No accounts or tracking were found, so no transfer disclosure is expected."))

    address_hit = _hit(r"(?i)(registered office|head office|postal address|\b\d{1,5}\s+(?:[A-Za-z0-9.-]+\s+){0,3}(street|road|avenue|lane|boulevard|nagar|marg|drive|way)\b)", texts)
    if address_hit:
        checks.append(_check("legal-notice-address", "Legal notice address published", "pass", "info",
                             f"A postal/registered-office address appears at {_ev(address_hit)}.", "", _ev(address_hit)))
    elif privacy_page or terms_page:
        checks.append(_check("legal-notice-address", "Legal notice address published", "needs-review", "info",
                             "Privacy/terms pages exist but publish no postal address for legal notices or correspondence.",
                             "Publish a business postal address in the privacy policy footer/terms."))
    else:
        checks.append(_check("legal-notice-address", "Legal notice address published", "not-applicable", "info",
                             "No privacy/terms pages were found to check for a published address."))

    complaint_hit = _hit(r"(?i)(complaint|grievance officer|supervisory authority|data protection authority|privacy regulator)", texts)
    if complaint_hit:
        checks.append(_check("complaint-route", "Complaints/grievance route stated", "pass", "info",
                             f"A complaints route is named at {_ev(complaint_hit)}.", "", _ev(complaint_hit)))
    elif privacy_page:
        checks.append(_check("complaint-route", "Complaints/grievance route stated", "needs-review", "info",
                             "The privacy policy names no complaint/grievance route, so unhappy users have nowhere formal to go.",
                             "Add a complaints contact and mention the right to complain to the relevant regulator.",
                             privacy_page))
    else:
        checks.append(_check("complaint-route", "Complaints/grievance route stated", "not-applicable", "info",
                             "No privacy policy was found to check for a complaints route."))

    if a11y_hit:
        level_hit = _hit(r"(?i)(wcag\s*2\.[12]\s*(AAA|AA|A\b)|conformance\s+level|level\s+(AAA|AA)\b|section 508)", texts)
        if level_hit:
            checks.append(_check("accessibility-level", "Accessibility conformance level stated", "pass", "info",
                                 f"An accessibility conformance level is stated at {_ev(level_hit)}.", "", _ev(level_hit)))
        else:
            checks.append(_check("accessibility-level", "Accessibility conformance level stated", "needs-review", "info",
                                 "An accessibility statement exists but names no conformance level (e.g. WCAG 2.1 AA), so it cannot be audited.",
                                 "State the target conformance level and known exceptions in the accessibility statement."))
    else:
        checks.append(_check("accessibility-level", "Accessibility conformance level stated", "not-applicable", "info",
                             "No accessibility statement was found, so no conformance level is expected."))

    ai_signal = _hit(r"(?i)(openai|anthropic|\bclaude\b|gpt-[34]|chatgpt|\bllm\b|langchain|chatbot)", texts)
    ai_disclosed = _hit(r"(?i)(ai-generated|generated (by|with) (ai|artificial)|content (is|may be) (generated|created) by|you are (chatting|talking) with (an? )?(ai|bot|assistant)|automated decision)", texts)
    if ai_disclosed:
        checks.append(_check("ai-disclosure", "AI involvement disclosed to users", "pass", "info",
                             f"AI involvement is disclosed at {_ev(ai_disclosed)}.", "", _ev(ai_disclosed)))
    elif ai_signal and has_ui:
        checks.append(_check("ai-disclosure", "AI involvement disclosed to users", "needs-review", "info",
                             "AI/LLM features are present but nothing discloses AI involvement to users, which several regimes now require.",
                             "Label AI-generated output and disclose automated processing in the UI and privacy policy."))
    else:
        checks.append(_check("ai-disclosure", "AI involvement disclosed to users", "not-applicable", "info",
                             "No AI features were found, so no AI disclosure is expected."))

    if consent_hit:
        reject_hit = _hit(r"(?i)(reject all|decline|manage (my |your )?cookies|cookie settings|essential only|only necessary)", texts)
        if reject_hit:
            checks.append(_check("cookie-reject-option", "Cookie consent can be refused, not just accepted", "pass", "info",
                                 f"A reject/manage option appears at {_ev(reject_hit)}.", "", _ev(reject_hit)))
        else:
            checks.append(_check("cookie-reject-option", "Cookie consent can be refused, not just accepted", "needs-review", "low",
                                 "A consent banner exists but offers no visible reject/manage-cookies option - accept-only banners breach ePrivacy/GDPR consent norms.",
                                 "Add an equally prominent Reject / Manage choices option next to Accept."))
    else:
        checks.append(_check("cookie-reject-option", "Cookie consent can be refused, not just accepted", "not-applicable", "info",
                             "No consent banner was found, so no reject option is expected."))

    billing_hit = _hit(r"(?i)(checkout|subscription|billing|invoice|pay now|purchase|pricing plan|paid plan)", texts)
    refund_hit = _hit(r"(?i)refund", texts)
    if refund_hit:
        checks.append(_check("refund-policy-stated", "Refund policy stated where billing exists", "pass", "info",
                             f"Refund terms are mentioned at {_ev(refund_hit)}.", "", _ev(refund_hit)))
    elif billing_hit:
        checks.append(_check("refund-policy-stated", "Refund policy stated where billing exists", "needs-review", "info",
                             "Billing/checkout signals exist but no refund policy is stated anywhere.",
                             "State when refunds are available (and any no-refund digital-goods rules) near pricing and in terms."))
    else:
        checks.append(_check("refund-policy-stated", "Refund policy stated where billing exists", "not-applicable", "info",
                             "No billing signals were found, so no refund policy is expected."))

    sub_hit2 = _hit(r"(?i)(subscription|auto-?renew|renew(s|ing)? automatically|recurring (billing|payment|charge))", texts)
    cancel_hit = _hit(r"(?i)(cancel (my |your )?(subscription|plan|membership|anytime|auto-?renew)|manage subscription|turn off auto-?renew|unsubscribe)", texts)
    if cancel_hit:
        checks.append(_check("subscription-cancel-route", "Cancelling a subscription is discoverable", "pass", "info",
                             f"A cancellation route is present at {_ev(cancel_hit)}.", "", _ev(cancel_hit)))
    elif sub_hit2:
        checks.append(_check("subscription-cancel-route", "Cancelling a subscription is discoverable", "needs-review", "info",
                             "Subscriptions exist but no cancel/manage route was found - forced retention flows draw regulator action.",
                             "Put a visible Cancel subscription control in account settings and confirm cancellation in writing."))
    else:
        checks.append(_check("subscription-cancel-route", "Cancelling a subscription is discoverable", "not-applicable", "info",
                             "No subscription signals were found, so no cancel route is expected."))

    price_hit = _hit(r"(?i)(pricing|checkout|buy now|price\s*:\s*|\$\s?\d|free plan|pro plan)", texts)
    tax_hit = _hit(r"(?i)(taxes|vat|gst|including tax|incl\. tax|excl\. tax|plus tax|taxes may apply)", texts)
    if tax_hit:
        checks.append(_check("price-tax-transparency", "Tax treatment of prices stated", "pass", "info",
                             f"Tax treatment of prices is mentioned at {_ev(tax_hit)}.", "", _ev(tax_hit)))
    elif price_hit:
        checks.append(_check("price-tax-transparency", "Tax treatment of prices stated", "needs-review", "info",
                             "Prices are shown but nowhere is it stated whether taxes are included - drip pricing rules require tax-inclusive headline prices in many places.",
                             "State whether prices include taxes (and show tax-inclusive totals at checkout)."))
    else:
        checks.append(_check("price-tax-transparency", "Tax treatment of prices stated", "not-applicable", "info",
                             "No pricing signals were found, so no tax disclosure is expected."))

    embed_hit = _hit(r"(?i)(<iframe|youtube\.com/embed|vimeo\.com/player|facebook\.net|platform\.twitter\.com|googletagmanager|google-analytics)", texts)
    embeds_declared = re.search(r"(?i)(third[- ]party|embed|iframe|social (media )?(plugins|widgets)|analytics partners)", privacy_text or "")
    if embed_hit and embeds_declared:
        checks.append(_check("third-party-embeds-declared", "Third-party embeds declared in the privacy policy", "pass", "info",
                             "Embedded third-party content is declared in the privacy policy.",
                             "", privacy_page))
    elif embed_hit:
        checks.append(_check("third-party-embeds-declared", "Third-party embeds declared in the privacy policy", "needs-review", "info",
                             "Third-party embeds/trackers are loaded but the privacy policy does not declare them.",
                             "Name the embedded providers (videos, social widgets, analytics) in the privacy policy."))
    else:
        checks.append(_check("third-party-embeds-declared", "Third-party embeds declared in the privacy policy", "not-applicable", "info",
                             "No third-party embeds were found."))

    signup_hit = _hit(r"(?i)(sign[-_ ]?up|create (an )?account|register)", texts)
    accept_hit = _hit(r"(?i)(by (signing up|signing in|creating|registering|using)|agree to (these|the) (terms|privacy)|accept (these|the) terms|you accept these)", texts)
    if accept_hit:
        checks.append(_check("terms-acceptance-record", "Terms acceptance stated at signup", "pass", "info",
                             f"Terms acceptance is stated at {_ev(accept_hit)}.", "", _ev(accept_hit)))
    elif signup_hit:
        checks.append(_check("terms-acceptance-record", "Terms acceptance stated at signup", "needs-review", "info",
                             "Signup exists but nothing states that creating an account accepts the terms/privacy policy.",
                             "Add 'By creating an account you agree to...' wording (and keep an acceptance record) at signup."))
    else:
        checks.append(_check("terms-acceptance-record", "Terms acceptance stated at signup", "not-applicable", "info",
                             "No signup flow was found, so no acceptance statement is expected."))

    # 15d. wave-3 depth checks: consent lifecycle, breach clocks, rights ----
    pref_center_hit = _hit(r"(?i)(cookie (settings|preferences|choices)|manage (cookies|consent|preferences)|consent (settings|preferences|centre|center)|privacy (settings|choices|preferences))", texts)
    if pref_center_hit:
        checks.append(_check("cookie-preferences-center", "A re-openable cookie/privacy preferences control exists", "pass", "info",
                             f"A cookie or privacy preferences route is present at {_ev(pref_center_hit)}, so users can change their choices later - not only on first visit.",
                             "", _ev(pref_center_hit)))
    elif privacy_page or has_ui:
        checks.append(_check("cookie-preferences-center", "A re-openable cookie/privacy preferences control exists", "needs-review", "info",
                             "No always-available cookie/privacy settings route was found: users who dismissed the banner once cannot easily change their choices later.",
                             "Add a footer 'Cookie settings' / 'Privacy choices' link that re-opens the consent choices at any time."))
    else:
        checks.append(_check("cookie-preferences-center", "A re-openable cookie/privacy preferences control exists", "not-applicable", "info",
                             "No user-facing surface was found, so no consent-preferences control is expected."))

    withdraw_hit = _hit(r"(?i)(withdraw|revoke|opt[- ]out of)[^\n]{0,80}consent", texts) \
        or _hit(r"(?i)consent[^\n]{0,80}(withdraw|revoke|at any time)", texts)
    if withdraw_hit:
        checks.append(_check("consent-withdrawal-ease", "Withdrawing consent is as easy as giving it", "pass", "info",
                             f"Consent withdrawal is described at {_ev(withdraw_hit)}.",
                             "", _ev(withdraw_hit)))
    elif privacy_page:
        checks.append(_check("consent-withdrawal-ease", "Withdrawing consent is as easy as giving it", "needs-review", "info",
                             "The privacy policy collects consent but never says users may withdraw it (and how) - a GDPR/CCPA expectation for consent-based processing.",
                             "State that consent can be withdrawn at any time, how (e.g. cookie settings / account toggle), and that withdrawal is as easy as giving consent.",
                             privacy_page))
    else:
        checks.append(_check("consent-withdrawal-ease", "Withdrawing consent is as easy as giving it", "not-applicable", "info",
                             "No privacy policy was found, so no consent-withdrawal wording is expected."))

    breach_timeline = re.search(r"(?i)breach[^\n]{0,160}?(72 hours|without undue delay|within \d+\s*(hours?|days?))", privacy_text or "") \
        or re.search(r"(?i)(within \d+\s*(hours?|days?)|72 hours|without undue delay)[^\n]{0,160}?breach", privacy_text or "")
    breach_mention = re.search(r"(?i)(data breach|security (incident|breach))", privacy_text or "")
    if breach_timeline:
        checks.append(_check("breach-notification-timeline", "Breach notification follows a stated clock (e.g. 72 hours)", "pass", "info",
                             "The privacy policy commits to a breach-notification timeline (72 hours / without undue delay / a fixed window).",
                             "", privacy_page))
    elif breach_mention or privacy_page:
        checks.append(_check("breach-notification-timeline", "Breach notification follows a stated clock (e.g. 72 hours)", "needs-review", "info",
                             "Breach notification is mentioned (or a privacy policy exists) but no notification timeline is stated - regulators expect 'without undue delay' or the 72-hour GDPR clock spelled out.",
                             "Commit to notifying affected users (and the regulator where required) without undue delay and no later than 72 hours after becoming aware of a breach.",
                             privacy_page))
    else:
        checks.append(_check("breach-notification-timeline", "Breach notification follows a stated clock (e.g. 72 hours)", "not-applicable", "info",
                             "No privacy policy or breach wording was found in this upload."))

    auto_rights = _hit(r"(?i)(automated (decision|processing|profiling)|profiling)[^\n]{0,200}?(object|opt[- ]?out|human review|not be subject|contest|appeal)", texts) \
        or _hit(r"(?i)(object|opt[- ]?out|human review)[^\n]{0,120}?(automated (decision|processing)|profiling)", texts)
    auto_mention = _hit(r"(?i)(solely automated|automated (decision|processing)|profiling)", texts)
    if auto_rights:
        checks.append(_check("automated-decision-rights", "Rights around automated decisions/profiling are stated", "pass", "info",
                             f"Automated-decision rights (object / human review / contest) are described at {_ev(auto_rights)}.",
                             "", _ev(auto_rights)))
    elif auto_mention:
        checks.append(_check("automated-decision-rights", "Rights around automated decisions/profiling are stated", "needs-review", "info",
                             "Automated processing/profiling is mentioned, but no right to object, opt out or request human review is stated alongside it.",
                             "State whether users are subject to solely automated decisions, and their rights to object, request human intervention and contest the outcome.",
                             _ev(auto_mention)))
    else:
        checks.append(_check("automated-decision-rights", "Rights around automated decisions/profiling are stated", "not-applicable", "info",
                             "No automated-decision or profiling wording was found in this upload."))

    deadline_hit = _hit(r"(?i)(respond|reply|answer|process)[^\n]{0,100}?(within|in)\s+(30|thirty)\s*(days?|day period)|within\s+(30|thirty)\s*days?[^\n]{0,100}?(request|rights|respond)", texts) \
        or _hit(r"(?i)one month[^\n]{0,80}?(respond|request|rights)", texts)
    if deadline_hit:
        checks.append(_check("rights-request-response-deadline", "Data-rights requests get a committed response deadline", "pass", "info",
                             f"A response deadline for data-rights requests is stated at {_ev(deadline_hit)}.",
                             "", _ev(deadline_hit)))
    elif privacy_page or has_accounts:
        checks.append(_check("rights-request-response-deadline", "Data-rights requests get a committed response deadline", "needs-review", "info",
                             "Data rights are offered but no response deadline is committed to - GDPR promises an answer within one month, and silence reads as refusal.",
                             "Commit to answering access/deletion requests within 30 days (one month) in the privacy policy."))
    else:
        checks.append(_check("rights-request-response-deadline", "Data-rights requests get a committed response deadline", "not-applicable", "info",
                             "No privacy policy or user accounts were found, so no rights-request deadline is expected."))

    oss_hit = _hit(r"(?i)(open[- ]source licen[cs]es|third[- ]party licen[cs]es|licence attribution|license attribution|attributions page)", texts)
    _has_license_file = any(str(n).upper().startswith("LICEN") for n in root_names)
    if oss_hit:
        checks.append(_check("oss-license-attribution", "Open-source attributions/notices are published for bundled deps", "pass", "info",
                             f"Third-party/open-source license attribution is present at {_ev(oss_hit)}.",
                             "", _ev(oss_hit)))
    elif _has_license_file:
        checks.append(_check("oss-license-attribution", "Open-source attributions/notices are published for bundled deps", "needs-review", "info",
                             "The project ships a license file but no attribution/notices page for the third-party code bundled into the product.",
                             "Publish an attributions page (e.g. /attribution or /open-source) listing bundled open-source components and their licenses."))
    else:
        checks.append(_check("oss-license-attribution", "Open-source attributions/notices are published for bundled deps", "not-applicable", "info",
                             "No project license file was found, so bundled-code attribution is not expected here."))

    sensitive_consent = _hit(r"(?i)explicit consent[^\n]{0,140}?(health|biometric|sensitive|special categor\w*)", texts) \
        or _hit(r"(?i)(health|biometric)[^\n]{0,140}?explicit consent", texts)
    sensitive_mention = _hit(r"(?i)(health (data|information|records)|biometric|special categor\w* data|precise location)", texts)
    if sensitive_consent:
        checks.append(_check("sensitive-data-explicit-consent", "Explicit consent is required for sensitive data categories", "pass", "info",
                             f"Explicit consent for sensitive categories is stated at {_ev(sensitive_consent)}.",
                             "", _ev(sensitive_consent)))
    elif sensitive_mention:
        checks.append(_check("sensitive-data-explicit-consent", "Explicit consent is required for sensitive data categories", "needs-review", "info",
                             "Sensitive categories (health/biometric/location) are mentioned without an explicit-consent commitment - heightened rules apply to exactly this data.",
                             "State that sensitive/special-category data is collected only with explicit consent, and name the categories and purposes.",
                             _ev(sensitive_mention)))
    else:
        checks.append(_check("sensitive-data-explicit-consent", "Explicit consent is required for sensitive data categories", "not-applicable", "info",
                             "No sensitive-category data (health, biometric, precise location) was found mentioned in this upload."))

    appeal_hit = _hit(r"(?i)(appeal|reinstate|human review)[^\n]{0,140}?(suspend|terminat|ban|lock)", texts) \
        or _hit(r"(?i)(suspend|terminat)[^\n]{0,140}?(appeal|reinstate|human review)", texts)
    suspend_mention = _hit(r"(?i)(suspend|terminate)[^\n]{0,80}?account", texts)
    if appeal_hit:
        checks.append(_check("suspension-appeal-route", "Users can appeal account suspensions/terminations", "pass", "info",
                             f"An appeal/human-review route for account enforcement is described at {_ev(appeal_hit)}.",
                             "", _ev(appeal_hit)))
    elif suspend_mention:
        checks.append(_check("suspension-appeal-route", "Users can appeal account suspensions/terminations", "needs-review", "info",
                             "The terms reserve suspension/termination but offer no appeal or human-review route - wrongly locked-out users have no remedy.",
                             "Add an appeal process (contact route + human review + response window) for suspended or terminated accounts.",
                             _ev(suspend_mention)))
    else:
        checks.append(_check("suspension-appeal-route", "Users can appeal account suspensions/terminations", "not-applicable", "info",
                             "No account suspension/termination wording was found in this upload."))

    cookie_page = page_file(("cookie-policy", "cookiepolicy", "cookie_policy")) or _hit(r"(?i)cookie policy", texts)
    if cookie_page:
        _evd = _ev(cookie_page) if isinstance(cookie_page, tuple) else f"`{cookie_page}`"
        checks.append(_check("cookie-policy-page", "A dedicated cookie policy page exists", "pass", "info",
                             f"A cookie policy is present ({_evd}) explaining each cookie category and its purpose.",
                             "", _evd))
    elif privacy_page or tracker_hit or has_ui:
        checks.append(_check("cookie-policy-page", "A dedicated cookie policy page exists", "needs-review", "high",
                             "Cookies are used but no dedicated cookie policy explaining categories and purposes was found; a privacy-policy mention alone rarely satisfies ePrivacy/GDPR transparency.",
                             "Publish a cookie policy page listing every cookie/tag, its purpose, lifetime and provider."))
    else:
        checks.append(_check("cookie-policy-page", "A dedicated cookie policy page exists", "not-applicable", "info",
                             "No user-facing surface or tracking was found, so no cookie policy is expected."))

    retention_hit = _hit(r"(?i)(personal data|data|records?)[^\n]{0,70}(retained|kept|stored|held)[^\n]{0,70}(\d+\s*(years?|months?)|retention period|until deleted|as long as)", texts) or _hit(r"(?i)retention period[^\n]{0,60}(\d+\s*(years?|months?)|policy doc)", texts)
    if retention_hit:
        checks.append(_check("retention-schedule-stated", "How long personal data is kept is stated", "pass", "info",
                             f"A retention period/limit is stated at {_ev(retention_hit)}.",
                             "", _ev(retention_hit)))
    elif privacy_page:
        checks.append(_check("retention-schedule-stated", "How long personal data is kept is stated", "needs-review", "medium",
                             "A privacy policy exists but no retention period or deletion trigger for personal data was found.",
                             "State how long each category of personal data is kept and when it is deleted or anonymised."))
    else:
        checks.append(_check("retention-schedule-stated", "How long personal data is kept is stated", "not-applicable", "info",
                             "No privacy policy was found, so no retention statement is expected."))

    subproc_hit = _hit(r"(?i)subprocessors?[^\n]{0,80}(list|page|below|following)", texts) or _hit(r"(?i)(third-party (services|providers|processors)|our providers)[^\n]{0,80}(list|publish|disclos)", texts)
    subproc_page = page_file(("subprocessor", "processors"))
    if subproc_hit or subproc_page:
        _evd = _ev(subproc_hit) if subproc_hit else f"`{subproc_page}`"
        checks.append(_check("subprocessor-list-published", "Third-party processors/subprocessors are listed", "pass", "info",
                             f"A subprocessor/third-party list is published ({_evd}).",
                             "", _evd))
    elif privacy_page:
        checks.append(_check("subprocessor-list-published", "Third-party processors/subprocessors are listed", "needs-review", "medium",
                             "A privacy policy exists but no published list of subprocessors/third-party processors was found.",
                             "Maintain a public subprocessor list (name, purpose, location) and notify customers of changes."))
    else:
        checks.append(_check("subprocessor-list-published", "Third-party processors/subprocessors are listed", "not-applicable", "info",
                             "No privacy policy was found, so no subprocessor list is expected."))

    mkt_hit = _hit(r"(?i)(optional|separate|unticked)[^\n]{0,70}(marketing|newsletter)[^\n]{0,50}consent", texts) or _hit(r"(?i)consent[^\n]{0,60}(marketing|newsletter)[^\n]{0,50}(optional|separate|unticked|opt[- ]in only)", texts) or _hit(r"(?i)marketing[^\n]{0,50}(opt[- ]in|explicit consent)", texts)
    if mkt_hit:
        checks.append(_check("marketing-consent-separate", "Marketing consent is separate and opt-in", "pass", "info",
                             f"Separate/opt-in marketing consent is described at {_ev(mkt_hit)}.",
                             "", _ev(mkt_hit)))
    elif has_accounts or has_ui:
        checks.append(_check("marketing-consent-separate", "Marketing consent is separate and opt-in", "needs-review", "medium",
                             "No evidence that marketing/newsletter consent is separate, optional and unticked — bundled consent is not valid consent.",
                             "Use a separate unticked opt-in for marketing; never bundle it with terms acceptance or service emails."))
    else:
        checks.append(_check("marketing-consent-separate", "Marketing consent is separate and opt-in", "not-applicable", "info",
                             "No accounts or user-facing surface were found, so no marketing consent flow is expected."))

    age_hit = _hit(r"(?i)(age (gate|verification|confirm|check)|must be (16|18)|parental consent|children under (13|16)|not (intended|directed) for children)", texts)
    if age_hit:
        checks.append(_check("children-age-gate", "Age gate / parental consent for minors where required", "pass", "info",
                             f"An age-related safeguard is described at {_ev(age_hit)}.",
                             "", _ev(age_hit)))
    elif has_accounts:
        checks.append(_check("children-age-gate", "Age gate / parental consent for minors where required", "needs-review", "medium",
                             "Accounts exist but no age gate or parental-consent wording was found; if the product is offered to minors, GDPR Art. 8 / COPPA duties apply.",
                             "If minors can use the service, add an age gate and a parental-consent flow; otherwise state the minimum age in the terms."))
    else:
        checks.append(_check("children-age-gate", "Age gate / parental consent for minors where required", "not-applicable", "info",
                             "No account system was found, so no age gate is expected."))

    contact_hit = _hit(r"(?i)(privacy (contact|email|officer|team)|data protection officer|\bdpo\b|privacy@|dataprotection@)", texts)
    if contact_hit:
        checks.append(_check("legal-contact-channel", "A privacy/legal contact channel is published", "pass", "info",
                             f"A privacy contact is published at {_ev(contact_hit)}.",
                             "", _ev(contact_hit)))
    elif privacy_page:
        checks.append(_check("legal-contact-channel", "A privacy/legal contact channel is published", "needs-review", "medium",
                             "A privacy policy exists but no privacy contact (email/officer) was found — users cannot exercise rights without a channel.",
                             "Publish a privacy contact email (and DPO if required) in the policy and footer."))
    else:
        checks.append(_check("legal-contact-channel", "A privacy/legal contact channel is published", "not-applicable", "info",
                             "No privacy policy was found, so no legal contact channel is expected."))

    change_hit = _hit(r"(?i)(notify|inform|tell) (you )?[^\n]{0,60}(changes?|updates?)[^\n]{0,60}(policy|terms|privacy)", texts) or _hit(r"(?i)(material changes?)[^\n]{0,80}(notify|email|in advance|before they)", texts)
    if change_hit:
        checks.append(_check("policy-change-notification", "Users are notified of material policy changes", "pass", "info",
                             f"Change notification is described at {_ev(change_hit)}.",
                             "", _ev(change_hit)))
    elif privacy_page or terms_page:
        checks.append(_check("policy-change-notification", "Users are notified of material policy changes", "needs-review", "low",
                             "Legal pages exist but nothing says users will be told when those pages materially change.",
                             "Promise notice of material changes (email/banner with a notice period) in the policy."))
    else:
        checks.append(_check("policy-change-notification", "Users are notified of material policy changes", "not-applicable", "info",
                             "No legal pages were found, so no change-notification promise is expected."))

    regulator_hit = _hit(r"(?i)complain[^\n]{0,90}(supervisory|regulator|authority|commissioner)", texts) or _hit(r"(?i)right to (complain|lodge a complaint)[^\n]{0,80}(supervisory|regulator|authority)", texts)
    if regulator_hit:
        checks.append(_check("regulator-complaint-right", "Right to complain to a supervisory authority is stated", "pass", "info",
                             f"The regulator complaint right is stated at {_ev(regulator_hit)}.",
                             "", _ev(regulator_hit)))
    elif privacy_page:
        checks.append(_check("regulator-complaint-right", "Right to complain to a supervisory authority is stated", "needs-review", "low",
                             "The privacy policy does not mention the right to complain to a supervisory authority/regulator.",
                             "Add the complaint right (and the regulator's name/contact where known) to the privacy policy."))
    else:
        checks.append(_check("regulator-complaint-right", "Right to complain to a supervisory authority is stated", "not-applicable", "info",
                             "No privacy policy was found, so no regulator-complaint statement is expected."))


    residency_hit = _hit(r"(?i)(personal data|data|information)[^\n]{0,70}(stored|hosted|processed|resident|kept)[^\n]{0,70}(region|in the (eu|us|uk|eea)|within the (eu|eea))", texts) \
        or page_file(("residency", "data-location", "data-residency", "regions"))
    if residency_hit:
        _evd = _ev(residency_hit) if isinstance(residency_hit, tuple) else f"`{residency_hit}`"
        checks.append(_check("data-residency-stated", "Where personal data is stored/processed is stated", "pass", "info",
                             f"Data location/residency is stated ({_evd}).",
                             "", _evd))
    elif privacy_page:
        checks.append(_check("data-residency-stated", "Where personal data is stored/processed is stated", "needs-review", "medium",
                             "A privacy policy exists but never says where personal data is stored or processed (country/region), which Enterprise and regulated buyers require before signing.",
                             "State the regions/countries where data is hosted and processed, including support-access locations."))
    else:
        checks.append(_check("data-residency-stated", "Where personal data is stored/processed is stated", "not-applicable", "info",
                             "No privacy policy was found, so no residency statement is expected."))

    breach_window_hit = _hit(r"(?i)(breach|security incident)[^\n]{0,120}within\s+\d+\s*(hours?|days?)", texts) \
        or _hit(r"(?i)(notify|inform|tell)[^\n]{0,70}within\s+\d+\s*(hours?|days?)[^\n]{0,90}(breach|security incident)", texts)
    if breach_window_hit:
        checks.append(_check("customer-breach-notice-window", "Customers are promised breach notice within a stated window", "pass", "info",
                             f"A customer breach-notification window is stated at {_ev(breach_window_hit)}.",
                             "", _ev(breach_window_hit)))
    elif privacy_page:
        checks.append(_check("customer-breach-notice-window", "Customers are promised breach notice within a stated window", "needs-review", "medium",
                             "The legal pages never promise customers notice within a specific window after a security incident — enterprise DPAs require one.",
                             "Commit to notifying affected customers within a stated period after confirming a breach."))
    else:
        checks.append(_check("customer-breach-notice-window", "Customers are promised breach notice within a stated window", "not-applicable", "info",
                             "No privacy policy was found, so no breach-notice promise is expected."))

    consent_records_hit = _hit(r"(?i)records?\s+of\s+consent|consent[^\n]{0,60}(records?|evidence|timestamp|proof (of|that))|(keep|maintain|retain)[^\n]{0,40}consent (records?|logs?|evidence)", texts)
    if consent_records_hit:
        checks.append(_check("consent-records-kept", "Evidence of consent is kept (who/when/what version)", "pass", "info",
                             f"Consent record-keeping is described at {_ev(consent_records_hit)}.",
                             "", _ev(consent_records_hit)))
    elif privacy_page or tracker_hit:
        checks.append(_check("consent-records-kept", "Evidence of consent is kept (who/when/what version)", "needs-review", "low",
                             "Consent flows exist but nothing says consent evidence (who consented, when, to which version) is recorded — accountability duties expect proof.",
                             "Record consent timestamps and policy versions per user, and say so in the policy."))
    else:
        checks.append(_check("consent-records-kept", "Evidence of consent is kept (who/when/what version)", "not-applicable", "info",
                             "No privacy surface or tracking was found, so consent records are not expected."))

    cert_hit = _hit(r"(?i)\bSOC\s*2\b|\bISO\s*27001\b|PCI[- ]DSS|ISO/IEC 27001|Type II (audit|report)", texts)
    if cert_hit:
        checks.append(_check("security-certifications-stated", "Security certifications/audits are stated (SOC 2 / ISO 27001)", "pass", "info",
                             f"A security certification is stated at {_ev(cert_hit)}.",
                             "", _ev(cert_hit)))
    elif privacy_page:
        checks.append(_check("security-certifications-stated", "Security certifications/audits are stated (SOC 2 / ISO 27001)", "needs-review", "low",
                             "No SOC 2 / ISO 27001 (or equivalent) certification is mentioned anywhere; enterprise buyers treat this as a gating requirement.",
                             "If audited, name the certification and where reports are available; if not, plan the audit before enterprise sales."))
    else:
        checks.append(_check("security-certifications-stated", "Security certifications/audits are stated (SOC 2 / ISO 27001)", "not-applicable", "info",
                             "No privacy policy was found, so no certification statement is expected."))


    roles_hit = _hit(r"(?i)data controllers?|data processors?|processor.{0,40}on behalf of|controller.{0,40}(determin|decide).{0,40}purposes?", texts)
    if roles_hit:
        checks.append(_check("data-controller-roles", "Controller/processor roles are named (who decides, who processes)", "pass", "info",
                             f"Data controller/processor roles are described at {_ev(roles_hit)}.",
                             "", _ev(roles_hit)))
    elif privacy_page:
        checks.append(_check("data-controller-roles", "Controller/processor roles are named (who decides, who processes)", "needs-review", "medium",
                             "A privacy policy exists but never says whether you act as data controller or processor for each service — that distinction decides which GDPR duties (and contracts) apply to you.",
                             "Name the controller/processor role per service, and link the DPA that governs processing on behalf of customers."))
    else:
        checks.append(_check("data-controller-roles", "Controller/processor roles are named (who decides, who processes)", "not-applicable", "info",
                             "No privacy policy was found, so role statements are not expected."))

    encryption_hit = _hit(r"(?i)encrypt\w*[^\n]{0,70}(in transit|at rest|TLS|AES)|TLS\s*1\.[23]|AES-?256|encrypted (in transit|at rest)", texts)
    if encryption_hit:
        checks.append(_check("encryption-stated", "Encryption in transit/at rest is stated", "pass", "info",
                             f"Encryption practices are described at {_ev(encryption_hit)}.",
                             "", _ev(encryption_hit)))
    elif privacy_page:
        checks.append(_check("encryption-stated", "Encryption in transit/at rest is stated", "needs-review", "low",
                             "The legal pages never mention encryption in transit or at rest; enterprise security questionnaires ask this verbatim, and silence reads as 'no'.",
                             "State the encryption standards you actually use (TLS versions in transit, AES-256 or equivalent at rest) once verified with engineering."))
    else:
        checks.append(_check("encryption-stated", "Encryption in transit/at rest is stated", "not-applicable", "info",
                             "No privacy policy was found, so encryption statements are not expected."))

    subnotice_hit = _hit(r"(?i)sub-?processors?[^\n]{0,110}(notice|notify|inform|advance|at least \d+)", texts) \
        or _hit(r"(?i)(notify|inform|notice)[^\n]{0,70}sub-?processors?", texts)
    if subnotice_hit:
        checks.append(_check("subprocessor-change-notice", "Advance notice promised before sub-processors change", "pass", "info",
                             f"Advance notice for sub-processor changes is promised at {_ev(subnotice_hit)}.",
                             "", _ev(subnotice_hit)))
    elif privacy_page:
        checks.append(_check("subprocessor-change-notice", "Advance notice promised before sub-processors change", "needs-review", "low",
                             "No promise to notify customers before adding or changing sub-processors was found; enterprise DPAs usually require advance notice with an objection window.",
                             "Commit to advance notice (a stated number of days) before new sub-processors process customer data, with an objection route."))
    else:
        checks.append(_check("subprocessor-change-notice", "Advance notice promised before sub-processors change", "not-applicable", "info",
                             "No privacy policy was found, so sub-processor notice commitments are not expected."))

    datareturn_hit = _hit(r"(?i)(return|provide|hand over|export)[^\n]{0,70}(your |the )?(data|records|content)[^\n]{0,90}(terminat|contract end|end of the|expir)", texts) \
        or _hit(r"(?i)(on|upon) terminat\w*[^\n]{0,90}(return|delete|provide)[^\n]{0,50}data", texts)
    if datareturn_hit:
        checks.append(_check("data-return-on-termination", "Customer data return/deletion on termination is stated", "pass", "info",
                             f"What happens to customer data at termination is described at {_ev(datareturn_hit)}.",
                             "", _ev(datareturn_hit)))
    elif privacy_page:
        checks.append(_check("data-return-on-termination", "Customer data return/deletion on termination is stated", "needs-review", "low",
                             "Nothing says whether customer data is returned or deleted when the contract ends — exit clauses are a standard enterprise procurement question.",
                             "State the termination handling: export window for the customer, then certified deletion, with timelines in days."))
    else:
        checks.append(_check("data-return-on-termination", "Customer data return/deletion on termination is stated", "not-applicable", "info",
                             "No privacy policy was found, so termination data handling is not expected."))

    license_file = next((n for n in sorted(root_names)
                         if n.startswith(("license", "licence", "copying"))), None)
    if license_file:
        checks.append(_check("license-file", "Project license file present", "pass", "info",
                             f"License file found at the project root: {license_file}.",
                             "", license_file))
    elif n_files:
        checks.append(_check("license-file", "Project license file present", "needs-review", "info",
                             "No LICENSE file at the project root. Proprietary products may not need one; code others are meant to reuse or redistribute usually does.",
                             "Decide the license intent for this code and add the matching LICENSE file if reuse or distribution is intended."))
    else:
        checks.append(_check("license-file", "Project license file present", "not-applicable", "info",
                             "No files were examined."))

    sec_file = next((r for r in rels if r.lower().endswith("security.txt")), None)
    sec_hit = _hit(_SECURITY_CONTACT, texts)
    if sec_file or sec_hit:
        where = sec_file or _ev(sec_hit)
        checks.append(_check("security-contact", "Security researchers can reach you", "pass", "info",
                             f"Security contact found ({where}).",
                             "", where if sec_file else _ev(sec_hit)))
    elif n_files:
        checks.append(_check("security-contact", "Security researchers can reach you", "issue", "low",
                             "No .well-known/security.txt and no security contact address found in the upload.",
                             "Publish /.well-known/security.txt with a monitored security contact address so researchers can report flaws privately.",
                             ""))
    else:
        checks.append(_check("security-contact", "Security researchers can reach you", "not-applicable", "info",
                             "No files were examined."))

    # 15. session replay masking ----------------------------------------------------
    if not replay_hit:
        checks.append(_check("session-replay-masking", "Session replay masks sensitive fields", "not-applicable", "info",
                             "No session-replay tool (Hotjar, FullStory, Smartlook, LogRocket, Clarity) was found."))
    else:
        mask_hit = _hit(r"(?i)mask", texts)
        if mask_hit:
            checks.append(_check("session-replay-masking", "Session replay masks sensitive fields", "pass", "info",
                                 f"Session replay loads at {replay_hit[0]}:{replay_hit[1]} and masking options appear at {mask_hit[0]}:{mask_hit[1]}.",
                                 "Verify passwords, payment fields and private messages are actually masked in recordings.",
                                 _ev(mask_hit)))
        else:
            checks.append(_check("session-replay-masking", "Session replay masks sensitive fields", "issue", "medium",
                                 f"Session replay loads at {replay_hit[0]}:{replay_hit[1]} but no masking options were found anywhere in the upload.",
                                 "Turn on input/form masking for password, payment and personal fields before recording real users.",
                                 _ev(replay_hit)))

    # 16. personal data sent to AI providers ------------------------------------------
    ai_hit = _hit(_AI_PROVIDER, texts)
    if not ai_hit:
        checks.append(_check("ai-data-sharing-review", "Personal data sent to AI models is minimised", "not-applicable", "info",
                             "No AI-model provider calls were found in this upload."))
    else:
        checks.append(_check("ai-data-sharing-review", "Personal data sent to AI models is minimised", "needs-review", "info",
                             f"AI provider usage found at {ai_hit[0]}:{ai_hit[1]}. Static analysis cannot see the provider's retention settings or what fields your prompts carry at runtime.",
                             "Send only the personal data the feature needs, strip identifiers where possible, and confirm the provider's data-retention/logging terms match your privacy policy.",
                             _ev(ai_hit)))

    checks.extend(_wave13_checks(texts, n_files))
    checks.extend(_wave23_legal_checks(texts))
    checks.extend(_wave24_legal_checks(texts))

    summary = dict(zeros)
    for item in checks:
        summary[item["status"]] = summary.get(item["status"], 0) + 1
    return {"available": True, "files_examined": n_files, "summary": summary, "checks": checks}

# --------------------------------------------------------------------------
# Wave 13: 45 additional lawyer-grade checks + 5 representation cross-checks.
# Specs are (mode, id, title, severity, trigger, good/bad pattern, na, issue,
# pass, remediation). 'gate' = the feature needs the good pattern present;
# 'bad' = the feature plus the bad pattern is the issue.
_W13_LEGAL_SPECS = [
    ('gate', 'consent-defaults-denied-enforced', 'Analytics consent defaults to denied before grant', 'medium', 'gtag\\s*\\(|dataLayer\\.push|googletagmanager', 'consent.{0,40}default|default.{0,20}denied|wait_for_update|waitForUpdate', 'No analytics tag manager call was found, so there is no consent default to enforce.', 'Analytics loads with no consent-default configuration found anywhere in the upload.', 'Consent-default configuration found at {ev}; tags stay off until grant when defaults are denied.', "Set consent defaults to 'denied' (with wait_for_update) so no tag fires before the visitor chooses."),
    ('gate', 'ads-pixels-gated', 'Advertising pixels wait for consent', 'medium', 'fbq\\s*\\(|ttq\\.|snaptr\\s*\\(|pintrk\\s*\\(', 'consent.{0,60}(grant|allow|accept)|gtag\\s*\\(\\s*[\'\\"]consent', 'No advertising pixel (Meta, TikTok, Snapchat, Pinterest) was found.', 'An advertising pixel loads at {ev} with no consent-gating code found anywhere in the upload.', 'Pixel found at {ev} and consent-gating code is present; verify the pixel truly waits for grant.', 'Gate every advertising pixel behind the same consent state as analytics; fire nothing before grant.'),
    ('gate', 'sms-optout-handled', 'SMS sends honour STOP / opt-out', 'medium', 'twilio|vonage|plivo|messagebird|Messages\\.create|sns.{0,30}(sms|publish)', '\\bstop\\b|opt[-\\s]?out|unsubscribe', 'No SMS sending code was found in this upload.', 'SMS sending code found at {ev} but no STOP/opt-out handling appears anywhere in the upload.', 'SMS code at {ev} and opt-out handling found at {ev2}.', 'Handle STOP/HELP keywords, keep suppression lists, and send only to numbers that consented.'),
    ('gate', 'push-settings-surface', 'Push notifications have a preferences surface', 'low', 'pushManager\\.subscribe|Notification\\.requestPermission|serviceWorker.*push', 'notification.{0,30}(setting|preference|opt)|push.{0,20}preference', 'No web-push subscription code was found.', 'Push subscription code at {ev} with no notification-preferences surface found.', 'Push code at {ev} and a preferences surface exists at {ev2}.', 'Give users a settings/offer toggle for push so consent is granular and revocable in-app.'),
    ('gate', 'biometric-consent-and-erasure', 'Biometric identifiers have explicit consent and erasure', 'high', 'fingerprint|face\\s?id|face\\s?recognition|touch\\s?id|biometric|FaceDetector', 'explicit consent|delete.{0,30}template|template.{0,30}(delet|eras)|retention.{0,30}biometric', 'No biometric capture (fingerprint/face) was found in this upload.', 'Biometric identifiers are handled at {ev} with no explicit-consent or template-erasure evidence found.', 'Biometric handling at {ev} with consent/erasure evidence at {ev2}.', 'Biometric templates need written explicit consent, a stated retention period, and a real deletion path (several US states impose penalties).'),
    ('gate', 'health-data-safeguards', 'Health data carries healthcare-grade safeguards', 'high', '\\bdiagnos\\w+|medical record|protected health|\\bPHI\\b|patient record|symptom\\w* tracked|health data', 'HIPAA|protected health information|business associate', 'No health/medical data handling was found.', 'Health data appears at {ev} with no HIPAA/PHI safeguards language found.', 'Health data at {ev}; safeguards language found at {ev2}.', 'Treat health data as highly sensitive: encryption, access logging, BAAs with vendors, and breach duties apply.'),
    ('gate', 'financial-advice-disclaimer', 'Advice features carry a not-advice disclaimer', 'medium', 'robo[-\\s]?advisor|investment advice|financial advice|portfolio recommendation|buy|sell recommendation', 'not financial advice|disclaimer|past performance|not.{0,20}investment advice', 'No investment/financial advice feature was found.', 'Advice-like features at {ev} with no disclaimer language found anywhere in the upload.', 'Advice features at {ev} and disclaimer language at {ev2}.', "Show a clear 'not financial advice' disclaimer and risk warnings wherever recommendations appear."),
    ('gate', 'gambling-responsible-play', 'Gambling features carry responsible-play safeguards', 'medium', '\\bbetting\\b|\\bcasino\\b|sportsbook|lottery|wager|gambl\\w+', 'responsible gambl|problem gambl|self[-\\s]?exclud|18\\+|21\\+|age.{0,20}(18|21)', 'No betting/gambling feature vocabulary was found.', 'Gambling-style features at {ev} with no responsible-play or age safeguards found.', 'Gambling features at {ev} and safeguards at {ev2}.', 'Gambling-adjacent products need age gates, self-exclusion/limits, and responsible-play messaging.'),
    ('gate', 'alcohol-age-statement', 'Alcohol sales state an age restriction', 'medium', '\\bliquor\\b|\\bspirits\\b|beer|wine|alcohol', '(21|18)\\+|years of age|legal drinking age|adults only', 'No alcohol product vocabulary was found.', 'Alcohol appears at {ev} with no age-restriction statement found anywhere in the upload.', 'Alcohol at {ev} and an age statement at {ev2}.', 'State the legal purchase age prominently and verify age before sale/delivery.'),
    ('gate', 'crypto-asset-risk-disclosure', 'Crypto features disclose volatility and loss risk', 'medium', 'staking|token sale|yield farm|crypto wallet|de[-\\s]?fi\\b|web3 wallet', 'volatile|risk of (loss|losing)|not insured|value can (fall|drop)|high risk', 'No crypto-asset feature vocabulary was found.', 'Crypto features at {ev} with no volatility/risk disclosure found.', 'Crypto features at {ev} and risk disclosure at {ev2}.', 'Disclose volatility, custody risk and the absence of deposit protection wherever users commit funds.'),
    ('gate', 'affiliate-disclosure-present', 'Affiliate links carry a disclosure', 'low', 'amzn\\.to|\\baffiliate\\b|earn.{0,20}commission|commission.{0,20}earn', 'affiliate.{0,30}disclos|may earn|earn.{0,20}commission|commission.{0,20}(disclos|earned)', 'No affiliate-link vocabulary was found.', 'Affiliate/comission handling at {ev} with no disclosure language found.', 'Affiliate handling at {ev} and disclosure language at {ev2}.', 'Disclose affiliate relationships clearly before the link (FTC endorsement rules apply in the US).'),
    ('gate', 'incentivised-reviews-labelled', 'Incentivised reviews are labelled as such', 'low', '(discount|reward|gift|free).{0,40}review|review.{0,30}(discount|reward|incentive|gift card)', 'disclos\\w*.{0,30}review|paid partnership|#ad\\b|incentivi[sz]ed review', 'No incentivised-review pattern was found.', 'Offers tied to reviews at {ev} with no labelling of incentivised reviews found.', 'Review incentives at {ev} and labelling language at {ev2}.', 'Label incentivised reviews and never condition rewards on positive sentiment.'),
    ('gate', 'precise-location-disclosure', 'Precise location use is disclosed', 'medium', 'watchPosition|getCurrentPosition|navigator\\.geolocation|CLLocationManager|didUpdateLocations', '(location|precise location).{0,50}(permission|shared|used for|kept|retention)|privacy.{0,30}location', 'No device-location APIs were found.', 'Location APIs at {ev} with no location-use disclosure found anywhere in the upload.', 'Location APIs at {ev} and disclosure language at {ev2}.', 'Explain why precise location is needed, how long fixes are kept, and who receives them.'),
    ('gate', 'call-recording-consent-notice', 'Call/conversation recording carries consent notice', 'high', 'record.{0,20}(call|conversation)|call recording|recordCall|startRecording|MediaRecorder', 'consent.{0,30}record|record\\w*.{0,30}consent|both parties|recording.{0,20}notice|you are being recorded', 'No call/conversation recording code was found.', 'Recording at {ev} with no consent-notice evidence found (two-party-consent states require it).', 'Recording at {ev} and consent-notice evidence at {ev2}.', 'Announce recording and capture consent before it starts; several jurisdictions require all-party consent.'),
    ('gate', 'targeted-ads-optout', 'Targeted advertising offers an opt-out', 'medium', 'adsbygoogle|admob|doubleclick|googlesyndication|amazon.?ads|taboola|outbrain', 'personalized ads.{0,30}(off|opt)|ad.{0,20}preference|opt.{0,20}(targeted|personalized) ads', 'No advertising delivery code was found.', 'Ad delivery at {ev} with no targeted-ad opt-out surface found.', 'Ad delivery at {ev} and an opt-out surface at {ev2}.', 'Offer a working opt-out of targeted advertising and honour browser signals (GPC) where required.'),
    ('gate', 'limit-sensitive-use-link', "Sensitive-data 'limit use' route for CA-style rights", 'medium', '\\bCCPA\\b|california (resident|consumer|privacy)|CPRA\\b', 'limit the use|limit my sensitive|sensitive.{0,30}limit', 'No California-style privacy vocabulary was found.', "California rights vocabulary at {ev} but no 'limit the use of my sensitive data' route found.", 'CA vocabulary at {ev} and a limit-use route at {ev2}.', "Provide the 'Limit the Use of My Sensitive Personal Information' link where CA rights are offered."),
    ('gate', 'captcha-accessible-alternative', 'Captcha has an accessibility alternative', 'low', 'captcha|recaptcha|hcaptcha|turnstile|challenges\\.cloudflare', 'audio challenge|alternative.{0,30}verif|accessib\\w*.{0,30}(captcha|challenge)', 'No captcha/human-check widget was found.', 'A captcha at {ev} with no accessible alternative (e.g. audio challenge) found.', 'Captcha at {ev} and an alternative at {ev2}.', 'Guaranteed automated bans harm disabled users; offer an accessible alternative verification path.'),
    ('gate', 'own-card-form-pci-scope', 'Card numbers are collected via hosted fields, not your form', 'high', 'card\\s?(number|no\\.?)|cc[-\\s]?number|expiry|cvv|cvc', 'stripe.{0,40}(iframe|elements|hosted)|braintree.{0,30}(hosted|transparent)|adyen.{0,30}(drop-?in|component)|square.{0,30}(web payments|hosted)', 'No card-number fields were found.', 'Card fields at {ev} with no hosted-fields/iframe provider found — collecting raw PAN pulls the whole PCI scope onto you.', 'Card fields at {ev} and hosted-fields evidence at {ev2}.', 'Never touch raw card numbers: use hosted fields/Elements so PANs go straight to the PCI provider.'),
    ('gate', 'dpo-designated', 'A data protection officer is identifiable for EU audiences', 'medium', '\\bGDPR\\b', 'data protection officer|\\bDPO\\b', 'No GDPR vocabulary was found, so DPO duties are not evidenced either way.', 'GDPR is invoked at {ev} but no data protection officer/contact is named anywhere in the upload.', 'GDPR at {ev} and a DPO named at {ev2}.', 'Where GDPR applies, name the DPO (or explain why none is required) with a reachable contact.'),
    ('gate', 'eu-representative-named', 'EU representative named where GDPR requires one', 'medium', '\\bGDPR\\b', '(eu|european).{0,40}representative|article 27|representative.{0,30}(eu|european union)', 'No GDPR vocabulary was found.', 'GDPR invoked at {ev} with no EU representative (Art. 27) evidence found.', 'GDPR at {ev} and EU-representative evidence at {ev2}.', 'Non-EU controllers targeting EU users may need an Art. 27 representative — name one if so.'),
    ('gate', 'student-education-records', 'Student/education data handled under education-privacy rules', 'medium', '\\bstudents?\\b|classroom|teacher dashboard|school account', 'FERPA|education records|student privacy|education privacy', 'No student/school context was found.', 'Student context at {ev} with no FERPA/education-records safeguards language found.', 'Student context at {ev} and safeguards at {ev2}.', 'Education records (FERPA/COPPA/KOSA-style duties vary) need minimisation and school-contract controls.'),
    ('gate', 'terms-effective-date-stated', 'Terms state an effective / last-updated date', 'low', 'terms of (service|use)', 'effective date|last (updated|revised|modified)|terms.{0,30}version', 'No terms document vocabulary was found.', 'Terms are referenced at {ev} but no effective/last-updated date appears anywhere in the upload.', 'Terms at {ev} and a date/version marker at {ev2}.', 'Date every terms version so users (and you) can prove which version was accepted when.'),
    ('gate', 'severability-clause-present', 'Terms include a severability clause', 'low', 'terms of (service|use)', 'severab', 'No terms vocabulary was found.', 'Terms referenced at {ev} with no severability clause found.', 'Terms at {ev} and a severability clause at {ev2}.', 'Add a severability clause so one bad term does not sink the whole agreement.'),
    ('gate', 'security-txt-published', 'Well-known security contact file is published', 'low', 'security (page|policy|contact|report)|report.{0,20}vulnerab|responsible disclosure', 'well-known/security|security\\.txt', 'No security-reporting surface was found.', 'A security/reporting surface exists at {ev} but no security.txt (RFC 9116) file/content was found.', 'Security surface at {ev} and security.txt evidence at {ev2}.', 'Publish /.well-known/security.txt with a monitored contact and policy link.'),
    ('gate', 'license-scanning-in-ci', 'Third-party licence scanning runs in CI', 'low', '(?m)^\\s*name\\s*:.*|package\\.json|requirements\\.txt|go\\.mod|Gemfile', 'license[-\\s]?(checker|scan|audit)|fossa|scancode|licensee|reuse lint|clarity\\(', 'No dependency manifests were found to scan.', 'Dependency manifests exist but no licence-scanning step (license-checker/FOSSA/ScanCode) was found.', 'Licence-scanning evidence found at {ev}.', 'Scan dependency licences in CI so copyleft surprises surface before release, not after.'),
    ('gate', 'ugc-moderation-tools', 'User content has report/moderation tooling', 'medium', '\\bupload\\w*\\b|\\bcomment\\w*\\b|user[-\\s]?generated|post.{0,20}content|publish.{0,20}content', 'report.{0,30}(content|post|comment|user)|moderation|flag.{0,20}(content|post)|block user', 'No user-content surface (upload/comment/post) was found.', 'User-content surface at {ev} with no report/moderation/block tooling found anywhere in the upload.', 'User content at {ev} and moderation tooling at {ev2}.', 'Ship report/block/moderation tooling with every UGC surface; platforms carry liability for what they host.'),
    ('gate', 'report-and-block-tools', 'Messaging surfaces offer report and block', 'medium', '\\bchat\\b|direct message|messaging|inbox', 'block (user|account|sender)|report (user|message|account|conversation)', 'No messaging surface was found.', 'Messaging at {ev} with no report/block controls found.', 'Messaging at {ev} and safety controls at {ev2}.', 'Every chat surface needs working block + report paths, reachable in two taps.'),
    ('gate', 'trial-end-reminder', 'Free trials remind before they convert to paid', 'medium', 'free trial|trial period|trial ends', 'remind\\w*.{0,50}(trial|ends|before)|before your trial|trial (will|is about to) end|we.{0,20}(email|notify|remind).{0,30}(trial|before)', 'No free-trial flow was found.', 'Free-trial flow at {ev} with no pre-conversion reminder found (auto-charge duties require warning).', 'Trial flow at {ev} and reminder evidence at {ev2}.', 'Remind users before a trial converts and make cancelling as easy as starting.'),
    ('gate', 'trial-card-requirement-disclosed', 'Free trial states whether a card is required', 'medium', 'free trial|trial period', 'no card required|card required|credit card.{0,30}(required|needed|not)|without a card', 'No free-trial flow was found.', 'Free-trial flow at {ev} states nowhere whether a payment card is required.', 'Trial flow at {ev} and card-requirement disclosure at {ev2}.', 'Disclose up-front whether the trial needs a card; surprise card walls are a top complaint pattern.'),
    ('gate', 'renewal-price-notice', 'Renewals disclose the renewal price before charging', 'medium', 'auto[-\\s]?renew|recurring billing|subscription renews|renews automatically', 'renew\\w*.{0,50}(price|charged|charge|cost)|charged.{0,40}renew|renewal (price|charge|amount)', 'No auto-renewal flow was found.', 'Auto-renewal at {ev} with no renewal-price disclosure found.', 'Auto-renewal at {ev} and renewal-price language at {ev2}.', 'Show the renewal price and date before the first charge and before every renewal.'),
    ('gate', 'dynamic-pricing-disclosed', 'Demand-based pricing changes are disclosed', 'low', 'surge pricing|dynamic pricing|demand[-\\s]?based pric|prices? (may|can|will) change', '(disclos|notic)\\w*.{0,40}pric|pric\\w*.{0,40}(disclos|notic|upfront)', 'No dynamic/surge pricing vocabulary was found.', 'Dynamic pricing at {ev} with no disclosure/upfront-notice language found.', 'Dynamic pricing at {ev} and disclosure language at {ev2}.', 'Tell users when prices change with demand, before they commit.'),
    ('gate', 'instant-access-withdrawal-waiver', 'Instant digital access addresses withdrawal rights', 'medium', 'immediate access|instant access|download.{0,20}immediately|access starts (now|immediately)', 'waiv\\w*.{0,40}withdraw|withdrawal.{0,30}(waiv|forfeit|lose)|forfeit.{0,30}withdraw|no right of withdrawal', 'No instant-access digital delivery was found.', 'Instant access at {ev} with no withdrawal-waiver acknowledgement found (EU consumer rules need one).', 'Instant access at {ev} and waiver language at {ev2}.', 'For instant digital delivery, obtain an explicit waiver acknowledgement or honour the withdrawal right.'),
    ('gate', 'vat-gst-invoicing', 'Invoicing handles VAT/GST identifiers', 'low', '\\binvoice\\b|billing address|tax (id|number|identification)', '\\bVAT\\b|\\bGST\\b|tax identification|reverse charge', 'No invoicing surface was found.', 'Invoicing at {ev} with no VAT/GST handling found.', 'Invoicing at {ev} and tax-identifier handling at {ev2}.', 'Collect and validate VAT/GST IDs on invoices; cross-border B2B needs reverse-charge handling.'),
    ('gate', 'warranty-duration-stated', 'Warranty length is stated where warranties are sold', 'low', '\\bwarranty\\b', '(\\d+\\s*(year|month|day)s?.{0,30}warranty|limited warranty|lifetime warranty|warranty.{0,30}(\\d+\\s*(year|month|day)|limited))', 'No warranty vocabulary was found.', 'Warranties mentioned at {ev} with no duration/limited scope stated.', 'Warranty at {ev} and duration/scope at {ev2}.', 'State warranty duration and scope wherever a warranty is promised.'),
    ('gate', 'refund-window-specific', 'Refund policy names a specific window', 'low', '\\brefund\\w*\\b', '\\d+\\s*-?\\s*days|thirty days|14[-\\s]day|30[-\\s]day', 'No refund vocabulary was found.', 'Refunds referenced at {ev} but no specific day-count window found anywhere.', 'Refunds at {ev} and a specific window at {ev2}.', "Name the exact refund window (e.g. 30 days) instead of 'contact us'."),
    ('gate', 'review-integrity-verified', 'Reviews show verification/integrity safeguards', 'low', 'customer reviews|testimonials|star rating|leave a review', 'verified (buyer|purchase|review)|review policy|incentivi[sz]ed.{0,20}review|review.{0,20}guideline', 'No reviews/testimonials surface was found.', 'Reviews at {ev} with no verification or review-integrity policy found.', 'Reviews at {ev} and integrity safeguards at {ev2}.', 'Mark verified purchases and publish how reviews are collected/moderated.'),
    ('gate', 'limit-location-sale', 'Location data is excluded from sale/share', 'medium', 'precise location|location data|geolocation data', '(do not|never|not).{0,30}(sell|share).{0,30}location|location.{0,30}(do not sell|opt[-\\s]?out|never sold)|opt[-\\s]?out.{0,30}location', 'No location-data handling was found.', 'Location data at {ev} with no sale/share exclusion or opt-out found.', 'Location data at {ev} and sale/opt-out language at {ev2}.', 'Location traces are sold by default in the data economy — explicitly exclude them and offer opt-out.'),
    ('gate', 'applicant-data-handling', 'Applicant/candidate data has stated handling', 'low', 'job application|applicant|careers|apply now|send your resume|upload.{0,20}resume', 'applicant.{0,40}(data|privacy|retention)|candidate.{0,30}(data|privacy)|retention.{0,30}application', 'No hiring/application surface was found.', 'Application surface at {ev} with no applicant-data handling language found.', 'Applications at {ev} and applicant-data language at {ev2}.', 'State what happens to résumés: retention period, who sees them, and deletion on request.'),
    ('bad', 'confirmshaming-free-copy', 'Cancellation/decline copy avoids confirmshaming', 'low', 'unsubscribe|cancel (subscription|plan|account|membership)|decline', "no[,.]?\\s*i (don'?t|dont|hate|prefer not)|i hate (saving|money|deals)|are you sure you want to (leave|quit|miss)|we'?ll miss you|you'?ll regret|miss out forever", 'No cancellation/decline surface was found.', 'Shame-based decline copy found at {ev} — regulators treat this as a dark pattern.', 'Decline surfaces at {ev} with no shame copy detected.', "Make decline copy neutral and honest ('No thanks'), never insulting the user's choice."),
    ('bad', 'arbitration-clause-review', 'Arbitration clauses flagged for legal review', 'medium', 'terms of (service|use)|binding arbitration', 'binding arbitration|arbitration.{0,40}(class|waiv)|waiv\\w*.{0,30}class action|class action.{0,20}waiv', 'No terms/arbitration vocabulary was found.', 'Arbitration/class-waiver language at {ev} — enforceability varies and needs counsel review.', 'Terms vocabulary at {ev} with no arbitration/class-waiver language detected.', 'Have counsel review arbitration and class-action waivers for enforceability in your markets.'),
    ('bad', 'unilateral-change-clause-flag', 'Unilateral change-of-terms clauses flagged', 'low', 'terms of (service|use)', '(may|can|right to) (change|modify|update).{0,40}(terms|service|pricing).{0,40}(at any time|without notice)|at any time.{0,30}without (notice|telling)', 'No terms vocabulary was found.', "One-sided change rights at {ev} ('change at any time without notice') — flag for counsel.", 'Terms at {ev} with no no-notice unilateral-change language detected.', 'Reserve change rights only with advance notice and a termination option for existing users.'),
    ('bad', 'indemnity-clause-scope', 'User indemnities flagged for scope review', 'low', 'terms of (service|use)', 'you (agree to )?indemnif|indemnify (us|the company)|hold (us )?harmless', 'No terms vocabulary was found.', 'User-indemnity language at {ev} — scope against consumers needs counsel review.', 'Terms at {ev} with no user-indemnity language detected.', 'Consumer indemnities are often unenforceable; narrow them and have counsel review.'),
    ('bad', 'exclusive-forum-selection', 'Exclusive forum/jurisdiction clauses flagged', 'low', 'terms of (service|use)', 'exclusive jurisdiction|exclusive venue|consent.{0,30}jurisdiction|courts of', 'No terms vocabulary was found.', 'Exclusive forum language at {ev} — forcing distant courts on consumers draws regulator attention.', 'Terms at {ev} with no exclusive-forum language detected.', 'Avoid exclusive distant forums for consumer contracts; flag for counsel.'),
    ('bad', 'unsubstantiated-superlative-claims', 'Superlative marketing claims need substantiation', 'low', '#1 rated|best[-\\s]?in[-\\s]?class|guaranteed results|clinically proven|guaranteed to|up to \\d+%\\s*(more|better|faster|cheaper)|industry[-\\s]?leading', '#1 rated|best[-\\s]?in[-\\s]?class|guaranteed results|clinically proven|guaranteed to|up to \\d+%\\s*(more|better|faster|cheaper)|industry[-\\s]?leading', 'No superlative marketing claims were found.', 'Superlative claim at {ev} — advertising law requires substantiation on file for claims like this.', 'Marketing claim at {ev} noted; keep substantiation evidence ready for any superlative used.', 'Keep a substantiation file for every quantified/superlative claim, or soften the claim.'),
    ('bad', 'fake-urgency-countdowns', 'Urgency/countdown claims reviewed for honesty', 'low', '(sale|offer).{0,30}(ends|expires)|only \\d+ (left|remaining)|hurry|limited time', '(sale|offer).{0,30}(ends|expires)|only \\d+ (left|remaining)|hurry|limited time', 'No urgency marketing was found.', 'Urgency claim at {ev} — fake countdowns/stock warnings are an enforced dark pattern in many jurisdictions.', 'Urgency copy at {ev}; ensure timers and stock counts reflect reality.', 'Only show countdowns and low-stock warnings that are literally true.'),
]


def _wave13_checks(texts: dict[str, str], n_files: int) -> list[dict]:
    """Run the wave-13 clause checks plus the representation cross-checks."""
    out: list[dict] = []
    for mode, cid, title, sev, trig, pat, na, issue, ok, rem in _W13_LEGAL_SPECS:
        trig_hit = _hit(trig, texts)
        if not trig_hit:
            out.append(_check(cid, title, "not-applicable", "info", na))
            continue
        pat_hit = _hit(pat, texts)
        if mode == "gate" and pat_hit:
            ev = _ev(pat_hit)
            detail = ok.replace("{ev2}", ev).replace("{ev}", _ev(trig_hit))
            out.append(_check(cid, title, "pass", "info", detail, "", ev))
        elif mode == "bad" and not pat_hit:
            ev = _ev(trig_hit)
            detail = ok.replace("{ev2}", ev).replace("{ev}", ev)
            out.append(_check(cid, title, "pass", "info", detail, "", ev))
        else:
            ev = _ev(pat_hit or trig_hit)
            detail = issue.replace("{ev2}", ev).replace("{ev}", ev)
            out.append(_check(cid, title, "issue", sev, detail, rem, ev))
    out.extend(_wave13_consistency(texts, n_files))
    return out


def _wave13_consistency(texts: dict[str, str], n_files: int) -> list[dict]:
    """Lawyer-style cross-checks: do the product's own representations match
    what the code actually does? A policy that promises X while the code does
    Y is the core of most privacy enforcement actions."""
    out: list[dict] = []

    def add(cid, title, status, sev, detail, rem="", ev=""):
        out.append(_check(cid, title, status, sev, detail, rem, ev))

    # 1. "we never sell your data" vs advertising/sale plumbing
    claim = _hit(r"never sell|do not sell your|don't sell your|we sell no data|not for sale", texts)
    sale = _hit(r"adsbygoogle|doubleclick|taboola|outbrain|fbq\s*\(|ttq\.|data broker|sell.{0,30}personal information", texts)
    if claim and sale:
        add("consistency-no-sale-claim", "No-sale promise matches the ad stack", "issue", "high",
            f"Privacy copy promises never selling data ({_ev(claim)}) while advertising/sale plumbing loads at {_ev(sale)} - representations and reality conflict.",
            "Align the promise with the ad stack: remove sale plumbing or rewrite the claim with counsel.", _ev(sale))
    elif claim:
        add("consistency-no-sale-claim", "No-sale promise matches the ad stack", "pass", "info",
            f"Privacy copy promises not selling data ({_ev(claim)}) and no sale/ad plumbing was found in {n_files} file(s).", "", _ev(claim))
    else:
        add("consistency-no-sale-claim", "No-sale promise matches the ad stack", "not-applicable", "info",
            "No no-sale representation was found in the upload, so there is nothing to cross-check.")

    # 2. deletion rights promised vs a deletion path in code
    claim = _hit(r"delete your (account|data)|right to erasure|right to be forgotten|request deletion", texts)
    path = _hit(r"deleteAccount|delete.?account|account.?deletion|DELETE.{0,30}(users|account)|erase.?account", texts)
    if claim and not path:
        add("consistency-deletion-path", "Deletion rights have a working code path", "issue", "medium",
            f"Deletion/erasure rights are promised ({_ev(claim)}) but no account-deletion code path was found in {n_files} file(s).",
            "Build the self-service deletion path the policy promises, or narrow the promise with counsel.", _ev(claim))
    elif claim and path:
        add("consistency-deletion-path", "Deletion rights have a working code path", "pass", "info",
            f"Deletion rights promised ({_ev(claim)}) and a deletion code path exists at {_ev(path)}.", "", _ev(path))
    else:
        add("consistency-deletion-path", "Deletion rights have a working code path", "not-applicable", "info",
            "No deletion-rights representation was found to cross-check.")

    # 3. "we do not track" vs trackers present
    claim = _hit(r"do not track you|we don't track|no tracking|never track", texts)
    track = _hit(r"gtag\s*\(|googletagmanager|fbq\s*\(|hotjar|fullstory|mixpanel|segment\.com|amplitude", texts)
    if claim and track:
        add("consistency-no-tracking-claim", '"We do not track" claim vs reality', "issue", "high",
            f"Copy claims no tracking ({_ev(claim)}) while trackers load at {_ev(track)}.",
            "Remove the claim or the trackers - a false 'we do not track' is a textbook deceptive-practice exhibit.", _ev(track))
    elif claim:
        add("consistency-no-tracking-claim", '"We do not track" claim vs reality', "pass", "info",
            f"No-tracking claim at {_ev(claim)} and no tracker found in {n_files} file(s).", "", _ev(claim))
    else:
        add("consistency-no-tracking-claim", '"We do not track" claim vs reality', "not-applicable", "info",
            "No no-tracking representation was found to cross-check.")

    # 4. end-to-end/encryption claims vs plaintext client storage of secrets
    claim = _hit(r"end-to-end encrypt|end to end encrypt|encrypted end-to-end|zero knowledge", texts)
    plain = _hit(r"localStorage\.setItem\([^)]*(token|password|secret|key)|sessionStorage\.setItem\([^)]*(token|password)", texts)
    if claim and plain:
        add("consistency-e2e-claim", "Encryption claims match secret storage", "issue", "medium",
            f"End-to-end/zero-knowledge encryption is claimed ({_ev(claim)}) while secret material is written to browser storage at {_ev(plain)}.",
            "Keep tokens out of localStorage (HttpOnly cookies) and make sure sync/keys cannot invalidate the claim.", _ev(plain))
    elif claim:
        add("consistency-e2e-claim", "Encryption claims match secret storage", "pass", "info",
            f"Encryption claim at {_ev(claim)} and no secret-in-web-storage pattern found in {n_files} file(s).", "", _ev(claim))
    else:
        add("consistency-e2e-claim", "Encryption claims match secret storage", "not-applicable", "info",
            "No end-to-end/zero-knowledge claim was found to cross-check.")

    # 5. "only essential cookies" vs non-essential trackers
    claim = _hit(r"(only|strictly) (essential|necessary) cookies|essential cookies only|no (non-essential|marketing) cookies", texts)
    track = _hit(r"gtag\s*\(|fbq\s*\(|ttq\.|hotjar|fullstory|clarity\.ms|analytics", texts)
    if claim and track:
        add("consistency-essential-cookies-claim", '"Essential-only cookies" claim vs reality', "issue", "medium",
            f"Copy limits cookies to essential-only ({_ev(claim)}) while analytics/marketing trackers load at {_ev(track)}.",
            "Either drop the non-essential tags or describe them honestly in the cookie notice.", _ev(track))
    elif claim:
        add("consistency-essential-cookies-claim", '"Essential-only cookies" claim vs reality', "pass", "info",
            f"Essential-only claim at {_ev(claim)} and no analytics/marketing tracker found in {n_files} file(s).", "", _ev(claim))
    else:
        add("consistency-essential-cookies-claim", '"Essential-only cookies" claim vs reality', "not-applicable", "info",
            "No essential-only cookies representation was found to cross-check.")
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


def _wave23_legal_checks(texts):
    """Wave 23: processors disclosure, AI-use disclosure, terms dating —
    three user-facing legal facets no existing check covered. Each emits
    exactly one verdict per review (so check_count stays truthful)."""
    out = []

    def find(pat):
        rx = re.compile(pat, re.I)
        for rel in sorted(texts):
            txt = texts[rel] or ""
            m = rx.search(txt)
            if m:
                return rel, txt.count("\n", 0, m.start()) + 1
        return None

    def any_hit(pat):
        return find(pat) is not None

    tracker = find(r"gtag\s*\(|googletagmanager|connect\.facebook\.net|fbq\s*\(|segment\.(?:com|io)|hotjar|mixpanel|amplitude\.com|matomo|clarity\.ms|fullstory")
    disclosed = any_hit(r"sub-?processors?|third[- ]party (?:processors|services|providers)|data processors|service providers")
    if tracker and not disclosed:
        out.append(_check("legal-processors-undisclosed", "Tracking tools used without a processors disclosure", "issue", "medium",
            f"Tracking/analytics tooling was found at {tracker[0]}:{tracker[1]}, but nothing in the upload discloses third-party processors/subprocessors. Users cannot tell who else receives their data.",
            "Name every analytics/advertising vendor in a processors list in the privacy policy.", f"{tracker[0]}:{tracker[1]}"))
    elif tracker:
        out.append(_check("legal-processors-undisclosed", "Tracking tools used without a processors disclosure", "pass", "info",
            "Tracking tooling was found and a processors disclosure exists in the upload.", "", f"{tracker[0]}:{tracker[1]}"))
    else:
        out.append(_check("legal-processors-undisclosed", "Tracking tools used without a processors disclosure", "not-applicable", "info",
            "No tracking/analytics tooling was found in this upload."))
    doc_hit = find(r"terms of (?:service|use)|privacy policy")
    dating = any_hit(r"last updated|effective date|last revised")
    if doc_hit and not dating:
        out.append(_check("legal-terms-undated", "Legal pages carry no date", "needs-review", "low",
            f"Legal text was found (first at {doc_hit[0]}:{doc_hit[1]}) but no last-updated/effective date appears anywhere. Users and regulators cannot tell whether the terms they agreed to are current.",
            "Add a visible last-updated date to the terms and privacy policy and bump it on every change.", f"{doc_hit[0]}:{doc_hit[1]}"))
    elif doc_hit:
        out.append(_check("legal-terms-undated", "Legal pages carry no date", "pass", "info",
            "Legal text was found and a last-updated/effective date exists.", "", f"{doc_hit[0]}:{doc_hit[1]}"))
    else:
        out.append(_check("legal-terms-undated", "Legal pages carry no date", "not-applicable", "info",
            "No terms/privacy text was found in this upload to date."))
    ai_hit = find(r"openai|anthropic|@google/genai|google\.generativeai|langchain|gpt-4|claude-3|chatbot")
    ai_disc = any_hit(r"artificial intelligence|ai[- ]generated|automated (?:decision|processing)|powered by ai|chat with (?:our|the) (?:ai|bot)")
    if ai_hit and not ai_disc:
        out.append(_check("legal-ai-undisclosed", "AI use is not disclosed to users", "needs-review", "low",
            f"AI provider/chatbot usage was found at {ai_hit[0]}:{ai_hit[1]}, but nothing tells users an AI system is involved. Transparency duties for AI chatbots and generated content are arriving in several jurisdictions.",
            "Disclose AI involvement where users interact with it (chat label, AI-content notice) and cover it in the terms.", f"{ai_hit[0]}:{ai_hit[1]}"))
    elif ai_hit:
        out.append(_check("legal-ai-undisclosed", "AI use is not disclosed to users", "pass", "info",
            "AI usage was found and an AI disclosure exists in the upload.", "", f"{ai_hit[0]}:{ai_hit[1]}"))
    else:
        out.append(_check("legal-ai-undisclosed", "AI use is not disclosed to users", "not-applicable", "info",
            "No AI provider or chatbot usage was found in this upload."))
    return out


def _wave24_legal_checks(texts):
    """Wave 24: retention period + user-rights channel. Exactly one verdict
    each per review so check_count() stays truthful."""
    out = []

    def find(pat):
        rx = re.compile(pat, re.I)
        for rel in sorted(texts):
            txt = texts[rel] or ""
            m = rx.search(txt)
            if m:
                return rel, txt.count("\n", 0, m.start()) + 1
        return None

    personal = find(r"sign[ -]?up|create (?:an )?account|register|newsletter|upload your|contact form|subscribe")
    retention = find(r"retention|delete(?:d)? after|keep(?:ing)? (?:your|the) data for|stored for|erase after|retained for")
    if not personal:
        out.append(_check("legal-retention-period", "A data retention period is stated", "not-applicable", "info",
            "No personal-data collection was found in this upload."))
    elif retention:
        out.append(_check("legal-retention-period", "A data retention period is stated", "pass", "info",
            f"A retention/deletion period is mentioned (first at {retention[0]}:{retention[1]}).", "", f"{retention[0]}:{retention[1]}"))
    else:
        out.append(_check("legal-retention-period", "A data retention period is stated", "issue", "medium",
            f"Personal data is collected (first signal at {personal[0]}:{personal[1]}) but no retention period or deletion timeframe is stated anywhere. Keeping data indefinitely is a compliance risk and a trust problem.",
            "State how long each category of personal data is kept and when it is deleted.", f"{personal[0]}:{personal[1]}"))
    rights = find(r"your rights|right to access|request (?:deletion|erasure|access)|delete your (?:data|account)|export your data|data portability|exercise your")
    if not personal:
        out.append(_check("legal-rights-channel", "Users can exercise their data rights", "not-applicable", "info",
            "No personal-data collection was found in this upload."))
    elif rights:
        out.append(_check("legal-rights-channel", "Users can exercise their data rights", "pass", "info",
            f"A route for exercising data rights is described (first at {rights[0]}:{rights[1]}).", "", f"{rights[0]}:{rights[1]}"))
    else:
        out.append(_check("legal-rights-channel", "Users can exercise their data rights", "needs-review", "low",
            f"Personal data is collected (first signal at {personal[0]}:{personal[1]}) but no access/deletion/export route for users was found. Privacy law expects a usable channel, not just a policy paragraph.",
            "Describe how users request access, correction, export and deletion — and honour it.", f"{personal[0]}:{personal[1]}"))
    return out
