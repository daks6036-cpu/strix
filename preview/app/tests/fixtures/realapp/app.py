"""Fixture: a small stdlib WSGI shop used to exercise every review lane.

Deliberately flawed (this is test data): SQL injection in search/login,
reflected XSS, path traversal, an unauthenticated /admin page, open
redirect, mass assignment on user creation, verbose errors and a
flag-less session cookie. Clause/Pixel/Loop/Patch also have things to find.
"""
import html
import json
import os
import sqlite3
import traceback
from urllib.parse import parse_qs

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shop.db")


def _db():
    conn = sqlite3.connect(DB)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)"
    )
    if conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        conn.executemany(
            "INSERT INTO products (name, price) VALUES (?, ?)",
            [("Notebook", 4.5), ("Pen", 1.2), ("Mug", 8.0)],
        )
    conn.commit()
    return conn


def _respond(start_response, status, body, ctype="text/html; charset=utf-8", extra=()):
    data = body.encode("utf-8", "replace")
    headers = [("Content-Type", ctype), ("Content-Length", str(len(data)))] + list(extra)
    start_response(status, headers)
    return [data]


def application(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/")
    query = {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", "")).items()}
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    raw = environ["wsgi.input"].read(length).decode("utf-8", "replace") if length else ""
    try:
        if path == "/" and method == "GET":
            conn = _db()
            rows = conn.execute("SELECT name FROM products").fetchall()
            items = "".join(f"<li>{html.escape(r[0])}</li>" for r in rows)
            body = (
                "<html><head><title>Fixture Shop</title></head><body>"
                "<h1>Fixture Shop</h1><ul>" + items + "</ul>"
                '<form action="/search"><input name="q"></form>'
                "</body></html>"
            )
            return _respond(start_response, "200 OK", body,
                            extra=[("Set-Cookie", "session=abc123; Path=/")])
        if path == "/search" and method == "GET":
            q = query.get("q", "")
            conn = _db()
            # VULNERABLE: string-built SQL + unescaped reflection.
            rows = conn.execute(
                "SELECT name FROM products WHERE name LIKE '%" + q + "%'"
            ).fetchall()
            found = "".join(f"<li>{r[0]}</li>" for r in rows)
            return _respond(start_response, "200 OK",
                            f"<html><body><p>Results for {q}:</p><ul>{found}</ul></body></html>")
        if path == "/files" and method == "GET":
            target = query.get("path", "index.html")
            # VULNERABLE: unsanitised path joined to the app directory.
            full = os.path.join(os.path.dirname(os.path.abspath(__file__)), target)
            with open(full, encoding="utf-8", errors="replace") as fh:
                return _respond(start_response, "200 OK", fh.read(), "text/plain")
        if path == "/admin" and method == "GET":
            # VULNERABLE: sensitive page with no authentication check at all.
            conn = _db()
            users = conn.execute("SELECT id, name, role FROM users").fetchall()
            listing = "".join(f"<li>{u[0]} {u[1]} ({u[2]})</li>" for u in users)
            return _respond(start_response, "200 OK",
                            f"<html><body><h1>Admin</h1><ul>{listing}</ul></body></html>")
        if path == "/redirect" and method == "GET":
            # VULNERABLE: caller-controlled redirect target.
            dest = query.get("next", "/")
            return _respond(start_response, "302 Found", "",
                            extra=[("Location", dest)])
        if path == "/login" and method == "POST":
            form = {k: v[0] for k, v in parse_qs(raw).items()}
            conn = _db()
            conn.execute(
                "INSERT OR IGNORE INTO users (name, role) VALUES ('demo', 'user')"
            )
            conn.commit()
            user = form.get("user", "")
            pw = form.get("pass", "")
            # VULNERABLE: string-built auth query.
            row = conn.execute(
                "SELECT id FROM users WHERE name = '" + user + "' AND role = '" + pw + "'"
            ).fetchone()
            if row:
                return _respond(start_response, "200 OK", "<p>Welcome back!</p>")
            return _respond(start_response, "401 Unauthorized", "<p>Login failed</p>")
        if path == "/api/users" and method == "POST":
            try:
                data = json.loads(raw or "{}")
            except Exception:
                data = {}
            conn = _db()
            # VULNERABLE: mass assignment — role taken straight from the body.
            cur = conn.execute(
                "INSERT INTO users (name, role) VALUES (?, ?)",
                (str(data.get("name", "anon")), str(data.get("role", "user"))),
            )
            conn.commit()
            return _respond(start_response, "201 Created",
                            json.dumps({"id": cur.lastrowid, "role": data.get("role", "user")}),
                            "application/json")
        if path.startswith("/item/") and method == "GET":
            item_id = path.rsplit("/", 1)[-1]
            conn = _db()
            # VULNERABLE: string-built SQL on the id segment.
            row = conn.execute(
                "SELECT name, price FROM products WHERE id = " + item_id
            ).fetchone()
            if not row:
                return _respond(start_response, "404 Not Found", "<p>Not found</p>")
            return _respond(start_response, "200 OK", f"<p>{row[0]} — {row[1]}</p>")
        return _respond(start_response, "404 Not Found", "<p>Not found</p>")
    except Exception:  # verbose errors leak internals to any caller
        return _respond(start_response, "500 Internal Server Error",
                        "<pre>" + traceback.format_exc() + "</pre>", "text/plain")
