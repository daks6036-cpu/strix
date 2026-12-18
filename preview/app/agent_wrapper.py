#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Smartoai.code agent wrapper - turn any command line agent into an HTTP URL.

Some agent tools do not have a clean non-interactive mode, or they run on a
different machine. This small stdlib server wraps one command and gives it a
URL. Add that URL in Smartoai.code as a Custom connector (HTTP) with the same key.

Example:

    python3 agent_wrapper.py \
        --command claude \
        --args '["-p","{prompt}","--output-format","text","--permission-mode","acceptEdits"]' \
        --key-env ANTHROPIC_API_KEY \
        --key YOUR_CONNECTOR_KEY

It prints a URL such as http://127.0.0.1:8765/run. Put the same key in Smartoai.code.
The wrapper starts the command with no shell, in the source folder that Smartoai.code
sends, and returns the output as JSON.

Honest limits: the wrapper itself does not know the agent. It only starts the
command you give it. Keep it on localhost or behind HTTPS, because anyone with
the URL and the key can run the command.
"""

from __future__ import annotations

from envcompat import env_value

import argparse
import hmac
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_OUTPUT = 60_000
MAX_BODY = 1_000_000


def clip(text: str, limit: int = MAX_OUTPUT) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... {len(text) - limit} more character(s) were cut."


def parse_args(value: str) -> list[str]:
    text = str(value or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise SystemExit(f"--args looks like JSON but is not valid: {exc}")
        if not isinstance(data, list):
            raise SystemExit("--args must be a JSON list or a command line string.")
        return [str(item) for item in data]
    try:
        return shlex.split(text)
    except ValueError as exc:
        raise SystemExit(f"--args is not valid: {exc}")


def parse_env(values: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in values or []:
        key, sep, val = raw.partition("=")
        key = key.strip()
        if not sep or not key or not key.replace("_", "").isalnum():
            raise SystemExit(f"--env must look like NAME=value, got: {raw[:40]}")
        out[key] = val
    return out


def kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:  # noqa: BLE001
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    time.sleep(0.3)
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:  # noqa: BLE001
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass


def make_handler(config: dict):
    key_bytes = config["key"].encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        server_version = "Smartoai.codeAgentWrapper/1.0"

        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            pass

        def _json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            raw = self.headers.get("Authorization") or ""
            token = raw[7:].strip() if raw.lower().startswith("bearer ") else ""
            if not token:
                token = (self.headers.get("X-API-Key") or "").strip()
            return bool(token) and hmac.compare_digest(token.encode("utf-8"), key_bytes)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?")[0] not in {"/", "/health", "/run"}:
                self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Use POST /run."})
                return
            self._json(HTTPStatus.OK, {
                "ok": True, "service": "smartoai-agent-wrapper",
                "command": Path(config["command"]).name, "method": "POST", "path": "/run",
            })

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?")[0] not in {"/", "/run"}:
                self._json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Use POST /run."})
                return
            if not self._authorized():
                self._json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Bad or missing API key."})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY:
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Send a JSON body with a prompt."})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "The body must be valid JSON."})
                return
            if not isinstance(body, dict):
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "The body must be a JSON object."})
                return
            prompt = str(body.get("prompt") or "")
            if not prompt.strip():
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "The prompt is empty."})
                return
            raw_source = str(body.get("source") or "").strip()
            source = Path(raw_source).expanduser() if raw_source else Path(config["workdir"])
            if not source.is_dir():
                self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"The source folder is not there: {source}"})
                return
            started = time.time()
            env = dict(os.environ)
            env.update({"NO_COLOR": "1", "TERM": "dumb"})
            for name in config["key_env"]:
                env[name] = config["key"]
            env["SMARTOAI_API_KEY"] = config["key"]
            env["VIGIL_API_KEY"] = config["key"]
            for name, value in config["env"].items():
                env[name] = value.replace("{api_key}", config["key"])
            args = [str(a).replace("{prompt}", prompt).replace("{source}", str(source))
                    for a in config["args"]]
            uses_prompt = any("{prompt}" in a for a in config["args"])
            argv = [config["command"], *args]
            stdin_text = None if uses_prompt else prompt
            try:
                proc = subprocess.Popen(
                    argv, cwd=str(source), env=env,
                    stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace", start_new_session=True,
                )
            except OSError as exc:
                self._json(HTTPStatus.OK, {
                    "ok": False, "output": "", "error": f"The command could not start: {exc}",
                    "duration": round(time.time() - started, 2), "connector": "wrapper",
                })
                return
            timed_out = False
            try:
                out, err = proc.communicate(stdin_text, timeout=config["timeout"])
            except subprocess.TimeoutExpired:
                timed_out = True
                kill_group(proc)
                out, err = proc.communicate()
            duration = round(time.time() - started, 2)
            output = clip((out or "").strip())
            stderr = clip((err or "").strip(), 2000)
            ok = proc.returncode == 0 and not timed_out
            error = ""
            if timed_out:
                error = f"The command timed out after {config['timeout']} seconds."
            elif proc.returncode != 0:
                error = f"The command stopped with exit code {proc.returncode}." + (f" {stderr[-600:]}" if stderr else "")
            elif not output and stderr:
                output = stderr
            self._json(HTTPStatus.OK, {
                "ok": ok, "output": output, "error": error, "exit_code": proc.returncode,
                "duration": duration, "connector": "wrapper", "source": str(source),
            })

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Wrap any command line agent as an HTTP URL for Smartoai.code.",
    )
    parser.add_argument("--command", required=True, help="The agent program, for example claude.")
    parser.add_argument("--args", default="", help='Arguments as JSON or text. Use {prompt} and {source}.')
    parser.add_argument("--key", default=env_value("WRAPPER_KEY") or "",
                        help="The API key clients must send. Or set SMARTOAI_WRAPPER_KEY (old name: VIGIL_WRAPPER_KEY).")
    parser.add_argument("--key-file", default="", help="Read the API key from this file.")
    parser.add_argument("--key-env", action="append", default=[],
                        help="Environment name for the key, for example ANTHROPIC_API_KEY. Repeat for more names.")
    parser.add_argument("--env", action="append", default=[],
                        help="Extra environment line NAME=value. {api_key} is replaced with the key.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--workdir", default=os.getcwd(),
                        help="Folder to use when a request sends no source folder.")
    opts = parser.parse_args()

    key = opts.key.strip()
    if opts.key_file:
        try:
            key = Path(opts.key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SystemExit(f"Could not read the key file: {exc}")
    if not key:
        raise SystemExit(
            "An API key is required. Pass --key YOUR_KEY, set SMARTOAI_WRAPPER_KEY (old name: VIGIL_WRAPPER_KEY), or use --key-file."
        )
    exe = shutil.which(opts.command) or (opts.command if Path(opts.command).is_file() else None)
    if exe is None:
        raise SystemExit(f"The command '{opts.command}' is not on this machine.")
    workdir = Path(opts.workdir).expanduser()
    if not workdir.is_dir():
        raise SystemExit(f"The work folder is not there: {workdir}")
    config = {
        "command": exe, "args": parse_args(opts.args), "key": key,
        "key_env": [n.strip() for n in opts.key_env if n.strip()],
        "env": parse_env(opts.env), "timeout": max(10, min(900, opts.timeout)),
        "workdir": str(workdir),
    }
    httpd = ThreadingHTTPServer((opts.host, opts.port), make_handler(config))
    httpd.daemon_threads = True
    shown = "127.0.0.1" if opts.host in {"0.0.0.0", "::"} else opts.host
    print("Smartoai.code agent wrapper is running.", flush=True)
    print(f"URL: http://{shown}:{opts.port}/run", flush=True)
    print("In Smartoai.code: MCP -> Agent wrapper URL -> paste the URL and the same API key.", flush=True)
    if opts.host == "0.0.0.0":
        print("Warning: the wrapper listens on all network interfaces. Put HTTPS in front of it.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
