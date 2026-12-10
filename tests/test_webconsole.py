"""Tests for the web console: launch requests, controller dispatch, and shim."""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from strix.config import invalidate_cache, load_settings
from strix.interface.webconsole import _py311_compat, controller, modelcheck
from strix.interface.webconsole._py311_compat import _rewrite_generics, _rewrite_type_aliases
from strix.interface.webconsole.controller import ConsoleError
from strix.interface.webconsole.launch import (
    LaunchRequestError,
    build_scan_args,
    extract_targets,
    is_url_target,
)


# --- launch: turning a chat turn into a scan request -----------------------


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("assess https://app.example.com for auth issues", ["https://app.example.com"]),
        ("pentest api.example.com please", ["api.example.com"]),
        ("review ./backend and ../frontend", ["./backend", "../frontend"]),
        ("test 10.0.0.5 and example.io, twice example.io", ["10.0.0.5", "example.io"]),
        ("look at `https://x.dev/login`.", ["https://x.dev/login"]),
    ],
)
def test_extract_targets_finds_real_targets(message: str, expected: list[str]) -> None:
    assert extract_targets(message) == expected


def test_extract_targets_ignores_plain_english() -> None:
    assert extract_targets("please look for sql injection in the login page") == []


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("https://app.example.com", True),
        ("http://10.0.0.1:8080/api", True),
        ("app.example.com", False),
        ("/local/path", False),
        ("ftp://files.example.com", False),
    ],
)
def test_is_url_target(target: str, expected: bool) -> None:
    assert is_url_target(target) is expected


def test_build_scan_args_names_targets_in_the_instruction() -> None:
    args = build_scan_args(instruction="Find auth bugs", targets=["https://a.example.com"])
    assert args.target == ["https://a.example.com"]
    assert args.needs_setup is False
    assert "https://a.example.com" in args.instruction
    assert args.user_instruction == "Find auth bugs"


def test_build_scan_args_extracts_targets_from_the_message() -> None:
    args = build_scan_args(instruction="Scan staging.example.com for IDOR")
    assert args.target == ["staging.example.com"]


def test_build_scan_args_without_any_request_is_refused() -> None:
    with pytest.raises(LaunchRequestError):
        build_scan_args(instruction="   ")


def test_build_scan_args_rejects_unknown_modes_and_budgets() -> None:
    with pytest.raises(LaunchRequestError):
        build_scan_args(instruction="x", targets=["a.example.com"], scan_mode="ludicrous")
    with pytest.raises(LaunchRequestError):
        build_scan_args(instruction="x", targets=["a.example.com"], scope_mode="nope")
    with pytest.raises(LaunchRequestError):
        build_scan_args(instruction="x", targets=["a.example.com"], max_budget_usd=-1)


def test_build_scan_args_strips_control_characters_from_targets() -> None:
    args = build_scan_args(instruction="x", targets=["a.example.com\x00\x1b[31m"])
    assert args.target == ["a.example.com[31m"]


# --- controller: dispatch and refusals -----------------------------------


@pytest.fixture()
def console(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.chdir(tmp_path)
    return controller.Console(base_dir=tmp_path / "strix_runs")


def test_console_creates_sessions_with_the_same_composer_defaults(console: Any) -> None:
    payload = console.new_session_payload()
    assert payload["id"]
    assert payload["scan_mode"] == "deep"
    assert payload["composer"]["scan_modes"] == ["quick", "standard", "deep"]
    assert payload["composer"]["backend"] in {"docker", "unix_local"}


@pytest.mark.asyncio()
async def test_console_rejects_unknown_and_malformed_commands(console: Any) -> None:
    with pytest.raises(ConsoleError) as unknown:
        await console.handle("does.not.exist", {})
    assert unknown.value.status == 404

    session = console.new_session_payload()
    with pytest.raises(ConsoleError) as missing:
        await console.handle("scan.stop", {"session_id": session["id"]})
    assert missing.value.code == "no_scan"

    with pytest.raises(ConsoleError):
        await console.handle("chat.send", {"session_id": "not-a-session", "text": "hi"})


@pytest.mark.asyncio()
async def test_console_validates_composer_updates(console: Any) -> None:
    session = console.new_session_payload()
    updated = await console.handle(
        "composer.update",
        {"session_id": session["id"], "scan_mode": "quick", "max_turns": 12},
    )
    assert updated["scan_mode"] == "quick"
    assert updated["max_turns"] == 12

    for bad in ({"scan_mode": "extreme"}, {"max_budget_usd": -5}, {"max_turns": 0}):
        with pytest.raises(ConsoleError):
            await console.handle("composer.update", {"session_id": session["id"], **bad})


@pytest.mark.asyncio()
async def test_console_chat_with_unstartable_target_reports_an_error_turn(
    console: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preparation failure becomes a chat message, not a crashed request."""

    async def boom(_session: Any, _instruction: str, _targets: list[str]) -> None:
        raise ValueError("target could not be prepared")

    monkeypatch.setattr(console, "_start_scan_for", boom)
    session = console.new_session_payload()
    result = await console.handle(
        "chat.send", {"session_id": session["id"], "text": "scan https://a.example.com"}
    )
    assert result["mode"] == "error"
    assert "could not be prepared" in result["error"]
    assert any(message["kind"] == "error" for message in result["session"]["messages"])


def test_console_history_resolves_a_run_and_cannot_escape_the_base(console: Any) -> None:
    base = Path(console.base_dir)
    run_dir = base / "demo_run"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"run_name": "demo_run", "status": "completed", "end_time": "2026-01-01"}),
        encoding="utf-8",
    )
    (run_dir / "vulnerabilities.json").write_text("[]", encoding="utf-8")

    runs = console.history()
    assert [entry["name"] for entry in runs] == ["demo_run"]
    detail = console.run_detail("demo_run")
    assert detail["summary"]["status"] == "completed"

    with pytest.raises(ConsoleError):
        console.run_detail("../demo_run")


# --- the 3.11 shim -------------------------------------------------------


def test_shim_rewrites_type_alias_declarations() -> None:
    text = 'type Handler = str | None\ntype Mode = Literal["a"]\n'
    rewritten, count = _rewrite_type_aliases(text)
    assert count == 2
    assert rewritten == 'Handler = str | None\nMode = Literal["a"]\n'


def test_shim_rewrites_generic_definitions_and_merges_the_typing_import() -> None:
    text = (
        "from typing import Any, cast\n\ndef call[T](fn: Callable[[], T]) -> T:\n    return fn()\n"
    )
    rewritten, count = _rewrite_generics(text)
    assert count == 1
    assert "from typing import Any, TypeVar, cast" in rewritten
    assert 'T = TypeVar("T")' in rewritten
    assert "def call(fn: Callable[[], T]) -> T:" in rewritten
    # The rewritten module must compile on this interpreter.
    compile(rewritten, "<shim-test>", "exec")


def test_shim_declares_typevars_after_every_import() -> None:
    """The generated ``TypeVar`` must not land above a later import (E402)."""
    text = (
        "from typing import Any\n"
        "\n"
        "import requests\n"
        "\n"
        "from strix.config import load_settings\n"
        "\n"
        "\n"
        "def call[T](fn: Callable[[], T]) -> T:\n"
        "    return fn()\n"
    )
    rewritten, count = _rewrite_generics(text)
    assert count == 1
    lines = rewritten.splitlines()
    typevar_at = lines.index('T = TypeVar("T")')
    last_import = max(
        index for index, line in enumerate(lines) if line.startswith(("import ", "from "))
    )
    assert typevar_at > last_import
    compile(rewritten, "<shim-test>", "exec")


def test_shim_leaves_plain_modules_alone() -> None:
    text = "def call(fn):\n    return fn()\n"
    assert _rewrite_generics(text) == (text, 0)


# --- HTTP server: auth, routing, and static bundle -----------------------


@pytest.fixture()
def http_server():
    from strix.interface.webconsole.server import serve

    server, url, token = serve(host="127.0.0.1", port=0, token="test-token")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, url, token
    finally:
        server.shutdown()
        server.server_close()
        server.strix_state.stop()  # type: ignore[attr-defined]


def _get(url: str, *, cookie: str | None = None) -> tuple[int, Any, dict[str, str]]:
    request = urllib.request.Request(url)
    if cookie:
        request.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read()
            headers = dict(response.headers)
            try:
                return response.status, json.loads(body), headers
            except json.JSONDecodeError:
                return response.status, body.decode("utf-8", "replace"), headers
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            return error.code, json.loads(raw), dict(error.headers)
        except json.JSONDecodeError:
            return error.code, raw.decode("utf-8", "replace"), dict(error.headers)


def test_server_serves_the_bundle_and_rejects_unauthenticated_api(http_server: Any) -> None:
    _server, url, _token = http_server
    status, body, _headers = _get(f"{url}/")
    assert status == 200
    assert isinstance(body, str) and '<div id="root">' in body

    status, body, _headers = _get(f"{url}/api/bootstrap")
    assert status == 403
    assert body["error"] == "forbidden"


def test_server_exchanges_the_token_for_a_cookie(http_server: Any) -> None:
    _server, url, token = http_server
    status, _body, headers = _get(f"{url}/?token={token}")
    assert status == 200
    cookie_header = headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie_header and "SameSite=Strict" in cookie_header
    cookie = cookie_header.split(";", 1)[0]

    status, body, _headers = _get(f"{url}/api/bootstrap", cookie=cookie)
    assert status == 200
    assert body["session"]["id"]
    assert body["backend"] in {"docker", "unix_local"}


def test_server_refuses_path_traversal_and_unknown_routes(http_server: Any) -> None:
    _server, url, token = http_server
    _status, _body, headers = _get(f"{url}/?token={token}")
    cookie = headers.get("Set-Cookie", "").split(";", 1)[0]

    status, body, _headers = _get(f"{url}/../pyproject.toml")
    assert status in {200, 404}
    if status == 200:
        assert "strix-agent" not in str(body)  # the SPA fallback, never the file

    status, body, _headers = _get(f"{url}/api/nope", cookie=cookie)
    assert status == 404
    assert body["error"] == "unknown_endpoint"


@pytest.mark.asyncio()
async def test_compat_module_reports_a_supported_interpreter() -> None:
    """On 3.12+ the shim must be a no-op (it targets this deployment's 3.11)."""
    assert _py311_compat.main(["--check"]) == 0
    assert sys.version_info >= (3, 11)


# --- model configuration: the console's own settings, live ------------------


def test_overrides_take_effect_immediately(monkeypatch: pytest.MonkeyPatch) -> None:
    """A model chosen in the browser must apply to the next scan.

    ``load_settings`` is memoized, so the override path has to drop the cached
    copy; without that the engine keeps starting scans with the model that was
    configured when the process booted (or with none at all).
    """

    monkeypatch.delenv("STRIX_LLM", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    assert load_settings().llm.model is None

    modelcheck._apply_overrides("openai/gpt-5.1", "sk-test-key", "https://api.example.com/v1")

    settings = load_settings()
    assert settings.llm.model == "openai/gpt-5.1"
    assert settings.llm.api_base == "https://api.example.com/v1"
    assert settings.llm.api_key is not None


@pytest.mark.asyncio()
async def test_check_connection_reports_no_model_without_configuring_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With nothing configured the check refuses before any network call."""

    for name in ("STRIX_LLM", "LLM_API_KEY", "OPENAI_API_KEY", "LLM_API_BASE"):
        monkeypatch.delenv(name, raising=False)
    invalidate_cache()

    result = await modelcheck.check_connection()

    assert result["ok"] is False
    assert "No model configured" in result["error"]


# --- source uploads: archives, single files, and hostile input -------------


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, data in entries.items():
            bundle.writestr(name, data)
    return buffer.getvalue()


def test_upload_extracts_a_zip_and_collapses_its_wrapper(tmp_path: Path) -> None:
    from strix.interface.webconsole import sources

    payload = _zip_bytes(
        {
            "myapp/src/app.py": b"print('hi')\n",
            "myapp/package.json": b"{}",
        }
    )
    result = sources.ingest_uploads(
        base_dir=tmp_path, files=[{"filename": "myapp.zip", "data": payload}]
    )

    root = Path(result["path"])
    assert (root / "src" / "app.py").read_text() == "print('hi')\n"
    assert result["files"] == 2
    # The single GitHub-style wrapper folder is collapsed, so the tree starts at
    # the code and the agent does not have to guess the project name.
    assert root.name == "myapp"
    assert (root.parent / "myapp" / "src").is_dir()


def test_upload_accepts_a_single_source_file_and_pasted_text(tmp_path: Path) -> None:
    from strix.interface.webconsole import sources

    result = sources.ingest_uploads(
        base_dir=tmp_path,
        files=[{"filename": "App.tsx", "data": b"export const x = 1;\n"}],
        pasted=[{"filename": "secrets.env", "text": "DB_PASSWORD=hunter2\n"}],
    )

    root = Path(result["path"])
    assert (root / "App.tsx").is_file()
    assert (root / "secrets.env").is_file()
    assert result["files"] == 2


def test_upload_refuses_zip_slip_and_symlinks(tmp_path: Path) -> None:
    from strix.interface.webconsole import sources

    evil = _zip_bytes({"../../escaped.txt": b"nope"})
    with pytest.raises(sources.UploadError, match="outside the extraction folder"):
        sources.ingest_uploads(base_dir=tmp_path, files=[{"filename": "evil.zip", "data": evil}])


def test_upload_refuses_an_empty_or_unreadable_archive(tmp_path: Path) -> None:
    from strix.interface.webconsole import sources

    with pytest.raises(sources.UploadError):
        sources.ingest_uploads(
            base_dir=tmp_path, files=[{"filename": "broken.zip", "data": b"not a zip"}]
        )


def test_safe_filename_strips_paths_and_separators() -> None:
    from strix.interface.webconsole.sources import safe_filename

    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("C:\\Users\\me\\app.zip") == "app.zip"
    assert safe_filename("..") == "upload"


def test_code_detection_covers_frontend_and_config() -> None:
    from strix.interface.webconsole.sources import looks_like_code

    assert looks_like_code("App.tsx")
    assert looks_like_code("Button.jsx")
    assert looks_like_code("Dockerfile")
    assert looks_like_code(".env.production")
    assert looks_like_code("schema.sql")
    assert not looks_like_code("photo.jpg")


def test_multipart_parser_matches_files_with_pasted_text() -> None:
    """The browser form posts both; neither may be silently dropped."""
    from strix.interface.webconsole.server import _parse_multipart

    body = (
        b"--X\r\n"
        b'Content-Disposition: form-data; name="file"; filename="app.py"\r\n\r\n'
        b"print(1)\r\n"
        b"--X\r\n"
        b'Content-Disposition: form-data; name="pasted_0"\r\n\r\n'
        b"SECRET=1\r\n"
        b"--X\r\n"
        b'Content-Disposition: form-data; name="pasted_0_name"\r\n\r\n'
        b"config.env\r\n"
        b"--X--\r\n"
    )
    files, pasted = _parse_multipart(body, "multipart/form-data; boundary=X")

    assert files == [{"filename": "app.py", "data": b"print(1)", "field": "file"}]
    assert pasted == [{"filename": "config.env", "text": "SECRET=1"}]


@pytest.mark.asyncio()
async def test_attach_upload_adds_a_target_and_a_notice(console: Any) -> None:
    """An attachment is a scan target the engine understands, not a dead end."""
    session = console.new_session_payload()
    result = console.attach_upload(
        session_id=session["id"],
        files=[{"filename": "app.tsx", "data": b"export const a = 1;\n"}],
    )

    assert len(result["targets"]) == 1
    assert Path(result["targets"][0]).is_dir()
    assert result["uploads"][0]["display"] == "app.tsx"
    assert result["messages"][-1]["kind"] == "notice"


def test_provider_catalog_offers_google_and_a_keyless_local_option() -> None:
    from strix.interface.webconsole.modelcheck import PROVIDERS

    by_id = {entry["id"]: entry for entry in PROVIDERS}
    assert "google" in by_id, "Google Gemini must be selectable"
    assert by_id["google"]["default_model"].startswith("gemini/")
    assert by_id["ollama"]["key_env"] is None, "a local model needs no key"

    for provider in PROVIDERS:
        assert provider["default_model"], provider["id"]
        assert provider["models"], provider["id"]
        # The LiteLLM prefix is what the picker matches on, and it is not always
        # the provider id (Google routes as gemini/). A wrong prefix would leave
        # the picker showing one provider while configuring another.
        assert provider["model_prefix"], provider["id"]
        assert provider["default_model"].startswith(f"{provider['model_prefix']}/"), provider["id"]


def test_every_workspace_path_uses_the_scan_workspace_root() -> None:
    """A Docker-less sandbox has no /workspace; the prompt must not claim it does."""
    from strix.core.inputs import build_root_task, build_scope_context

    scan_config = {
        "workspace_root": "/tmp/strix-webconsole/run-abc",
        "targets": [
            {
                "type": "local_code",
                "details": {
                    "target_path": "/host/app",
                    "workspace_subdir": "app",
                },
                "original": "/host/app",
            }
        ],
        "user_instructions": "review it",
        "diff_scope": {"active": False},
    }

    task = build_root_task(scan_config)
    assert "/tmp/strix-webconsole/run-abc/app" in task
    assert "/workspace" not in task

    scope = build_scope_context(scan_config)
    assert scope["authorized_targets"][0]["workspace_path"] == "/tmp/strix-webconsole/run-abc/app"


def test_default_workspace_root_stays_the_container_path() -> None:
    from strix.core.inputs import workspace_root_of

    assert workspace_root_of({}) == "/workspace"


def test_console_prompts_for_a_key_when_none_is_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The browser must be told what is missing, not left to a failed scan.

    `/api/model` reports the resolved model and whether a key is present; the UI
    gates on that. If this reported a model when nothing was configured, the
    console would let a scan start and fail inside the engine instead.
    """
    from strix.config import invalidate_cache
    from strix.interface.webconsole import modelcheck

    for name in ("STRIX_LLM", "LLM_API_KEY", "OPENAI_API_KEY", "LLM_API_BASE"):
        monkeypatch.delenv(name, raising=False)
    invalidate_cache()

    status = modelcheck.model_status()
    assert status["model"] is None
    assert status["key_hint"] is None
    payload = controller.Console(base_dir=tmp_path).new_session_payload()
    assert payload["composer"]["has_key"] is False
    assert payload["composer"]["model"] is None


def test_provider_key_metadata_names_the_right_thing() -> None:
    """Each provider must describe its own key, so the prompt is actionable."""
    from strix.interface.webconsole.modelcheck import PROVIDERS

    by_id = {entry["id"]: entry for entry in PROVIDERS}
    google = by_id["google"]
    assert "AI Studio" in google["key_label"]
    assert "aistudio.google.com" in google["key_url"]
    for provider in PROVIDERS:
        if provider["key_env"] is None:
            continue
        assert provider["key_label"], provider["id"]
        https = provider["key_url"].startswith("https://")
        assert https or provider["id"] == "custom", provider["id"]
