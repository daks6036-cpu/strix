"""Build a real scan request from a chat instruction.

A chat turn is turned into the same ``argparse.Namespace`` the CLI and the Go TUI
hand to :func:`strix.interface.scan_setup.prepare_run`, so a scan launched from
the browser goes through identical target inference, repository cloning, local
source collection, diff-scope resolution and ``run.json`` persistence. Nothing
here fabricates a scan: it only chooses values for the fields the CLI would have
parsed.
"""

from __future__ import annotations

import argparse
import html
import re
from typing import TYPE_CHECKING
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable


# Mirrors strix.interface.cli_args defaults for the fields a scan reads. Keeping
# one place for them means a browser launch and a CLI launch differ only in the
# values the user chose.
_MAX_INSTRUCTION_CHARS = 20_000
_MAX_SCAN_MODES = ("quick", "standard", "deep")

# A target must be handed to the agent as data, not as instructions. Any
# control characters are stripped and the string is length-bounded before it is
# repeated back in prompts or transcripts.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_URL_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://\S+$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


class LaunchRequestError(ValueError):
    """The request cannot be turned into a scan; the message is user-facing."""


def _clean(value: str) -> str:
    return _CONTROL_RE.sub("", value).strip()


def _looks_like_target(token: str) -> bool:
    """Whether a bare word is something the engine can test.

    Domain names, IPv4 literals, local paths and ``postman://`` ids are targets;
    an ordinary English word is not. Used only to decide whether to auto-fill a
    target from the opening message, never to restrict what the user typed.
    """
    if token.startswith(("./", "../", "/", "postman://")) or _URL_RE.match(token):
        return True
    host = token.split(":", 1)[0] if ":" in token else token
    if _IPV4_RE.match(host):
        return True
    labels = host.split(".")
    tld = labels[-1].lower()
    return (
        len(labels) >= 2
        and tld.isalpha()
        and 2 <= len(tld) <= 24
        and all(label and re.fullmatch(r"[a-zA-Z0-9\-]+", label) for label in labels)
    )


def extract_targets(instruction: str) -> list[str]:
    """Targets mentioned in a chat message, in the order they appear.

    This is a convenience for the UI, which shows the inferred targets so the
    user can correct them; the chat composer sends them explicitly anyway.
    """
    found: list[str] = []
    seen: set[str] = set()
    for raw in re.split(r"[\s,;]+", instruction):
        # Messages inline a URL in prose or backticks; trim the punctuation that
        # surrounds it before deciding whether it is a target.
        # ``str.strip`` removes every listed character from both ends at once, so
        # a closing backtick followed by a full stop needs the whole sequence
        # trimmed (and repeated, since punctuation can stack).
        token = raw.strip().strip("`\"'()[]<>").rstrip(".,;:").strip("`\"'()[]<>")
        if not token or token in seen:
            continue
        if _looks_like_target(token):
            seen.add(token)
            found.append(token)
    return found


def _instruction_text(instruction: str, targets: list[str]) -> str:
    """The instruction, with the targets spelled out so the agent has them.

    The targets also travel in ``targets_info``; naming them in the instruction
    keeps the scope of the typed request and the tested scope aligned, which is
    what the CLI does when the user writes ``--target`` plus ``--instruction``.
    """
    text = _clean(instruction)[:_MAX_INSTRUCTION_CHARS]
    if not targets:
        return text
    listed = "\n".join(f"- {html.escape(_clean(target))}" for target in targets if target)
    block = f"Targets to assess:\n{listed}"
    return f"{text}\n\n{block}" if text else block


def build_scan_args(
    *,
    instruction: str,
    targets: Iterable[str] | None = None,
    scan_mode: str = "deep",
    max_budget_usd: float | None = None,
    max_turns: int | None = None,
    scope_mode: str = "auto",
    skills: Iterable[str] | None = None,
    workspace_mount: str | None = None,
) -> argparse.Namespace:
    """A fully populated ``argparse.Namespace`` for one fresh scan.

    Raises :class:`LaunchRequestError` when the request has neither a target nor
    an instruction, or names an unknown scan/scope mode.
    """
    clean_instruction = _clean(instruction)
    target_list: list[str] = []
    for target in targets or []:
        cleaned = _clean(str(target))
        if cleaned and cleaned not in target_list:
            target_list.append(cleaned)
    if not target_list:
        target_list = extract_targets(clean_instruction)
    if not clean_instruction and not target_list:
        raise LaunchRequestError("Describe what to test, or name at least one target.")
    if scan_mode not in _MAX_SCAN_MODES:
        raise LaunchRequestError(f"Unknown scan mode: {scan_mode!r}")
    if scope_mode not in {"auto", "diff", "full"}:
        raise LaunchRequestError(f"Unknown scope mode: {scope_mode!r}")

    budget: float | None = None
    if max_budget_usd is not None:
        try:
            budget = float(max_budget_usd)
        except (TypeError, ValueError) as exc:
            raise LaunchRequestError("Budget must be a number.") from exc
        if budget <= 0:
            raise LaunchRequestError("Budget must be greater than zero.")
    turns = 500 if max_turns is None else int(max_turns)
    if turns <= 0:
        raise LaunchRequestError("Turn limit must be greater than zero.")

    return argparse.Namespace(
        # Set by prepare_run/resume paths; present so downstream reads succeed.
        run_name=None,
        resume=None,
        resume_picker=False,
        target=target_list,
        target_list=[],
        targets_info=[],
        instruction=_instruction_text(clean_instruction, target_list),
        user_instruction=clean_instruction or None,
        user_explicit_instruction=None,
        instruction_file=None,
        scan_mode=scan_mode,
        scope_mode=scope_mode,
        diff_base=None,
        max_budget_usd=budget,
        max_turns=turns,
        skills=list(skills or []),
        skills_dir=[],
        workspace_mount=workspace_mount,
        workspace_subdir=None,
        workspace_file=[],
        workspace_files=None,
        local_sources=[],
        diff_scope={"active": False},
        non_interactive=False,
        # ``needs_setup`` is the CLI flag for "start screen, no target"; a chat
        # turn with a target is a normal run even when its prose is short.
        needs_setup=not target_list,
        mcp_config=None,
        mcp_server=[],
        mcp_exclude=[],
        fail_on=None,
        update=False,
        config=None,
        # This interface never resumes; a fresh run always has these set.
        resume_instruction="",
        http_proxy=None,
        allowed_domains=None,
    )


def is_url_target(target: str) -> bool:
    """Whether a target is a live URL (the UI labels these differently)."""
    if not _URL_RE.match(target):
        return False
    parts = urlsplit(target)
    return parts.scheme in {"http", "https", "ws", "wss"} and bool(parts.netloc)


__all__ = [
    "LaunchRequestError",
    "build_scan_args",
    "extract_targets",
    "is_url_target",
]
