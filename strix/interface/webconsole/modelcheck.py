"""Model configuration for the web console.

The web console runs whatever model the operator configured for Strix. It reads
the same settings the CLI reads (``STRIX_LLM``, ``LLM_API_KEY``,
``LLM_API_BASE``, ...) and never stores a key of its own: the browser submits a
key only to check a connection, and the key is used for that one request, never
written to disk.

The preflight is the engine's own: :func:`preflight_model_connection` sends a
single tiny completion through the real provider adapter, which is what tells
the operator before a scan starts that the route actually answers.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import TYPE_CHECKING, Any

from strix.config import invalidate_cache, load_settings


if TYPE_CHECKING:
    from collections.abc import Iterator


logger = logging.getLogger(__name__)

# Curated starting points, mapped to the LiteLLM model ids the engine resolves.
# The list is a convenience for the picker; any LiteLLM id is accepted.
MODEL_CATALOG: tuple[dict[str, str], ...] = (
    {
        "id": "openai/gpt-5.1",
        "label": "GPT-5.1",
        "provider": "openai",
        "note": "Strong general reasoning; needs an OpenAI key.",
    },
    {
        "id": "anthropic/claude-sonnet-4-5",
        "label": "Claude Sonnet 4.5",
        "provider": "anthropic",
        "note": "Long-horizon tool use; needs an Anthropic key.",
    },
    {
        "id": "gemini/gemini-2.5-pro",
        "label": "Gemini 2.5 Pro",
        "provider": "google",
        "note": "Large context window; needs a Google AI key.",
    },
    {
        "id": "openrouter/anthropic/claude-sonnet-4.5",
        "label": "Claude Sonnet 4.5 (OpenRouter)",
        "provider": "openrouter",
        "note": "One OpenRouter key for many models.",
    },
    {
        "id": "openrouter/z-ai/glm-5.3",
        "label": "GLM 5.3 (OpenRouter)",
        "provider": "openrouter",
        "note": "The model the Strix docs use in examples.",
    },
    {
        "id": "ollama/llama3",
        "label": "llama3 (Ollama, local)",
        "provider": "ollama",
        "note": "Local model via Ollama; set LLM_API_BASE if not on :11434.",
    },
)

_API_KEY_ENV = ("LLM_API_KEY", "OPENAI_API_KEY")


def _configured_key_from_env() -> str | None:
    for name in _API_KEY_ENV:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    # Provider-specific keys the SDK/LiteLLM also honour.
    for name in sorted(os.environ):
        if name.endswith("_API_KEY") and os.environ.get(name, "").strip():
            return os.environ[name].strip()
    return None


def _mask(key: str | None) -> str | None:
    if not key:
        return None
    if len(key) <= 8:
        return "•" * len(key)
    return f"{key[:4]}…{key[-4:]}"


def model_status() -> dict[str, Any]:
    """What the UI needs to render the model card, without secrets."""
    settings = load_settings()
    model = (settings.llm.model or "").strip()
    key = _configured_key_from_env()
    return {
        "model": model or None,
        "api_base": settings.llm.api_base or None,
        "key_source": "environment" if key else None,
        "key_hint": _mask(key),
        "api_type": settings.llm.api_type,
        "reasoning_effort": settings.llm.reasoning_effort,
        "effort_models": list(settings.llm.effort_models),
        "catalog": list(MODEL_CATALOG),
    }


def _apply_overrides(model: str | None, api_key: str | None, api_base: str | None) -> None:
    """Point this process at a model the operator chose in the browser.

    Settings are read through pydantic-settings from the environment on every
    load, so writing the env for this process is exactly how the CLI sets them.
    The key lives in memory for the process lifetime and is never persisted.
    """
    if model:
        os.environ["STRIX_LLM"] = model.strip()
    if api_key:
        os.environ["LLM_API_KEY"] = api_key.strip()
    if api_base:
        os.environ["LLM_API_BASE"] = api_base.strip()
    if model or api_key or api_base:
        # load_settings() is memoized; drop the cached copy so the next load
        # resolves the values just written.
        invalidate_cache()


async def check_connection(
    *,
    model: str | None = None,
    api_key: str | None = None,
    api_base: str | None = None,
) -> dict[str, Any]:
    """Send one real request to the configured model; report what happened.

    The overrides are applied and kept for subsequent scans (a chat session uses
    one model), and the preflight is the engine's, so a success here means the
    agent loop's first call will work too.
    """
    _apply_overrides(model, api_key, api_base)
    settings = load_settings()
    resolved = (settings.llm.model or "").strip()
    if not resolved:
        return {
            "ok": False,
            "model": None,
            "error": "No model configured. Choose a model and provide an API key, "
            "or set STRIX_LLM and LLM_API_KEY.",
        }
    if not settings.llm.api_key and settings.llm.api_base is None:
        return {
            "ok": False,
            "model": resolved,
            "error": "No API key found. Provide one, or set LLM_API_KEY.",
        }

    from strix.interface.scan_setup import ModelConnectionError, preflight_model_connection

    try:
        await asyncio.wait_for(preflight_model_connection(resolved, settings=settings), timeout=90)
    except ModelConnectionError as exc:
        return {"ok": False, "model": resolved, "error": _friendly_error(exc)}
    except TimeoutError:
        return {"ok": False, "model": resolved, "error": "The provider did not answer in time."}
    except Exception as exc:  # noqa: BLE001 - reported to the operator verbatim
        return {"ok": False, "model": resolved, "error": _friendly_error(exc)}
    return {"ok": True, "model": resolved, "api_type": settings.llm.api_type}


def _friendly_error(exc: BaseException) -> str:
    """A short, actionable message for a failed connection check."""
    text = " ".join(str(exc).split())
    lowered = text.lower()
    if "api key" in lowered or "401" in lowered or "unauthorized" in lowered:
        return f"The provider rejected the credentials. {text[:400]}"
    if "not found" in lowered or "404" in lowered:
        return f"The model id or endpoint was not found. {text[:400]}"
    if "ssl" in lowered or "certificate" in lowered or "connect" in lowered:
        return f"The endpoint could not be reached. {text[:400]}"
    return text[:600]


def iter_env_names() -> Iterator[str]:
    """Names of the settings the console reads, for the help panel."""
    yield from ("STRIX_LLM", "LLM_API_KEY", "LLM_API_BASE", "STRIX_API_TYPE")


__all__ = ["MODEL_CATALOG", "check_connection", "iter_env_names", "model_status"]
