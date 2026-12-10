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

# Providers the console offers. The list is a convenience for the picker: any
# LiteLLM id is accepted, and a provider is only the default model id + the
# endpoint the operator would otherwise have to type into LLM_API_BASE.
PROVIDERS: tuple[dict[str, Any], ...] = (
    {
        "id": "openai",
        "label": "OpenAI",
        "key_env": "LLM_API_KEY",
        "key_label": "API key",
        "key_hint": "sk-…",
        "key_url": "https://platform.openai.com/api-keys",
        "api_base": None,
        "model_prefix": "openai",
        "default_model": "openai/gpt-5.1",
        "models": ("openai/gpt-5.1", "openai/gpt-5-mini"),
        "note": "Strong general reasoning.",
    },
    {
        "id": "anthropic",
        "label": "Anthropic",
        "key_env": "LLM_API_KEY",
        "key_label": "API key",
        "key_hint": "sk-ant-…",
        "key_url": "https://console.anthropic.com/settings/keys",
        "api_base": None,
        "model_prefix": "anthropic",
        "default_model": "anthropic/claude-sonnet-4-5",
        "models": ("anthropic/claude-sonnet-4-5", "anthropic/claude-opus-4-1"),
        "note": "Long-horizon tool use.",
    },
    {
        "id": "google",
        # LiteLLM routes Google models by their own prefix, which is not the
        # provider id; the picker matches models against this, not the id.
        "model_prefix": "gemini",
        "label": "Google Gemini",
        "key_env": "LLM_API_KEY",
        "key_label": "Google AI Studio key",
        "key_hint": "AIza…",
        "key_url": "https://aistudio.google.com/apikey",
        "api_base": None,
        "default_model": "gemini/gemini-2.5-pro",
        "models": ("gemini/gemini-2.5-pro", "gemini/gemini-2.5-flash"),
        "note": "Large context window; key from Google AI Studio.",
    },
    {
        "id": "openrouter",
        "label": "OpenRouter",
        "key_env": "LLM_API_KEY",
        "key_label": "API key",
        "key_hint": "sk-or-…",
        "key_url": "https://openrouter.ai/keys",
        "api_base": None,
        "model_prefix": "openrouter",
        "default_model": "openrouter/z-ai/glm-5.3",
        "models": (
            "openrouter/z-ai/glm-5.3",
            "openrouter/anthropic/claude-sonnet-4.5",
            "openrouter/google/gemini-2.5-pro",
        ),
        "note": "One key for many models.",
    },
    {
        "id": "groq",
        "label": "Groq",
        "key_env": "LLM_API_KEY",
        "key_label": "API key",
        "key_hint": "gsk_…",
        "key_url": "https://console.groq.com/keys",
        "api_base": None,
        "model_prefix": "groq",
        "default_model": "groq/llama-3.3-70b-versatile",
        "models": ("groq/llama-3.3-70b-versatile",),
        "note": "Very fast; smaller models.",
    },
    {
        "id": "mistral",
        "label": "Mistral",
        "key_env": "LLM_API_KEY",
        "key_label": "API key",
        "key_hint": "…",
        "key_url": "https://console.mistral.ai/api-keys",
        "api_base": None,
        "model_prefix": "mistral",
        "default_model": "mistral/mistral-large-latest",
        "models": ("mistral/mistral-large-latest", "mistral/mistral-medium-latest"),
        "note": "EU-hosted models.",
    },
    {
        "id": "azure",
        "label": "Azure OpenAI",
        "key_env": "LLM_API_KEY",
        "key_label": "API key",
        "key_hint": "…",
        "key_url": "https://portal.azure.com",
        "api_base": "https://<resource>.openai.azure.com",
        "model_prefix": "azure",
        "default_model": "azure/<deployment-name>",
        "models": ("azure/<deployment-name>",),
        "note": "Needs the deployment name as the model and your endpoint as the base.",
    },
    {
        "id": "ollama",
        "label": "Ollama (local, no key)",
        "key_env": None,
        "key_label": "No key needed",
        "key_hint": "",
        "key_url": "https://ollama.com",
        "api_base": "http://localhost:11434",
        "model_prefix": "ollama",
        "default_model": "ollama/llama3",
        "models": ("ollama/llama3", "ollama/qwen2.5-coder"),
        "note": "Runs on this machine. Weaker at long tool-use, but free and offline.",
    },
    {
        "id": "custom",
        "label": "Other / self-hosted (OpenAI-compatible)",
        "key_env": "LLM_API_KEY",
        "key_label": "API key (if required)",
        "key_hint": "…",
        "key_url": "",
        "api_base": "http://localhost:8000/v1",
        "model_prefix": "openai",
        "default_model": "openai/<model-name>",
        "models": ("openai/<model-name>",),
        "note": "vLLM, LM Studio, LiteLLM proxy, a gateway — anything OpenAI-compatible.",
    },
)

# Flat model list for the picker's datalist; derived from PROVIDERS so there is
# one place to add a model.
MODEL_CATALOG: tuple[dict[str, str], ...] = tuple(
    {
        "id": model,
        "label": model.split("/", 1)[-1],
        "provider": provider["id"],
        "note": provider["note"],
    }
    for provider in PROVIDERS
    for model in provider["models"]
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
        "providers": [dict(provider) for provider in PROVIDERS],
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


__all__ = [
    "MODEL_CATALOG",
    "PROVIDERS",
    "check_connection",
    "iter_env_names",
    "model_status",
]
