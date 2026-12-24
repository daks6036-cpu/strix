"""Send one small request to check that an AI provider key works.

Run with the interpreter that holds the Strix dependencies::

    python3 provider_test.py

It reads three values from the environment and writes one JSON line:

* ``STRIX_TEST_MODEL`` - a model id, e.g. ``gemini/gemini-2.5-flash``
* ``STRIX_TEST_KEY``   - the API key (empty for a local server)
* ``STRIX_TEST_BASE``  - a base URL (local servers only, empty otherwise)

It tries the LiteLLM client first. When LiteLLM is not installed, providers
that speak the OpenAI chat-completions protocol are called directly, so a key
can always be validated against the provider's real endpoint.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

# Provider prefix -> OpenAI-compatible endpoint. Local servers keep their own
# base URL from the environment.
OPENAI_COMPAT_BASE = {
    "openai/": "https://api.openai.com/v1",
    "openrouter/": "https://openrouter.ai/api/v1",
    "groq/": "https://api.groq.com/openai/v1",
    "deepseek/": "https://api.deepseek.com/v1",
    "mistral/": "https://api.mistral.ai/v1",
    "together_ai/": "https://api.together.xyz/v1",
    "xai/": "https://api.x.ai/v1",
    "gemini/": "https://generativelanguage.googleapis.com/v1beta/openai",
    "ollama/": "http://127.0.0.1:11434/v1",
    "lm_studio/": "http://127.0.0.1:1234/v1",
    "hosted_vllm/": "http://127.0.0.1:8000/v1",
}


def _direct_call(model: str, key: str | None, base: str | None) -> dict:
    """One OpenAI-compatible chat completion, no LiteLLM needed."""
    chosen_base = base
    bare_model = model
    if not chosen_base:
        for prefix, url in OPENAI_COMPAT_BASE.items():
            if model.startswith(prefix):
                chosen_base = url
                bare_model = model[len(prefix):]
                break
    else:
        for prefix in OPENAI_COMPAT_BASE:
            if model.startswith(prefix):
                bare_model = model[len(prefix):]
                break
    if not chosen_base:
        return {"ok": False,
                "detail": ("The AI client is not installed, and this provider has no direct "
                           "OpenAI-compatible endpoint in this build. Use a local server or an "
                           "OpenAI-compatible provider.")}
    url = chosen_base.rstrip("/") + "/chat/completions"
    payload = json.dumps({
        "model": bare_model,
        "messages": [{"role": "user", "content": "Reply with the single word: ok"}],
        "temperature": 0,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:220]
        except Exception:  # noqa: BLE001
            pass
        if exc.code in (401, 403):
            return {"ok": False, "detail": f"The provider rejected the key (HTTP {exc.code}). {detail}".strip()}
        if exc.code == 429:
            return {"ok": False, "detail": f"The provider is rate limiting this key (HTTP 429). {detail}".strip()}
        return {"ok": False, "detail": f"The provider answered HTTP {exc.code}. {detail}".strip()}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"The provider could not be reached: {str(exc)[:220]}"}
    choices = data.get("choices") or []
    text = ""
    if choices:
        text = str((choices[0].get("message") or {}).get("content") or "").strip()
    if not text:
        return {"ok": False, "detail": "The provider answered without any content."}
    return {"ok": True, "detail": f"{model} answered: {text[:40]}"}


def main() -> int:
    model = os.environ.get("STRIX_TEST_MODEL", "").strip()
    key = os.environ.get("STRIX_TEST_KEY", "").strip() or None
    base = os.environ.get("STRIX_TEST_BASE", "").strip() or None
    if not model:
        print(json.dumps({"ok": False, "detail": "No model set."}))
        return 0
    try:
        from litellm import completion
    except Exception:  # noqa: BLE001
        print(json.dumps(_direct_call(model, key, base)))
        return 0
    try:
        result = completion(
            model=model,
            messages=[{"role": "user", "content": "Reply with the single word: ok"}],
            api_key=key,
            api_base=base,
            temperature=0,
            timeout=60,
        )
        text = (result.choices[0].message.content or "").strip()
        print(json.dumps({"ok": True, "detail": f"{model} answered: {text[:40]}"}))
    except Exception as exc:  # noqa: BLE001
        message = str(exc)
        if any(word in message.lower() for word in ("401", "invalid api key", "incorrect api key", "unauthorized")):
            print(json.dumps({"ok": False, "detail": f"The provider rejected the key: {message[:220]}"}))
        elif "429" in message or "rate" in message.lower():
            print(json.dumps({"ok": False, "detail": f"The provider is rate limiting this key: {message[:220]}"}))
        else:
            print(json.dumps({"ok": False, "detail": message[:400]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
