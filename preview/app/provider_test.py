"""Send one small request to check that an AI provider key works.

Run with the interpreter that holds the Strix dependencies::

    python3 provider_test.py

It reads three values from the environment and writes one JSON line:

* ``STRIX_TEST_MODEL`` - a LiteLLM model id, e.g. ``gemini/gemini-2.5-flash``
* ``STRIX_TEST_KEY``   - the API key (empty for a local server)
* ``STRIX_TEST_BASE``  - a base URL (local servers only, empty otherwise)
"""

from __future__ import annotations

import json
import os
import sys


def main() -> int:
    model = os.environ.get("STRIX_TEST_MODEL", "").strip()
    key = os.environ.get("STRIX_TEST_KEY", "").strip() or None
    base = os.environ.get("STRIX_TEST_BASE", "").strip() or None
    if not model:
        print(json.dumps({"ok": False, "detail": "No model set."}))
        return 0
    try:
        from litellm import completion
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "detail": f"The AI client is not installed: {exc}"}))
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
        print(json.dumps({"ok": False, "detail": str(exc)[:400]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
