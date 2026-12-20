# SPDX-License-Identifier: Apache-2.0
"""Vercel WSGI entrypoint for the Smartoai.code app.

Vercel looks for a top-level ``app`` callable. The real app lives in
``preview/app/server.py``; this file only re-exports its WSGI adapter.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from preview.app.server import app  # noqa: E402, F401
