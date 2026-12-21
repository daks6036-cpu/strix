# SPDX-License-Identifier: Apache-2.0
"""Google and Apple sign-in for Smartoai.code - OAuth 2.0, no third-party service.

The app talks to the vendor's own token endpoint, so no extra account or
library is needed. A vendor is on only when its keys are in the environment:

    GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET
    APPLE_CLIENT_ID, APPLE_CLIENT_SECRET    (Apple wants a JWT here)
    APPLE_TEAM_ID, APPLE_KEY_ID, APPLE_PRIVATE_KEY  (optional: build that JWT)
    SMARTOAI_PUBLIC_URL                     (the https base, for the callback)

Each vendor also needs the callback URL added in its console:

    https://<your host>/api/auth/google/callback
    https://<your host>/api/auth/apple/callback

The callback URL to add in each vendor console is::

    https://<your host>/api/auth/google/callback
    https://<your host>/api/auth/apple/callback

Nothing is faked. If a key is missing the start route says so and the button
stays hidden, instead of a sign-in that cannot work.
"""

from __future__ import annotations

from envcompat import env_value

import base64
import json
import os
import secrets
import time
import urllib.parse
import urllib.request

GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO = "https://openidconnect.googleapis.com/v1/userinfo"
APPLE_AUTH = "https://appleid.apple.com/auth/authorize"
APPLE_TOKEN = "https://appleid.apple.com/auth/token"

# A state value is good for ten minutes. It stops a stolen callback URL.
_STATES: dict[str, float] = {}
STATE_TTL = 600


def public_base(fallback: str) -> str:
    base = (env_value("PUBLIC_URL") or "").strip().rstrip("/")
    return base or fallback.rstrip("/")


def google_id() -> str:
    return (os.environ.get("GOOGLE_CLIENT_ID") or "").strip()


def apple_id() -> str:
    return (os.environ.get("APPLE_CLIENT_ID") or "").strip()


def apple_secret() -> str:
    """The Apple client secret. A ready JWT is used as it is. If the team key
    is in the environment, a fresh JWT is made here instead."""
    ready = (os.environ.get("APPLE_CLIENT_SECRET") or "").strip()
    if ready:
        return ready
    team = (os.environ.get("APPLE_TEAM_ID") or "").strip()
    key_id = (os.environ.get("APPLE_KEY_ID") or "").strip()
    pem = os.environ.get("APPLE_PRIVATE_KEY") or ""
    client = apple_id()
    if not (team and key_id and pem and client):
        return ""
    try:
        return _es256_jwt(team, key_id, pem.replace("\\n", "\n"), client)
    except Exception:  # noqa: BLE001
        return ""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _es256_jwt(team: str, key_id: str, pem: str, client: str) -> str:
    """Build the short-lived Apple client secret with the declared crypto library."""
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: PLC0415

    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("Apple key is not an EC key.")
    header = _b64url(json.dumps({"alg": "ES256", "kid": key_id}, separators=(",", ":")).encode("utf-8"))
    now = int(time.time())
    claims = _b64url(json.dumps(
        {
            "iss": team,
            "iat": now,
            "exp": now + 3600,
            "aud": "https://appleid.apple.com",
            "sub": client,
        },
        separators=(",", ":"),
    ).encode("utf-8"))
    signing = f"{header}.{claims}".encode("ascii")
    der = key.sign(signing, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{header}.{claims}.{_b64url(raw)}"


def configured() -> dict:
    return {"google": bool(google_id() and os.environ.get("GOOGLE_CLIENT_SECRET")),
            "apple": bool(apple_id() and apple_secret())}


def new_state() -> str:
    now = time.time()
    for key, made in list(_STATES.items()):
        if now - made > STATE_TTL:
            _STATES.pop(key, None)
    state = secrets.token_urlsafe(24)
    _STATES[state] = now
    return state


def check_state(state: str) -> bool:
    made = _STATES.pop(state or "", None)
    return bool(made and time.time() - made <= STATE_TTL)


def redirect_uri(base: str, vendor: str) -> str:
    return f"{public_base(base)}/api/auth/{vendor}/callback"


def start_url(vendor: str, base: str, state: str) -> str:
    callback = redirect_uri(base, vendor)
    if vendor == "google":
        query = {
            "client_id": google_id(),
            "redirect_uri": callback,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "access_type": "online",
            "prompt": "select_account",
        }
        return GOOGLE_AUTH + "?" + urllib.parse.urlencode(query)
    query = {
        "client_id": apple_id(),
        "redirect_uri": callback,
        "response_type": "code",
        "scope": "name email",
        "state": state,
        "response_mode": "form_post",
    }
    return APPLE_AUTH + "?" + urllib.parse.urlencode(query)


def _post(url: str, form: dict) -> dict:
    body = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    with urllib.request.urlopen(req, timeout=20) as res:  # noqa: S310
        return json.loads(res.read().decode("utf-8"))


def _get(url: str, token: str) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=20) as res:  # noqa: S310
        return json.loads(res.read().decode("utf-8"))


def _jwt_payload(token: str) -> dict:
    """Read the claims of a token that came straight from the vendor over TLS."""
    part = (token or "").split(".")[1] if token.count(".") == 2 else ""
    if not part:
        return {}
    part += "=" * (-len(part) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(part).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def finish(vendor: str, base: str, code: str) -> dict:
    """Swap the code for a profile. Raises on a vendor error."""
    callback = redirect_uri(base, vendor)
    if vendor == "google":
        token = _post(
            GOOGLE_TOKEN,
            {
                "code": code,
                "client_id": google_id(),
                "client_secret": (os.environ.get("GOOGLE_CLIENT_SECRET") or "").strip(),
                "redirect_uri": callback,
                "grant_type": "authorization_code",
            },
        )
        access = token.get("access_token")
        if not access:
            raise ValueError("Google did not send an access token.")
        info = _get(GOOGLE_USERINFO, access)
        subject = str(info.get("sub") or "")
        if not subject:
            raise ValueError("Google did not send a user id.")
        return {
            "provider": "google",
            "subject": subject,
            "email": info.get("email") or "",
            "name": info.get("name") or info.get("given_name") or "",
            "avatar": info.get("picture") or "",
        }

    token = _post(
        APPLE_TOKEN,
        {
            "code": code,
            "client_id": apple_id(),
            "client_secret": apple_secret(),
            "redirect_uri": callback,
            "grant_type": "authorization_code",
        },
    )
    claims = _jwt_payload(str(token.get("id_token") or ""))
    subject = str(claims.get("sub") or "")
    if not subject:
        raise ValueError("Apple did not send a user id.")
    return {
        "provider": "apple",
        "subject": subject,
        "email": claims.get("email") or "",
        "name": "",
        "avatar": "",
    }
