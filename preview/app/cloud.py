# SPDX-License-Identifier: Apache-2.0
"""Optional cloud object storage for Smartoai.code source bundles and reports.

Any S3-compatible bucket works: Amazon S3, Cloudflare R2, Backblaze B2,
MinIO, Supabase Storage (S3 mode) and others. It is off until these
environment values are set:

    VIGIL_S3_ENDPOINT      e.g. https://<account>.r2.cloudflarestorage.com
    VIGIL_S3_BUCKET        bucket name
    VIGIL_S3_REGION        e.g. auto, us-east-1
    VIGIL_S3_ACCESS_KEY    access key id
    VIGIL_S3_SECRET_KEY    secret access key
    VIGIL_S3_PREFIX        optional key prefix (default vigil)

When the bucket is set, the app can offload uploaded source trees and
reports to shared storage. A second app server can then restore the source
from the bucket, so a load balancer can send the next request to any server.
With no bucket set, files stay on local disk and the status says so plainly.
Only the Python standard library is used. Requests are signed with AWS
Signature Version 4.
"""

from __future__ import annotations

from envcompat import env_value, runtime_data_dir

import datetime as dt
import hashlib
import hmac
import io
import json
import os
import shutil
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = runtime_data_dir(APP_DIR)
CLOUD_DIR = DATA_DIR / "cloud"
MAX_SYNC_BYTES = 64 * 1024 * 1024


def _env() -> dict[str, str]:
    return {
        "endpoint": (env_value("S3_ENDPOINT") or "").strip().rstrip("/"),
        "bucket": (env_value("S3_BUCKET") or "").strip(),
        "region": (env_value("S3_REGION") or "auto").strip(),
        "access": (env_value("S3_ACCESS_KEY") or "").strip(),
        "secret": (env_value("S3_SECRET_KEY") or "").strip(),
        "prefix": (env_value("S3_PREFIX") or "vigil").strip().strip("/"),
    }


def configured() -> bool:
    cfg = _env()
    return bool(cfg["endpoint"] and cfg["bucket"] and cfg["access"] and cfg["secret"])


def status() -> dict:
    """Safe to show in the browser: no key, no secret."""
    cfg = _env()
    on = configured()
    return {
        "enabled": on,
        "provider": "S3-compatible" if on else "local disk",
        "bucket": cfg["bucket"] if on else "",
        "endpoint": cfg["endpoint"].split("://")[-1].split("/")[0] if on else "",
        "prefix": cfg["prefix"] if on else "",
        "detail": (
            "Cloud storage is on. Source bundles are copied to the bucket, so any app server can restore them."
            if on
            else "Cloud storage is off. Files stay on this machine's disk. Set VIGIL_S3_* values to turn it on."
        ),
    }


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret: str, date: str, region: str) -> bytes:
    k_date = _sign(("AWS4" + secret).encode("utf-8"), date)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, "s3")
    return _sign(k_service, "aws4_request")


def _request(method: str, key: str, body: bytes = b"", ctype: str = "application/octet-stream") -> bytes:
    """Send one signed S3 request and return the body."""
    cfg = _env()
    if not configured():
        raise RuntimeError("Cloud storage is not set up.")
    key = f"{cfg['prefix']}/{key.lstrip('/')}" if cfg["prefix"] else key.lstrip("/")
    encoded = urllib.parse.quote(key, safe="/-_.~")
    endpoint = cfg["endpoint"]
    host = urllib.parse.urlsplit(endpoint).netloc
    # Path-style URLs work on MinIO and R2. A bucket in the endpoint is fine too.
    if f"/{cfg['bucket']}" not in endpoint:
        url = f"{endpoint}/{cfg['bucket']}/{encoded}"
    else:
        url = f"{endpoint}/{encoded}"
    now = dt.datetime.now(dt.UTC)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body or b"").hexdigest()
    headers = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if body:
        headers["content-type"] = ctype
    signed = ";".join(sorted(headers))
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or "/"
    canonical = "\n".join([
        method, path, parsed.query or "", canonical_headers, signed, payload_hash,
    ])
    scope = f"{date}/{cfg['region']}/s3/aws4_request"
    to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, scope,
        hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    ])
    signature = hmac.new(
        _signing_key(cfg["secret"], date, cfg["region"]), to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={cfg['access']}/{scope}, "
        f"SignedHeaders={signed}, Signature={signature}"
    )
    if body:
        headers["Content-Type"] = ctype
    req = urllib.request.Request(url, data=body if body else None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as res:  # noqa: S310
            return res.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise RuntimeError(f"Cloud storage answered HTTP {exc.code}: {detail}") from exc


def put_bytes(key: str, data: bytes, ctype: str = "application/octet-stream") -> bool:
    if not configured():
        return False
    _request("PUT", key, data, ctype)
    return True


def get_bytes(key: str) -> bytes | None:
    if not configured():
        return None
    try:
        return _request("GET", key)
    except RuntimeError:
        return None


def marker_path(chat_id: str) -> Path:
    return CLOUD_DIR / f"{chat_id}.json"


def sync_source(chat_id: str, source_dir: Path) -> dict:
    """Pack one source tree and copy it to the bucket. Returns a real status."""
    if not configured():
        return {"ok": False, "detail": "Cloud storage is off."}
    if not source_dir.is_dir():
        return {"ok": False, "detail": "The source folder is not there."}
    total = sum(p.stat().st_size for p in source_dir.rglob("*") if p.is_file())
    if total > MAX_SYNC_BYTES:
        return {"ok": False, "detail": f"Source is larger than {MAX_SYNC_BYTES // (1024 * 1024)} MB; left on local disk."}
    CLOUD_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f"{chat_id}-", suffix=".zip", dir=str(CLOUD_DIR))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=4) as zf:
            for path in source_dir.rglob("*"):
                if path.is_file():
                    rel = str(path.relative_to(source_dir))
                    zf.write(path, rel)
        data = tmp.read_bytes()
        put_bytes(f"sources/{chat_id}.zip", data, "application/zip")
        marker = {
            "chat_id": chat_id, "key": f"sources/{chat_id}.zip",
            "bytes": len(data), "files": sum(1 for _ in source_dir.rglob("*") if _.is_file()),
            "synced_at": dt.datetime.now(dt.UTC).isoformat(),
        }
        marker_path(chat_id).write_text(json.dumps(marker, indent=2), encoding="utf-8")
        return {"ok": True, "detail": f"Copied {len(data)} bytes to cloud storage.", **marker}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": str(exc)[:300]}
    finally:
        tmp.unlink(missing_ok=True)


def restore_source(chat_id: str, dest: Path) -> bool:
    """Bring a source tree back from the bucket on another app server."""
    if not configured() or dest.is_dir() and any(dest.iterdir()):
        return dest.is_dir() and any(dest.iterdir())
    data = get_bytes(f"sources/{chat_id}.zip")
    if not data:
        return False
    try:
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                name = info.filename.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/") or info.is_dir():
                    continue
                target = (dest / name).resolve()
                if dest.resolve() not in target.parents:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as out:
                    shutil.copyfileobj(src, out)
        return True
    except Exception:  # noqa: BLE001
        return False


def put_report(chat_id: str, name: str, text: str) -> bool:
    if not configured():
        return False
    try:
        put_bytes(f"reports/{chat_id}/{name}", text.encode("utf-8"), "text/plain; charset=utf-8")
        return True
    except RuntimeError:
        return False
