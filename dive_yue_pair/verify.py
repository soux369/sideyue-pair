"""Verification client for Muse official API `/fetch_vms`."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from .protocol import MusePairingRecord, MuseServerHosts


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    status_code: int
    reason: str


def verify_fetch_vms(
    record: MusePairingRecord,
    *,
    timeout_seconds: float = 15.0,
    api_root_override: str | None = None,
) -> VerifyResult:
    """Verify paired device credentials against official Muse `/fetch_vms`.

    Never logs or includes `access_token` in error messages.
    """
    if api_root_override is not None:
        root = api_root_override.rstrip("/")
    else:
        if not MuseServerHosts.api_allowed(record.api_url_v2):
            return VerifyResult(ok=False, status_code=0, reason="invalid_host")
        root = MuseServerHosts.api_root(record.api_url_v2)

    url = f"{root}/fetch_vms"
    req = urllib.request.Request(
        url=url,
        method="GET",
        headers={
            "Authorization": f"Bearer {record.access_token}",
            "X-API-Version": "1.0.0",
            "User-Agent": "dive-yue-pair/0.1.0",
        },
    )

    context = ssl.create_default_context() if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds, context=context) as resp:
            status_code = int(getattr(resp, "status", 200))
            raw_body = resp.read()
    except urllib.error.HTTPError as exc:
        return VerifyResult(ok=False, status_code=int(exc.code), reason=f"HTTP {exc.code}")
    except urllib.error.URLError as exc:
        return VerifyResult(ok=False, status_code=0, reason=f"network_error:{type(exc.reason).__name__}")
    except Exception as exc:
        return VerifyResult(ok=False, status_code=0, reason=f"request_error:{type(exc).__name__}")

    if status_code != 200:
        return VerifyResult(ok=False, status_code=status_code, reason=f"HTTP {status_code}")

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return VerifyResult(ok=False, status_code=status_code, reason="invalid_json")

    if not isinstance(parsed, dict) or not isinstance(parsed.get("vm_list"), list):
        return VerifyResult(ok=False, status_code=status_code, reason="missing_vm_list")

    return VerifyResult(ok=True, status_code=status_code, reason="ok")
