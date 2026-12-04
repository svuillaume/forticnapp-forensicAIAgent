"""FortiCNAPP API client: access token and requests."""
import json
import os
import time
import urllib.error
import urllib.request


# ── FortiCNAPP API ────────────────────────────────────────────────────────────

_lw_token: str | None = None
_lw_token_expiry: float = 0.0


_CSP_CANONICAL = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}


def _canonical_csp(csp: str) -> str:
    return _CSP_CANONICAL.get(csp.lower(), csp)


def _lw_base_url() -> str:
    account = os.getenv("LW_ACCOUNT", "").strip()
    if not account:
        raise ValueError("LW_ACCOUNT not set — add it to .env (e.g. LW_ACCOUNT=mycompany)")
    if account.endswith(".lacework.net"):
        return f"https://{account}"
    return f"https://{account}.lacework.net"


def _get_token() -> str:
    global _lw_token, _lw_token_expiry
    if _lw_token and time.time() < _lw_token_expiry - 60:
        return _lw_token

    key_id  = (os.getenv("LW_KEY_ID") or os.getenv("LW_API_KEY_ID", "")).strip()
    secret  = (os.getenv("LW_SECRET") or os.getenv("LW_API_KEY_SECRET", "")).strip()
    if not key_id or not secret:
        raise ValueError("LW_KEY_ID and LW_SECRET not set — add them to .env")

    req = urllib.request.Request(
        f"{_lw_base_url()}/api/v2/access/tokens",
        data=json.dumps({"keyId": key_id, "expiryTime": 3600}).encode(),
        headers={"Content-Type": "application/json", "X-LW-UAKS": secret},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        hint = ""
        if e.code == 404:
            hint = f"\nHint: Check LW_ACCOUNT='{os.getenv('LW_ACCOUNT')}' — use just the subdomain."
        elif e.code in (401, 403):
            hint = "\nHint: Invalid key ID or secret — regenerate at Settings → API Keys."
        raise RuntimeError(f"Token request failed ({e.code}): {body}{hint}") from e

    _lw_token = data["token"]
    _lw_token_expiry = time.time() + 3600
    return _lw_token


def _lw_request(method: str, path: str, body: dict | None = None) -> dict:
    headers = {
        "Authorization": f"Bearer {_get_token()}",
        "Content-Type": "application/json",
    }
    sub_account = os.getenv("LW_SUB_ACCOUNT", "").strip()
    if sub_account:
        headers["Account-Name"] = sub_account
    req = urllib.request.Request(
        f"{_lw_base_url()}{path}",
        data=json.dumps(body).encode() if body else None,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        body = e.read()
        if not body.strip():
            return {}
        raise RuntimeError(f"API error {e.code}: {body.decode('utf-8', errors='replace')}") from e
