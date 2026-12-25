"""
PayPal Orders v2 checkout client & stateless HMAC-SHA256 API key provisioning
for Page2MD Micro-API (`p2md_v1.*`). Zero database required.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from typing import Any

KEY_PREFIX = "p2md_v1."
DEFAULT_PACK_PRICE_USD = "10.00"
DEFAULT_PACK_NAME = "Page2MD Pro — 10,000 Extractions (1 Year Access)"
DEFAULT_PACK_TTL_DAYS = 365


def get_paypal_env() -> str:
    val = os.getenv("PAYPAL_ENVIRONMENT", "SANDBOX").strip().upper()
    return "PRODUCTION" if val in ("PRODUCTION", "LIVE") else "SANDBOX"


def get_paypal_api_base() -> str:
    return "https://api-m.paypal.com" if get_paypal_env() == "PRODUCTION" else "https://api-m.sandbox.paypal.com"


def is_paypal_configured() -> bool:
    return bool(os.getenv("PAYPAL_CLIENT_ID", "").strip() and os.getenv("PAYPAL_CLIENT_SECRET", "").strip())


def get_pack_price_usd() -> str:
    raw = os.getenv("PAYPAL_PACK_PRICE_USD", DEFAULT_PACK_PRICE_USD).strip()
    try:
        val = float(raw)
        return f"{val:.2f}" if val > 0 else DEFAULT_PACK_PRICE_USD
    except ValueError:
        return DEFAULT_PACK_PRICE_USD


def _get_signing_secret() -> bytes | None:
    explicit = os.getenv("TOKEN_SIGNING_SECRET", "").strip()
    if explicit:
        return explicit.encode("utf-8")
    pp_secret = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
    if pp_secret:
        return hashlib.sha256(f"page2md-key-signing:{pp_secret}".encode("utf-8")).digest()
    return None


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def issue_signed_api_key(order_id: str, tier: str = "pro10k", ttl_days: int = DEFAULT_PACK_TTL_DAYS) -> str:
    secret = _get_signing_secret()
    if not secret:
        raise RuntimeError("TOKEN_SIGNING_SECRET or PAYPAL_CLIENT_SECRET must be configured.")
    now = int(time.time())
    payload = {"ord": order_id, "tier": tier, "iat": now, "exp": now + (ttl_days * 86400)}
    payload_b64 = _b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{KEY_PREFIX}{payload_b64}.{_b64u_encode(sig)}"


def verify_signed_api_key(token: str) -> dict[str, Any] | None:
    if not token or not token.startswith(KEY_PREFIX):
        return None
    secret = _get_signing_secret()
    if not secret:
        return None
    body = token[len(KEY_PREFIX) :]
    if "." not in body:
        return None
    payload_b64, sig_b64 = body.split(".", 1)
    expected_sig = _b64u_encode(hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None
    try:
        payload = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def fetch_paypal_oauth_token(client_id: str | None = None, client_secret: str | None = None) -> str:
    cid = (client_id or os.getenv("PAYPAL_CLIENT_ID", "")).strip()
    csec = (client_secret or os.getenv("PAYPAL_CLIENT_SECRET", "")).strip()
    if not cid or not csec:
        raise RuntimeError("PayPal credentials are not configured.")
    creds = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        f"{get_paypal_api_base()}/v1/oauth2/token",
        data=b"grant_type=client_credentials",
        headers={
            "Authorization": f"Basic {creds}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "page2md-api/0.1",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    token = data.get("access_token")
    if not token:
        raise RuntimeError("PayPal OAuth response missing access_token.")
    return str(token)


def create_paypal_order(return_url: str, cancel_url: str) -> dict[str, Any]:
    access_token = fetch_paypal_oauth_token()
    amount_str = get_pack_price_usd()
    body = {
        "intent": "CAPTURE",
        "purchase_units": [{"description": DEFAULT_PACK_NAME, "amount": {"currency_code": "USD", "value": amount_str}}],
        "payment_source": {
            "paypal": {
                "experience_context": {
                    "brand_name": "Page2MD API",
                    "landing_page": "LOGIN",
                    "user_action": "PAY_NOW",
                    "return_url": return_url,
                    "cancel_url": cancel_url,
                }
            }
        },
    }
    req = urllib.request.Request(
        f"{get_paypal_api_base()}/v2/checkout/orders",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "page2md-api/0.1",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        order = json.loads(resp.read().decode("utf-8"))
    approve_url = next((l.get("href") for l in (order.get("links") or []) if l.get("rel") in ("payer-action", "approve")), None)
    return {
        "order_id": order.get("id"),
        "status": order.get("status"),
        "environment": get_paypal_env(),
        "amount_usd": amount_str,
        "approve_url": approve_url,
    }


def capture_paypal_order(order_id: str) -> dict[str, Any]:
    clean_id = order_id.strip()
    if not clean_id or not all(c.isalnum() or c in "-_" for c in clean_id):
        raise ValueError("Invalid PayPal order_id format.")
    access_token = fetch_paypal_oauth_token()
    req = urllib.request.Request(
        f"{get_paypal_api_base()}/v2/checkout/orders/{urllib.parse.quote(clean_id)}/capture",
        data=b"{}",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "page2md-api/0.1",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        result = json.loads(resp.read().decode("utf-8"))
    if result.get("status") != "COMPLETED":
        raise ValueError(f"PayPal order not completed (status={result.get('status')}).")

    expected_min = float(get_pack_price_usd())
    captured_amount = 0.0
    captured_currency = ""
    for pu in result.get("purchase_units") or []:
        for cap in ((pu.get("payments") or {}).get("captures")) or []:
            if cap.get("status") == "COMPLETED":
                amt = cap.get("amount") or {}
                captured_currency = str(amt.get("currency_code") or "")
                captured_amount += float(amt.get("value") or 0.0)
    if captured_currency != "USD" or captured_amount + 1e-6 < expected_min:
        raise ValueError(
            f"Captured payment verification failed: expected >= {expected_min:.2f} USD, "
            f"got {captured_amount:.2f} {captured_currency or 'UNKNOWN'}."
        )
    api_key = issue_signed_api_key(order_id=clean_id, tier="pro10k")
    return {
        "status": "COMPLETED",
        "environment": get_paypal_env(),
        "order_id": clean_id,
        "amount_usd": f"{captured_amount:.2f}",
        "api_key": api_key,
        "header_name": "X-API-Key",
    }
