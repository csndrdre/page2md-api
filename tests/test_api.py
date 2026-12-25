"""Automated test suite for Page2MD Micro-API (extraction, SSRF guard, PayPal $10 checkout)."""

from __future__ import annotations

import io
import json
import pytest
from fastapi.testclient import TestClient

from app import billing
from app.main import app
from app.security import reset_rate_limits

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in (
        "API_KEYS",
        "RAPIDAPI_PROXY_SECRET",
        "PAY_TO_BASE_ADDRESS",
        "PAYPAL_CLIENT_ID",
        "PAYPAL_CLIENT_SECRET",
        "PAYPAL_ENVIRONMENT",
        "PAYPAL_PACK_PRICE_USD",
        "TOKEN_SIGNING_SECRET",
        "RATE_LIMIT_RPM",
        "DEMO_RATE_LIMIT_RPM",
        "MAX_HTML_BYTES",
    ):
        monkeypatch.delenv(v, raising=False)
    reset_rate_limits()


def test_health_and_homepage():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["service"] == "page2md-api"
    home = client.get("/")
    assert home.status_code == 200
    assert "Page2MD Micro-API" in home.text


def test_html_to_markdown_tables_and_noise_removal():
    sample = """
    <html lang="en">
      <head>
        <title>RAG Benchmarks 2026</title>
        <meta name="description" content="Fast HTML parsing benchmarks." />
      </head>
      <body>
        <nav><a href="/home">Ignore Nav</a></nav>
        <div class="cookie-banner">Accept all cookies</div>
        <article>
          <h1>RAG Benchmarks</h1>
          <p>Clean <strong>Markdown</strong> with <a href="/docs">Docs</a>.</p>
          <table>
            <thead><tr><th>Engine</th><th>RAM</th></tr></thead>
            <tbody>
              <tr><td>Page2MD</td><td>30 MB</td></tr>
              <tr><td>Chromium</td><td>500 MB</td></tr>
            </tbody>
          </table>
          <pre><code class="language-python">print("hi")</code></pre>
        </article>
        <footer>Footer text</footer>
      </body>
    </html>
    """
    r = client.post("/v1/extract", json={"html": sample, "base_url": "https://example.com"})
    assert r.status_code == 200
    d = r.json()

    assert d["metadata"]["title"] == "RAG Benchmarks 2026"
    assert d["metadata"]["description"] == "Fast HTML parsing benchmarks."
    assert d["metadata"]["estimated_tokens"] > 5
    assert "Ignore Nav" not in d["markdown"]
    assert "Accept all cookies" not in d["markdown"]
    assert "Footer text" not in d["markdown"]
    assert "# RAG Benchmarks" in d["markdown"]
    assert "[Docs](https://example.com/docs)" in d["markdown"]
    assert "```python" in d["markdown"]

    assert len(d["tables"]) == 1
    assert d["tables"][0]["headers"] == ["Engine", "RAM"]
    assert d["tables"][0]["records"][0] == {"Engine": "Page2MD", "RAM": "30 MB"}


def test_ssrf_blocks_localhost_private_and_metadata():
    for bad_url in (
        "http://127.0.0.1:8080/secret",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
    ):
        r = client.post("/v1/extract", json={"url": bad_url})
        assert r.status_code == 400, f"Expected SSRF block for {bad_url}, got {r.status_code}"


def test_paypal_checkout_and_signed_key_unlocks_extract(monkeypatch):
    monkeypatch.setenv("PAYPAL_CLIENT_ID", "sb-cid")
    monkeypatch.setenv("PAYPAL_CLIENT_SECRET", "sb-csec")
    monkeypatch.setenv("PAYPAL_ENVIRONMENT", "SANDBOX")
    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", "0x314DA6322525A9fD545bA43f06c5e71fC32c061f")

    # Unauthenticated -> 402
    assert client.post("/v1/extract", json={"html": "<p>hi</p>"}).status_code == 402

    class FakeResp:
        def __init__(self, obj):
            self._buf = io.BytesIO(json.dumps(obj).encode("utf-8"))
        def read(self):
            return self._buf.read()
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=15):
        u = req.full_url
        if u.endswith("/v1/oauth2/token"):
            return FakeResp({"access_token": "A21AA_FAKE"})
        if u.endswith("/v2/checkout/orders"):
            return FakeResp({"id": "P2MD_ORD_1", "status": "PAYER_ACTION_REQUIRED", "links": [{"rel": "approve", "href": "https://www.sandbox.paypal.com/checkoutnow?token=P2MD_ORD_1"}]})
        if u.endswith("/v2/checkout/orders/P2MD_ORD_1/capture"):
            return FakeResp({"id": "P2MD_ORD_1", "status": "COMPLETED", "purchase_units": [{"payments": {"captures": [{"status": "COMPLETED", "amount": {"currency_code": "USD", "value": "10.00"}}]}}]})
        raise AssertionError(u)

    monkeypatch.setattr(billing.urllib.request, "urlopen", fake_urlopen)

    c = client.post("/v1/billing/paypal/create-order")
    assert c.status_code == 200 and c.json()["order_id"] == "P2MD_ORD_1"

    cap = client.post("/v1/billing/paypal/capture-order", json={"order_id": "P2MD_ORD_1"})
    assert cap.status_code == 200
    api_key = cap.json()["api_key"]
    assert api_key.startswith("p2md_v1.")

    ok = client.post("/v1/extract", json={"html": "<h1>Hello</h1><p>World</p>"}, headers={"X-API-Key": api_key})
    assert ok.status_code == 200
    assert "# Hello" in ok.json()["markdown"]


def test_demo_bounds_and_rate_limit(monkeypatch):
    monkeypatch.setenv("API_KEYS", "secret-key")
    monkeypatch.setenv("DEMO_RATE_LIMIT_RPM", "2")

    assert client.post("/v1/demo/extract", json={"html": "<h1>Demo</h1>"}).status_code == 200
    assert client.post("/v1/demo/extract", json={"html": "<p>" + ("a" * 15000) + "</p>"}).status_code == 413
    assert client.post("/v1/demo/extract", json={"html": "<h1>Demo</h1>"}).status_code == 429


def test_base_usdc_autonomous_claim_and_unlock(monkeypatch):
    pay_to = "0x314DA6322525A9fD545bA43f06c5e71fC32c061f"
    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", pay_to)
    monkeypatch.setenv("TOKEN_SIGNING_SECRET", "p2md-hmac-secret-test")

    to_topic = "0x" + pay_to.lower().removeprefix("0x").rjust(64, "0")
    from_topic = "0x" + "bb" * 32
    valid_tx = "0x" + "aa" * 32

    class FakeResp:
        def __init__(self, obj):
            self._buf = io.BytesIO(json.dumps(obj).encode("utf-8"))
        def read(self):
            return self._buf.read()
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    def fake_rpc(req, timeout=15):
        return FakeResp({
            "result": {
                "status": "0x1",
                "logs": [{
                    "address": billing.BASE_USDC_CONTRACT,
                    "topics": [billing.ERC20_TRANSFER_TOPIC, from_topic, to_topic],
                    "data": hex(1_000_000),  # 1.00 USDC Starter
                }],
            }
        })

    monkeypatch.setattr(billing.urllib.request, "urlopen", fake_rpc)

    ok = client.post("/v1/billing/usdc/claim", json={"tx_hash": valid_tx})
    assert ok.status_code == 200
    body = ok.json()
    assert body["tier"] == "usdc_starter"
    assert body["valid_days"] == 30
    assert body["api_key"].startswith("p2md_v1.")

    res = client.post("/v1/extract", json={"html": "<h1>Unlocked</h1>"}, headers={"X-API-Key": body["api_key"]})
    assert res.status_code == 200
    assert "# Unlocked" in res.json()["markdown"]
