"""
Page2MD Micro-API v0.1.0 — HTML/Webpage-to-Clean-Markdown, Structured JSON Tables,
Metadata & Token Estimator for AI/RAG Agents.
"""

from __future__ import annotations

import os
import urllib.error
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.billing import (
    capture_paypal_order,
    create_paypal_order,
    get_pack_price_usd,
    get_paypal_env,
    is_paypal_configured,
    verify_base_usdc_tx_and_issue_key,
)
from app.extractor import ExtractOptions, SSRFBlockedError, extract_html, fetch_public_url
from app.security import (
    DEMO_MAX_BYTES,
    MAX_HTML_BYTES,
    get_auth_mode,
    get_payment_info,
    has_valid_alt_auth,
    verify_access,
    verify_demo_access,
)
from app.mcp_http import McpPromptDef, McpToolDef, mount_mcp_http
from app.x402 import X402PaymentMiddleware, X402RouteSpec, openapi_x_payment_info

app = FastAPI(
    title="Page2MD Micro-API",
    version="0.6.0",
    description=(
        "Convert messy HTML or public HTTP(S) URLs into clean LLM-ready Markdown, structured JSON tables, "
        "deduplicated links, metadata, and estimated token counts. Takes html or url. "
        "SSRF-hardened, zero headless browser. For JS-rendered SPA screenshots, use a headless browser API instead."
    ),
)

X402_ROUTES = {
    ("POST", "/v1/extract"): X402RouteSpec(
        method="POST",
        path="/v1/extract",
        description=(
            "Convert raw HTML or a public URL into clean GFM Markdown, structured JSON tables, links, metadata, and LLM token count. "
            "Takes html or url plus optional main_content_only. For JavaScript-rendered SPAs requiring Chromium, use a browser scraper instead."
        ),
        input_example={"html": "<article><h1>Pricing</h1><table><tr><th>Plan</th><th>USD</th></tr><tr><td>Pro</td><td>$10</td></tr></table></article>"},
        output_example={"markdown": "# Pricing\n\n| Plan | USD |\n| --- | --- |\n| Pro | $10 |", "tables": [{"headers": ["Plan", "USD"], "records": [{"Plan": "Pro", "USD": "$10"}]}]},
        input_schema={"type": "object", "properties": {"html": {"type": "string"}, "url": {"type": "string"}, "main_content_only": {"type": "boolean"}}},
    ),
}
app.add_middleware(X402PaymentMiddleware, routes=X402_ROUTES, has_alt_auth=has_valid_alt_auth)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "Mcp-Session-Id"],
)

STOREFRONT_URL = "https://csndrdre.github.io/agent-toolbox-mcp/"
ALLOWED_CHECKOUT_BASES = ("https://csndrdre.github.io/agent-toolbox-mcp",)


def _resolve_checkout_base(request: Request, return_base: str | None) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    if return_base:
        rb = return_base.strip().rstrip("/")
        if any(rb == allowed or rb.startswith(allowed + "/") for allowed in ALLOWED_CHECKOUT_BASES) or rb == origin:
            return rb
    return origin


class ExtractRequest(BaseModel):
    html: str | None = Field(default=None, description="Raw HTML string to convert")
    url: str | None = Field(default=None, description="Public HTTP(S) URL to fetch and extract (SSRF-hardened)")
    base_url: str | None = Field(default=None, description="Optional base URL to resolve relative links when passing raw html")
    main_content_only: bool = Field(default=True, description="Strip nav/footer/aside/cookie banners and focus main article")
    include_tables: bool = True
    include_links: bool = True
    include_headings: bool = True


class DemoExtractRequest(BaseModel):
    html: str = Field(..., description="Raw HTML snippet (<= 12 KB) for live homepage sandbox")
    main_content_only: bool = True


class CaptureOrderRequest(BaseModel):
    order_id: str = Field(..., description="PayPal order ID returned after buyer approval")


class ClaimUsdcRequest(BaseModel):
    tx_hash: str = Field(..., description="Confirmed Base Mainnet Native USDC transfer transaction hash (0x...)")


def _build_landing_html() -> str:
    pp_enabled = is_paypal_configured()
    pp_env = get_paypal_env()
    pack_price = get_pack_price_usd()
    badge = " (Sandbox Test Mode)" if pp_env == "SANDBOX" else ""
    buy_btn = (
        '<div style="display:flex;flex-wrap:wrap;gap:8px;">'
        '<button class="btn" style="background:#0ea5e9;" onclick="buyWithPayPal(\'starter\')">$3 Starter (30d)</button>'
        f'<button class="btn paypal" id="buyBtn" onclick="buyWithPayPal(\'pro\')">'
        f'Buy Instant API Key — ${pack_price} via PayPal{badge}</button>'
        '<button class="btn" style="background:#8b5cf6;" onclick="buyWithPayPal(\'agency\')">$29 Agency (5x RPM)</button>'
        '</div>'
        if pp_enabled
        else '<a class="btn sec" href="/pricing">View Pricing &amp; USDC / RapidAPI Access</a>'
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Page2MD Micro-API — HTML &amp; Webpage to LLM-Ready Markdown + Tables</title>
  <style>
    :root {{ --bg: #0b1020; --card: #131a2e; --border: #253052; --text: #e6ecf8; --muted: #93a3c7; --accent: #8b5cf6; --pp: #0070ba; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }}
    .wrap {{ max-width: 980px; margin: 0 auto; padding: 36px 20px 64px; }}
    h1 {{ margin: 0 0 8px; font-size: 2rem; }}
    .sub {{ color: var(--muted); margin: 0 0 22px; max-width: 760px; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 24px; }}
    a.btn, button.btn {{ display: inline-block; background: var(--accent); color: #fff; border: 0; text-decoration: none; padding: 10px 16px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.95rem; }}
    a.btn.sec {{ background: var(--card); border: 1px solid var(--border); color: var(--text); }}
    button.btn.paypal {{ background: var(--pp); }}
    .banner {{ display: none; background: rgba(16,185,129,0.14); border: 1px solid rgba(16,185,129,0.4); color: #d1fae5; padding: 16px; border-radius: 10px; margin-bottom: 22px; }}
    .banner.err {{ background: rgba(239,68,68,0.14); border-color: rgba(239,68,68,0.4); color: #fecaca; }}
    .keybox {{ background: #090d1a; border: 1px solid var(--border); padding: 10px 12px; border-radius: 6px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; word-break: break-all; margin-top: 8px; color: #fde68a; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
    @media (max-width: 820px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }}
    .card h2 {{ margin: 0 0 10px; font-size: 1.05rem; }}
    textarea {{ width: 100%; min-height: 220px; background: #090d1a; color: #dbeafe; border: 1px solid var(--border); border-radius: 8px; padding: 12px; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; }}
    pre {{ margin: 0; background: #090d1a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; max-height: 290px; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; color: #d1fae5; }}
    .buycard {{ margin-top: 22px; background: linear-gradient(135deg, #131a2e, #1d1942); border: 1px solid #3c3473; border-radius: 12px; padding: 20px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; }}
    code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #c4b5fd; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div style="background:linear-gradient(90deg,#2e1065,#172554);border:1px solid #8b5cf6;border-radius:10px;padding:10px 14px;margin-bottom:18px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;font-size:0.9rem;">
      <span><strong>One Key = All 45 Tools:</strong> Your Page2MD key also unlocks Agent Toolbox (20), Data Forge (20), CSV Doctor (2) &amp; LogStruct (2).</span>
      <a href="{STOREFRONT_URL}" style="color:#c4b5fd;font-weight:700;text-decoration:none;">Browse Full 45-Tool Storefront &rarr;</a>
    </div>
    <h1>Page2MD Micro-API</h1>
    <p class="sub">Turn raw HTML or public URLs into clean LLM/RAG-ready Markdown, structured JSON tables, deduplicated links, metadata, and token counts—sub-15ms, SSRF-hardened, zero headless Chromium bloat.</p>
    <div class="actions">
      <a class="btn" href="/docs">OpenAPI Docs (/docs)</a>
      <a class="btn sec" href="/pricing">Pricing &amp; USDC Rails (/pricing)</a>
      <a class="btn sec" href="/health">Health (/health)</a>
    </div>
    <div id="payBanner" class="banner"></div>

    <div class="grid">
      <div class="card">
        <h2>1. Paste Messy HTML (Free Live Demo &le; 12 KB)</h2>
        <textarea id="inp">&lt;html lang="en"&gt;&lt;head&gt;&lt;title&gt;Q4 Cloud Pricing&lt;/title&gt;&lt;/head&gt;&lt;body&gt;
&lt;nav&gt;&lt;a href="/login"&gt;Login&lt;/a&gt;&lt;/nav&gt;
&lt;div class="cookie-banner"&gt;Accept cookies&lt;/div&gt;
&lt;article&gt;
  &lt;h1&gt;Q4 API Plans&lt;/h1&gt;
  &lt;p&gt;Compare our &lt;strong&gt;zero-bloat&lt;/strong&gt; tiers below:&lt;/p&gt;
  &lt;table&gt;
    &lt;thead&gt;&lt;tr&gt;&lt;th&gt;Plan&lt;/th&gt;&lt;th&gt;Requests&lt;/th&gt;&lt;th&gt;Price&lt;/th&gt;&lt;/tr&gt;&lt;/thead&gt;
    &lt;tbody&gt;
      &lt;tr&gt;&lt;td&gt;Free&lt;/td&gt;&lt;td&gt;100&lt;/td&gt;&lt;td&gt;$0&lt;/td&gt;&lt;/tr&gt;
      &lt;tr&gt;&lt;td&gt;Pro&lt;/td&gt;&lt;td&gt;10,000&lt;/td&gt;&lt;td&gt;$10&lt;/td&gt;&lt;/tr&gt;
    &lt;/tbody&gt;
  &lt;/table&gt;
&lt;/article&gt;
&lt;footer&gt;Copyright 2026&lt;/footer&gt;
&lt;/body&gt;&lt;/html&gt;</textarea>
        <div style="margin-top:12px;"><button class="btn" id="runBtn" onclick="runDemo()">Extract Markdown &amp; Tables</button></div>
      </div>
      <div class="card">
        <h2>2. LLM-Ready Output</h2>
        <pre id="out">Click "Extract Markdown &amp; Tables" to test...</pre>
      </div>
    </div>

    <div class="buycard">
      <div>
        <strong style="font-size:1.05rem;">Need Production URL &amp; Large HTML Extraction (+ All 45 Suite Tools)?</strong>
        <div style="color:#93a3c7; font-size:0.92rem; margin-top:4px;">Instant signed API key via PayPal (<strong>$3</strong> Starter &middot; <strong>$10</strong> 1yr Pro &middot; <strong>$29</strong> Agency 5x RPM), Base Mainnet USDC (<strong>$1 / $10 / $25</strong>), or <strong>$0.01/call</strong> x402.</div>
      </div>
      <div>{buy_btn}</div>
    </div>

    <div class="card" style="margin-top:16px;">
      <h2>Instant Self-Serve Base Mainnet USDC Unlock (No Account Needed)</h2>
      <div style="color:#93a3c7; font-size:0.9rem; margin-bottom:10px;">
        Send <strong>1+ USDC</strong> (Starter, 30d), <strong>10+ USDC</strong> (Pro, 1 yr), or <strong>25+ USDC</strong> (Agency, 1 yr 5x RPM) on <strong>Base Mainnet</strong> to
        <code>{os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")}</code>, then paste your tx hash for an immediate all-45-tools <code>X-API-Key</code>:
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:8px;">
        <input id="usdcTx" type="text" placeholder="0x... Base Mainnet USDC transaction hash" style="flex:1; min-width:260px; background:#090d1a; color:#e6ecf8; border:1px solid #253052; border-radius:8px; padding:10px 12px; font-family:ui-monospace,Consolas,monospace; font-size:13px;" />
        <button class="btn" id="claimUsdcBtn" onclick="claimUsdc()">Verify Tx &amp; Get API Key</button>
      </div>
    </div>
  </div>
  <script>
    async function runDemo() {{
      const btn = document.getElementById('runBtn');
      const out = document.getElementById('out');
      btn.disabled = true; btn.textContent = 'Extracting...';
      try {{
        const res = await fetch('/v1/demo/extract', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ html: document.getElementById('inp').value, main_content_only: true }})
        }});
        const data = await res.json();
        out.textContent = JSON.stringify(data, null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e;
      }} finally {{
        btn.disabled = false; btn.textContent = 'Extract Markdown & Tables';
      }}
    }}

    async function buyWithPayPal(tier='pro') {{
      const btn = document.getElementById('buyBtn');
      const banner = document.getElementById('payBanner');
      if (btn) {{ btn.disabled = true; btn.textContent = 'Creating PayPal Checkout...'; }}
      try {{
        const res = await fetch('/v1/billing/paypal/create-order?tier=' + encodeURIComponent(tier), {{ method: 'POST' }});
        const data = await res.json();
        if (!res.ok || !data.approve_url) {{
          banner.className = 'banner err'; banner.style.display = 'block';
          banner.textContent = 'PayPal checkout error: ' + JSON.stringify(data);
          return;
        }}
        window.location.href = data.approve_url;
      }} catch (e) {{
        banner.className = 'banner err'; banner.style.display = 'block';
        banner.textContent = 'Network error: ' + e;
      }} finally {{
        if (btn) btn.disabled = false;
      }}
    }}

    async function claimUsdc() {{
      const tx = document.getElementById('usdcTx').value.trim();
      const btn = document.getElementById('claimUsdcBtn');
      const banner = document.getElementById('payBanner');
      if (!tx) return;
      btn.disabled = true; btn.textContent = 'Verifying on Base...';
      try {{
        const res = await fetch('/v1/billing/usdc/claim', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ tx_hash: tx }})
        }});
        const data = await res.json();
        banner.style.display = 'block';
        if (!res.ok) {{
          banner.className = 'banner err';
          banner.textContent = 'Base USDC verification failed: ' + (data.detail || JSON.stringify(data));
          return;
        }}
        banner.className = 'banner';
        banner.innerHTML = '<strong>Verified ' + data.amount_usdc + ' USDC on Base (' + data.tier + ', ' + data.valid_days + ' days)!</strong> Save your <code>X-API-Key</code>:<div class="keybox">' + data.api_key + '</div>';
      }} catch (e) {{
        banner.className = 'banner err'; banner.style.display = 'block';
        banner.textContent = 'Network error: ' + e;
      }} finally {{
        btn.disabled = false; btn.textContent = 'Verify Tx & Get API Key';
      }}
    }}

    (async function handlePayPalReturn() {{
      const params = new URLSearchParams(window.location.search);
      const orderId = params.get('token');
      if (params.get('paypal_return') === '1' && orderId) {{
        const banner = document.getElementById('payBanner');
        banner.style.display = 'block';
        banner.textContent = 'Confirming PayPal payment and issuing your API key...';
        try {{
          const res = await fetch('/v1/billing/paypal/capture-order', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ order_id: orderId }})
          }});
          const data = await res.json();
          if (!res.ok) {{
            banner.className = 'banner err'; banner.textContent = 'Capture error: ' + JSON.stringify(data); return;
          }}
          banner.innerHTML = '<strong>Payment confirmed ($' + data.amount_usd + ' USD, Order ' + data.order_id + ')!</strong> Save your <code>X-API-Key</code>:<div class="keybox">' + data.api_key + '</div>';
          window.history.replaceState({{}}, document.title, '/');
        }} catch (e) {{
          banner.className = 'banner err'; banner.textContent = 'Capture error: ' + e;
        }}
      }}
    }})();
  </script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def landing() -> str:
    return _build_landing_html()


@app.get("/llms.txt", response_class=PlainTextResponse, include_in_schema=False)
def llms_txt(request: Request) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    pay_base = os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")
    pay_sol = os.getenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    return (
        f"# Page2MD Micro-API (v{app.version})\n\n"
        "> SSRF-hardened HTML & public webpage to LLM/RAG-ready Markdown, structured JSON tables, links, metadata & token counts.\n\n"
        "## Paid Endpoint ($0.01 USDC/call via x402 v2 on Base & Solana Mainnet)\n"
        f"- POST {origin}/v1/extract — Convert raw HTML or a public URL into clean GitHub-Flavored Markdown, JSON tables, links & token count.\n\n"
        "## Discovery & Payment\n"
        f"- Full 45-Tool Storefront & Unified Key Checkout: {STOREFRONT_URL}\n"
        f"- OpenAPI 3.1: {origin}/openapi.json\n"
        f"- x402 Discovery: {origin}/.well-known/x402\n"
        f"- Base Mainnet USDC payTo: {pay_base}\n"
        f"- Solana Mainnet USDC payTo: {pay_sol}\n"
        f"- Self-Serve Unified 45-Tool Pass: PayPal ($3 Starter / $10 Pro / $29 Agency) or Base USDC ($1 / $10 / $25) at {origin}/\n"
        f"- Remote Streamable HTTP MCP Endpoint: {origin}/mcp\n"
        "- Local stdio MCP Server (all 45 suite tools): npx -y github:csndrdre/agent-toolbox-mcp\n"
    )


@app.get("/health")
def health() -> dict[str, str | int | bool]:
    return {
        "status": "ok",
        "service": "page2md-api",
        "version": app.version,
        "auth_mode": get_auth_mode(),
        "paypal_checkout_enabled": is_paypal_configured(),
        "paypal_environment": get_paypal_env() if is_paypal_configured() else "disabled",
        "max_html_bytes": int(os.getenv("MAX_HTML_BYTES", str(MAX_HTML_BYTES))),
    }


@app.get("/pricing")
def pricing() -> dict:
    return get_payment_info()


@app.get("/.well-known/x402", include_in_schema=False)
def x402_discovery(request: Request) -> dict:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    return {"version": 1, "resources": [f"{origin}/v1/extract"]}


@app.get("/.well-known/x402.json")
def x402_manifest() -> dict:
    return {
        "service": "Page2MD Micro-API",
        "version": app.version,
        "endpoints": [
            {"method": "POST", "path": "/v1/extract", "description": "Convert HTML or public URL to clean Markdown, tables, links, and token counts"},
        ],
        "payment": get_payment_info(),
    }


@app.post("/v1/billing/usdc/claim")
def usdc_claim_endpoint(payload: ClaimUsdcRequest) -> dict:
    try:
        return verify_base_usdc_tx_and_issue_key(payload.tx_hash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Base RPC verification error: {exc}") from exc


@app.post("/v1/billing/paypal/create-order")
def paypal_create_order_endpoint(
    request: Request,
    tier: str = Query(default="pro"),
    return_base: str | None = Query(default=None),
) -> dict:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured on this server yet.")
    base_url = _resolve_checkout_base(request, return_base)
    try:
        return create_paypal_order(return_url=f"{base_url}/?paypal_return=1", cancel_url=f"{base_url}/?paypal_cancel=1", tier=tier)
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"PayPal API error ({exc.code}).") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"PayPal checkout error: {exc}") from exc


@app.post("/v1/billing/paypal/capture-order")
def paypal_capture_order_endpoint(payload: CaptureOrderRequest) -> dict:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured on this server yet.")
    try:
        return capture_paypal_order(payload.order_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"PayPal capture failed ({exc.code}).") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"PayPal capture error: {exc}") from exc


@app.post("/v1/demo/extract", include_in_schema=False)
def demo_extract_endpoint(payload: DemoExtractRequest, _caller: str = Depends(verify_demo_access)) -> dict:
    raw = payload.html.encode("utf-8")
    if len(raw) > DEMO_MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"Demo HTML limited to {DEMO_MAX_BYTES} bytes.")
    return extract_html(payload.html, ExtractOptions(main_content_only=payload.main_content_only))


X402_RESPONSES = {402: {"description": "Payment Required — x402 v2 USDC offer on Base Mainnet & Solana Mainnet ($0.01/call)"}}


@app.post("/v1/extract", openapi_extra=openapi_x_payment_info("0.01"), responses=X402_RESPONSES)
def extract_endpoint(payload: ExtractRequest, _caller: str = Depends(verify_access)) -> dict:
    if not payload.html and not payload.url:
        raise HTTPException(status_code=422, detail="Provide either 'html' or 'url'.")

    html_content = payload.html or ""
    effective_base = payload.base_url

    if payload.url:
        try:
            final_url, html_content = fetch_public_url(payload.url)
            effective_base = final_url
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=f"Blocked URL: {exc}") from exc
        except ValueError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
    else:
        limit = int(os.getenv("MAX_HTML_BYTES", str(MAX_HTML_BYTES)))
        if len(html_content.encode("utf-8")) > limit:
            raise HTTPException(status_code=413, detail=f"HTML payload exceeds {limit} bytes.")

    opts = ExtractOptions(
        main_content_only=payload.main_content_only,
        include_tables=payload.include_tables,
        include_links=payload.include_links,
        include_headings=payload.include_headings,
        base_url=effective_base,
    )
    return extract_html(html_content, opts)


def _mcp_demo_extract(a: dict) -> dict:
    html = str(a.get("html") or "")
    if not html:
        raise ValueError("Provide raw 'html' (<=12 KB) for free demo extraction.")
    if len(html.encode("utf-8")) > DEMO_MAX_BYTES:
        raise ValueError(f"Demo HTML limited to {DEMO_MAX_BYTES} bytes.")
    return extract_html(html, ExtractOptions(main_content_only=bool(a.get("main_content_only", True))))


def _mcp_extract(a: dict) -> dict:
    req = ExtractRequest(**a)
    if not req.html and not req.url:
        raise ValueError("Provide either 'html' or 'url'.")
    html_content = req.html or ""
    effective_base = req.base_url
    if req.url:
        final_url, html_content = fetch_public_url(req.url)
        effective_base = final_url
    else:
        limit = int(os.getenv("MAX_HTML_BYTES", str(MAX_HTML_BYTES)))
        if len(html_content.encode("utf-8")) > limit:
            raise ValueError(f"HTML payload exceeds {limit} bytes.")
    return extract_html(html_content, ExtractOptions(main_content_only=req.main_content_only, include_tables=req.include_tables, include_links=req.include_links, include_headings=req.include_headings, base_url=effective_base))


mount_mcp_http(
    app,
    server_name="page2md-api",
    server_version=app.version,
    price_label="$0.01",
    tools=[
        McpToolDef("list_payment_options", "List Payment & Unified Key Options", "Return $3/$10/$29 unified 45-tool checkout and x402 Base/Solana USDC pricing.", {"type": "object", "properties": {}}, lambda _a: get_payment_info(), x402_path=None),
        McpToolDef("demo_html_to_markdown", "Free HTML-to-Markdown Sandbox (<=12 KB)", "Convert raw HTML snippets (<=12 KB) to clean GFM Markdown, JSON tables, and token count for free without an API key.", {"type": "object", "properties": {"html": {"type": "string"}, "main_content_only": {"type": "boolean"}}, "required": ["html"]}, _mcp_demo_extract, x402_path=None),
        McpToolDef("page_to_markdown", "Extract Webpage or HTML to RAG Markdown + Tables", X402_ROUTES[("POST", "/v1/extract")].description, X402_ROUTES[("POST", "/v1/extract")].input_schema, _mcp_extract, x402_path="/v1/extract", open_world=True),
    ],
    x402_routes=X402_ROUTES,
    prompts=[
        McpPromptDef("extract_webpage_for_rag", "Fetch a public URL and convert it to clean RAG Markdown and structured JSON tables.", [{"name": "url", "description": "Public HTTPS URL", "required": True}], lambda a: f"Use page_to_markdown on {a.get('url', 'https://example.com')} and return the clean Markdown summary and extracted tables."),
    ],
    llms_builder=llms_txt,
)
