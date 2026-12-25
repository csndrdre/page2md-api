# Page2MD Micro-API

Fast, lightweight (~30 MB RAM), SSRF-hardened FastAPI service that converts messy HTML or public URLs into clean LLM/RAG-ready GitHub-Flavored Markdown, structured JSON tables, deduplicated links, headings outlines, metadata, and estimated token counts—without spinning up a headless browser.

## Endpoints
- `GET /` — Interactive live HTML-to-Markdown & tables playground
- `POST /v1/extract` — Extract clean Markdown, JSON tables, links, headings, metadata, and token estimates from raw `html` or a public `url`
- `POST /v1/billing/paypal/create-order` & `/capture-order` — Self-serve $10 PayPal Checkout issuing instant stateless signed `p2md_v1.*` API keys
- `GET /pricing` & `GET /.well-known/x402.json` — RapidAPI, PayPal, and Base Mainnet USDC payment discovery
- `GET /health` — Service health & auth mode

## Quick Example
```bash
curl -X POST http://127.0.0.1:8080/v1/extract \
  -H "Content-Type: application/json" \
  -d '{"html": "<article><h1>Hello</h1><table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table></article>"}'
```

## License
MIT
