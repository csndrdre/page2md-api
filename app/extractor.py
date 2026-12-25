"""
SSRF-hardened public URL fetcher + deterministic HTML-to-Markdown, structured table,
link, heading, and metadata extractor for AI/RAG pipelines (~30 MB RAM, zero Chromium).
"""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any
from bs4 import BeautifulSoup, NavigableString, Tag

MAX_FETCH_BYTES = 2 * 1024 * 1024  # 2 MB
FETCH_TIMEOUT_SEC = 8
MAX_REDIRECTS = 4

STRIP_TAGS = {
    "script",
    "style",
    "noscript",
    "svg",
    "canvas",
    "iframe",
    "object",
    "embed",
    "template",
    "button",
    "input",
    "select",
    "textarea",
}

NOISE_CHROME_TAGS = {"nav", "footer", "aside", "header"}
NOISE_CLASS_RE = re.compile(
    r"(?:cookie|consent|banner|popup|modal|advert|promo|newsletter|sidebar|share-buttons|social-share)",
    re.IGNORECASE,
)


class SSRFBlockedError(ValueError):
    """Raised when a URL resolves to a non-public IP or uses a disallowed scheme."""


def validate_public_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SSRFBlockedError("Only http:// and https:// URLs are permitted.")
    host = parsed.hostname
    if not host:
        raise SSRFBlockedError("URL must include a valid hostname.")
    if host.lower() in ("localhost", "localhost.localdomain") or host.lower().endswith(".local"):
        raise SSRFBlockedError("Localhost and .local hostnames are blocked.")

    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}'.") from exc

    if not infos:
        raise ValueError(f"Hostname '{host}' resolved to no addresses.")

    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
            raise SSRFBlockedError(f"Target IP ({ip_str}) is not a public routable address.")
    return parsed.geturl()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_public_url(url: str) -> tuple[str, str]:
    """Fetch a public HTTP(S) webpage safely with hop-by-hop SSRF validation."""
    current = validate_public_url(url)
    opener = urllib.request.build_opener(_NoRedirectHandler())

    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(
            current,
            headers={
                "User-Agent": "Page2MD-Bot/0.1 (+https://github.com/csndrdre/page2md-api)",
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.5",
            },
        )
        try:
            with opener.open(req, timeout=FETCH_TIMEOUT_SEC) as resp:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if ctype and not any(t in ctype for t in ("text/", "html", "xml", "json")):
                    raise ValueError(f"Unsupported Content-Type: {ctype}")
                raw = resp.read(MAX_FETCH_BYTES + 1)
                if len(raw) > MAX_FETCH_BYTES:
                    raw = raw[:MAX_FETCH_BYTES]
                charset = resp.headers.get_content_charset() or "utf-8"
                try:
                    html = raw.decode(charset, errors="replace")
                except LookupError:
                    html = raw.decode("utf-8", errors="replace")
                return current, html
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location")
                if not loc:
                    raise ValueError(f"Redirect HTTP {exc.code} missing Location header.") from exc
                current = validate_public_url(urllib.parse.urljoin(current, loc))
                continue
            raise ValueError(f"Upstream server returned HTTP {exc.code}.") from exc

    raise ValueError("Too many HTTP redirects.")


def _clean_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _extract_meta(soup: BeautifulSoup, base_url: str | None) -> dict[str, Any]:
    title = ""
    og_title = soup.find("meta", property="og:title")
    if og_title and og_title.get("content"):
        title = _clean_ws(str(og_title["content"]))
    elif soup.title and soup.title.string:
        title = _clean_ws(str(soup.title.string))
    elif soup.find("h1"):
        title = _clean_ws(soup.find("h1").get_text(" ", strip=True))

    def _meta_content(*specs: dict[str, Any]) -> str | None:
        for sp in specs:
            tag = soup.find("meta", attrs=sp)
            if tag and tag.get("content"):
                val = _clean_ws(str(tag["content"]))
                if val:
                    return val
        return None

    canonical = None
    link_canon = soup.find("link", rel=lambda r: r and "canonical" in (r if isinstance(r, list) else [r]))
    if link_canon and link_canon.get("href"):
        canonical = urllib.parse.urljoin(base_url or "", str(link_canon["href"]).strip())

    og_img = _meta_content({"property": "og:image"}, {"name": "twitter:image"})
    if og_img and base_url:
        og_img = urllib.parse.urljoin(base_url, og_img)

    html_tag = soup.find("html")
    lang = str(html_tag.get("lang")).strip() if html_tag and html_tag.get("lang") else None

    return {
        "title": title or None,
        "description": _meta_content({"name": "description"}, {"property": "og:description"}),
        "author": _meta_content({"name": "author"}, {"property": "article:author"}),
        "published_time": _meta_content({"property": "article:published_time"}, {"name": "date"}),
        "canonical_url": canonical or base_url,
        "og_image": og_img,
        "language": lang,
    }


def _parse_table(table: Tag) -> tuple[dict[str, Any], str]:
    rows_raw: list[list[str]] = []
    headers: list[str] = []

    thead = table.find("thead")
    if thead:
        tr = thead.find("tr")
        if tr:
            headers = [_clean_ws(c.get_text(" ", strip=True)) for c in tr.find_all(["th", "td"])]

    body_rows = table.find("tbody").find_all("tr") if table.find("tbody") else table.find_all("tr")
    for idx, tr in enumerate(body_rows):
        if thead and tr.find_parent("thead"):
            continue
        cells = [_clean_ws(c.get_text(" ", strip=True)) for c in tr.find_all(["th", "td"])]
        if not cells or all(c == "" for c in cells):
            continue
        if not headers and idx == 0 and tr.find("th"):
            headers = cells
            continue
        rows_raw.append(cells)

    if not headers and rows_raw:
        headers = rows_raw[0]
        rows_raw = rows_raw[1:]

    max_cols = max([len(headers)] + [len(r) for r in rows_raw]) if (headers or rows_raw) else 0
    if max_cols == 0:
        return {"headers": [], "rows": [], "records": []}, ""

    if len(headers) < max_cols:
        headers.extend([f"col_{i + 1}" for i in range(len(headers), max_cols)])

    norm_rows = []
    records = []
    for r in rows_raw:
        padded = r + [""] * (max_cols - len(r))
        norm_rows.append(padded[:max_cols])
        records.append({headers[i]: padded[i] for i in range(max_cols)})

    def _esc(c: str) -> str:
        return c.replace("|", "\\|")

    md_lines = [
        "| " + " | ".join(_esc(h) for h in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for r in norm_rows:
        md_lines.append("| " + " | ".join(_esc(c) for c in r) + " |")

    return {"headers": headers, "rows": norm_rows, "records": records}, "\n".join(md_lines)


def _inline_md(node: Tag | NavigableString, base_url: str | None) -> str:
    if isinstance(node, NavigableString):
        return re.sub(r"\s+", " ", str(node))
    if not isinstance(node, Tag):
        return ""
    name = node.name.lower()
    if name in STRIP_TAGS:
        return ""
    if name == "br":
        return "  \n"
    if name == "code" and not node.find_parent("pre"):
        txt = node.get_text("", strip=True).replace("`", "\\`")
        return f"`{txt}`" if txt else ""
    if name in ("strong", "b"):
        inner = "".join(_inline_md(c, base_url) for c in node.children).strip()
        return f"**{inner}**" if inner else ""
    if name in ("em", "i"):
        inner = "".join(_inline_md(c, base_url) for c in node.children).strip()
        return f"*{inner}*" if inner else ""
    if name == "a":
        text = _clean_ws("".join(_inline_md(c, base_url) for c in node.children))
        href = (node.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:")):
            return text
        full = urllib.parse.urljoin(base_url or "", href)
        return f"[{text or full}]({full})"
    if name == "img":
        alt = _clean_ws(str(node.get("alt") or ""))
        src = (node.get("src") or "").strip()
        if src and not src.startswith("data:"):
            full = urllib.parse.urljoin(base_url or "", src)
            return f"![{alt}]({full})"
        return ""
    return "".join(_inline_md(c, base_url) for c in node.children)


def _node_to_blocks(node: Tag, base_url: str | None, blocks: list[str], depth: int = 0) -> None:
    for child in node.children:
        if isinstance(child, NavigableString):
            txt = _clean_ws(str(child))
            if txt and depth == 0:
                blocks.append(txt)
            continue
        if not isinstance(child, Tag):
            continue
        name = child.name.lower()
        if name in STRIP_TAGS:
            continue

        if name in ("h1", "h2", "h3", "h4", "h5", "h6"):
            lvl = int(name[1])
            txt = _clean_ws(_inline_md(child, base_url))
            if txt:
                blocks.append(f"{'#' * lvl} {txt}")
        elif name == "p":
            txt = _clean_ws(_inline_md(child, base_url))
            if txt:
                blocks.append(txt)
        elif name == "pre":
            code_tag = child.find("code")
            lang = ""
            if code_tag and code_tag.get("class"):
                for cls in code_tag.get("class"):
                    if cls.startswith("language-"):
                        lang = cls.removeprefix("language-")
                        break
            code_txt = (code_tag or child).get_text("\n").strip("\n")
            if code_txt:
                blocks.append(f"```{lang}\n{code_txt}\n```")
        elif name == "blockquote":
            txt = _clean_ws(_inline_md(child, base_url))
            if txt:
                blocks.append("> " + txt.replace("\n", "\n> "))
        elif name in ("ul", "ol"):
            lines = []
            for idx, li in enumerate(child.find_all("li", recursive=False), 1):
                prefix = f"{idx}. " if name == "ol" else "- "
                txt = _clean_ws(_inline_md(li, base_url))
                if txt:
                    lines.append(f"{'  ' * depth}{prefix}{txt}")
            if lines:
                blocks.append("\n".join(lines))
        elif name == "table":
            _, md_tbl = _parse_table(child)
            if md_tbl:
                blocks.append(md_tbl)
        elif name == "hr":
            blocks.append("---")
        else:
            _node_to_blocks(child, base_url, blocks, depth)


@dataclass
class ExtractOptions:
    main_content_only: bool = True
    include_tables: bool = True
    include_links: bool = True
    include_headings: bool = True
    base_url: str | None = None


def extract_html(html: str, opts: ExtractOptions | None = None) -> dict[str, Any]:
    opts = opts or ExtractOptions()
    soup = BeautifulSoup(html, "html.parser")
    meta = _extract_meta(soup, opts.base_url)

    # Remove non-content scripts/styles/forms
    for tag in soup.find_all(list(STRIP_TAGS)):
        tag.decompose()

    if opts.main_content_only:
        # Remove obvious chrome & cookie banners
        for tag in soup.find_all(list(NOISE_CHROME_TAGS)):
            tag.decompose()
        for tag in list(soup.find_all(True)):
            if not tag.attrs:
                continue
            cls = " ".join(tag.get("class") or [])
            tid = str(tag.get("id") or "")
            if NOISE_CLASS_RE.search(f"{cls} {tid}"):
                # Guard against accidentally deleting <body> or <main>
                if tag.name.lower() not in ("html", "body", "main", "article"):
                    tag.decompose()

    root: Tag = soup
    if opts.main_content_only:
        candidate = soup.find("article") or soup.find("main") or soup.body or soup
        if isinstance(candidate, Tag) and len(_clean_ws(candidate.get_text(" ", strip=True))) >= 30:
            root = candidate
        elif soup.body:
            root = soup.body
    elif soup.body:
        root = soup.body

    blocks: list[str] = []
    _node_to_blocks(root, opts.base_url, blocks)
    markdown = "\n\n".join(blocks).strip()

    words = re.findall(r"\b\w+\b", markdown)
    word_count = len(words)
    meta["word_count"] = word_count
    meta["estimated_tokens"] = max(1, int(round(word_count * 1.33))) if word_count else 0

    out: dict[str, Any] = {
        "metadata": meta,
        "markdown": markdown,
    }

    if opts.include_tables:
        tables = []
        for tbl in root.find_all("table"):
            parsed, _ = _parse_table(tbl)
            if parsed["headers"] or parsed["rows"]:
                tables.append(parsed)
        out["tables"] = tables

    if opts.include_headings:
        headings = []
        for h in root.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
            txt = _clean_ws(h.get_text(" ", strip=True))
            if txt:
                headings.append({"level": int(h.name[1]), "text": txt})
        out["headings"] = headings

    if opts.include_links:
        seen_links: set[str] = set()
        links = []
        for a in root.find_all("a", href=True):
            href = str(a["href"]).strip()
            if not href or href.startswith(("#", "javascript:", "mailto:")):
                continue
            full = urllib.parse.urljoin(opts.base_url or "", href)
            if full in seen_links:
                continue
            seen_links.add(full)
            links.append({"text": _clean_ws(a.get_text(" ", strip=True)) or full, "url": full})
        out["links"] = links

    return out
