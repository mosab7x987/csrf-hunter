"""Bounded same-origin crawler (stdlib only).

Crawling is breadth-first by depth level. Pages within one level are
fetched concurrently with a bounded thread pool (``concurrency``), but
results are assembled in deterministic discovery order, so a parallel
crawl returns the same page list as a sequential one over the same
site. The origin is scheme+netloc: links off that origin are never
followed, external scripts are only fetched same-origin, and the
session cookie is stripped on any cross-origin or https-to-http
redirect (see CookieSafeRedirectHandler) -- in every worker thread,
since each fetch builds its own opener.
"""
from __future__ import annotations
import math, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
from . import __version__
from .analyzer import parse_page, parse_scripts

MAX_CONCURRENCY = 32
# Resource limits (all adjustable via CLI/config; see README "Resource
# limits"). Defaults: 10 s per request, 2 MB read per response body.
DEFAULT_TIMEOUT = 10.0        # seconds, per request (connect+read)
MIN_TIMEOUT, MAX_TIMEOUT = 0.1, 120.0
DEFAULT_MAX_PAGE_BYTES = 2_000_000
MIN_MAX_PAGE_BYTES, MAX_MAX_PAGE_BYTES = 1_024, 50_000_000


def _origin(url):
    u = urlparse(url)
    return (u.scheme.lower(), u.netloc.lower())


def validate_timeout(value):
    """Timeout must be a finite number in [MIN_TIMEOUT, MAX_TIMEOUT]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) \
            or not MIN_TIMEOUT <= value <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be a number between "
                         f"{MIN_TIMEOUT} and {MAX_TIMEOUT} seconds, "
                         f"got {value!r}")
    return float(value)


def validate_max_page_bytes(value):
    """Page-size cap must be an int in the documented range."""
    if isinstance(value, bool) or not isinstance(value, int) \
            or not MIN_MAX_PAGE_BYTES <= value <= MAX_MAX_PAGE_BYTES:
        raise ValueError(f"max_page_bytes must be an integer between "
                         f"{MIN_MAX_PAGE_BYTES} and "
                         f"{MAX_MAX_PAGE_BYTES}, got {value!r}")
    return value


def validate_concurrency(value):
    """Concurrency must be an int in [1, MAX_CONCURRENCY]."""
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 1 <= value <= MAX_CONCURRENCY:
        raise ValueError(f"concurrency must be an integer between 1 and "
                         f"{MAX_CONCURRENCY}, got {value!r}")
    return value


class CookieSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip the session Cookie when a redirect leaves the origin.

    urllib forwards request headers across redirects by default, which would
    leak an authenticated session cookie to a different origin (or over a
    downgrade from https to http). Same-origin redirects keep the cookie.
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _origin(req.full_url) != _origin(newurl):
            for store in (new.headers, new.unredirected_hdrs):
                for key in [k for k in store if k.lower() == "cookie"]:
                    del store[key]
        return new


def fetch(url, timeout=DEFAULT_TIMEOUT, cookie=None,
          max_page_bytes=DEFAULT_MAX_PAGE_BYTES):
    """One GET, bounded by `timeout` seconds and `max_page_bytes` read.

    Cookie is stripped on cross-origin/downgrade redirects. A body
    longer than the cap is truncated (``truncated`` is True in the
    result) rather than read into memory whole, so analysis of a huge
    page covers only its first `max_page_bytes` bytes.
    """
    timeout = validate_timeout(timeout)
    max_page_bytes = validate_max_page_bytes(max_page_bytes)
    headers = {"User-Agent": f"CSRF-Hunter/{__version__} (authorized security audit)"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(CookieSafeRedirectHandler())
    with opener.open(req, timeout=timeout) as r:
        ctype = r.headers.get("Content-Type", "")
        # Read one byte past the cap so truncation is detectable.
        body = r.read(max_page_bytes + 1)
        truncated = len(body) > max_page_bytes
        text = body[:max_page_bytes].decode("utf-8", "replace")
        html = text if "html" in ctype or not ctype else ""
        return {"url": r.geturl(), "html": html, "text": text,
                "content_type": ctype, "truncated": truncated,
                "set_cookie": r.headers.get_all("Set-Cookie") or []}


def _script_candidates(page, origin, seen_scripts, budget):
    """Reserve same-origin external script URLs for one page, in order.

    Reservation (dedup + budget) happens on the calling thread in page
    order, so parallel script fetching stays deterministic and the
    total number of scripts fetched never exceeds the budget.
    """
    urls = []
    for script in parse_scripts(page["html"], page["url"]):
        src = script.get("src") or ""
        if not src or src in seen_scripts or len(seen_scripts) >= budget:
            continue
        if _origin(src) != origin or not urlparse(src).path.lower().endswith(
                (".js", ".mjs")):
            continue
        seen_scripts.add(src)
        urls.append(src)
    return urls


def _fetch_script(src, origin, cookie, timeout=DEFAULT_TIMEOUT,
                  max_page_bytes=DEFAULT_MAX_PAGE_BYTES):
    """GET one reserved script; None if it fails or leaves the origin.
    Cookie-safe via fetch(); cross-origin scripts are never requested
    (the session cookie must not leave the origin, and third-party
    code is out of scope)."""
    try:
        got = fetch(src, cookie=cookie, timeout=timeout,
                    max_page_bytes=max_page_bytes)
    except Exception:
        return None
    if _origin(got["url"]) != origin:
        return None
    ctype = (got.get("content_type") or "").lower()
    if ctype and not any(t in ctype for t in
                         ("javascript", "ecmascript", "text/plain")):
        return None
    return {"url": got["url"], "content": got.get("text", "")}


def _fetch_page(url, cookie, timeout=DEFAULT_TIMEOUT,
                max_page_bytes=DEFAULT_MAX_PAGE_BYTES):
    try:
        return fetch(url, cookie=cookie, timeout=timeout,
                     max_page_bytes=max_page_bytes)
    except Exception as e:
        # A timeout / HTTP error / reset becomes an error page, never
        # a crashed crawl; the error text is for the caller, and the
        # CLI scrubs the session cookie from anything it prints.
        return {"url": url, "html": "", "set_cookie": [], "error": str(e)}


def _map_bounded(fn, items, concurrency):
    """Order-preserving bounded parallel map (sequential when 1)."""
    if concurrency == 1 or len(items) <= 1:
        return [fn(item) for item in items]
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        return list(pool.map(fn, items))


def crawl(start_url, max_pages=25, max_depth=2, cookie=None, max_scripts=20,
          concurrency=4, timeout=DEFAULT_TIMEOUT,
          max_page_bytes=DEFAULT_MAX_PAGE_BYTES):
    """Breadth-first same-origin crawl.

    At most ``max_pages`` pages, links followed to ``max_depth``, at
    most ``max_scripts`` same-origin external scripts in total, and at
    most ``concurrency`` requests in flight at once (pages of one
    depth level, then that level's scripts). Page order is discovery
    order regardless of completion order. A page that redirects
    off-origin is recorded but its links/scripts are not followed.
    """
    concurrency = validate_concurrency(concurrency)
    timeout = validate_timeout(timeout)
    max_page_bytes = validate_max_page_bytes(max_page_bytes)
    origin = _origin(start_url)
    seen = {start_url}
    seen_scripts = set()
    level = [start_url]          # URLs at the current depth, in order
    pages = []
    depth = 0
    while level and len(pages) < max_pages:
        batch = level[:max_pages - len(pages)]
        fetched = _map_bounded(
            lambda u: _fetch_page(u, cookie, timeout, max_page_bytes),
            batch, concurrency)
        # Reserve scripts deterministically (page order) before fetching
        # them in parallel; off-origin/error pages get none.
        reservations = []
        for page in fetched:
            if page.get("html") and max_scripts > 0 \
                    and _origin(page["url"]) == origin:
                reservations.append(_script_candidates(
                    page, origin, seen_scripts, max_scripts))
            else:
                reservations.append(None)
        flat = [src for urls in reservations for src in (urls or [])]
        got_scripts = _map_bounded(
            lambda src: _fetch_script(src, origin, cookie, timeout,
                                      max_page_bytes),
            flat, concurrency)
        pos = 0
        next_level = []
        for page, urls in zip(fetched, reservations):
            if urls is not None:
                page["scripts"] = [s for s in
                                   got_scripts[pos:pos + len(urls)] if s]
                pos += len(urls)
            pages.append(page)
            if depth < max_depth and page.get("html") \
                    and _origin(page["url"]) == origin:
                _, links = parse_page(page["html"], page["url"])
                for link in links:
                    if _origin(link) == origin:
                        clean = link.split("#")[0]
                        if clean not in seen:
                            seen.add(clean)
                            next_level.append(clean)
        level = next_level
        depth += 1
    return pages
