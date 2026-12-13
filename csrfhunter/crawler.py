"""Bounded same-origin crawler (stdlib only)."""
from __future__ import annotations
import urllib.request, urllib.error
from urllib.parse import urlparse
from . import __version__
from .analyzer import parse_page, parse_scripts

def _origin(url):
    u = urlparse(url)
    return (u.scheme.lower(), u.netloc.lower())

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

def fetch(url, timeout=10, cookie=None):
    """One GET. Cookie is stripped on cross-origin/downgrade redirects."""
    headers={"User-Agent":f"CSRF-Hunter/{__version__} (authorized security audit)"}
    if cookie: headers["Cookie"]=cookie
    req=urllib.request.Request(url, headers=headers)
    opener=urllib.request.build_opener(CookieSafeRedirectHandler())
    with opener.open(req, timeout=timeout) as r:
        ctype=r.headers.get("Content-Type","")
        body=r.read(2_000_000)
        text=body.decode("utf-8","replace")
        html=text if "html" in ctype or not ctype else ""
        return {"url":r.geturl(),"html":html,"text":text,
                "content_type":ctype,
                "set_cookie":r.headers.get_all("Set-Cookie") or []}

def _fetch_scripts(page, origin, cookie, seen_scripts, budget):
    """GET same-origin external scripts of one page, for static JSON-API
    signal analysis. Bounded, deduplicated, cookie-safe via fetch();
    cross-origin scripts are never fetched (the session cookie must not
    leave the origin, and third-party code is out of scope)."""
    scripts=[]
    for script in parse_scripts(page["html"], page["url"]):
        src=script.get("src") or ""
        if not src or src in seen_scripts or len(seen_scripts)>=budget:
            continue
        if _origin(src)!=origin or not urlparse(src).path.lower().endswith(
                (".js",".mjs")):
            continue
        seen_scripts.add(src)
        try:
            got=fetch(src, cookie=cookie)
        except Exception:
            continue
        if _origin(got["url"])!=origin:
            continue
        ctype=(got.get("content_type") or "").lower()
        if ctype and not any(t in ctype for t in
                             ("javascript","ecmascript","text/plain")):
            continue
        scripts.append({"url":got["url"],"content":got.get("text","")})
    return scripts

def crawl(start_url, max_pages=25, max_depth=2, cookie=None, max_scripts=20):
    origin=_origin(start_url)
    seen=set(); seen_scripts=set(); queue=[(start_url,0)]; pages=[]
    while queue and len(pages)<max_pages:
        url,depth=queue.pop(0)
        if url in seen: continue
        seen.add(url)
        try: page=fetch(url, cookie=cookie)
        except Exception as e:
            pages.append({"url":url,"html":"","set_cookie":[],"error":str(e)}); continue
        if _origin(page["url"]) != origin:
            # Redirected off-origin: keep the record, do not follow its links.
            pages.append(page); continue
        if page["html"] and max_scripts>0:
            page["scripts"]=_fetch_scripts(page, origin, cookie,
                                           seen_scripts, max_scripts)
        pages.append(page)
        if depth<max_depth and page["html"]:
            _,links=parse_page(page["html"], page["url"])
            for link in links:
                if _origin(link)==origin:
                    clean=link.split("#")[0]
                    if clean not in seen: queue.append((clean,depth+1))
    return pages
