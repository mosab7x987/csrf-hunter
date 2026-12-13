"""Bounded same-origin crawler (stdlib only)."""
from __future__ import annotations
import urllib.request, urllib.error
from urllib.parse import urlparse
from .analyzer import parse_page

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
    headers={"User-Agent":"CSRF-Hunter/1.2 (authorized security audit)"}
    if cookie: headers["Cookie"]=cookie
    req=urllib.request.Request(url, headers=headers)
    opener=urllib.request.build_opener(CookieSafeRedirectHandler())
    with opener.open(req, timeout=timeout) as r:
        ctype=r.headers.get("Content-Type","")
        body=r.read(2_000_000)
        html=body.decode("utf-8","replace") if "html" in ctype or not ctype else ""
        return {"url":r.geturl(),"html":html,
                "set_cookie":r.headers.get_all("Set-Cookie") or []}

def crawl(start_url, max_pages=25, max_depth=2, cookie=None):
    origin=_origin(start_url)
    seen=set(); queue=[(start_url,0)]; pages=[]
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
        pages.append(page)
        if depth<max_depth and page["html"]:
            _,links=parse_page(page["html"], page["url"])
            for link in links:
                if _origin(link)==origin:
                    clean=link.split("#")[0]
                    if clean not in seen: queue.append((clean,depth+1))
    return pages
