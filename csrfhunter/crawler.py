"""Bounded same-origin crawler (stdlib only)."""
from __future__ import annotations
import urllib.request, urllib.error
from urllib.parse import urlparse
from .analyzer import parse_page

def fetch(url, timeout=10, cookie=None):
    headers={"User-Agent":"CSRF-Hunter/1.0 (authorized security audit)"}
    if cookie: headers["Cookie"]=cookie
    req=urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        ctype=r.headers.get("Content-Type","")
        body=r.read(2_000_000)
        html=body.decode("utf-8","replace") if "html" in ctype or not ctype else ""
        return {"url":r.geturl(),"html":html,
                "set_cookie":r.headers.get_all("Set-Cookie") or []}

def crawl(start_url, max_pages=25, max_depth=2, cookie=None):
    origin=urlparse(start_url).netloc
    seen=set(); queue=[(start_url,0)]; pages=[]
    while queue and len(pages)<max_pages:
        url,depth=queue.pop(0)
        if url in seen: continue
        seen.add(url)
        try: page=fetch(url, cookie=cookie)
        except Exception as e:
            pages.append({"url":url,"html":"","set_cookie":[],"error":str(e)}); continue
        pages.append(page)
        if depth<max_depth and page["html"]:
            _,links=parse_page(page["html"], page["url"])
            for link in links:
                u=urlparse(link)
                if u.netloc==origin and u.scheme in ("http","https"):
                    clean=link.split("#")[0]
                    if clean not in seen: queue.append((clean,depth+1))
    return pages
