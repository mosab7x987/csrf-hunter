"""Static CSRF analysis of HTML pages, forms and cookies."""
from __future__ import annotations
import re
from dataclasses import dataclass, field, asdict
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

TOKEN_NAMES = ("csrf","xsrf","_token","authenticity_token","__requestverificationtoken","csrfmiddlewaretoken","_csrf","anticsrf","request_token")
SENSITIVE = ("password","passwd","email","transfer","payment","delete","remove","admin","role","permission","settings","profile","account","withdraw","bank","address","phone")
STATE_CHANGING = SENSITIVE + ("update","create","edit","save","submit","order","checkout","subscribe","follow","like","vote","comment","post","upload","change","add","invite","approve","reject")

@dataclass
class Form:
    page_url: str
    action: str
    method: str = "GET"
    inputs: list = field(default_factory=list)   # list of {name,type,value}
    @property
    def field_names(self): return [i["name"].lower() for i in self.inputs if i.get("name")]
    @property
    def token_field(self):
        for i in self.inputs:
            n=(i.get("name") or "").lower()
            if any(t in n for t in TOKEN_NAMES): return i
        return None
    @property
    def sensitive(self):
        hay=(self.action+" "+" ".join(self.field_names)).lower()
        return any(k in hay for k in SENSITIVE)
    @property
    def state_changing(self):
        hay=(self.action+" "+" ".join(self.field_names)).lower()
        return self.method=="POST" or any(k in hay for k in STATE_CHANGING)

@dataclass
class Finding:
    id: str; title: str; severity: str; page_url: str; action: str
    detail: str; recommendation: str; poc: str = ""
    def to_dict(self): return asdict(self)

class _Parser(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True); self.base=base
        self.forms=[]; self.links=[]; self._cur=None
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if tag=="form":
            self._cur=Form(self.base, urljoin(self.base, a.get("action") or self.base),
                           (a.get("method") or "GET").upper())
        elif tag in ("input","select","textarea") and self._cur is not None:
            self._cur.inputs.append({"name":a.get("name",""),"type":(a.get("type") or "text").lower(),"value":a.get("value","")})
        elif tag=="a" and a.get("href"):
            self.links.append(urljoin(self.base, a["href"]))
    def handle_endtag(self, tag):
        if tag=="form" and self._cur is not None:
            self.forms.append(self._cur); self._cur=None

def parse_page(html, page_url):
    p=_Parser(page_url); p.feed(html or "")
    if p._cur is not None: p.forms.append(p._cur)
    return p.forms, p.links

SEV_WEIGHT={"critical":25,"high":15,"medium":8,"low":3,"info":1}

def analyze_form(form):
    """Return findings for one form (static heuristics)."""
    out=[]; tok=form.token_field
    def add(fid,title,sev,detail,rec):
        out.append(Finding(fid,title,sev,form.page_url,form.action,detail,rec))
    if form.method=="GET" and form.state_changing and form.sensitive:
        add("csrf-get-state-change","State-changing action via GET","high",
            f"Form submits sensitive fields via GET to {form.action}; a simple <img> tag can trigger it cross-site.",
            "Use POST for state changes and require an anti-CSRF token.")
    if form.method=="POST" and tok is None:
        sev="critical" if form.sensitive else "high"
        add("csrf-missing-token","Missing anti-CSRF token",sev,
            f"POST form to {form.action} has no anti-CSRF token field ({', '.join(form.field_names) or 'no fields'}).",
            "Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.")
        add("csrf-origin-unverified","Origin/Referer validation unverified","low",
            "No token present, so protection depends entirely on Origin/Referer checks that cannot be confirmed statically.",
            "Verify manually that the server rejects cross-origin Origin/Referer headers; do not rely on them as the only defense.")
    if tok is not None:
        val=tok.get("value") or ""
        if not val:
            add("csrf-empty-token","Empty anti-CSRF token value","medium",
                f"Token field '{tok.get('name')}' is rendered with an empty value; the server may accept empty/missing tokens.",
                "Render a real per-session token and reject empty or missing token values.")
        elif len(val)<16:
            add("csrf-weak-token","Short/static-looking anti-CSRF token","medium",
                f"Token field '{tok.get('name')}' value is only {len(val)} characters and may be static or predictable.",
                "Use at least 128 bits of CSPRNG entropy, bound to the session, rotated on login.")
        elif re.fullmatch(r"[0-9]+", val):
            add("csrf-weak-token","Numeric-only anti-CSRF token","medium",
                f"Token field '{tok.get('name')}' is numeric-only and may be brute-forceable.",
                "Use a long random token from a CSPRNG.")
    if any(i["type"]=="password" for i in form.inputs) and tok is None:
        add("csrf-password-no-token","Password form without anti-CSRF token","critical",
            "A form containing a password field has no anti-CSRF token (login/change-password CSRF risk).",
            "Protect login and password-change forms with anti-CSRF tokens and re-authentication.")
    return out

def analyze_cookies(set_cookie_headers, page_url=""):
    out=[]
    for raw in set_cookie_headers or []:
        name=raw.split("=",1)[0].strip()
        low=raw.lower()
        if "samesite" not in low:
            out.append(Finding("cookie-no-samesite","Cookie without SameSite", "medium", page_url, "",
                f"Cookie '{name}' is set without a SameSite attribute; browsers default to Lax, which still allows top-level GET CSRF.",
                "Set SameSite=Lax or Strict on session cookies (plus Secure and HttpOnly)."))
        elif "samesite=none" in low.replace(" ","") and "secure" not in low:
            out.append(Finding("cookie-samesite-none-insecure","SameSite=None without Secure","high",page_url,"",
                f"Cookie '{name}' uses SameSite=None without Secure, enabling cross-site sending over plain HTTP.",
                "Add Secure, or switch to SameSite=Lax/Strict."))
        if "session" in name.lower() or "auth" in name.lower():
            if "httponly" not in low:
                out.append(Finding("cookie-no-httponly","Session cookie without HttpOnly","low",page_url,"",
                    f"Cookie '{name}' lacks HttpOnly.", "Add HttpOnly to session cookies."))
    return out

def score(findings):
    s=100-sum(SEV_WEIGHT.get(f.severity,0) for f in findings)
    s=max(0,min(100,s))
    grade="A" if s>=90 else "B" if s>=75 else "C" if s>=60 else "D" if s>=40 else "F"
    return s, grade

def analyze_pages(pages):
    """pages: list of {url, html, set_cookie:[...]} -> (forms, findings)"""
    from .poc import generate_poc
    forms=[]; findings=[]
    for pg in pages:
        fs,_=parse_page(pg.get("html",""), pg["url"]); forms+=fs
        for f in fs:
            ff=analyze_form(f)
            for x in ff:
                if x.id in ("csrf-missing-token","csrf-get-state-change","csrf-password-no-token"):
                    x.poc=generate_poc(f)
            findings+=ff
        findings+=analyze_cookies(pg.get("set_cookie",[]), pg["url"])
    order={"critical":0,"high":1,"medium":2,"low":3,"info":4}
    findings.sort(key=lambda x:order.get(x.severity,9))
    return forms, findings
