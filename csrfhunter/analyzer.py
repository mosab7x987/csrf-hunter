"""Static CSRF analysis of HTML pages, forms and cookies."""
from __future__ import annotations
import math, re
from collections import Counter
from dataclasses import dataclass, field, asdict
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

# Exact field names seen in common frameworks (Django, Rails, Laravel,
# Flask-WTF, Spring, ASP.NET, Drupal, WordPress, Symfony...). A bare
# "token" is accepted, but credential fields such as access_token /
# api_token are deliberately NOT treated as anti-CSRF tokens.
TOKEN_NAMES = frozenset({
    "csrf", "_csrf", "csrf_token", "_csrf_token", "csrf-token", "_csrf-token",
    "csrfmiddlewaretoken", "csrf_field", "_csrf_field", "csrf_key",
    "xsrf", "_xsrf", "xsrf_token", "_xsrf_token", "xsrf-token",
    "_token", "token", "authenticity_token", "__requestverificationtoken",
    "requestverificationtoken", "antiforgery_token", "__antiforgerytoken",
    "verification_token", "_verification_token", "request_token",
    "_request_token", "form_token", "_form_token", "security_token",
    "_security_token", "synchronizer_token", "_wpnonce", "wp_nonce",
    "_nonce", "nonce", "anticsrf", "anti_csrf_token", "_anti_csrf",
})
# Substrings that are unambiguous wherever they appear in a field name.
TOKEN_SUBSTRINGS = ("csrf", "xsrf", "antiforgery", "authenticity_token",
                    "requestverificationtoken", "wpnonce")
# <meta name="..."> tags that expose a token to JavaScript (Rails, Laravel,
# Django, Spring...). csrf-param instead names the form field to use.
META_TOKEN_NAMES = frozenset({
    "csrf-token", "csrf_token", "_csrf", "csrf", "xsrf-token", "xsrf_token",
    "_xsrf", "authenticity-token", "request-verification-token",
    "__requestverificationtoken", "antiforgery-token",
})
META_PARAM_NAMES = frozenset({"csrf-param", "csrf_param", "xsrf-param"})
OVERRIDE_NAMES = frozenset({
    "_method", "_http_method", "method_override", "_method_override",
    "http_method_override", "x-http-method-override", "_override_method",
    "__method",
})
MUTATING_METHODS = ("POST", "PUT", "PATCH", "DELETE")
SENSITIVE = ("password","passwd","email","transfer","payment","delete","remove","admin","role","permission","settings","profile","account","withdraw","bank","address","phone")
STATE_CHANGING = SENSITIVE + ("update","create","edit","save","submit","order","checkout","subscribe","follow","like","vote","comment","post","upload","change","add","invite","approve","reject")
# Verbs that, as a whole path segment (or action/op query value) of a GET
# form's action, suggest a state change: /user/5/delete, /transfer?x=1...
ACTION_VERBS = frozenset({
    "delete","destroy","remove","update","transfer","withdraw","approve",
    "reject","revoke","disable","enable","ban","block","unblock","promote",
    "demote","grant","reset","logout","unsubscribe","subscribe","follow",
    "unfollow","checkout","pay","payment","invite","edit","create",
})

def is_token_name(name):
    n = (name or "").strip().lower()
    return n in TOKEN_NAMES or any(t in n for t in TOKEN_SUBSTRINGS)

@dataclass
class Form:
    page_url: str
    action: str
    method: str = "GET"
    inputs: list = field(default_factory=list)   # list of {name,type,value}
    meta_tokens: list = field(default_factory=list)  # [{name,content}] from page <meta>
    token_param_names: list = field(default_factory=list)  # from csrf-param meta
    @property
    def field_names(self): return [i["name"].lower() for i in self.inputs if i.get("name")]
    @property
    def token_field(self):
        extra = {n.lower() for n in self.token_param_names}
        for i in self.inputs:
            n=(i.get("name") or "").lower()
            if n in extra or is_token_name(n): return i
        return None
    @property
    def method_override(self):
        """Mutating verb smuggled via a hidden field or the action query."""
        for i in self.inputs:
            if (i.get("name") or "").lower() in OVERRIDE_NAMES:
                v=(i.get("value") or "").strip().upper()
                if v in MUTATING_METHODS: return v
        for k, v in parse_qsl(urlparse(self.action).query):
            if k.lower() in OVERRIDE_NAMES and v.strip().upper() in MUTATING_METHODS:
                return v.strip().upper()
        return None
    @property
    def _action_tokens(self):
        """Whole-word tokens of the action path (plus action/op query values),
        so /deleted-items does not match 'delete' but /items/delete does."""
        u=urlparse(self.action)
        tokens=[t for t in re.split(r"[^a-z]+", u.path.lower()) if t]
        for k, v in parse_qsl(u.query):
            if k.lower() in ("action","op","operation","do","verb"):
                tokens += [t for t in re.split(r"[^a-z]+", v.lower()) if t]
        return tokens
    @property
    def sensitive(self):
        fields=" ".join(self.field_names)
        return bool(set(self._action_tokens) & set(SENSITIVE)) \
            or any(k in fields for k in SENSITIVE)
    @property
    def state_changing(self):
        fields=" ".join(self.field_names)
        return self.method in MUTATING_METHODS or bool(self.method_override) \
            or bool(set(self._action_tokens) & set(STATE_CHANGING)) \
            or any(k in fields for k in STATE_CHANGING)
    @property
    def action_verb(self):
        """Sensitive verb in the action path/query, e.g. 'delete' in /a/delete."""
        for t in self._action_tokens:
            if t in ACTION_VERBS: return t
        return None

@dataclass
class Finding:
    id: str; title: str; severity: str; page_url: str; action: str
    detail: str; recommendation: str; poc: str = ""
    def to_dict(self): return asdict(self)

class _Parser(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True); self.base=base
        self.forms=[]; self.links=[]; self.metas=[]; self._cur=None
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if tag=="form":
            self._cur=Form(self.base, urljoin(self.base, a.get("action") or self.base),
                           (a.get("method") or "GET").upper())
        elif tag in ("input","select","textarea") and self._cur is not None:
            self._cur.inputs.append({"name":a.get("name",""),"type":(a.get("type") or "text").lower(),"value":a.get("value","")})
        elif tag=="a" and a.get("href"):
            self.links.append(urljoin(self.base, a["href"]))
        elif tag=="meta":
            name=(a.get("name") or a.get("property") or "").strip().lower()
            if name in META_TOKEN_NAMES or name in META_PARAM_NAMES \
                    or "csrf" in name or "xsrf" in name:
                self.metas.append({"name":name,"content":a.get("content") or ""})
    def handle_endtag(self, tag):
        if tag=="form" and self._cur is not None:
            self.forms.append(self._cur); self._cur=None

def _parse(html, page_url):
    p=_Parser(page_url); p.feed(html or "")
    if p._cur is not None: p.forms.append(p._cur)
    meta_tokens=[m for m in p.metas if m["name"] not in META_PARAM_NAMES]
    params=[m["content"] for m in p.metas
            if m["name"] in META_PARAM_NAMES and m["content"]]
    for f in p.forms:
        f.meta_tokens=meta_tokens; f.token_param_names=params
    return p

def parse_page(html, page_url):
    p=_parse(html, page_url)
    return p.forms, p.links

def parse_meta_tokens(html, page_url=""):
    """CSRF <meta> tags on a page: [{name, content}] (content may be '')."""
    return [m for m in _parse(html, page_url).metas
            if m["name"] not in META_PARAM_NAMES]

# --- token strength -------------------------------------------------------

def estimate_token_entropy_bits(value):
    """Rough entropy estimate: per-character Shannon entropy x length.

    This is a heuristic over one rendered sample, not a measurement of the
    generator: it catches repeated/low-variety values, but a predictable
    token can still score well and a short random one scores low.
    """
    if not value: return 0.0
    n=len(value)
    h=-sum((c/n)*math.log2(c/n) for c in Counter(value).values())
    return h*n

_PLACEHOLDERS=("example","changeme","placeholder","your-","your_","insert-",
               "replace-","dummy","sample-token","test-token","csrf-token-here",
               "todo","lorem")

def _repeated_or_sequential(value):
    v=value.lower()
    for period in range(1, min(16, len(v)//2)+1):
        if all(v[i]==v[i % period] for i in range(len(v))):
            return "a repeated pattern"
    diffs={ord(b)-ord(a) for a, b in zip(v, v[1:])}
    if len(diffs)==1 and diffs != {0}:
        return "a predictable sequence"
    return None

def _token_issue(value, label):
    """(finding_id, title, detail) if the token value looks weak, else None."""
    val=value or ""
    if not val:
        return ("csrf-empty-token", f"Empty {label} value",
                f"The {label} is rendered with an empty value; the server may accept empty/missing tokens.")
    bits=estimate_token_entropy_bits(val)
    if any(p in val.lower() for p in _PLACEHOLDERS):
        return ("csrf-weak-token", f"Placeholder-looking {label}",
                f"The {label} value looks like a placeholder/example, not a real per-session token.")
    if len(val)<16:
        return ("csrf-weak-token", f"Short/static-looking {label}",
                f"The {label} value is only {len(val)} characters (~{bits:.0f} bits estimated) and may be static or predictable.")
    if re.fullmatch(r"[0-9]+", val):
        return ("csrf-weak-token", f"Numeric-only {label}",
                f"The {label} is numeric-only (~{bits:.0f} bits estimated) and may be brute-forceable.")
    pattern=_repeated_or_sequential(val)
    if pattern:
        return ("csrf-weak-token", f"Predictable {label}",
                f"The {label} value is {pattern}, however long it is.")
    if bits<64:
        return ("csrf-weak-token", f"Low-entropy {label}",
                f"The {label} value has only ~{bits:.0f} bits of estimated entropy "
                f"({len(val)} chars, {len(set(val))} distinct); it may be guessable.")
    return None

_TOKEN_REC="Use at least 128 bits of CSPRNG entropy, bound to the session, rotated on login."

def _redact_url_tokens(url):
    """Replace token-looking query values so reports never echo a live token."""
    u=urlparse(url)
    if not u.query: return url
    pairs=[(k, "REDACTED" if is_token_name(k) else v)
           for k, v in parse_qsl(u.query, keep_blank_values=True)]
    return urlunparse(u._replace(query=urlencode(pairs)))

def _token_in_url(form):
    """Reason string if a token is (or will be) exposed in a URL, else None."""
    tok=form.token_field
    tok_val=(tok.get("value") or "") if tok else ""
    for k, v in parse_qsl(urlparse(form.action).query, keep_blank_values=True):
        if is_token_name(k) or k.lower() in {n.lower() for n in form.token_param_names}:
            return f"the form action URL carries a '{k}' parameter"
        if tok_val and len(tok_val)>=8 and v==tok_val:
            return f"the form action URL carries the token value in its '{k}' parameter"
    if form.method=="GET" and tok is not None:
        return ("the form uses GET, so submitting it appends the token "
                f"field '{tok.get('name')}' to the URL")
    return None

SEV_WEIGHT={"critical":25,"high":15,"medium":8,"low":3,"info":1}

def analyze_form(form):
    """Return findings for one form (static heuristics)."""
    out=[]; tok=form.token_field; override=form.method_override
    safe_action=_redact_url_tokens(form.action)
    def add(fid,title,sev,detail,rec):
        out.append(Finding(fid,title,sev,form.page_url,safe_action,detail,rec))
    verb=form.action_verb
    if form.method=="GET" and not (override and tok is None) and (verb or (form.state_changing and form.sensitive)):
        why=(f"its action suggests a '{verb}' operation" if verb
             else "it submits sensitive fields")
        add("csrf-get-state-change","State-changing action via GET","high",
            f"GET form to {safe_action}: {why}; a simple <img> tag can trigger it cross-site.",
            "Use POST for state changes and require an anti-CSRF token.")
    mutating=form.method in MUTATING_METHODS or bool(override)
    has_password=any(i["type"]=="password" for i in form.inputs)
    meta_token=next((m for m in form.meta_tokens if m.get("content")), None)
    if mutating and tok is None:
        if override:
            sev="critical" if override=="DELETE" or form.sensitive else "high"
            add("csrf-method-override-no-token","Method-override form without anti-CSRF token",sev,
                f"Form to {safe_action} overrides the method to {override} "
                f"(base method {form.method}) but has no anti-CSRF token field; "
                "frameworks that honor the override treat it as a state-changing request.",
                "Add a per-session, unpredictable anti-CSRF token and validate it "
                "server-side, including on method-override requests.")
        elif meta_token is not None and not has_password:
            sev="high" if form.sensitive else "medium"
            add("csrf-meta-token-only","No form token field; page exposes a CSRF meta token",sev,
                f"{form.method} form to {safe_action} has no token field, but the page "
                f"exposes <meta name=\"{meta_token['name']}\">. JavaScript may inject it "
                "as a header, which cannot be confirmed statically; a plain form "
                "submission would not include it.",
                "Verify the token is actually sent and validated on this request, "
                "or embed a token field in the form itself.")
        else:
            sev="critical" if form.sensitive else "high"
            add("csrf-missing-token","Missing anti-CSRF token",sev,
                f"{form.method} form to {safe_action} has no anti-CSRF token field ({', '.join(form.field_names) or 'no fields'}).",
                "Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.")
        if meta_token is None:
            add("csrf-origin-unverified","Origin/Referer validation unverified","low",
                "No token present, so protection depends entirely on Origin/Referer checks that cannot be confirmed statically.",
                "Verify manually that the server rejects cross-origin Origin/Referer headers; do not rely on them as the only defense.")
    if tok is not None:
        issue=_token_issue(tok.get("value"), f"token field '{tok.get('name')}'")
        if issue:
            add(issue[0], issue[1], "medium", issue[2], _TOKEN_REC)
    leak=_token_in_url(form)
    if leak:
        add("csrf-token-in-url","Anti-CSRF token exposed in URL","medium",
            f"Token exposure: {leak}. URLs leak via logs, browser history and Referer headers.",
            "Send tokens in the request body or a header, never in the URL; rotate any token that has appeared in one.")
    if has_password and tok is None:
        add("csrf-password-no-token","Password form without anti-CSRF token","critical",
            "A form containing a password field has no anti-CSRF token (login/change-password CSRF risk).",
            "Protect login and password-change forms with anti-CSRF tokens and re-authentication.")
    return out

def analyze_meta_tokens(metas, page_url=""):
    """Weak/empty token values exposed via <meta> tags (once per page)."""
    out=[]
    for m in metas or []:
        issue=_token_issue(m.get("content"), f"<meta name=\"{m['name']}\"> token")
        if issue:
            out.append(Finding(issue[0], issue[1], "medium", page_url, "",
                               issue[2], _TOKEN_REC))
    return out

# --- cookies ---------------------------------------------------------------

_SESSION_SEGMENTS={"sid","auth","jwt","login","remember","sso"}
_SESSION_SUBSTRINGS=("session","sess","access_token","refresh_token","id_token")

def is_session_cookie(name):
    """Heuristic: does this cookie name look like a session/auth cookie?"""
    n=(name or "").strip().lower()
    if "csrf" in n or "xsrf" in n: return False
    if any(s in n for s in _SESSION_SUBSTRINGS): return True
    return bool(_SESSION_SEGMENTS & set(re.split(r"[^a-z0-9]+", n)))

def _parse_set_cookie(raw):
    parts=[p.strip() for p in (raw or "").split(";") if p.strip()]
    if not parts: return "", {}
    name=parts[0].split("=",1)[0].strip()
    attrs={}
    for part in parts[1:]:
        k, _, v=part.partition("=")
        attrs[k.strip().lower()]=v.strip().strip('"')
    return name, attrs

def analyze_cookies(set_cookie_headers, page_url=""):
    """SameSite/HttpOnly findings for session-like cookies.

    Attributes are parsed properly, so a cookie *value* containing the
    words 'secure' or 'samesite' does not mask a missing attribute.
    Non-session cookies are out of scope for CSRF and are not flagged.
    """
    out=[]
    for raw in set_cookie_headers or []:
        name, attrs=_parse_set_cookie(raw)
        if not name or not is_session_cookie(name):
            continue
        samesite=attrs.get("samesite")
        if samesite is None:
            out.append(Finding("cookie-no-samesite","Cookie without SameSite","medium",page_url,"",
                f"Session cookie '{name}' is set without a SameSite attribute; browsers default to Lax, which still allows top-level GET CSRF.",
                "Set SameSite=Lax or Strict on session cookies (plus Secure and HttpOnly)."))
        elif samesite.lower() not in ("lax","strict","none"):
            out.append(Finding("cookie-samesite-invalid","Invalid SameSite value on session cookie","medium",page_url,"",
                f"Session cookie '{name}' has SameSite={samesite}, which browsers ignore, leaving the Lax default.",
                "Set SameSite=Lax or Strict on session cookies (plus Secure and HttpOnly)."))
        elif samesite.lower()=="none" and "secure" not in attrs:
            out.append(Finding("cookie-samesite-none-insecure","SameSite=None without Secure","high",page_url,"",
                f"Session cookie '{name}' uses SameSite=None without Secure, enabling cross-site sending over plain HTTP.",
                "Add Secure, or switch to SameSite=Lax/Strict."))
        elif samesite.lower()=="none":
            out.append(Finding("cookie-samesite-none","SameSite=None allows cross-site sending","info",page_url,"",
                f"Session cookie '{name}' uses SameSite=None (with Secure), so it is sent on cross-site requests and gives no SameSite CSRF defense.",
                "Prefer SameSite=Lax or Strict unless cross-site embedding requires None; rely on tokens if it does."))
        if "httponly" not in attrs:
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
        parsed=_parse(pg.get("html",""), pg["url"])
        fs=parsed.forms; forms+=fs
        for f in fs:
            ff=analyze_form(f)
            for x in ff:
                if x.id in ("csrf-missing-token","csrf-get-state-change",
                            "csrf-password-no-token","csrf-method-override-no-token"):
                    x.poc=generate_poc(f)
            findings+=ff
        findings+=analyze_meta_tokens(
            [m for m in parsed.metas if m["name"] not in META_PARAM_NAMES], pg["url"])
        seen_links=set()
        for link in parsed.links:
            for k, _v in parse_qsl(urlparse(link).query, keep_blank_values=True):
                if is_token_name(k) and (link, k) not in seen_links:
                    seen_links.add((link, k))
                    findings.append(Finding(
                        "csrf-token-in-url","Anti-CSRF token exposed in URL","medium",
                        pg["url"], _redact_url_tokens(link),
                        f"A link on this page carries a '{k}' parameter in its URL. "
                        "URLs leak via logs, browser history and Referer headers.",
                        "Send tokens in the request body or a header, never in the URL; rotate any token that has appeared in one."))
        findings+=analyze_cookies(pg.get("set_cookie",[]), pg["url"])
    order={"critical":0,"high":1,"medium":2,"low":3,"info":4}
    findings.sort(key=lambda x:order.get(x.severity,9))
    return forms, findings
