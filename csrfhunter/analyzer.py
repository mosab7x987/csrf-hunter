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

# --- confidence model ------------------------------------------------------
#
# Every finding carries one of three confidence levels. The level rates
# how directly the *reported condition* was observed, not whether the
# issue is exploitable end-to-end (a static tool cannot prove that):
#
# - "confirmed":    the condition was directly observed in the fetched
#                   HTML / Set-Cookie headers (e.g. no token field is
#                   rendered, a cookie has no SameSite attribute).
#                   Server-side checks the page does not show (Origin
#                   validation, a WAF rule) can still mitigate it.
# - "likely":       a strong static signal whose risk depends on unseen
#                   server behaviour or on a heuristic (token-strength
#                   estimate, a verb in a GET action, a simple
#                   Content-Type call site).
# - "needs-review": inventory/context notes, mitigating signals,
#                   operator-defined rules and other prompts for manual
#                   verification; not, by themselves, a vulnerability.
#
# Each finding also carries `confidence_reason` (why this level) and
# `verification` (how to confirm or refute it manually, authorized
# test account only). `recommendation` remains the fix.

CONFIDENCE_LEVELS = ("confirmed", "likely", "needs-review")

_VERIFY_FORM = ("With an authorized test account, submit the form "
                "cross-site (or replay it without/with a wrong token) "
                "and check whether the state change is rejected; also "
                "check whether the server validates Origin/Referer.")
_VERIFY_HEADER = ("With an authorized test account, replay the request "
                  "without the custom header/token and with a simple "
                  "Content-Type (text/plain) and check whether the "
                  "server rejects it; confirm whether auth is "
                  "cookie-based at all.")
_VERIFY_COOKIE = ("Inspect the Set-Cookie header on login/session "
                  "responses and confirm the attributes in the browser; "
                  "check whether another cookie carries the session.")

_CONFIDENCE = {
    "csrf-missing-token": ("confirmed",
        "No recognizable anti-CSRF token field is rendered in this "
        "mutating form; that absence is directly observed. Unseen "
        "server-side Origin/Referer checks could still mitigate it.",
        _VERIFY_FORM),
    "csrf-method-override-no-token": ("confirmed",
        "A method-override field/query smuggles a mutating verb and no "
        "token field is rendered; both are directly observed.",
        _VERIFY_FORM),
    "csrf-password-no-token": ("confirmed",
        "A password field is rendered in a form with no token field; "
        "directly observed.",
        _VERIFY_FORM),
    "csrf-empty-token": ("confirmed",
        "The token is rendered with an empty value; directly observed.",
        "With an authorized test account, submit with the token empty "
        "and with it removed, and check whether the server rejects both."),
    "csrf-token-in-url": ("confirmed",
        "A token parameter (or a GET form that will append one) is "
        "directly observed in a URL.",
        "Check server/browser logs and Referer leakage for the URL, "
        "then rotate the exposed token."),
    "csrf-weak-token": ("likely",
        "Token weakness is a heuristic over one rendered value "
        "(length/pattern/estimated entropy), not a measurement of the "
        "generator or of server-side validation.",
        "Fetch the page in two separate sessions and compare tokens; "
        "check length, uniqueness per session and rotation on login."),
    "csrf-meta-token-only": ("likely",
        "The page exposes a meta token but the form has no token field; "
        "whether JavaScript injects it on this submission cannot be "
        "seen statically.",
        "Submit the form with JavaScript disabled and inspect the "
        "request; check whether the server requires the token."),
    "csrf-get-state-change": ("likely",
        "A state-changing verb/sensitive field in a GET form is a "
        "lexical signal; the endpoint's real side effects are unseen.",
        "With an authorized test account, trigger the GET cross-site "
        "(e.g. an <img> tag) and check whether state actually changes."),
    "csrf-origin-unverified": ("needs-review",
        "Absence of a token means protection may rest on Origin/Referer "
        "checks that static analysis cannot see either way.",
        "Replay the request with a cross-origin Origin/Referer using "
        "an authorized test account and check for rejection."),
    "cookie-no-samesite": ("confirmed",
        "The Set-Cookie header for a session-like cookie has no "
        "SameSite attribute; directly observed (name heuristic aside).",
        _VERIFY_COOKIE),
    "cookie-samesite-invalid": ("confirmed",
        "The Set-Cookie header carries an invalid SameSite value; "
        "directly observed.",
        _VERIFY_COOKIE),
    "cookie-samesite-none-insecure": ("confirmed",
        "SameSite=None without Secure is directly observed in the "
        "Set-Cookie header.",
        _VERIFY_COOKIE),
    "cookie-samesite-none": ("confirmed",
        "SameSite=None with Secure is directly observed; it is a "
        "context note (no SameSite defense), not a flaw by itself.",
        _VERIFY_COOKIE),
    "cookie-no-httponly": ("confirmed",
        "The Set-Cookie header for a session-like cookie has no "
        "HttpOnly attribute; directly observed.",
        _VERIFY_COOKIE),
    "cookie-samesite-lax-get-window": ("needs-review",
        "Context note combining a Lax cookie with a GET signal; the "
        "GET's real side effects are unverified.",
        "Trigger the state-changing GET cross-site as a top-level "
        "navigation with an authorized test account."),
    "csrf-json-endpoints-discovered": ("needs-review",
        "Heuristic inventory of call sites in script text; presence "
        "of an endpoint is not a vulnerability.",
        "Review each mutating endpoint's server-side token/header/"
        "Content-Type requirements."),
    "csrf-json-simple-content-type": ("likely",
        "A mutating call site sends a CORS-simple Content-Type with no "
        "custom header; whether the server accepts that cross-origin "
        "without a token check is unseen.",
        _VERIFY_HEADER),
    "csrf-json-get-state-change": ("likely",
        "A GET call site whose path suggests a state change; lexical "
        "signal, real side effects unseen.",
        "Trigger the GET cross-site with an authorized test account "
        "and check whether state changes."),
    "csrf-json-content-type-reliance": ("needs-review",
        "application/json at the call site only protects if the "
        "server rejects simple Content-Types, which is unseen.",
        _VERIFY_HEADER),
    "csrf-json-no-custom-header": ("needs-review",
        "No custom-header or Content-Type signal is visible at the "
        "call site, so the defense (if any) cannot be assessed "
        "statically.",
        _VERIFY_HEADER),
    "csrf-json-custom-header-mitigation": ("needs-review",
        "Mitigating signal: the client sends a custom header, but "
        "that does not prove the server requires it.",
        _VERIFY_HEADER),
    "csrf-graphql-mutations-discovered": ("needs-review",
        "Heuristic inventory of mutation strings in scripts; presence "
        "of a mutation is not a vulnerability.",
        "Review each mutation's server-side header/token/Content-Type "
        "requirements and GET-mutation handling."),
    "csrf-graphql-mutation-via-get": ("likely",
        "A mutation is sent via GET at the call site; whether the "
        "server executes GET mutations is unseen.",
        "With an authorized test account, send the mutation via GET "
        "cross-site and check whether it executes."),
    "csrf-graphql-mutation-no-custom-header": ("needs-review",
        "No custom header is visible at the call site/client setup; "
        "server-side header, Content-Type or Authorization checks "
        "are unseen. (Raised to 'likely' when a simple Content-Type "
        "is observed.)",
        _VERIFY_HEADER),
    "csrf-graphql-custom-header-mitigation": ("needs-review",
        "Mitigating signal: the client sends a custom header, but "
        "that does not prove the server requires it.",
        _VERIFY_HEADER),
}

def classify_confidence(finding_id, severity=""):
    """(confidence, reason, verification) for a finding id.

    Unknown ids (including operator custom rules and token-rotation
    observations) default to needs-review: the tool has no basis to
    rate them higher.
    """
    fid = finding_id or ""
    if fid in _CONFIDENCE:
        level, reason, verification = _CONFIDENCE[fid]
        if fid == "csrf-graphql-mutation-no-custom-header" \
                and severity == "medium":
            return ("likely",
                    "No custom header is visible and a CORS-simple "
                    "Content-Type is observed at the call site, which "
                    "can be sent cross-origin without a preflight; "
                    "server-side checks are still unseen.",
                    verification)
        return level, reason, verification
    if fid.startswith("csrf-token-rotation-"):
        return ("needs-review",
                "Observation from two consecutive GET fetches; it does "
                "not show whether the server validates the token or "
                "binds it to the session.",
                "Compare tokens across separate sessions and before/"
                "after login, and replay with a wrong token using an "
                "authorized test account.")
    if fid.startswith("custom-"):
        return ("needs-review",
                "Operator-defined pattern match over a name/path; the "
                "tool cannot rate what the pattern means on this target.",
                "Verify manually what the matched name/path does and "
                "how it is protected.")
    return ("needs-review",
            "No confidence basis is defined for this finding id; "
            "treat it as a prompt for manual verification.",
            "Verify manually with an authorized test account before "
            "reporting.")

@dataclass
class Finding:
    id: str; title: str; severity: str; page_url: str; action: str
    detail: str; recommendation: str; poc: str = ""
    confidence: str = ""; confidence_reason: str = ""; verification: str = ""
    def __post_init__(self):
        if self.confidence and self.confidence not in CONFIDENCE_LEVELS:
            raise ValueError(
                f"unknown confidence: {self.confidence!r} (expected one "
                f"of {', '.join(CONFIDENCE_LEVELS)})")
        level, reason, verification = classify_confidence(
            self.id, self.severity)
        if not self.confidence:
            self.confidence = level
        if not self.confidence_reason:
            self.confidence_reason = reason
        if not self.verification:
            self.verification = verification
    def to_dict(self): return asdict(self)

class _Parser(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True); self.base=base
        self.forms=[]; self.links=[]; self.metas=[]; self._cur=None
        self.scripts=[]; self._script=None
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if tag=="form":
            if self._cur is not None:
                return  # browsers ignore a nested <form> start tag
            method=(a.get("method") or "GET").strip().upper()
            if method not in ("GET","POST","PUT","PATCH","DELETE",
                              "HEAD","OPTIONS"):
                method="GET"  # invalid method: browser default
            self._cur=Form(self.base, urljoin(self.base, a.get("action") or self.base),
                           method)
        elif tag in ("input","select","textarea") and self._cur is not None:
            self._cur.inputs.append({"name":a.get("name",""),"type":(a.get("type") or "text").lower(),"value":a.get("value","")})
        elif tag=="a" and a.get("href"):
            self.links.append(urljoin(self.base, a["href"]))
        elif tag=="meta":
            name=(a.get("name") or a.get("property") or "").strip().lower()
            if name in META_TOKEN_NAMES or name in META_PARAM_NAMES \
                    or "csrf" in name or "xsrf" in name:
                self.metas.append({"name":name,"content":a.get("content") or ""})
        elif tag=="script":
            src=a.get("src")
            self._script={"src":urljoin(self.base, src) if src else "",
                          "text":"",
                          "type":(a.get("type") or "").strip().lower()}
            self.scripts.append(self._script)
    def handle_data(self, data):
        if self._script is not None:
            self._script["text"]+=data
    def handle_endtag(self, tag):
        if tag=="form" and self._cur is not None:
            self.forms.append(self._cur); self._cur=None
        elif tag=="script":
            self._script=None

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

def parse_scripts(html, page_url=""):
    """Script elements on a page: [{src (absolute, may be ''), text, type}]."""
    return _parse(html, page_url).scripts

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
SEVERITIES=("critical","high","medium","low","info")
SEVERITY_ORDER={name:i for i,name in enumerate(SEVERITIES)}

def redact_url_tokens(url):
    """Public alias: replace token-looking query values with REDACTED."""
    return _redact_url_tokens(url or "")

def meets_severity_threshold(findings, threshold):
    """True if any finding is at `threshold` severity or higher (for CI)."""
    if threshold not in SEVERITY_ORDER:
        raise ValueError(f"unknown severity: {threshold!r} "
                         f"(expected one of {', '.join(SEVERITIES)})")
    limit=SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER.get(f.severity, len(SEVERITIES))<=limit
               for f in findings)

def sort_findings(findings):
    return sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9))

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

# --- JSON API endpoint signals (static, heuristic) -------------------------
#
# Endpoints are discovered from inline/external script *text* only; no
# request is ever sent to them, and certainly no state-changing one. A
# call site shows what the client sends, not what the server requires:
# a missing custom header here does not prove the server accepts requests
# without one, and a present header does not prove the server checks it.
# Findings below are therefore notes for manual verification, never a
# confirmed vulnerability.

SIMPLE_CONTENT_TYPES=("text/plain","application/x-www-form-urlencoded",
                      "multipart/form-data")
_HEADER_RE=re.compile(
    r"""['"](X-[A-Za-z0-9][A-Za-z0-9-]*|Authorization|Content-Type"""
    r"""|Apollo-Require-Preflight|X-Apollo-Operation-Name)['"]\s*:""", re.I)
# Non-X-* headers that still count as a custom-header signal: they cannot
# be set by a simple cross-origin request without a CORS preflight.
# Apollo-Require-Preflight / X-Apollo-Operation-Name are the headers
# Apollo Server's CSRF prevention accepts.
CUSTOM_HEADER_NAMES=frozenset({"authorization","apollo-require-preflight",
                               "x-apollo-operation-name"})
CSRF_HEADER_HINTS=("csrf","xsrf","requested-with","apollo-require-preflight",
                   "antiforgery","requestverificationtoken")

def is_custom_header(name):
    n=(name or "").strip().lower()
    return n.startswith("x-") or n in CUSTOM_HEADER_NAMES

def is_csrf_header(name):
    """Header name that specifically suggests a CSRF defense (vs any X-*)."""
    n=(name or "").strip().lower()
    return any(h in n for h in CSRF_HEADER_HINTS)
_STR=r"""(?:'([^'\\]*)'|"([^"\\]*)"|`([^`\\]*)`)"""

@dataclass
class JsonEndpoint:
    page_url: str
    url: str                      # absolute, token query values redacted
    method: str = "UNKNOWN"
    source: str = "string"        # fetch/axios/ajax/xhr/string
    custom_headers: list = field(default_factory=list)  # at the call site
    global_headers: list = field(default_factory=list)  # set globally for
    # this client elsewhere in the page's scripts (defaults/interceptor/
    # fetch wrapper); a mitigating signal, still unverified server-side
    content_type: str = ""        # observed or framework-default inferred
    content_type_inferred: bool = False
    credentials: bool = False     # credentials:'include'/withCredentials
    same_origin: bool = True
    def to_dict(self): return asdict(self)
    @property
    def effective_headers(self):
        """Call-site + globally-set custom headers, deduplicated."""
        out=list(self.custom_headers)
        for name in self.global_headers:
            if name not in out: out.append(name)
        return out
    @property
    def sensitive(self):
        tokens=[t for t in re.split(r"[^a-z]+", urlparse(self.url).path.lower()) if t]
        return bool(set(tokens) & (set(SENSITIVE) | ACTION_VERBS))

def _call_text(text, open_paren):
    """Source of a call, from '(' to its matching ')' (string-aware, capped)."""
    depth=0; quote=None; i=open_paren
    while i<min(len(text), open_paren+4000):
        ch=text[i]
        if quote:
            if ch=="\\" : i+=1
            elif ch==quote: quote=None
        elif ch in "'\"`": quote=ch
        elif ch in "([{" : depth+=1
        elif ch in ")]}":
            depth-=1
            if depth==0: return text[open_paren:i+1]
        i+=1
    return text[open_paren:open_paren+4000]

def _first_str(groups):
    return next((g for g in groups if g is not None), "")

def _opt_str(call, keys):
    for key in keys:
        m=re.search(r"\b"+key+r"""\s*:\s*""" + _STR, call)
        if m: return _first_str(m.groups())
    return ""

def _headers_in(call):
    names=[]
    for m in _HEADER_RE.finditer(call):
        name=m.group(1)
        if name.lower() not in ("content-type",) and name not in names:
            names.append(name)
    if re.search(r"(?<![\w-])Authorization\s*:", call) and \
            not any(n.lower()=="authorization" for n in names):
        names.append("Authorization")
    # headers.set('X-CSRF-Token', ...) / headers['X-CSRF-Token'] = ...
    for name in re.findall(
            r"""headers\s*(?:\.\s*set\s*\(\s*|\[\s*)['"]([^'"]+)['"]""",
            call, re.I):
        if is_custom_header(name) and name not in names:
            names.append(name)
    return names

def _default_headers(text):
    """Custom headers set globally (axios.defaults / $.ajaxSetup)."""
    names=[]
    for m in re.finditer(r"(?:axios\.defaults|\$\.ajaxSetup|jQuery\.ajaxSetup)", text):
        window=text[m.start():m.start()+600]
        found=_headers_in(window)
        # axios.defaults.headers.common['X-CSRF-Token'] = ...
        found+=re.findall(r"\[\s*['\"](X-[A-Za-z0-9][A-Za-z0-9-]*)['\"]\s*\]\s*=",
                          window)
        for name in found:
            if name not in names: names.append(name)
    return names

# Patterns that set a custom header for *every* request of one client,
# wherever in the page's scripts they appear. The client tag matters:
# an axios default does not mitigate a fetch() call and vice versa.
_GLOBAL_HEADER_PATTERNS=(
    ("axios", re.compile(r"axios\.defaults|axios\.interceptors\.request\.use")),
    ("ajax", re.compile(r"(?:\$|jQuery)\.ajaxSetup")),
    ("fetch", re.compile(
        r"window\.fetch\s*=|globalThis\.fetch\s*="
        r"|(?:const|let|var)\s+(?:originalFetch|_fetch|nativeFetch)\b")),
    ("graphql", re.compile(
        r"new\s+ApolloClient|createHttpLink|createUploadLink"
        r"|new\s+Client\s*\(|createClient\s*\(")),
)

def global_custom_headers_in_text(text):
    """[{name, client}] custom headers set globally in one script text.

    Covers axios.defaults / request interceptors, $.ajaxSetup, fetch
    wrappers that add a header, and GraphQL client setup (Apollo/urql
    style `headers: {...}` near the client constructor). A header seen
    only at one call site is *not* global and is not returned here.
    """
    out=[]; seen=set()
    for client, pattern in _GLOBAL_HEADER_PATTERNS:
        for m in pattern.finditer(text or ""):
            window=text[m.start():m.start()+900]
            found=_headers_in(window)
            found+=re.findall(
                r"\[\s*['\"](X-[A-Za-z0-9][A-Za-z0-9-]*)['\"]\s*\]\s*=",
                window)
            for name in found:
                key=(client, name.lower())
                if key not in seen:
                    seen.add(key)
                    out.append({"name":name,"client":client})
    return out

def _script_texts(html, page_url, scripts):
    """[(base_url, text, type)] for inline + caller-supplied scripts."""
    texts=[(page_url, s["text"], s.get("type",""))
           for s in parse_scripts(html, page_url) if s.get("text")]
    for s in scripts or []:
        if isinstance(s, str):
            texts.append((page_url, s, ""))
        elif isinstance(s, dict):
            texts.append((s.get("url") or page_url,
                          s.get("content") or s.get("text") or "",
                          (s.get("type") or "").lower()))
    return texts

def discover_custom_headers(html, page_url, scripts=None):
    """Custom-header signals across a page's same-origin scripts.

    Returns {"global": [{name, client}], "call_site": [names]}. Only
    `global` headers are treated as applying beyond their own call site;
    `call_site` is an inventory of every custom header name seen.
    """
    global_headers=[]; seen=set(); call_site=[]
    for _base, text, _type in _script_texts(html, page_url, scripts):
        for entry in global_custom_headers_in_text(text):
            key=(entry["client"], entry["name"].lower())
            if key not in seen:
                seen.add(key); global_headers.append(entry)
        for name in _headers_in(text):
            if name not in call_site: call_site.append(name)
    return {"global":global_headers, "call_site":call_site}

def _endpoint(page_url, base_url, raw_url, method, source, call, defaults):
    raw=(raw_url or "").strip()
    if not raw or raw.startswith(("data:","javascript:","blob:","#")):
        return None
    raw=re.sub(r"\$\{[^}]*\}", "{param}", raw)   # template literal segment
    url=urljoin(base_url or page_url, raw)
    if urlparse(url).scheme not in ("http","https"):
        return None
    headers=_headers_in(call)
    for name in defaults:
        if name not in headers: headers.append(name)
    ctype=_opt_str(call, ("contentType",))
    if not ctype:
        m=re.search(r"""['"]Content-Type['"]\s*:\s*""" + _STR, call, re.I)
        ctype=_first_str(m.groups()) if m else ""
    inferred=False
    if not ctype:
        # Framework/browser defaults, labelled as inferred in reports.
        if source=="axios" and method in MUTATING_METHODS:
            ctype, inferred="application/json", True
        elif re.search(r"\bFormData\b", call):
            ctype, inferred="multipart/form-data", True
        elif re.search(r"\bURLSearchParams\b", call):
            ctype, inferred="application/x-www-form-urlencoded", True
        elif source=="fetch" and re.search(r"\bbody\s*:", call):
            # A string body (incl. JSON.stringify) defaults to text/plain,
            # a CORS-simple type, unless a header above says otherwise.
            ctype, inferred="text/plain", True
        elif source=="ajax" and method in MUTATING_METHODS:
            ctype, inferred="application/x-www-form-urlencoded", True
    po, uo=urlparse(page_url), urlparse(url)
    return JsonEndpoint(
        page_url=page_url, url=_redact_url_tokens(url),
        method=(method or "UNKNOWN").upper(), source=source,
        custom_headers=headers,
        content_type=ctype.split(";")[0].strip().lower(),
        content_type_inferred=inferred,
        credentials=bool(re.search(
            r"credentials\s*:\s*['\"]include['\"]|withCredentials\s*:\s*true", call)),
        same_origin=(po.scheme.lower(), po.netloc.lower()) ==
                    (uo.scheme.lower(), uo.netloc.lower()))

def _discover_in_text(page_url, base_url, text):
    out=[]; defaults=_default_headers(text)
    def add(ep):
        if ep is not None: out.append(ep)
    # fetch(url, {...})
    for m in re.finditer(r"\bfetch\s*\(\s*"+_STR, text):
        call=_call_text(text, text.index("(", m.start()))
        add(_endpoint(page_url, base_url, _first_str(m.groups()),
                      _opt_str(call, ("method",)) or "GET", "fetch", call, defaults))
    # axios.post(url, ...) / axios(url, ...) / axios({url, method, ...})
    for m in re.finditer(r"\baxios\s*(?:\.\s*(get|post|put|patch|delete|request))?\s*\(", text):
        call=_call_text(text, text.index("(", m.start()))
        verb=(m.group(1) or "").upper()
        url=_opt_str(call, ("url",))
        if not url:
            sm=re.search(r"\(\s*"+_STR, call)
            url=_first_str(sm.groups()) if sm else ""
        method=verb if verb and verb!="REQUEST" else (_opt_str(call, ("method",)) or "GET")
        add(_endpoint(page_url, base_url, url, method, "axios", call, defaults))
    # $.ajax({url, type/method, contentType, headers}) / $.post(url, ...)
    for m in re.finditer(r"(?:\$|jQuery)\s*\.\s*(ajax|post|get|getJSON)\s*\(", text):
        call=_call_text(text, text.index("(", m.start()))
        if m.group(1)=="ajax":
            url=_opt_str(call, ("url",))
            method=_opt_str(call, ("type","method")) or "GET"
        else:
            sm=re.search(r"\(\s*"+_STR, call)
            url=_first_str(sm.groups()) if sm else ""
            method="POST" if m.group(1)=="post" else "GET"
        add(_endpoint(page_url, base_url, url, method, "ajax", call, defaults))
    # xhr.open(method, url) + following setRequestHeader(...) calls
    for m in re.finditer(r"\.\s*open\s*\(\s*"+_STR+r"\s*,\s*"+_STR, text):
        method=_first_str(m.groups()[:3]); url=_first_str(m.groups()[3:])
        tail=text[m.end():m.end()+800]
        nxt=re.search(r"\.\s*open\s*\(", tail)
        if nxt: tail=tail[:nxt.start()]
        headers=[h for h in re.findall(
            r"setRequestHeader\s*\(\s*['\"]([^'\"]+)['\"]", tail)
            if h.lower()!="content-type"]
        ctm=re.search(r"setRequestHeader\s*\(\s*['\"]Content-Type['\"]\s*,\s*"+_STR,
                      tail, re.I)
        call=tail
        if ctm: call+=" contentType:'"+_first_str(ctm.groups())+"'"
        ep=_endpoint(page_url, base_url, url, method, "xhr", call, defaults)
        if ep is not None:
            for h in headers:
                if h not in ep.custom_headers: ep.custom_headers.append(h)
            add(ep)
    # Bare /api/... or *.json string literals: inventory only, method unknown.
    known={(e.method, e.url) for e in out}
    for m in re.finditer(_STR, text):
        raw=_first_str(m.groups())
        path=urlparse(raw).path
        if ("/api/" in path and len(path)>5) or path.endswith(".json"):
            ep=_endpoint(page_url, base_url, raw, "UNKNOWN", "string", "", [])
            if ep is not None and not any(e.url==ep.url for e in out) \
                    and (ep.method, ep.url) not in known:
                out.append(ep)
    return out

def discover_json_endpoints(html, page_url, scripts=None):
    """Candidate JSON/API endpoints from a page and its scripts (static).

    `scripts` is an optional list of {url, content|text} dicts or plain
    strings (external script bodies the caller fetched). Inline <script>
    text is always scanned. No request is sent to any endpoint found.
    """
    texts=_script_texts(html, page_url, scripts)
    # Headers set globally for a client in *any* of the page's scripts
    # (e.g. an axios interceptor in a bundle) mitigate that client's
    # call sites in other scripts; they do not cross clients.
    globals_by_client={}
    for _base, text, _type in texts:
        for entry in global_custom_headers_in_text(text):
            names=globals_by_client.setdefault(entry["client"], [])
            if entry["name"] not in names: names.append(entry["name"])
    endpoints=[]; seen=set()
    for base_url, text, _type in texts:
        for ep in _discover_in_text(page_url, base_url, text):
            key=(ep.method, ep.url, ep.source)
            if key not in seen:
                seen.add(key)
                for name in globals_by_client.get(ep.source, []):
                    if name not in ep.custom_headers \
                            and name not in ep.global_headers:
                        ep.global_headers.append(name)
                endpoints.append(ep)
    return endpoints[:50]

_JSON_LIMIT=("Static signal only: the call site shows what the client sends, "
             "not what the server requires, and no request was sent to verify "
             "it. Confirm manually with a test account before reporting.")

def analyze_json_endpoints(endpoints, page_url=""):
    """Heuristic protection-signal notes for discovered JSON endpoints."""
    out=[]
    if not endpoints: return out
    page_url=page_url or endpoints[0].page_url
    listed=[]
    for ep in endpoints[:8]:
        signals=[]
        if ep.custom_headers:
            signals.append("custom header: "+", ".join(ep.custom_headers))
        if ep.global_headers:
            signals.append("global "+ep.source+" header: "
                           +", ".join(ep.global_headers))
        if ep.content_type:
            signals.append("content-type: "+ep.content_type+
                           (" (inferred default)" if ep.content_type_inferred else ""))
        if ep.credentials: signals.append("credentials: include")
        if not ep.same_origin: signals.append("cross-origin")
        listed.append(f"{ep.method} {ep.url} [{ep.source}"+
                      ("; "+"; ".join(signals) if signals else "")+"]")
    if len(endpoints)>8:
        listed.append(f"…and {len(endpoints)-8} more")
    out.append(Finding(
        "csrf-json-endpoints-discovered",
        "JSON/API endpoints discovered in scripts (heuristic inventory)",
        "info", page_url, page_url,
        "Candidate endpoints: "+" | ".join(listed)+". "+_JSON_LIMIT,
        "Review each state-changing endpoint for a custom-header/token "
        "requirement or strict Content-Type enforcement server-side."))
    for ep in endpoints:
        path=urlparse(ep.url).path
        verb=next((t for t in re.split(r"[^a-z]+", path.lower())
                   if t in ACTION_VERBS), None)
        if ep.method=="GET" and verb:
            out.append(Finding(
                "csrf-json-get-state-change",
                "State-changing JSON endpoint via GET",
                "medium" if ep.effective_headers else "high",
                page_url, ep.url,
                f"Script calls GET {ep.url}, whose path suggests a '{verb}' "
                "operation. A top-level cross-site navigation can trigger a "
                "GET with Lax cookies attached. "+_JSON_LIMIT,
                "Use a mutating method with an anti-CSRF token or a required "
                "custom header for state changes."))
            continue
        if ep.method not in MUTATING_METHODS:
            continue
        if ep.effective_headers:
            # Documented mitigating factor, not a clean bill of health:
            # a simple cross-origin request cannot set a custom header
            # without a CORS preflight, but the client sending one does
            # not prove the server requires or checks it.
            where=[]
            if ep.custom_headers:
                where.append("at the call site ("
                             +", ".join(ep.custom_headers)+")")
            if ep.global_headers:
                where.append("globally for "+ep.source+" in the page's "
                             "scripts ("+", ".join(ep.global_headers)+")")
            csrf_named=[h for h in ep.effective_headers if is_csrf_header(h)]
            kind=("a CSRF-specific header" if csrf_named
                  else "a custom header")
            out.append(Finding(
                "csrf-json-custom-header-mitigation",
                "Mutating JSON call sends a custom header (mitigating signal)",
                "info", page_url, ep.url,
                f"{ep.method} {ep.url} sends {kind} "
                + " and ".join(where)+". A simple cross-origin request "
                "cannot set a custom header without triggering a CORS "
                "preflight, so *if* the server requires this header this "
                "is a real CSRF defense; the client sending it does not "
                "prove the server checks it. "+_JSON_LIMIT,
                "Verify server-side that requests without the header are "
                "rejected; keep the header requirement on every "
                "state-changing endpoint."))
            continue
        if ep.content_type in SIMPLE_CONTENT_TYPES:
            out.append(Finding(
                "csrf-json-simple-content-type",
                "Mutating JSON call with simple Content-Type and no custom header",
                "high" if ep.sensitive else "medium",
                page_url, ep.url,
                f"{ep.method} {ep.url} is called with Content-Type "
                f"{ep.content_type}"+(" (inferred default)" if ep.content_type_inferred else "")+
                " and no custom header (X-Requested-With / token header) at "
                "the call site. Simple content types can be sent cross-origin "
                "without a CORS preflight, so if the server also accepts "
                "them without a token/header check this is CSRF-able. "+
                _JSON_LIMIT,
                "Require a custom header or anti-CSRF token server-side, and "
                "reject simple Content-Types on JSON endpoints."))
        elif ep.content_type=="application/json":
            out.append(Finding(
                "csrf-json-content-type-reliance",
                "Mutating JSON call relies on Content-Type enforcement (unverified)",
                "info", page_url, ep.url,
                f"{ep.method} {ep.url} sends application/json with no custom "
                "header at the call site. That triggers a CORS preflight "
                "cross-origin, but only protects if the server rejects the "
                "same body sent as text/plain. "+_JSON_LIMIT,
                "Verify the server rejects simple Content-Types here, or "
                "require a custom header / anti-CSRF token as well."))
        else:
            out.append(Finding(
                "csrf-json-no-custom-header",
                "Mutating JSON call with no custom-header signal",
                "low", page_url, ep.url,
                f"{ep.method} {ep.url} shows no custom header "
                "(X-Requested-With / token header) and no Content-Type signal "
                "at the call site, so its CSRF defense cannot be seen "
                "statically. "+_JSON_LIMIT,
                "Require a custom header or anti-CSRF token server-side and "
                "verify it is actually checked."))
    return out

# --- GraphQL mutation signals (static, heuristic) --------------------------
#
# Mutations are read from string literals in inline / same-origin external
# scripts, <script type="application/graphql"> blocks and HTML attribute
# values (e.g. a hidden `query` input). No request is ever sent to a
# GraphQL endpoint. A mutation with no custom header at its call site is
# a static signal for manual verification, not a confirmed vulnerability:
# the server may require a header/token, enforce application/json, use
# Authorization instead of cookies, or reject simple Content-Types and
# GET mutations, none of which script text can prove. Mutations whose
# only discoverable endpoint is cross-origin are out of scope and are
# not reported.

_MUTATION_RE=re.compile(
    r"\bmutation\b\s*([A-Za-z_][A-Za-z0-9_]*)?\s*"
    r"(?:\([^)]*\))?\s*(?:@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*)*\{")

@dataclass
class GraphQLMutation:
    page_url: str
    operation_name: str = ""       # '' for an anonymous mutation
    root_fields: list = field(default_factory=list)
    endpoint: str = ""             # '' if not identifiable from scripts
    method: str = "UNKNOWN"
    source: str = "string"         # fetch/axios/ajax/xhr/graphql-client/html
    custom_headers: list = field(default_factory=list)
    global_headers: list = field(default_factory=list)
    content_type: str = ""
    @property
    def effective_headers(self):
        out=list(self.custom_headers)
        for name in self.global_headers:
            if name not in out: out.append(name)
        return out
    @property
    def label(self):
        if self.operation_name: return self.operation_name
        if self.root_fields: return "anonymous ("+", ".join(self.root_fields)+")"
        return "anonymous"
    def to_dict(self): return asdict(self)

def _root_fields(text, brace_pos):
    """First-level field names inside the selection set at brace_pos."""
    fields=[]; depth=0; i=brace_pos; n=len(text)
    while i<n and len(fields)<5:
        ch=text[i]
        if ch=='"':
            i+=1
            while i<n and text[i]!='"':
                if text[i]=="\\": i+=1
                i+=1
        elif ch=="{":
            depth+=1
        elif ch=="}":
            depth-=1
            if depth==0: break
        elif ch=="(" and depth==1:
            # argument list: skip to its matching ')'
            parens=1; i+=1
            while i<n and parens:
                if text[i]=="(": parens+=1
                elif text[i]==")": parens-=1
                i+=1
            continue
        elif depth==1 and (ch.isalpha() or ch=="_"):
            j=i
            while j<n and (text[j].isalnum() or text[j]=="_"): j+=1
            word=text[i:j]
            k=j
            while k<n and text[k] in " \t\r\n": k+=1
            # `alias: field` — the alias is not the root field; fragment
            # spreads (`... on Type`) are not root fields either.
            if word not in ("on",) and not (k<n and text[k]==":") \
                    and text[max(0,i-3):i]!="...":
                if word not in fields: fields.append(word)
            i=j; continue
        i+=1
    return fields

def _mutations_in_fragment(fragment):
    """[(operation_name, root_fields, offset)] in one string/fragment."""
    out=[]
    for m in _MUTATION_RE.finditer(fragment or ""):
        out.append((m.group(1) or "",
                    _root_fields(fragment, m.end()-1), m.start()))
    return out

def _graphql_calls(page_url, base_url, text):
    """Call sites that could carry a GraphQL operation, with source spans.

    A call qualifies if its URL path mentions graphql, its source text
    contains a mutation, or it is GraphQL client setup (Apollo/urql).
    """
    calls=[]
    def add(ep, start, call_len):
        if ep is not None:
            calls.append({"endpoint":ep, "start":start,
                          "end":start+call_len})
    for m in re.finditer(r"\bfetch\s*\(\s*"+_STR, text):
        call=_call_text(text, text.index("(", m.start()))
        ep=_endpoint(page_url, base_url, _first_str(m.groups()),
                     _opt_str(call, ("method",)) or "GET", "fetch", call, [])
        if ep and ("graphql" in urlparse(ep.url).path.lower()
                   or "mutation" in call):
            add(ep, m.start(), len(call)+20)
    for m in re.finditer(
            r"\baxios\s*(?:\.\s*(get|post|put|patch|delete|request))?\s*\(",
            text):
        call=_call_text(text, text.index("(", m.start()))
        verb=(m.group(1) or "").upper()
        url=_opt_str(call, ("url",))
        if not url:
            sm=re.search(r"\(\s*"+_STR, call)
            url=_first_str(sm.groups()) if sm else ""
        method=verb if verb and verb!="REQUEST" else (
            _opt_str(call, ("method",)) or "GET")
        ep=_endpoint(page_url, base_url, url, method, "axios", call, [])
        if ep and ("graphql" in urlparse(ep.url).path.lower()
                   or "mutation" in call):
            add(ep, m.start(), len(call)+20)
    for m in re.finditer(r"(?:\$|jQuery)\s*\.\s*(ajax|post|get)\s*\(", text):
        call=_call_text(text, text.index("(", m.start()))
        if m.group(1)=="ajax":
            url=_opt_str(call, ("url",))
            method=_opt_str(call, ("type","method")) or "GET"
        else:
            sm=re.search(r"\(\s*"+_STR, call)
            url=_first_str(sm.groups()) if sm else ""
            method="POST" if m.group(1)=="post" else "GET"
        ep=_endpoint(page_url, base_url, url, method, "ajax", call, [])
        if ep and ("graphql" in urlparse(ep.url).path.lower()
                   or "mutation" in call):
            add(ep, m.start(), len(call)+20)
    # GraphQL client setup: new ApolloClient({uri, headers}),
    # createHttpLink({uri, headers}), urql createClient({url, ...}).
    for m in re.finditer(
            r"(?:new\s+ApolloClient|createHttpLink|createUploadLink"
            r"|createClient)\s*\(", text):
        call=_call_text(text, text.index("(", m.start()))
        url=_opt_str(call, ("uri","url"))
        if not url: continue
        ep=_endpoint(page_url, base_url, url, "POST", "graphql-client",
                     call, [])
        if ep is not None:
            if not ep.content_type:
                ep.content_type="application/json"
                ep.content_type_inferred=True
            add(ep, m.start(), len(call)+20)
    return calls

def discover_graphql_mutations(html, page_url, scripts=None):
    """GraphQL mutations visible in a page's same-origin scripts/HTML.

    Static only: no request is sent to any endpoint. Mutations tied to a
    cross-origin endpoint are excluded (out of scope); a mutation whose
    endpoint cannot be identified is reported with endpoint ''.
    """
    texts=_script_texts(html, page_url, scripts)
    globals_by_client={}
    for _base, text, _type in texts:
        for entry in global_custom_headers_in_text(text):
            names=globals_by_client.setdefault(entry["client"], [])
            if entry["name"] not in names: names.append(entry["name"])
    mutations=[]; seen={}
    def record(op_name, root_fields, ep, source):
        key=(op_name, tuple(root_fields))
        if ep is not None and not ep.same_origin:
            return  # cross-origin endpoint: out of scope
        existing=seen.get(key)
        if existing is not None:
            # Prefer the record that knows its endpoint/headers.
            if not existing.endpoint and ep is not None:
                existing.endpoint=ep.url; existing.method=ep.method
                existing.source=ep.source
                existing.custom_headers=list(ep.custom_headers)
                existing.content_type=ep.content_type
            return
        mut=GraphQLMutation(
            page_url=page_url, operation_name=op_name,
            root_fields=list(root_fields),
            endpoint=ep.url if ep else "",
            method=ep.method if ep else "UNKNOWN",
            source=ep.source if ep else source,
            custom_headers=list(ep.custom_headers) if ep else [],
            content_type=ep.content_type if ep else "")
        clients={mut.source, "graphql"}
        for client in clients:
            for name in globals_by_client.get(client, []):
                if name not in mut.custom_headers \
                        and name not in mut.global_headers:
                    mut.global_headers.append(name)
        seen[key]=mut; mutations.append(mut)
    for base_url, text, stype in texts:
        calls=_graphql_calls(page_url, base_url, text)
        same_origin_calls=[c for c in calls if c["endpoint"].same_origin]
        if "graphql" in stype:
            fragments=[(text, 0)]
        else:
            fragments=[(_first_str(m.groups()), m.start())
                       for m in re.finditer(_STR, text)]
        for fragment, offset in fragments:
            for op_name, root_fields, pos in _mutations_in_fragment(fragment):
                at=offset+pos
                ep=None
                for c in calls:
                    if c["start"]<=at<=c["end"]:
                        ep=c["endpoint"]; break
                if ep is None and len(calls)==1:
                    ep=calls[0]["endpoint"]
                elif ep is None and same_origin_calls:
                    ep=same_origin_calls[0]["endpoint"]
                elif ep is None and calls:
                    ep=calls[0]["endpoint"]  # cross-origin only: excluded
                record(op_name, root_fields, ep, "string")
    # HTML attribute values, e.g. <input name="query" value="mutation {...}">
    for m in re.finditer(
            r"""(?:value|content|data-[\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
            html or "", re.I):
        value=m.group(1) if m.group(1) is not None else m.group(2)
        for op_name, root_fields, _pos in _mutations_in_fragment(value):
            record(op_name, root_fields, None, "html")
    return mutations[:50]

_GRAPHQL_LIMIT=("Static signal only, not a confirmed vulnerability: no "
                "request was sent to the GraphQL endpoint, and script text "
                "cannot show whether the server requires a custom header "
                "or token, enforces application/json, or authenticates "
                "with Authorization instead of cookies. Confirm manually "
                "with a test account before reporting.")

def analyze_graphql_mutations(mutations, page_url=""):
    """Heuristic notes for discovered GraphQL mutations."""
    out=[]
    if not mutations: return out
    page_url=page_url or mutations[0].page_url
    listed=[]
    for mut in mutations[:8]:
        signals=[]
        if mut.effective_headers:
            signals.append("custom header: "+", ".join(mut.effective_headers))
        if mut.content_type:
            signals.append("content-type: "+mut.content_type)
        listed.append(
            f"mutation {mut.label} -> {mut.method} "
            f"{mut.endpoint or '(endpoint not identified)'} [{mut.source}"
            +("; "+"; ".join(signals) if signals else "")+"]")
    if len(mutations)>8:
        listed.append(f"…and {len(mutations)-8} more")
    out.append(Finding(
        "csrf-graphql-mutations-discovered",
        "GraphQL mutations discovered in scripts (heuristic inventory)",
        "info", page_url, page_url,
        "Candidate mutations: "+" | ".join(listed)+". "+_GRAPHQL_LIMIT,
        "Review each mutation for a required custom header "
        "(e.g. Apollo-Require-Preflight or a CSRF token header), strict "
        "Content-Type enforcement, and rejection of GET mutations."))
    for mut in mutations:
        where=mut.endpoint or page_url
        target=(f"{mut.method} {mut.endpoint}" if mut.endpoint
                else "an unidentified (same-origin script) endpoint")
        if mut.method=="GET":
            out.append(Finding(
                "csrf-graphql-mutation-via-get",
                "GraphQL mutation sent via GET",
                "low" if mut.effective_headers else "medium",
                page_url, where,
                f"Script sends mutation {mut.label} via GET to {target}. "
                "A top-level cross-site navigation can trigger a GET with "
                "Lax cookies attached and cannot set a custom header, so "
                "protection depends entirely on the server rejecting GET "
                "mutations or requiring a header/token. "+_GRAPHQL_LIMIT,
                "Reject mutations over GET server-side; require POST with "
                "a custom header or anti-CSRF token."))
        elif not mut.effective_headers:
            simple=mut.content_type in SIMPLE_CONTENT_TYPES
            out.append(Finding(
                "csrf-graphql-mutation-no-custom-header",
                "GraphQL mutation with no custom-header signal",
                "medium" if simple else "low",
                page_url, where,
                f"Mutation {mut.label} is sent to {target} with no custom "
                "header (X-Requested-With / CSRF token header / "
                "Apollo-Require-Preflight) visible at the call site or in "
                "GraphQL client setup"
                +(f", with simple Content-Type {mut.content_type}, which "
                  "can be sent cross-origin without a CORS preflight"
                  if simple else "")
                +". If the server accepts cookie-authenticated mutations "
                "without a header/token check (and, for application/json, "
                "also accepts a simple Content-Type), this is CSRF-able. "
                +_GRAPHQL_LIMIT,
                "Require a custom header or anti-CSRF token server-side "
                "for mutations, reject simple Content-Types, and reject "
                "GET mutations."))
        else:
            out.append(Finding(
                "csrf-graphql-custom-header-mitigation",
                "GraphQL mutation sends a custom header (mitigating signal)",
                "info", page_url, where,
                f"Mutation {mut.label} to {target} sends custom header(s) "
                +", ".join(mut.effective_headers)+" (call site or GraphQL "
                "client setup). A simple cross-origin request cannot set "
                "a custom header without a CORS preflight, so *if* the "
                "server requires it this is a real CSRF defense; the "
                "client sending it does not prove the server checks it. "
                +_GRAPHQL_LIMIT,
                "Verify server-side that mutations without the header are "
                "rejected."))
    return out

# --- token rotation across two fetches -------------------------------------

def _page_tokens(html, page_url):
    """{token name: (value, source)} from form fields and <meta> tags."""
    parsed=_parse(html, page_url); tokens={}
    for f in parsed.forms:
        tok=f.token_field
        if tok is not None and tok.get("name"):
            tokens[tok["name"]]=(tok.get("value") or "", "form field")
    for m in parsed.metas:
        if m["name"] not in META_PARAM_NAMES:
            tokens.setdefault(m["name"], (m.get("content") or "", "meta tag"))
    return tokens

def check_token_rotation(first_html, second_html, page_url=""):
    """Compare CSRF tokens across two consecutive fetches of one page.

    Returns (observations, findings). Observations are dicts
    {name, source, status} with status rotated/static/absent/empty/
    appeared/disappeared; token *values* are never included. A static
    token is not a vulnerability by itself: per-session synchronizer
    tokens are normally stable for the session by design. What matters
    is that it is unpredictable, session-bound and validated, which two
    GET fetches cannot prove.
    """
    first=_page_tokens(first_html, page_url)
    second=_page_tokens(second_html, page_url)
    observations=[]; findings=[]
    limit=("Two consecutive GET fetches only; this does not prove the "
           "server validates the token or binds it to the session.")
    if not first and not second:
        observations.append({"name":"","source":"","status":"absent"})
        findings.append(Finding(
            "csrf-token-rotation-absent",
            "No CSRF token found in either fetch (rotation not applicable)",
            "info", page_url, page_url,
            "Neither fetch of this page rendered a recognizable CSRF token "
            "field or meta tag, so there is nothing to compare. Missing-token "
            "findings, if any, are reported separately. "+limit,
            "If this page performs state changes, add a per-session "
            "anti-CSRF token; otherwise no action is needed."))
        return observations, findings
    for name in sorted(set(first) | set(second)):
        in_first, in_second=name in first, name in second
        source=(first.get(name) or second.get(name))[1]
        if in_first and in_second:
            v1, v2=first[name][0], second[name][0]
            if not v1 and not v2:
                status="empty"
                title=f"CSRF token '{name}' empty in both fetches"
                detail=(f"The {source} '{name}' rendered an empty value in "
                        "both fetches. "+limit)
            elif v1==v2:
                status="static"
                title=f"CSRF token '{name}' static across two fetches"
                detail=(f"The {source} '{name}' had the same value "
                        f"({len(v1)} chars, value withheld) in two "
                        "consecutive fetches. That is expected for a "
                        "per-session synchronizer token and is not a "
                        "vulnerability by itself; it only matters if the "
                        "value is predictable, shared between sessions, or "
                        "never rotated on login. "+limit)
            else:
                status="rotated"
                title=f"CSRF token '{name}' rotated between fetches"
                detail=(f"The {source} '{name}' changed value between two "
                        "consecutive fetches (values withheld), consistent "
                        "with per-request/per-render rotation. "+limit)
        elif in_second:
            status="appeared"
            title=f"CSRF token '{name}' appeared only in the second fetch"
            detail=(f"The {source} '{name}' was absent from the first fetch "
                    "and present in the second; the page may render "
                    "conditionally. "+limit)
        else:
            status="disappeared"
            title=f"CSRF token '{name}' disappeared in the second fetch"
            detail=(f"The {source} '{name}' was present in the first fetch "
                    "and absent from the second; the page may render "
                    "conditionally. "+limit)
        observations.append({"name":name,"source":source,"status":status})
        findings.append(Finding(
            "csrf-token-rotation-"+status, title, "info",
            page_url, page_url, detail,
            "Keep tokens unpredictable and session-bound, and rotate them "
            "at least on login / privilege change."))
    return observations, findings

# --- SameSite=Lax context ---------------------------------------------------

def analyze_samesite_lax_context(set_cookie_headers, page_url="",
                                 get_state_change=False):
    """Info note when Lax (explicit or browser default) is the only visible
    defense for a state-changing GET on the same page.

    Lax withholds the cookie on cross-site subresource/POST requests, but
    still sends it on top-level GET navigations, so it does not stop a
    top-level GET CSRF. (Chrome additionally allows Lax cookies on
    cross-site POSTs for roughly two minutes after the cookie is set —
    the Lax+POST window — which is browser-dependent.)
    """
    if not get_state_change:
        return []
    out=[]
    for raw in set_cookie_headers or []:
        name, attrs=_parse_set_cookie(raw)
        if not name or not is_session_cookie(name):
            continue
        samesite=(attrs.get("samesite") or "").lower()
        if samesite not in ("lax", ""):
            continue
        how=("SameSite=Lax" if samesite=="lax"
             else "no SameSite attribute (browsers default to Lax)")
        out.append(Finding(
            "cookie-samesite-lax-get-window",
            "SameSite=Lax does not cover top-level GET state changes",
            "info", page_url, page_url,
            f"Session cookie '{name}' uses {how}, and this page exposes a "
            "state-changing GET without a token. Lax still sends the cookie "
            "on top-level cross-site GET navigations, so Lax alone does not "
            "protect that GET; Chrome also sends freshly set Lax cookies on "
            "cross-site POSTs for about two minutes (Lax+POST window, "
            "browser-dependent). This is a context note, not a separate "
            "vulnerability.",
            "Require an anti-CSRF token (or SameSite=Strict) for "
            "state-changing requests; do not rely on Lax alone for GETs "
            "with side effects."))
    return out

def analyze_pages(pages, custom_rules=None):
    """pages: list of {url, html, set_cookie:[...], scripts?:[...]}
    -> (forms, findings)

    ``custom_rules`` is an optional list of validated operator rules
    (csrfhunter.rules.Rule); their findings are merged and sorted with
    the built-in ones."""
    from .poc import generate_poc
    forms=[]; findings=[]
    for pg in pages:
        parsed=_parse(pg.get("html",""), pg["url"])
        fs=parsed.forms; forms+=fs
        page_findings=[]
        for f in fs:
            ff=analyze_form(f)
            for x in ff:
                if x.id in ("csrf-missing-token","csrf-get-state-change",
                            "csrf-password-no-token","csrf-method-override-no-token"):
                    x.poc=generate_poc(f)
            page_findings+=ff
        endpoints=discover_json_endpoints(pg.get("html",""), pg["url"],
                                          pg.get("scripts"))
        page_findings+=analyze_json_endpoints(endpoints, pg["url"])
        mutations=discover_graphql_mutations(pg.get("html",""), pg["url"],
                                             pg.get("scripts"))
        page_findings+=analyze_graphql_mutations(mutations, pg["url"])
        findings+=page_findings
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
        get_state_change=any(
            x.id in ("csrf-get-state-change","csrf-json-get-state-change")
            for x in page_findings)
        findings+=analyze_samesite_lax_context(
            pg.get("set_cookie",[]), pg["url"],
            get_state_change=get_state_change)
    if custom_rules:
        from .rules import apply_custom_rules
        findings+=apply_custom_rules(pages, custom_rules)
    return forms, sort_findings(findings)
