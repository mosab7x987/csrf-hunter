"""Synthetic benchmark cases with known ground truth.

Each case is one page (HTML + Set-Cookie headers) plus a label:

- ``vulnerable``: by construction, the (fictional) server behind the
  page has a CSRF-relevant weakness the tool is meant to surface.
- ``protected``: by construction, the server is protected -- including
  cases where the protection is invisible to static analysis
  (Origin checks, an unusually named token, Bearer auth), which the
  tool is *expected* to flag anyway. Those are honest false positives,
  kept in the set on purpose.

The label encodes server behaviour the tool cannot see; that is the
point of the benchmark (see BENCHMARKS.md for limits). Cases are
hand-written by the tool's author, so they measure behaviour on this
set, not accuracy in the wild.

A case counts as "predicted positive" when analysis yields at least
one actionable finding (severity medium or higher). Info/low notes
(inventories, mitigating signals, unverified-Origin prompts) do not
count as a positive prediction.
"""

STRONG = "9f2c7ab41e8d4f0aa13c5e6b7d8f9012"
STRONG2 = "c41d9a07f3b84e2aa91c5d6e7f802b3d"
BASE = "https://bench.example"
STRICT_COOKIE = "sessionid=s; Path=/; Secure; HttpOnly; SameSite=Strict"
LAX_COOKIE = "sessionid=s; Path=/; Secure; HttpOnly; SameSite=Lax"


def _page(html, cookies=(), path="/p"):
    return {"url": BASE + path, "html": html,
            "set_cookie": list(cookies)}


def _form(action, method="POST", fields="", token=None,
          token_name="csrf_token"):
    tok = (f'<input type="hidden" name="{token_name}" value="{token}">'
           if token is not None else "")
    return (f'<html><body><form action="{action}" method="{method}">'
            f"{tok}{fields}<input type=\"submit\"></form></body></html>")


def _script(js):
    return f"<html><body><script>{js}</script></body></html>"


CASES = [
    # --- forms: vulnerable -------------------------------------------
    {"name": "missing-token-email-change", "category": "forms",
     "label": "vulnerable",
     "truth": "POST email change, no token, no Origin check.",
     "pages": [_page(_form("/account/email",
                           fields='<input name="email">'), [LAX_COOKIE])]},
    {"name": "missing-token-plain-post", "category": "forms",
     "label": "vulnerable",
     "truth": "POST comment, no token, cookie auth.",
     "pages": [_page(_form("/comment", fields='<input name="body">'),
                     [LAX_COOKIE])]},
    {"name": "get-delete-form", "category": "forms",
     "label": "vulnerable",
     "truth": "GET /user/5/delete deletes the user.",
     "pages": [_page(_form("/user/5/delete", method="GET",
                           fields='<input name="confirm" value="yes">'),
                     [LAX_COOKIE])]},
    {"name": "password-form-no-token", "category": "forms",
     "label": "vulnerable",
     "truth": "Login form without a token (login CSRF).",
     "pages": [_page(_form("/login",
                           fields='<input name="u">'
                                  '<input name="p" type="password">'))]},
    {"name": "empty-token", "category": "forms", "label": "vulnerable",
     "truth": "Token rendered empty; server accepts empty tokens.",
     "pages": [_page(_form("/settings", token="",
                           fields='<input name="name">'), [LAX_COOKIE])]},
    {"name": "weak-token-short", "category": "forms",
     "label": "vulnerable",
     "truth": "6-character token, brute-forceable.",
     "pages": [_page(_form("/settings", token="abc123",
                           fields='<input name="name">'), [LAX_COOKIE])]},
    {"name": "weak-token-repeated", "category": "forms",
     "label": "vulnerable",
     "truth": "32-char token that is 'ab' repeated.",
     "pages": [_page(_form("/settings", token="ab" * 16,
                           fields='<input name="name">'), [LAX_COOKIE])]},
    {"name": "weak-token-placeholder", "category": "forms",
     "label": "vulnerable",
     "truth": "Placeholder token value shipped to production.",
     "pages": [_page(_form("/settings", token="example-token-value-1",
                           fields='<input name="name">'), [LAX_COOKIE])]},
    {"name": "token-in-action-url", "category": "forms",
     "label": "vulnerable",
     "truth": "Valid token, but also carried in the action URL query.",
     "pages": [_page(_form(f"/settings?csrf_token={STRONG}",
                           token=STRONG,
                           fields='<input name="name">'), [LAX_COOKIE])]},
    {"name": "method-override-delete-no-token", "category": "forms",
     "label": "vulnerable",
     "truth": "_method=DELETE honoured by the framework, no token.",
     "pages": [_page(_form("/posts/1",
                           fields='<input type="hidden" name="_method" '
                                  'value="DELETE">'), [LAX_COOKIE])]},
    {"name": "access-token-is-not-csrf-token", "category": "forms",
     "label": "vulnerable",
     "truth": "Only an access_token credential field; no CSRF token.",
     "pages": [_page(_form("/transfer",
                           fields=f'<input type="hidden" '
                                  f'name="access_token" value="{STRONG}">'
                                  '<input name="amount">'), [LAX_COOKIE])]},
    {"name": "meta-weak-token-no-field", "category": "forms",
     "label": "vulnerable",
     "truth": "Meta token 'abc', form has no token field, JS does "
              "not inject it.",
     "pages": [_page('<html><head><meta name="csrf-token" '
                     'content="abc"></head><body>'
                     '<form action="/settings/profile" method="POST">'
                     '<input name="name"></form></body></html>',
                     [LAX_COOKIE])]},

    # --- forms: protected --------------------------------------------
    {"name": "strong-token-strict-cookie", "category": "forms",
     "label": "protected",
     "truth": "Strong per-session token, validated; SameSite=Strict.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     [STRICT_COOKIE])]},
    {"name": "strong-token-lax-cookie", "category": "forms",
     "label": "protected",
     "truth": "Strong per-session token, validated; SameSite=Lax.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'), [LAX_COOKIE])]},
    {"name": "search-get-form", "category": "forms",
     "label": "protected",
     "truth": "Read-only GET search.",
     "pages": [_page(_form("/search", method="GET",
                           fields='<input name="q">'), [LAX_COOKIE])]},
    {"name": "deleted-items-get", "category": "forms",
     "label": "protected",
     "truth": "Read-only GET listing; 'deleted' is not a verb segment. "
              "Classic false-positive bait.",
     "pages": [_page(_form("/deleted-items", method="GET",
                           fields='<input name="q">'), [LAX_COOKIE])]},
    {"name": "password-form-with-token", "category": "forms",
     "label": "protected",
     "truth": "Password change with a strong validated token.",
     "pages": [_page(_form("/account/password", token=STRONG,
                           fields='<input name="p" type="password">'),
                     [STRICT_COOKIE])]},
    {"name": "method-override-with-token", "category": "forms",
     "label": "protected",
     "truth": "_method=DELETE with a strong validated token.",
     "pages": [_page(_form("/posts/1", token=STRONG,
                           fields='<input type="hidden" name="_method" '
                                  'value="DELETE">'), [LAX_COOKIE])]},
    {"name": "rails-authenticity-token", "category": "forms",
     "label": "protected",
     "truth": "Rails authenticity_token, validated server-side.",
     "pages": [_page(_form("/posts", token=STRONG2,
                           token_name="authenticity_token",
                           fields='<input name="title">'), [LAX_COOKIE])]},

    # --- cookies ------------------------------------------------------
    {"name": "cookie-no-samesite", "category": "cookies",
     "label": "vulnerable",
     "truth": "Session cookie without SameSite (Lax by default only).",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     ["sessionid=s; Path=/; HttpOnly"])]},
    {"name": "cookie-samesite-none-insecure", "category": "cookies",
     "label": "vulnerable",
     "truth": "SameSite=None without Secure.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     ["sessionid=s; Path=/; HttpOnly; SameSite=None"])]},
    {"name": "cookie-samesite-invalid", "category": "cookies",
     "label": "vulnerable",
     "truth": "SameSite=Foo is ignored by browsers.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     ["JSESSIONID=s; Path=/; Secure; HttpOnly; "
                      "SameSite=Foo"])]},
    {"name": "cookie-none-secure-with-token", "category": "cookies",
     "label": "protected",
     "truth": "SameSite=None+Secure (cross-site embed) but every form "
              "carries a validated token.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     ["sessionid=s; Path=/; Secure; HttpOnly; "
                      "SameSite=None"])]},
    {"name": "non-session-cookie-no-attrs", "category": "cookies",
     "label": "protected",
     "truth": "theme cookie is not a session cookie; form has token.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     ["theme=dark; Path=/", STRICT_COOKIE])]},
    {"name": "cookie-value-contains-attr-words", "category": "cookies",
     "label": "protected",
     "truth": "Cookie value contains 'samesite-secure-httponly' AND "
              "the real attributes are present. False-positive bait.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     ["sessionid=samesite-secure-httponly; Path=/; "
                      "Secure; HttpOnly; SameSite=Lax"])]},

    # --- JSON API -----------------------------------------------------
    {"name": "json-simple-content-type", "category": "json-api",
     "label": "vulnerable",
     "truth": "Cookie-auth POST as text/plain, server accepts it "
              "cross-origin without a token/header check.",
     "pages": [_page(_script(
         "fetch('/api/account/email',{method:'POST',"
         "headers:{'Content-Type':'text/plain'},"
         "body:JSON.stringify({email:'a@b.c'})})"), [LAX_COOKIE])]},
    {"name": "json-string-body-default-ct", "category": "json-api",
     "label": "vulnerable",
     "truth": "String body defaults to text/plain; server accepts it.",
     "pages": [_page(_script(
         "fetch('/api/profile/update',{method:'POST',"
         "body:JSON.stringify({name:'x'})})"), [LAX_COOKIE])]},
    {"name": "json-get-delete", "category": "json-api",
     "label": "vulnerable",
     "truth": "GET /api/items/3/delete deletes the item.",
     "pages": [_page(_script("fetch('/api/items/3/delete')"),
                     [LAX_COOKIE])]},
    {"name": "json-custom-header-required", "category": "json-api",
     "label": "protected",
     "truth": "X-CSRF-Token header sent and required server-side.",
     "pages": [_page(_script(
         "fetch('/api/settings/profile',{method:'POST',"
         "headers:{'Content-Type':'application/json',"
         "'X-CSRF-Token':'t'},body:JSON.stringify({})})"),
         [LAX_COOKIE])]},
    {"name": "json-global-axios-header", "category": "json-api",
     "label": "protected",
     "truth": "axios default X-CSRF-Token header, required server-side.",
     "pages": [_page(_script(
         "axios.defaults.headers.common['X-CSRF-Token']='t';"
         "axios.post('/api/settings/profile',{name:'x'})"),
         [LAX_COOKIE])]},
    {"name": "json-app-json-strict-server", "category": "json-api",
     "label": "protected",
     "truth": "application/json only; server rejects simple "
              "Content-Types.",
     "pages": [_page(_script(
         "fetch('/api/settings/profile',{method:'POST',"
         "headers:{'Content-Type':'application/json'},"
         "body:JSON.stringify({})})"), [LAX_COOKIE])]},
    {"name": "json-authorization-header", "category": "json-api",
     "label": "protected",
     "truth": "Bearer Authorization header; no cookie auth.",
     "pages": [_page(_script(
         "fetch('/api/transfer',{method:'POST',"
         "headers:{'Content-Type':'text/plain',"
         "'Authorization':'Bearer t'},body:'{}'})"), [LAX_COOKIE])]},
    {"name": "meta-token-sent-as-header", "category": "json-api",
     "label": "protected",
     "truth": "Meta token read by JS and sent as X-CSRF-Token; "
              "required server-side.",
     "pages": [_page(
         f'<html><head><meta name="csrf-token" content="{STRONG}">'
         "</head><body><script>"
         "fetch('/api/settings/profile',{method:'POST',"
         "headers:{'Content-Type':'application/json',"
         "'X-CSRF-Token':document.querySelector("
         "'meta[name=csrf-token]').content},"
         "body:JSON.stringify({})})</script></body></html>",
         [LAX_COOKIE])]},

    # --- GraphQL ------------------------------------------------------
    {"name": "graphql-simple-content-type", "category": "graphql",
     "label": "vulnerable",
     "truth": "Mutation sent as text/plain; server executes it "
              "cookie-authenticated without a header check.",
     "pages": [_page(_script(
         "fetch('/graphql',{method:'POST',"
         "headers:{'Content-Type':'text/plain'},"
         "body:JSON.stringify({query:'mutation DeleteAccount "
         "{ deleteAccount { id } }'})})"), [LAX_COOKIE])]},
    {"name": "graphql-mutation-via-get", "category": "graphql",
     "label": "vulnerable",
     "truth": "Server executes mutations sent via GET.",
     "pages": [_page(_script(
         "fetch('/graphql',{method:'GET',"
         "body:JSON.stringify({query:'mutation DeleteAccount "
         "{ deleteAccount { id } }'})})"), [LAX_COOKIE])]},
    {"name": "graphql-apollo-preflight-header", "category": "graphql",
     "label": "protected",
     "truth": "Apollo-Require-Preflight set in client setup and "
              "required server-side (Apollo CSRF prevention).",
     "pages": [_page(_script(
         "const c=new ApolloClient({uri:'/graphql',"
         "headers:{'Apollo-Require-Preflight':'true'}});"
         "const q='mutation UpdateProfile { updateProfile { id } }';"),
         [LAX_COOKIE])]},
    {"name": "graphql-app-json-strict-server", "category": "graphql",
     "label": "protected",
     "truth": "application/json only; server rejects simple "
              "Content-Types and GET mutations.",
     "pages": [_page(_script(
         "fetch('/graphql',{method:'POST',"
         "headers:{'Content-Type':'application/json'},"
         "body:JSON.stringify({query:'mutation UpdateProfile "
         "{ updateProfile { id } }'})})"), [LAX_COOKIE])]},
    {"name": "graphql-query-only", "category": "graphql",
     "label": "protected",
     "truth": "Read-only query, no mutation on the page.",
     "pages": [_page(_script(
         "fetch('/graphql',{method:'POST',"
         "headers:{'Content-Type':'application/json'},"
         "body:JSON.stringify({query:'query Viewer { viewer { id } }'})})"),
         [LAX_COOKIE])]},

    # --- protected, but static analysis cannot see why (expected FP) --
    {"name": "origin-check-only-no-token", "category": "tricky-protected",
     "label": "protected",
     "truth": "No token, but the server rejects cross-origin "
              "Origin/Referer on every POST. Invisible statically: "
              "expected false positive.",
     "pages": [_page(_form("/account/email",
                           fields='<input name="email">'), [LAX_COOKIE])]},
    {"name": "unusual-token-field-name", "category": "tricky-protected",
     "label": "protected",
     "truth": "Magento-style form_key token, validated server-side; "
              "name is not recognized: expected false positive.",
     "pages": [_page(_form("/settings", token=STRONG,
                           token_name="form_key",
                           fields='<input name="name">'), [LAX_COOKIE])]},
    {"name": "bearer-auth-invisible-wrapper", "category": "tricky-protected",
     "label": "protected",
     "truth": "Bearer token added by an unrecognized wrapper; no "
              "cookie auth. Call site looks unprotected: expected FP.",
     "pages": [_page(_script(
         "fetch('/api/transfer',{method:'POST',"
         "headers:{'Content-Type':'text/plain'},body:'{}'})"),
         [LAX_COOKIE])]},
    {"name": "email-lookup-get", "category": "tricky-protected",
     "label": "protected",
     "truth": "Read-only GET lookup by email; lexical heuristic "
              "sees a sensitive field: expected false positive.",
     "pages": [_page(_form("/lookup", method="GET",
                           fields='<input name="email">'), [LAX_COOKIE])]},
    {"name": "samesite-strict-no-token", "category": "tricky-protected",
     "label": "protected",
     "truth": "No token, but SameSite=Strict blocks cross-site "
              "sending. (Same-site/subdomain attackers are out of "
              "this label's scope.) Expected false positive.",
     "pages": [_page(_form("/settings/profile",
                           fields='<input name="name">'),
                     [STRICT_COOKIE])]},

    # --- vulnerable, but static analysis cannot see it (expected FN) --
    {"name": "token-rendered-not-validated", "category": "blind-spots",
     "label": "vulnerable",
     "truth": "Strong token rendered but never checked server-side. "
              "Expected false negative.",
     "pages": [_page(_form("/account/email", token=STRONG,
                           fields='<input name="email">'), [LAX_COOKIE])]},
    {"name": "token-fixed-across-sessions", "category": "blind-spots",
     "label": "vulnerable",
     "truth": "Same strong-looking token for every session/user. "
              "One page cannot show that. Expected false negative.",
     "pages": [_page(_form("/transfer", token=STRONG2,
                           fields='<input name="amount">'), [LAX_COOKIE])]},
    {"name": "get-state-change-innocent-path", "category": "blind-spots",
     "label": "vulnerable",
     "truth": "GET /go?id=5 deletes server-side; path/fields look "
              "innocent. Expected false negative.",
     "pages": [_page(_form("/go", method="GET",
                           fields='<input name="id" value="5">'
                                  '<input name="confirm" value="yes">'),
                     [LAX_COOKIE])]},
    {"name": "dynamic-fetch-url", "category": "blind-spots",
     "label": "vulnerable",
     "truth": "Endpoint URL built dynamically; call site has no "
              "string URL to discover. Expected false negative.",
     "pages": [_page(_script(
         "const u='/api/'+window.action;"
         "fetch(u,{method:'POST',"
         "headers:{'Content-Type':'text/plain'},body:'{}'})"),
         [LAX_COOKIE])]},
    {"name": "unusual-session-cookie-name", "category": "blind-spots",
     "label": "vulnerable",
     "truth": "'pref2' is the session cookie, set without SameSite/"
              "HttpOnly; name heuristic misses it. Expected FN.",
     "pages": [_page(_form("/settings", token=STRONG,
                           fields='<input name="name">'),
                     ["pref2=abc; Path=/"])]},
    {"name": "spa-form-built-by-js", "category": "blind-spots",
     "label": "vulnerable",
     "truth": "State-changing form built entirely by JS at runtime; "
              "no form in the HTML. Expected false negative.",
     "pages": [_page(_script(
         "const f=document.createElement('form');"
         "f.method='POST';f.action='/account/email';"
         "document.body.appendChild(f);"), [LAX_COOKIE])]},
]
