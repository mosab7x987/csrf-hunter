![cover](assets/cover.webp)

![CSRF Hunter](assets/banner.svg)

# 🎯 CSRF Hunter

![tests](https://github.com/mosab7x987/csrf-hunter/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**Authorized CSRF auditor for bug bounty hunters and pentesters.** CSRF Hunter crawls a site you are authorized to test, discovers every form and state-changing endpoint, checks anti-CSRF defenses, scores the risk, and generates an HTML proof-of-concept draft for each vulnerable form, ready to review and adapt for a report.

> ⚠️ **Authorized use only.** Only scan systems you own or have explicit permission to test (e.g. an in-scope bug bounty program). The CLI refuses to scan without `--i-am-authorized`.

## Features

- 🕷️ **Bounded same-origin crawler** — depth/page limits, optional session cookie for authenticated areas (never forwarded across origins or over an https-to-http downgrade); same-origin external `.js`/`.mjs` scripts are also fetched (bounded, deduplicated) for static JSON-API signal analysis — cross-origin scripts are never fetched
- 🔍 **Form & endpoint discovery** — every HTML form, method, action and field
- 🛡️ **Defense checks**
  - Missing anti-CSRF token on POST/PUT/PATCH/DELETE forms (critical on email/password/transfer/delete), including forms that smuggle a mutating verb via a method-override field (`_method=DELETE` and friends) with no token
  - Token strength heuristics: empty, short (<16 chars), numeric-only, placeholder-looking, repeated/sequential, or low estimated entropy (<64 bits, Shannon estimate over the rendered value — see Limits)
  - Tokens exposed in URLs: in a form action, in a page link, or appended by submitting a token-bearing GET form (values are redacted in reports)
  - State-changing actions exposed via GET, matched as whole path segments (`/user/5/delete`, `/wallet/transfer`, `?action=update`) so `/deleted-items` is not flagged
  - Password forms without tokens (login / change-password CSRF)
  - Session-like cookies (name heuristic: `session`, `PHPSESSID`, `connect.sid`, `auth_token`...) without `SameSite`, with an invalid `SameSite` value, `SameSite=None` without `Secure` (high) or with it (info: no SameSite defense), missing `HttpOnly`. Attributes are parsed properly — a cookie *value* containing the words "secure"/"samesite" does not mask a missing attribute; non-session cookies are not flagged
  - Broad token recognition: framework field names (Django `csrfmiddlewaretoken`, Rails `authenticity_token`, ASP.NET `__RequestVerificationToken`, WordPress `_wpnonce`, Drupal `form_token`, generic `_token`/`token`...; credential fields like `access_token` do not count) and `<meta name="csrf-token">` / `csrf-param` tags. A POST form with no token field on a page that exposes a meta token is reported as "meta token only" (JS may inject it as a header — unverified) instead of plain missing-token; weak/empty meta token values are flagged once per page
  - Origin/Referer-only protection flagged for manual verification
  - **JSON/API endpoint signals (heuristic notes, not confirmed findings):** candidate endpoints are discovered statically from inline and same-origin external scripts (`fetch`, `axios`, `$.ajax`/`$.post`, `XMLHttpRequest`, bare `/api/...` strings) and listed as an info-level inventory with their observed signals. A mutating call with a CORS-simple Content-Type (`text/plain` — including the browser default for a `JSON.stringify` string body — `application/x-www-form-urlencoded`, `multipart/form-data`) and no custom header (`X-Requested-With`, `X-CSRF-Token`, any `X-*`, `Authorization`; global `axios.defaults`/`$.ajaxSetup` headers count) is flagged medium/high; `application/json` with no custom header is an info note that protection relies on the server rejecting simple Content-Types; state-changing GET endpoints (`/api/items/3/delete`) are flagged. **No request is ever sent to a discovered endpoint** — a call site shows what the client sends, not what the server requires, so these are prompts for manual verification, never proof of a vulnerability
  - **Token rotation check (`--check-token-rotation`):** fetches the target page twice in a row (GET only) and reports, per token, whether it rotated, stayed static, was empty, appeared/disappeared, or was absent from both fetches. Values are never printed. A static token is reported as info, not a vulnerability: per-session synchronizer tokens are normally stable by design — what matters is unpredictability, session binding and server-side validation, which two GETs cannot prove
  - **SameSite=Lax window note:** when a session cookie relies on `SameSite=Lax` (explicit, or absent and therefore Lax by browser default) and the same page exposes a state-changing GET without a token, an info note explains that Lax still sends the cookie on top-level cross-site GET navigations (and that Chrome sends freshly set Lax cookies on cross-site POSTs for roughly two minutes — the Lax+POST window, browser-dependent), so Lax alone does not protect that GET
- 💥 **PoC drafts** — auto-submitting HTML proof-of-concept generated per vulnerable form
- 📊 **Risk score 0–100 with grade A–F**, severity-ranked findings, concrete fix for each
- 📄 **Terminal + JSON + SARIF 2.1.0 + dark HTML reports**, and a `--fail-on <severity>` CI gate (exit 1 when any finding is at that severity or higher)
- 🪶 **Zero dependencies** — Python 3.10+ standard library only

## Quick start

```bash
git clone https://github.com/mosab7x987/csrf-hunter.git
cd csrf-hunter

# Offline demo (built-in vulnerable + protected sample pages, no network)
python -m csrfhunter demo

# Audit a site you are authorized to test
python -m csrfhunter scan https://target.example --i-am-authorized

# Authenticated crawl + reports
python -m csrfhunter scan https://target.example --i-am-authorized \
  --cookie "sessionid=YOUR_TEST_ACCOUNT_SESSION" \
  --max-pages 50 --json report.json --html report.html

# CI gate + SARIF for code scanning + token-rotation check
python -m csrfhunter scan https://target.example --i-am-authorized \
  --sarif report.sarif --fail-on high --check-token-rotation
echo "exit code: $?"   # 1 if any finding is high or critical
```

`--fail-on` accepts `critical|high|medium|low|info` and works on both
`demo` and `scan`; without it the exit code is 0 unless the scan or a
report write fails (1) or authorization/usage is refused (2).

## Sample output (real demo run)

```text
Target demo (built-in sample pages)
Forms analyzed 5  Findings 11  Score 0/100  Grade F

[CRITICAL] Missing anti-CSRF token — https://demo.example/account/email
           POST form to https://demo.example/account/email has no anti-CSRF token field (email).
           Fix: Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.
[CRITICAL] Missing anti-CSRF token — https://demo.example/transfer
           POST form to https://demo.example/transfer has no anti-CSRF token field (amount, to_account).
           Fix: Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.
[HIGH    ] State-changing action via GET — https://demo.example/account/delete
           GET form to https://demo.example/account/delete: its action suggests a 'delete' operation; a simple <img> tag can trigger it cross-site.
           Fix: Use POST for state changes and require an anti-CSRF token.
[HIGH    ] Mutating JSON call with simple Content-Type and no custom header — https://demo.example/api/account/email
           POST https://demo.example/api/account/email is called with Content-Type text/plain and no custom header (X-Requested-With / token header) at the call site. Simple content types can be sent cross-origin without a CORS preflight, so if the server also accepts them without a token/header check this is CSRF-able. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Fix: Require a custom header or anti-CSRF token server-side, and reject simple Content-Types on JSON endpoints.
[MEDIUM  ] Cookie without SameSite — https://demo.example/account
           Session cookie 'sessionid' is set without a SameSite attribute; browsers default to Lax, which still allows top-level GET CSRF.
           Fix: Set SameSite=Lax or Strict on session cookies (plus Secure and HttpOnly).
[LOW     ] Origin/Referer validation unverified — https://demo.example/account/email
           No token present, so protection depends entirely on Origin/Referer checks that cannot be confirmed statically.
           Fix: Verify manually that the server rejects cross-origin Origin/Referer headers; do not rely on them as the only defense.
[LOW     ] Origin/Referer validation unverified — https://demo.example/transfer
           No token present, so protection depends entirely on Origin/Referer checks that cannot be confirmed statically.
           Fix: Verify manually that the server rejects cross-origin Origin/Referer headers; do not rely on them as the only defense.
[LOW     ] Session cookie without HttpOnly — https://demo.example/account
           Cookie 'sessionid' lacks HttpOnly.
           Fix: Add HttpOnly to session cookies.
[INFO    ] JSON/API endpoints discovered in scripts (heuristic inventory) — https://demo.example/account
           Candidate endpoints: POST https://demo.example/api/account/email [fetch; content-type: text/plain]. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Fix: Review each state-changing endpoint for a custom-header/token requirement or strict Content-Type enforcement server-side.
[INFO    ] SameSite=Lax does not cover top-level GET state changes — https://demo.example/account
           Session cookie 'sessionid' uses no SameSite attribute (browsers default to Lax), and this page exposes a state-changing GET without a token. Lax still sends the cookie on top-level cross-site GET navigations, so Lax alone does not protect that GET; Chrome also sends freshly set Lax cookies on cross-site POSTs for about two minutes (Lax+POST window, browser-dependent). This is a context note, not a separate vulnerability.
           Fix: Require an anti-CSRF token (or SameSite=Strict) for state-changing requests; do not rely on Lax alone for GETs with side effects.
[INFO    ] JSON/API endpoints discovered in scripts (heuristic inventory) — https://demo.example/settings
           Candidate endpoints: POST https://demo.example/api/settings/profile [fetch; custom header: X-CSRF-Token; content-type: application/json]. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Fix: Review each state-changing endpoint for a custom-header/token requirement or strict Content-Type enforcement server-side.
```

## How it works

1. **Crawl** same-origin pages within the page/depth budget.
2. **Parse** every form: action, method, fields, token presence and quality.
3. **Analyze** token, method, cookie and Origin/Referer signals with severity scoring.
4. **Generate** an auto-submitting HTML PoC for each unprotected state-changing form.
5. **Report** in terminal, JSON (for pipelines) and HTML (for humans/triagers).

Static analysis cannot prove server-side validation — findings marked
"unverified" are prompts for manual confirmation with your own test account,
exactly how a careful hunter validates before reporting.

## Limits (honest)

- **Heuristics, not proof.** Token entropy is estimated from a single
  rendered value (per-character Shannon entropy × length): a predictable
  token can score well, and a genuinely random short token scores low.
  Static analysis cannot tell whether the server validates the token,
  binds it to the session, or rotates it.
- **Name-based recognition.** Token fields, meta tags, method-override
  fields and session cookies are recognized by name. An unusually named
  token or session cookie will be missed (false missing-token finding /
  no cookie finding); a token-named field the server ignores will look
  protected.
- **Meta tokens are unverified.** A `<meta name="csrf-token">` only helps
  if JavaScript actually sends it and the server checks it; the tool
  reports that case for manual confirmation rather than calling it safe.
- **GET-verb matching is lexical.** `/items/delete` is flagged,
  `/deleted-items` is not, and a state-changing GET endpoint with an
  innocent-looking path (e.g. `/go?id=5`) is only caught if its fields
  look sensitive.
- **JSON/API analysis is static and lexical.** Endpoints are matched by
  regex over script text (`fetch`/`axios`/`$.ajax`/XHR call sites and
  `/api/...` strings): dynamically built URLs, minified/obfuscated
  bundles, framework wrappers and GraphQL operations can be missed or
  misread, and Content-Type is sometimes an inferred framework/browser
  default (labelled as such). No discovered endpoint is ever requested,
  so server-side enforcement of headers/Content-Type is unverified.
- **Token rotation is two GETs.** It cannot show whether the server
  validates the token, binds it to the session, or rotates it on login;
  a static value across two fetches is normal for per-session tokens.
- Tokens set purely via JavaScript (not rendered in HTML/meta/scripts
  as recognizable call sites) are still not analyzed.

## Roadmap

- [ ] Active token validation (replay with empty/foreign token on test accounts)
- [ ] Deeper JS bundle analysis (dynamic URLs, GraphQL)
- [ ] SameSite bypass checks beyond the Lax note (subdomain, schemeful site)
- [ ] Arabic report template

## Tests

```bash
python -m pytest tests -q
python -m csrfhunter demo
```

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher specializing in
CSRF, Android security and prompt injection. Active on HackerOne, Gray Swan
(Winner's Circle) and Genbounty.

## License

MIT — see [LICENSE](LICENSE).
