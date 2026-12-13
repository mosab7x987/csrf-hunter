![cover](assets/cover.webp)

![CSRF Hunter](assets/banner.svg)

# 🎯 CSRF Hunter

![tests](https://github.com/mosab7x987/csrf-hunter/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.11%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**Authorized CSRF auditor for bug bounty hunters and pentesters.** CSRF Hunter crawls a site you are authorized to test, discovers every form and state-changing endpoint, checks anti-CSRF defenses, scores the risk, and generates an HTML proof-of-concept draft for each vulnerable form, ready to review and adapt for a report.

> ⚠️ **Authorized use only.** Only scan systems you own or have explicit permission to test (e.g. an in-scope bug bounty program). The CLI refuses to scan without `--i-am-authorized`.

## Features

- 🕷️ **Bounded parallel same-origin crawler** — pages of one depth level are fetched concurrently (`--concurrency N`, 1–32, default 4; 1 = sequential) with results assembled in deterministic discovery order, so a parallel crawl returns the same pages as a sequential one. Origin is scheme+netloc: off-origin links are never followed. Depth/page/script limits (`--max-pages`, `--max-depth`, `--max-scripts`), optional session cookie for authenticated areas (never forwarded across origins or over an https-to-http downgrade); same-origin external `.js`/`.mjs` scripts are also fetched (bounded, deduplicated) for static JSON-API/GraphQL signal analysis — cross-origin scripts are never fetched
- 🔐 **Authenticated session cookie from the environment** — `--cookie-env` reads the cookie from `CSRF_HUNTER_SESSION_COOKIE` (or `--cookie-env VAR_NAME` for another variable), keeping it out of shell history and the process list. The value is scrubbed from every report and error message, even if the target echoes it back into a page; it is still stripped on cross-origin/downgrade redirects. `--cookie` still works but is visible in history/`ps`, so the env var is preferred (note it remains visible to child processes — use a test account and unset it afterwards)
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
  - **GraphQL mutation signals (static, not confirmed findings):** `mutation` operations are discovered in string literals of inline and same-origin external scripts, `<script type="application/graphql">` blocks, and HTML attribute values (e.g. a hidden `query` input), with operation name, root fields, and the endpoint/method/custom headers of the enclosing `fetch`/`axios`/`$.ajax` call or GraphQL client setup (Apollo `ApolloClient`/`createHttpLink`, urql `createClient`) when identifiable. Queries are ignored; mutations whose only discoverable endpoint is cross-origin are out of scope and not reported. A mutation with no custom header (`X-Requested-With`, CSRF token header, `Apollo-Require-Preflight`...) visible at the call site or in client setup is a low-severity static signal (medium with an observed simple Content-Type or when sent via GET). **No request is ever sent to a GraphQL endpoint** — the server may require a header/token, enforce `application/json`, reject GET mutations, or authenticate with `Authorization` instead of cookies, none of which script text can prove
  - **Custom-header mitigation analysis:** custom headers (`X-Requested-With`, `X-CSRF-Token`/`X-XSRF-TOKEN`, any `X-*`, `Authorization`, `Apollo-Require-Preflight`) are collected from JSON/GraphQL call sites *and* from global setup in any of the page's same-origin scripts (`axios.defaults`, axios request interceptors, `$.ajaxSetup`, fetch wrappers, GraphQL client headers). A mutating JSON call or GraphQL mutation that sends one gets an info-level "mitigating signal" note linked to that endpoint/mutation, stating where the header is set: a simple cross-origin request cannot set a custom header without a CORS preflight, so it is a real defense *if* the server requires it — the client sending it does not prove the server checks it. Global headers only mitigate their own client (an axios interceptor does not cover a `fetch` call), and a call-site header does not mitigate other endpoints
  - **Token rotation check (`--check-token-rotation`):** fetches the target page twice in a row (GET only) and reports, per token, whether it rotated, stayed static, was empty, appeared/disappeared, or was absent from both fetches. Values are never printed. A static token is reported as info, not a vulnerability: per-session synchronizer tokens are normally stable by design — what matters is unpredictability, session binding and server-side validation, which two GETs cannot prove
  - **SameSite=Lax window note:** when a session cookie relies on `SameSite=Lax` (explicit, or absent and therefore Lax by browser default) and the same page exposes a state-changing GET without a token, an info note explains that Lax still sends the cookie on top-level cross-site GET navigations (and that Chrome sends freshly set Lax cookies on cross-site POSTs for roughly two minutes — the Lax+POST window, browser-dependent), so Lax alone does not protect that GET
- 💥 **PoC drafts** — auto-submitting HTML proof-of-concept generated per vulnerable form
- 📊 **Risk score 0–100 with grade A–F**, severity-ranked findings, concrete fix for each
- 📄 **Terminal + JSON + SARIF 2.1.0 + interactive HTML reports**, and a `--fail-on <severity>` CI gate (exit 1 when any finding is at that severity or higher). The JSON report carries a `schema_version` field (`"1.0"`, versioned separately from the tool version) so pipelines can gate on structure changes. The HTML report is a single standalone file — inline CSS/JS only, no external fonts/scripts/images (a CSP meta tag enforces it) — with severity filter buttons, live text search and a visible-count, so it works offline and can be shared as-is; all finding text is escaped and token values/cookies are redacted
- 🔀 **Report diff (`--diff previous.json`)** — compares current findings against a previous `--json` report and prints **new / fixed / remaining** (identity = finding id + page + action + title, duplicates matched as a multiset; a severity change stays "remaining" with the old severity noted). The diff is embedded in a new `--json` report when both are given. Exit code is 1 when a *new* finding is high/critical, adjustable with `--diff-fail-on <severity>`; `--fail-on` remains an independent gate over all current findings
- 🧩 **Custom detection rules (`--rules rules.json|rules.toml`)** — operator-defined regex patterns over three signals: `token_name` (form-field/<meta> names; values are never read into a finding), `form` (form action paths) and `sensitive_path` (page/form/link URL paths), each with its own `severity`, optional `title` and required `recommendation` (see `examples/custom-rules.json` / `.toml`). A match becomes a normal finding with id `custom-<rule-id>`, flowing into every report, the score, the diff, SARIF and `--fail-on`. Files are parsed as data only (`json`/`tomllib`, never executed) and strictly validated: unknown keys, bad severities/kinds/ids, uncompilable or over-long patterns and duplicate ids are usage errors before any crawling. Patterns are your own local config — keep them simple, a pathological regex can slow your own scan; don't put secrets in titles/recommendations, they print verbatim
- ⚙️ **Optional TOML config (`--config csrf-hunter.toml`)** — common options (`max_pages`, `max_depth`, `max_scripts`, `concurrency`, `fail_on`, `diff_fail_on`, `check_token_rotation`, `cookie_env`, `rules`, `diff`, `json`/`html`/`sarif` output paths) in one flat file, strictly validated (unknown keys, wrong types and out-of-range values are rejected); CLI flags always override it. See `examples/csrf-hunter.toml`. **No secrets in the file:** there is no `cookie` key — `cookie_env` holds only the environment variable *name* — and **no authorization in the file:** `--i-am-authorized` must still be passed explicitly on every scan
- 🪶 **Zero dependencies** — Python 3.11+ standard library only (3.11+ because config/rules TOML parsing uses stdlib `tomllib`)

## Quick start

```bash
git clone https://github.com/mosab7x987/csrf-hunter.git
cd csrf-hunter

# Offline demo (built-in vulnerable + protected sample pages, no network)
python -m csrfhunter demo

# Audit a site you are authorized to test
python -m csrfhunter scan https://target.example --i-am-authorized

# Authenticated crawl + reports (cookie via environment, never printed)
export CSRF_HUNTER_SESSION_COOKIE="sessionid=YOUR_TEST_ACCOUNT_SESSION"
python -m csrfhunter scan https://target.example --i-am-authorized \
  --cookie-env \
  --max-pages 50 --json report.json --html report.html
unset CSRF_HUNTER_SESSION_COOKIE
# (--cookie-env VAR_NAME reads another variable; --cookie still works
#  but exposes the value in shell history and the process list)

# CI gate + SARIF for code scanning + token-rotation check
python -m csrfhunter scan https://target.example --i-am-authorized \
  --sarif report.sarif --fail-on high --check-token-rotation
echo "exit code: $?"   # 1 if any finding is high or critical

# Config file + custom rules + parallel crawl (CLI flags override config)
python -m csrfhunter scan https://target.example --i-am-authorized \
  --config examples/csrf-hunter.toml --rules examples/custom-rules.json \
  --concurrency 8 --html report.html   # standalone, filterable offline

# Diff against the previous run's JSON report (new/fixed/remaining)
python -m csrfhunter scan https://target.example --i-am-authorized \
  --diff report.json --json report-new.json
echo "exit code: $?"   # 1 if a *new* finding is high or critical
                        # (--diff-fail-on medium|low|info to tighten)
```

`--fail-on` accepts `critical|high|medium|low|info` and works on both
`demo` and `scan`; without it (and without `--diff`) the exit code is 0
unless the scan or a report write fails (1) or authorization/usage is
refused (2). `--diff` also works on both `demo` and `scan`; an unreadable
or malformed previous report is a usage error (2) raised before crawling.

## Sample output (real demo run)

```text
Target demo (built-in sample pages)
Forms analyzed 5  Findings 15  Score 0/100  Grade F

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
[LOW     ] GraphQL mutation with no custom-header signal — https://demo.example/graphql
           Mutation DeleteAccount is sent to POST https://demo.example/graphql with no custom header (X-Requested-With / CSRF token header / Apollo-Require-Preflight) visible at the call site or in GraphQL client setup. If the server accepts cookie-authenticated mutations without a header/token check (and, for application/json, also accepts a simple Content-Type), this is CSRF-able. Static signal only, not a confirmed vulnerability: no request was sent to the GraphQL endpoint, and script text cannot show whether the server requires a custom header or token, enforces application/json, or authenticates with Authorization instead of cookies. Confirm manually with a test account before reporting.
           Fix: Require a custom header or anti-CSRF token server-side for mutations, reject simple Content-Types, and reject GET mutations.
[LOW     ] Session cookie without HttpOnly — https://demo.example/account
           Cookie 'sessionid' lacks HttpOnly.
           Fix: Add HttpOnly to session cookies.
[INFO    ] JSON/API endpoints discovered in scripts (heuristic inventory) — https://demo.example/account
           Candidate endpoints: POST https://demo.example/api/account/email [fetch; content-type: text/plain] | POST https://demo.example/graphql [fetch; content-type: application/json]. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Fix: Review each state-changing endpoint for a custom-header/token requirement or strict Content-Type enforcement server-side.
[INFO    ] Mutating JSON call relies on Content-Type enforcement (unverified) — https://demo.example/graphql
           POST https://demo.example/graphql sends application/json with no custom header at the call site. That triggers a CORS preflight cross-origin, but only protects if the server rejects the same body sent as text/plain. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Fix: Verify the server rejects simple Content-Types here, or require a custom header / anti-CSRF token as well.
[INFO    ] GraphQL mutations discovered in scripts (heuristic inventory) — https://demo.example/account
           Candidate mutations: mutation DeleteAccount -> POST https://demo.example/graphql [fetch; content-type: application/json]. Static signal only, not a confirmed vulnerability: no request was sent to the GraphQL endpoint, and script text cannot show whether the server requires a custom header or token, enforces application/json, or authenticates with Authorization instead of cookies. Confirm manually with a test account before reporting.
           Fix: Review each mutation for a required custom header (e.g. Apollo-Require-Preflight or a CSRF token header), strict Content-Type enforcement, and rejection of GET mutations.
[INFO    ] SameSite=Lax does not cover top-level GET state changes — https://demo.example/account
           Session cookie 'sessionid' uses no SameSite attribute (browsers default to Lax), and this page exposes a state-changing GET without a token. Lax still sends the cookie on top-level cross-site GET navigations, so Lax alone does not protect that GET; Chrome also sends freshly set Lax cookies on cross-site POSTs for about two minutes (Lax+POST window, browser-dependent). This is a context note, not a separate vulnerability.
           Fix: Require an anti-CSRF token (or SameSite=Strict) for state-changing requests; do not rely on Lax alone for GETs with side effects.
[INFO    ] JSON/API endpoints discovered in scripts (heuristic inventory) — https://demo.example/settings
           Candidate endpoints: POST https://demo.example/api/settings/profile [fetch; custom header: X-CSRF-Token; content-type: application/json]. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Fix: Review each state-changing endpoint for a custom-header/token requirement or strict Content-Type enforcement server-side.
[INFO    ] Mutating JSON call sends a custom header (mitigating signal) — https://demo.example/api/settings/profile
           POST https://demo.example/api/settings/profile sends a CSRF-specific header at the call site (X-CSRF-Token). A simple cross-origin request cannot set a custom header without triggering a CORS preflight, so *if* the server requires this header this is a real CSRF defense; the client sending it does not prove the server checks it. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Fix: Verify server-side that requests without the header are rejected; keep the header requirement on every state-changing endpoint.
```

## How it works

1. **Crawl** same-origin pages within the page/depth budget, fetching each depth level concurrently (bounded by `--concurrency`) but reporting in deterministic discovery order.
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
  bundles and framework wrappers can be missed or misread, and
  Content-Type is sometimes an inferred framework/browser default
  (labelled as such). No discovered endpoint is ever requested, so
  server-side enforcement of headers/Content-Type is unverified.
- **GraphQL analysis is static and lexical too.** Mutations are matched
  by regex inside script string literals (plus `application/graphql`
  blocks and HTML attribute values): operations built dynamically,
  loaded from `.graphql` files at runtime, sent via persisted-query
  hashes, or URL-encoded in a GET query string can be missed, and a
  mutation-looking string in a comment or example can be a false
  positive. Endpoint/header association is by enclosing call site or
  client setup and can misattribute when several clients/endpoints are
  mixed; an unidentifiable endpoint is reported as such. A GraphQL
  `fetch` call also appears in the JSON-endpoint inventory, so one call
  site can produce both a JSON and a GraphQL note.
- **Custom-header mitigation is a signal, not proof.** Headers are
  recognized by name and by common global-setup patterns
  (`axios.defaults`/interceptors, `$.ajaxSetup`, fetch wrappers,
  Apollo/urql client options); other wrappers or runtime header
  injection can be missed, and a header set in a code path that never
  runs for a given endpoint can be over-credited. Above all, the client
  sending a header does not prove the server requires it.
- **Diff identity is textual.** Findings are matched by id + page +
  action + title, so renaming a page/endpoint or a title change between
  tool versions shows up as one fixed + one new finding rather than
  "remaining"; diffs are most meaningful between runs of the same
  target with the same tool version.
- **Environment cookies are not a vault.** `--cookie-env` keeps the
  session cookie out of shell history, the process list and all
  reports/errors, but it is still readable by child processes and by
  anything that can read the process environment. Use a test account
  and unset it when done.
- **Token rotation is two GETs.** It cannot show whether the server
  validates the token, binds it to the session, or rotates it on login;
  a static value across two fetches is normal for per-session tokens.
- Tokens set purely via JavaScript (not rendered in HTML/meta/scripts
  as recognizable call sites) are still not analyzed.
- **Custom rules are operator patterns, not proof.** A rule match means
  a name/path matched your regex; it carries the severity you assigned
  and still needs manual verification. Rules see names and URL paths
  only — never token values or query strings — so a rule cannot match
  on a token value, by design. Regexes are length-capped and must
  compile, but a pathological pattern can still be slow against your
  own scan (there is no regex timeout in the stdlib).
- **Parallel crawling is polite only up to your setting.** Concurrency
  is bounded (1–32, default 4) and same-origin, but a target with rate
  limits may still throttle or block parallel requests; lower
  `--concurrency` (1 = sequential) if so. Page order and findings are
  deterministic, but a site that changes mid-crawl can still give
  different results between runs.
- **Config files are not a vault either.** They hold no secrets by
  design (secret-looking keys are rejected), but output paths and the
  cookie variable name in them are plain text; treat the file like any
  other project config.

## Roadmap

- [ ] Active token validation (replay with empty/foreign token on test accounts)
- [ ] Deeper JS bundle analysis (dynamic URLs, persisted GraphQL queries)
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
