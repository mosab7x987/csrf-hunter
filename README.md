![cover](assets/cover.webp)

![CSRF Hunter](assets/banner.svg)

# 🎯 CSRF Hunter

![tests](https://github.com/mosab7x987/csrf-hunter/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.11%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**Authorized CSRF auditor.** CSRF Hunter crawls a site you are authorized to test (GET requests only — it never submits a form or calls a discovered endpoint), inventories forms, JSON/API call sites and GraphQL mutations, checks anti-CSRF defenses statically, and reports each finding with a severity, a **confidence level** (`confirmed` / `likely` / `needs-review`), why it has that confidence, how to verify it manually, and a concrete fix. Terminal, JSON, SARIF and standalone HTML reports; zero dependencies, Python 3.11+ standard library only.

> ⚠️ **Authorized use only.** Only scan systems you own or have explicit permission to test (e.g. an in-scope bug bounty program, your own staging). The CLI refuses to scan without `--i-am-authorized`, and that flag cannot come from a config file. Use a test account for authenticated crawling, and verify findings manually before reporting them — a static finding is a lead, not proof.

## When to use it — and when not

**Use it when you want:**

- A fast first pass over an authorized target's forms/cookies before manual testing: missing or weak tokens, tokens in URLs, state-changing GETs, SameSite problems, method-override forms.
- Static signals about JSON/GraphQL endpoints (simple Content-Type, no custom header, mutations via GET) to prioritize manual verification.
- A repeatable CI check on a staging site you control: `--fail-on` gate, SARIF upload, and `--diff` against the previous run so only *new* findings break the build.
- An offline demo / teaching example (`python -m csrfhunter demo`, no network).

**It is not the right tool when you need:**

- **Proof of exploitability.** It never sends a state-changing request, never replays a form with a wrong/empty token, and cannot see server-side validation, Origin checks, WAF rules or session binding. Confirm every finding manually with a test account.
- Coverage of a JS-heavy SPA whose forms/endpoints are built at runtime, dynamically constructed URLs, persisted GraphQL queries, or minified/obfuscated bundles — discovery is lexical (regex over HTML/script text) and will miss or misread some of these. The [benchmark](benchmarks/BENCHMARKS.md) lists the known blind spots by name.
- Anything beyond CSRF: no XSS/SQLi/auth testing, no subdomain or same-site attacker modelling beyond a SameSite=Lax note, no active token-validation attacks.
- A guarantee of "clean". A scan with no findings means no *static signals* were seen on the crawled pages — see Limits.

Measured accuracy on synthetic cases with known ground truth: **49 cases, TP 20 / FP 5 / FN 6 / TN 18, precision 80.0%, recall 76.9%** — on that hand-written set only, which deliberately includes false-positive and false-negative categories. Read [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md) before quoting the numbers. Release history: [CHANGELOG.md](CHANGELOG.md).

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

# Config file + custom rules + parallel crawl (CLI flags override config)
python -m csrfhunter scan https://target.example --i-am-authorized \
  --config examples/csrf-hunter.toml --rules examples/custom-rules.json \
  --concurrency 8 --timeout 5 --max-page-bytes 1000000 --html report.html
```

Exit codes: `0` clean (or no gate configured), `1` a `--fail-on`/`--diff` gate tripped or the scan/report write failed, `2` authorization or usage refused (bad flags/config/rules — all validated before any network access).

## CI example

Run it against a staging deployment **you control**, gate on high/critical, and diff against the previous report so known findings don't re-break the build:

```bash
# Fail if any finding is high or critical; SARIF for code scanning;
# token-rotation check (two extra GETs of the target page).
python -m csrfhunter scan https://staging.example --i-am-authorized \
  --sarif report.sarif --fail-on high --check-token-rotation
echo "exit code: $?"   # 1 if any finding is high or critical

# Diff against the previous run's JSON report (new/fixed/remaining);
# exit 1 only if a *new* finding is high or critical.
python -m csrfhunter scan https://staging.example --i-am-authorized \
  --diff report.json --json report-new.json
```

```yaml
# GitHub Actions sketch — staging you own, test-account cookie in secrets
- name: CSRF Hunter
  env:
    CSRF_HUNTER_SESSION_COOKIE: ${{ secrets.CSRF_HUNTER_SESSION_COOKIE }}
  run: |
    python -m csrfhunter scan https://staging.example --i-am-authorized \
      --cookie-env --sarif report.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: report.sarif
```

`--fail-on` accepts `critical|high|medium|low|info` and works on both `demo` and `scan`; `--diff-fail-on` adjusts the diff gate (default `high`).

## Features

- 🕷️ **Bounded parallel same-origin crawler** — pages of one depth level are fetched concurrently (`--concurrency N`, 1–32, default 4; 1 = sequential) with results assembled in deterministic discovery order, so a parallel crawl returns the same pages as a sequential one. Origin is scheme+netloc: off-origin links are never followed. Depth/page/script/timeout/page-size limits (`--max-pages`, `--max-depth`, `--max-scripts`, `--timeout`, `--max-page-bytes`; see Resource limits), optional session cookie for authenticated areas (never forwarded across origins or over an https-to-http downgrade); same-origin external `.js`/`.mjs` scripts are also fetched (bounded, deduplicated) for static JSON-API/GraphQL signal analysis — cross-origin scripts are never fetched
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
- 📄 **Terminal + JSON + SARIF 2.1.0 + interactive HTML reports**, and a `--fail-on <severity>` CI gate (exit 1 when any finding is at that severity or higher). The JSON report carries a `schema_version` field (`"1.1"`, versioned separately from the tool version) so pipelines can gate on structure changes. The HTML report is a single standalone file — inline CSS/JS only, no external fonts/scripts/images (a CSP meta tag enforces it) — with severity filter buttons, live text search and a visible-count, so it works offline and can be shared as-is; all finding text is escaped and token values/cookies are redacted
- 🔀 **Report diff (`--diff previous.json`)** — compares current findings against a previous `--json` report and prints **new / fixed / remaining** (identity = finding id + page + action + title, duplicates matched as a multiset; a severity change stays "remaining" with the old severity noted). The diff is embedded in a new `--json` report when both are given. Exit code is 1 when a *new* finding is high/critical, adjustable with `--diff-fail-on <severity>`; `--fail-on` remains an independent gate over all current findings
- 🧩 **Custom detection rules (`--rules rules.json|rules.toml`)** — operator-defined regex patterns over three signals: `token_name` (form-field/<meta> names; values are never read into a finding), `form` (form action paths) and `sensitive_path` (page/form/link URL paths), each with its own `severity`, optional `title` and required `recommendation` (see `examples/custom-rules.json` / `.toml`). A match becomes a normal finding with id `custom-<rule-id>`, flowing into every report, the score, the diff, SARIF and `--fail-on`. Files are parsed as data only (`json`/`tomllib`, never executed) and strictly validated: unknown keys, bad severities/kinds/ids, uncompilable or over-long patterns and duplicate ids are usage errors before any crawling. Patterns are your own local config — keep them simple, a pathological regex can slow your own scan; don't put secrets in titles/recommendations, they print verbatim
- ⚙️ **Optional TOML config (`--config csrf-hunter.toml`)** — common options (`max_pages`, `max_depth`, `max_scripts`, `concurrency`, `timeout`, `max_page_bytes`, `fail_on`, `diff_fail_on`, `check_token_rotation`, `cookie_env`, `rules`, `diff`, `json`/`html`/`sarif` output paths) in one flat file, strictly validated (unknown keys, wrong types and out-of-range values are rejected); CLI flags always override it. See `examples/csrf-hunter.toml`. **No secrets in the file:** there is no `cookie` key — `cookie_env` holds only the environment variable *name* — and **no authorization in the file:** `--i-am-authorized` must still be passed explicitly on every scan
- 🎯 **Confidence on every finding** — `confirmed` (condition directly observed in the fetched HTML/headers), `likely` (strong static signal; unseen server behaviour decides) or `needs-review` (inventory/mitigation/operator-rule prompt), each with a reason and a manual verification step, in terminal, JSON, HTML and SARIF (as rule `precision`). `confirmed` does **not** mean exploitation is proven
- 📏 **Measured, not claimed** — a synthetic benchmark with known ground truth ([benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md)): 49 cases, TP 20 / FP 5 / FN 6 / TN 18, precision 80.0% and recall 76.9% **on that case set only**, with the deliberate false positives/negatives listed by name
- 🪶 **Zero dependencies** — Python 3.11+ standard library only (3.11+ because config/rules TOML parsing uses stdlib `tomllib`)

## Sample output (excerpt of a real demo run)

```text
Target demo (built-in sample pages)
Forms analyzed 5  Findings 15  Score 0/100  Grade F

[CRITICAL] Missing anti-CSRF token — https://demo.example/account/email
           POST form to https://demo.example/account/email has no anti-CSRF token field (email).
           Confidence: confirmed — No recognizable anti-CSRF token field is rendered in this mutating form; that absence is directly observed. Unseen server-side Origin/Referer checks could still mitigate it.
           Verify: With an authorized test account, submit the form cross-site (or replay it without/with a wrong token) and check whether the state change is rejected; also check whether the server validates Origin/Referer.
           Fix: Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.
[CRITICAL] Missing anti-CSRF token — https://demo.example/transfer
           POST form to https://demo.example/transfer has no anti-CSRF token field (amount, to_account).
           Confidence: confirmed — No recognizable anti-CSRF token field is rendered in this mutating form; that absence is directly observed. Unseen server-side Origin/Referer checks could still mitigate it.
           Verify: With an authorized test account, submit the form cross-site (or replay it without/with a wrong token) and check whether the state change is rejected; also check whether the server validates Origin/Referer.
           Fix: Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.
[HIGH    ] State-changing action via GET — https://demo.example/account/delete
           GET form to https://demo.example/account/delete: its action suggests a 'delete' operation; a simple <img> tag can trigger it cross-site.
           Confidence: likely — A state-changing verb/sensitive field in a GET form is a lexical signal; the endpoint's real side effects are unseen.
           Verify: With an authorized test account, trigger the GET cross-site (e.g. an <img> tag) and check whether state actually changes.
           Fix: Use POST for state changes and require an anti-CSRF token.
[HIGH    ] Mutating JSON call with simple Content-Type and no custom header — https://demo.example/api/account/email
           POST https://demo.example/api/account/email is called with Content-Type text/plain and no custom header (X-Requested-With / token header) at the call site. Simple content types can be sent cross-origin without a CORS preflight, so if the server also accepts them without a token/header check this is CSRF-able. Static signal only: the call site shows what the client sends, not what the server requires, and no request was sent to verify it. Confirm manually with a test account before reporting.
           Confidence: likely — A mutating call site sends a CORS-simple Content-Type with no custom header; whether the server accepts that cross-origin without a token check is unseen.
           Verify: With an authorized test account, replay the request without the custom header/token and with a simple Content-Type (text/plain) and check whether the server rejects it; confirm whether auth is cookie-based at all.
           Fix: Require a custom header or anti-CSRF token server-side, and reject simple Content-Types on JSON endpoints.
[MEDIUM  ] Cookie without SameSite — https://demo.example/account
           Session cookie 'sessionid' is set without a SameSite attribute; browsers default to Lax, which still allows top-level GET CSRF.
           Confidence: confirmed — The Set-Cookie header for a session-like cookie has no SameSite attribute; directly observed (name heuristic aside).
           Verify: Inspect the Set-Cookie header on login/session responses and confirm the attributes in the browser; check whether another cookie carries the session.
           Fix: Set SameSite=Lax or Strict on session cookies (plus Secure and HttpOnly).
[LOW     ] Origin/Referer validation unverified — https://demo.example/account/email
... (15 findings total; full output: python -m csrfhunter demo)
```

## How it works / architecture

Plain standard-library modules, no plugins, no code execution from config/rules files (both are parsed as data and strictly validated):

| Module | Role |
|---|---|
| `csrfhunter/crawler.py` | Bounded breadth-first same-origin crawler. GET only. Fetches each depth level concurrently (`--concurrency`), assembles results in deterministic discovery order, strips the session cookie on cross-origin/https→http redirects, enforces timeout and page-size caps. A failed/timed-out page becomes an error page, not a crashed crawl. |
| `csrfhunter/analyzer.py` | All static checks: HTML form/meta/script parsing (`html.parser`), token-name and token-strength heuristics, cookie attribute parsing, JSON/GraphQL call-site discovery by regex over script text, token-rotation comparison, and the confidence model (`classify_confidence`). Pure functions over fetched pages — no network. |
| `csrfhunter/rules.py` | Operator custom rules (JSON/TOML): validated regexes over token names and URL paths only — never token values or query strings. |
| `csrfhunter/config.py` | Optional TOML config: flat keys, range/type validation, secret-looking keys rejected, CLI overrides file. |
| `csrfhunter/report.py` | Terminal, JSON (schema-versioned), SARIF 2.1.0 and standalone interactive HTML reports; report diffing. Token values in URLs are redacted here and in the analyzer; the CLI additionally scrubs the session cookie from every output. |
| `csrfhunter/poc.py` | Auto-submitting HTML PoC drafts for unprotected forms, with token values replaced by `REDACTED`. Drafts for manual review on test accounts — the tool never submits them. |
| `csrfhunter/cli.py` | Argument parsing, authorization gate, cookie resolution/scrubbing, exit codes. |

Data flow: crawl (GET pages + same-origin external scripts) → analyze each page statically → merge custom-rule findings → sort by severity → report. Discovered JSON/GraphQL endpoints are **never requested**; the only requests ever sent are crawl GETs, same-origin script GETs, and the two rotation-check GETs.

## Resource limits

All limits are adjustable within the stated ranges (CLI flag or config key; CLI wins) and validated before any network access. Out-of-range values are usage errors (exit 2), never silently clamped.

| Limit | Flag / config key | Default | Range |
|---|---|---|---|
| Pages crawled | `--max-pages` / `max_pages` | 25 | 1–1000 |
| Crawl depth | `--max-depth` / `max_depth` | 2 | 0–10 |
| External scripts fetched (same-origin `.js`/`.mjs`, total) | `--max-scripts` / `max_scripts` | 20 | 0–200 |
| Requests in flight | `--concurrency` / `concurrency` | 4 | 1–32 |
| Per-request timeout (seconds) | `--timeout` / `timeout` | 10 | 0.1–120 |
| Response body read per page/script (bytes) | `--max-page-bytes` / `max_page_bytes` | 2,000,000 | 1,024–50,000,000 |

Fixed internal caps (not adjustable): at most 50 JSON endpoints and 50 GraphQL mutations are reported per page; config files ≤256 KB; rules files ≤1 MB, ≤200 rules, patterns ≤512 chars. Bodies longer than the page-size cap are truncated rather than read whole, so analysis covers only the first bytes of a huge page. Analysis time is roughly linear in page size — tag-soup pages around 1 MB take on the order of a second or two to parse — and the number of findings scales with page content, so a hostile or pathological target is bounded by the caps above, not by trust. There is no regex timeout in the stdlib: a pathological custom-rule pattern can slow your own scan.

## Limits (honest)

- **Confidence is about observation, not exploitability.** `confirmed` means the condition (e.g. no token field rendered) was directly observed; unseen Origin checks or a WAF can still mitigate it. `needs-review` notes are prompts, not findings of vulnerability.
- **Benchmark numbers describe one synthetic set.** Precision/recall in [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md) depend on the case mix (which deliberately includes invisible-protection and blind-spot cases) and on the medium-or-higher threshold; they are not a real-world accuracy estimate.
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
python -m pytest tests -q        # 85 tests, stdlib + local servers only
python benchmarks/run_benchmarks.py
python -m csrfhunter demo
```

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher specializing in
CSRF, Android security and prompt injection. Active on HackerOne, Gray Swan
(Winner's Circle) and Genbounty.

## License

MIT — see [LICENSE](LICENSE). Changes per release: [CHANGELOG.md](CHANGELOG.md).
