# Changelog

All notable changes to CSRF Hunter. Versions follow semantic
versioning; breaking changes are called out explicitly. This
changelog starts at v1.1.0, the first hardened release.

## v1.6.0 — quality & measured accuracy

### Added
- **Synthetic accuracy benchmark** (`benchmarks/`): 49 hand-written
  cases with known ground truth (protected forms with strong tokens
  and SameSite, unprotected forms, weak/static tokens, JSON and
  GraphQL endpoints with differing signals, and pages that commonly
  cause false positives), plus deliberate false-positive and
  false-negative categories for protection/weakness that static
  analysis cannot see. `python benchmarks/run_benchmarks.py` reports
  TP/FP/FN/TN, precision, recall, F1 and accuracy; measured results
  and the limits of the measurement are in
  [`benchmarks/BENCHMARKS.md`](benchmarks/BENCHMARKS.md)
  (TP 20, FP 5, FN 6, TN 18; precision 80.0%, recall 76.9% **on
  that case set only** — see the document before quoting them).
- **Unified confidence model**: every finding now carries
  `confidence` (`confirmed` / `likely` / `needs-review`),
  `confidence_reason` and `verification` (how to confirm or refute
  it manually), in the terminal, JSON, HTML and SARIF reports.
  `confirmed` means the reported condition was directly observed in
  the fetched HTML/headers — not that exploitation is proven.
  SARIF rule `precision` is derived from confidence
  (high/medium/low), and the JSON summary gains `by_confidence`.
- **Adjustable resource limits**: `--timeout SECONDS` (0.1–120,
  default 10) and `--max-page-bytes BYTES` (1024–50,000,000,
  default 2,000,000), also as `timeout` / `max_page_bytes` config
  keys. Bodies longer than the cap are truncated (flagged in the
  fetch result), not read into memory whole. All limits are
  documented in the README.
- **Edge-case tests** (`tests/test_v160_quality.py`, 19 tests):
  malformed and huge HTML, mocked network errors and simulated
  timeouts against a local server, invalid rules/config values
  (including non-finite numbers), benchmark FP/FN regression, and
  confidence/redaction/diff compatibility. Suite total: 85 tests.

### Changed
- JSON report `schema_version` 1.0 → **1.1** (additive: confidence
  fields and `summary.by_confidence`). Pre-1.6 JSON reports remain
  valid `--diff` inputs; finding identity is unchanged, so diffs
  against old reports behave as before.
- Terminal report prints a `Confidence:` and `Verify:` line per
  finding. Anything parsing the terminal text (rather than the JSON
  report) may need updating.
- Form `method` values are normalized like browsers do: surrounding
  whitespace is ignored and an invalid method falls back to GET.
  A nested `<form>` start tag is ignored, matching browsers.
  Previously `method="post "` was not treated as mutating.

## v1.5.0 — concurrency, custom rules, config, interactive HTML

### Breaking
- **Python 3.11+ required** (was 3.9+ in practice): TOML config and
  rules parsing uses the standard-library `tomllib`. Still zero
  third-party dependencies.

### Added
- Bounded parallel same-origin crawling (`--concurrency 1–32`,
  default 4) with deterministic discovery-order results; the
  session cookie is still stripped on cross-origin/downgrade
  redirects in every worker.
- Custom detection rules (`--rules rules.json|rules.toml`):
  operator regexes over token names, form action paths and
  sensitive paths, strictly validated, parsed as data only, merged
  into every report/score/diff/CI gate as `custom-<id>` findings.
- Optional TOML config file (`--config`): flat, strictly validated,
  CLI flags override it. No secrets and no authorization can come
  from the file (`cookie_env` holds only a variable name).
- Standalone interactive HTML report: severity filters and text
  search, inline CSS/JS only, CSP-enforced, works offline.
- JSON report `schema_version` field (`"1.0"`), versioned separately
  from the tool version.

## v1.4.0 — authenticated profiles, GraphQL, report diff

### Added
- Authenticated crawling with the session cookie read from an
  environment variable (`--cookie-env`, default
  `CSRF_HUNTER_SESSION_COOKIE`), keeping it out of shell history
  and the process list; the value is scrubbed from every report
  and error message, even if the target echoes it back.
- GraphQL mutation signals: mutations discovered statically in
  inline/external scripts, `application/graphql` blocks and HTML
  attribute values, with endpoint/method/custom-header association
  (including Apollo/urql client setup and
  `Apollo-Require-Preflight`). No request is sent to any GraphQL
  endpoint; findings are static signals, not confirmed flaws.
- Custom-header mitigation analysis: headers set globally
  (`axios.defaults`/interceptors, `$.ajaxSetup`, fetch wrappers,
  GraphQL client setup) mitigate only their own client's calls.
- Report diff (`--diff previous.json`): new/fixed/remaining
  findings (identity = id + page + action + title, duplicates as a
  multiset, severity changes noted), embedded in the JSON report,
  exit 1 on new high/critical findings (`--diff-fail-on`).

## v1.3.0 — JSON API signals, token rotation, CI/SARIF

### Added
- JSON/API endpoint signals: candidate endpoints discovered
  statically from `fetch`/`axios`/`$.ajax`/XHR call sites and
  `/api/...` strings in inline and same-origin external scripts;
  mutating calls with a CORS-simple Content-Type and no custom
  header, `application/json` reliance notes, and state-changing
  GET endpoints are flagged as heuristic notes. No discovered
  endpoint is ever requested.
- Token-rotation check (`--check-token-rotation`): fetches the
  target page twice (GET only) and reports rotated/static/empty/
  absent per token, values never printed. A static token is info,
  not a vulnerability.
- SameSite=Lax context note when Lax is the only visible defense
  for a state-changing GET (top-level navigation / Lax+POST
  window).
- CI gate `--fail-on <severity>` (exit 1 at/above the threshold)
  and SARIF 2.1.0 output (`--sarif`) for code-scanning upload.

## v1.2.0 — SameSite and token-strength analysis

### Added
- Cookie analysis with proper attribute parsing (a cookie *value*
  containing "secure"/"samesite" no longer masks missing
  attributes): missing/invalid SameSite, `SameSite=None` without
  Secure (high) or with it (info), missing HttpOnly — for
  session-like cookie names only.
- Token-strength heuristics: empty, short (<16 chars),
  numeric-only, placeholder-looking, repeated/sequential and
  low-estimated-entropy (<64 bits, Shannon estimate over the
  rendered value) tokens, in form fields and `<meta>` tags.
- Tokens exposed in URLs (form action, page links, GET forms that
  append the token), with values redacted in reports.
- Broader token recognition (framework field names, `<meta
  name="csrf-token">`, `csrf-param`), method-override forms
  (`_method=DELETE` without a token), and whole-segment GET-verb
  matching (`/user/5/delete` flagged, `/deleted-items` not).
  Credential fields such as `access_token` do not count as CSRF
  tokens.

## v1.1.0 — session-cookie leak fix

### Fixed
- The session cookie is stripped when a redirect leaves the origin
  (different scheme/host/port, including https→http downgrades).
  Previously the crawler forwarded the authenticated cookie across
  redirects, which could leak it to another origin.
