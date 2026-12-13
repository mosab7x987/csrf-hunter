![cover](assets/cover.webp)

![CSRF Hunter](assets/banner.svg)

# 🎯 CSRF Hunter

![tests](https://github.com/mosab7x987/csrf-hunter/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**Authorized CSRF auditor for bug bounty hunters and pentesters.** CSRF Hunter crawls a site you are authorized to test, discovers every form and state-changing endpoint, checks anti-CSRF defenses, scores the risk, and generates an HTML proof-of-concept draft for each vulnerable form, ready to review and adapt for a report.

> ⚠️ **Authorized use only.** Only scan systems you own or have explicit permission to test (e.g. an in-scope bug bounty program). The CLI refuses to scan without `--i-am-authorized`.

## Features

- 🕷️ **Bounded same-origin crawler** — depth/page limits, optional session cookie for authenticated areas (never forwarded across origins or over an https-to-http downgrade)
- 🔍 **Form & endpoint discovery** — every HTML form, method, action and field
- 🛡️ **Defense checks**
  - Missing anti-CSRF token on POST forms (critical on email/password/transfer/delete)
  - Empty, short or numeric-only token values (static/weak token heuristics)
  - State-changing actions exposed via GET
  - Password forms without tokens (login / change-password CSRF)
  - Session cookies without `SameSite`, `SameSite=None` without `Secure`, missing `HttpOnly`
  - Origin/Referer-only protection flagged for manual verification
- 💥 **PoC drafts** — auto-submitting HTML proof-of-concept generated per vulnerable form
- 📊 **Risk score 0–100 with grade A–F**, severity-ranked findings, concrete fix for each
- 📄 **Terminal + JSON + dark HTML reports**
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
```

## Sample output (real demo run)

```text
Target demo (built-in sample pages)
Forms analyzed 5  Findings 7  Score 18/100  Grade F

[CRITICAL] Missing anti-CSRF token — https://demo.example/account/email
           POST form to https://demo.example/account/email has no anti-CSRF token field (email).
           Fix: Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.
[CRITICAL] Missing anti-CSRF token — https://demo.example/transfer
           POST form to https://demo.example/transfer has no anti-CSRF token field (amount, to_account).
           Fix: Add a per-session, unpredictable anti-CSRF token and validate it server-side on every state-changing request.
[HIGH    ] State-changing action via GET — https://demo.example/account/delete
           Form submits sensitive fields via GET to https://demo.example/account/delete; a simple <img> tag can trigger it cross-site.
           Fix: Use POST for state changes and require an anti-CSRF token.
[MEDIUM  ] Cookie without SameSite — https://demo.example/account
           Cookie 'sessionid' is set without a SameSite attribute; browsers default to Lax, which still allows top-level GET CSRF.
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

## Roadmap

- [ ] Active token validation (replay with empty/foreign token on test accounts)
- [ ] JSON API endpoint discovery from JS bundles
- [ ] SameSite bypass checks (subdomain, Lax+POST window)
- [ ] SARIF output for CI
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
