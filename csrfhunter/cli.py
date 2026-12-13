"""Command line interface."""
import argparse, os, sys
from .analyzer import SEVERITIES, analyze_pages, check_token_rotation, sort_findings
from .config import load_config, validate_config
from .rules import load_rules
from .report import (diff_reports, diff_should_fail, format_diff,
                     load_previous_findings, should_fail, terminal, to_html,
                     to_json, to_sarif)

# Default environment variable for the authenticated session cookie.
# Passing a cookie on the command line exposes it in shell history and
# the process list; the environment keeps it out of both (it is still
# visible to child processes, so use a test account and unset it after).
SESSION_COOKIE_ENV="CSRF_HUNTER_SESSION_COOKIE"

def resolve_session_cookie(cookie=None, cookie_env=None, environ=None):
    """Session cookie from --cookie or an environment variable.

    `cookie_env` is the variable *name* (SESSION_COOKIE_ENV by default
    when the flag is given without a value). Returns the cookie or None.
    Raises ValueError with a message that never contains the value.
    """
    if cookie and cookie_env:
        raise ValueError("pass only one of --cookie and --cookie-env")
    if cookie:
        return cookie
    if not cookie_env:
        return None
    environ=os.environ if environ is None else environ
    value=(environ.get(cookie_env) or "").strip()
    if not value:
        raise ValueError(
            f"environment variable {cookie_env} is not set or is empty; "
            f"set it to the session cookie (e.g. {cookie_env}='name=value') "
            "or pass --cookie")
    if "\r" in value or "\n" in value:
        raise ValueError(
            f"environment variable {cookie_env} contains a newline; "
            "expected a single Cookie header value like 'name=value'")
    return value

def scrub_secrets(text, cookie):
    """Replace the session cookie (and each of its values) with REDACTED.

    Applied to every report and error message so the cookie can never
    leak into output, even if a target echoes it back in a page.
    """
    if not text or not cookie:
        return text
    secrets=[cookie]
    for part in cookie.split(";"):
        _name, eq, value=part.partition("=")
        if eq and len(value.strip())>=4:
            secrets.append(value.strip())
    for secret in sorted(set(secrets), key=len, reverse=True):
        text=text.replace(secret, "REDACTED")
    return text

DEMO_PAGES=[
 {"url":"https://demo.example/account","set_cookie":["sessionid=abc123; Path=/"],
  "html":"""<html><body>
   <form action="/account/email" method="POST">
     <input name="email" type="email"><input type="submit" value="Change email"></form>
   <form action="/account/delete" method="GET">
     <input name="confirm" value="yes"><input type="submit" value="Delete account"></form>
   <form action="/transfer" method="POST">
     <input name="amount"><input name="to_account"><input type="submit"></form>
   <script>
     fetch('/api/account/email', {method: 'POST',
       headers: {'Content-Type': 'text/plain'},
       body: JSON.stringify({email: 'new@example.com'})});
     fetch('/graphql', {method: 'POST',
       headers: {'Content-Type': 'application/json'},
       body: JSON.stringify({query: 'mutation DeleteAccount { deleteAccount { id } }'})});
   </script>
  </body></html>"""},
 {"url":"https://demo.example/settings","set_cookie":["sessionid=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"],
  "html":"""<html><body>
   <form action="/settings/profile" method="POST">
     <input type="hidden" name="csrf_token" value="9f2c7ab41e8d4f0aa13c5e6b7d8f9012">
     <input name="display_name"><input type="submit"></form>
   <form action="/search" method="GET"><input name="q"><input type="submit"></form>
   <script>
     fetch('/api/settings/profile', {method: 'POST',
       headers: {'Content-Type': 'application/json',
                 'X-CSRF-Token': document.querySelector('input[name=csrf_token]').value},
       body: JSON.stringify({display_name: 'Demo'})});
   </script>
  </body></html>"""},
]

# Two built-in snapshots of one demo page for --check-token-rotation:
# the token is identical in both, as a per-session token normally is.
DEMO_ROTATION_PAGES=[
  '<form action="/settings/profile" method="POST">'
  '<input type="hidden" name="csrf_token" value="9f2c7ab41e8d4f0aa13c5e6b7d8f9012">'
  '<input name="display_name"></form>',
  '<form action="/settings/profile" method="POST">'
  '<input type="hidden" name="csrf_token" value="9f2c7ab41e8d4f0aa13c5e6b7d8f9012">'
  '<input name="display_name"></form>',
]

def _add_report_args(parser):
    # Defaults are None so a --config value can fill in; an explicit
    # CLI flag always overrides the config file (see _resolve).
    parser.add_argument("--config",metavar="CONFIG_TOML",
                        help="TOML config file with common options "
                             "(see examples/csrf-hunter.toml); CLI flags "
                             "override it; secrets and authorization "
                             "cannot come from the file")
    parser.add_argument("--rules",metavar="RULES_JSON_OR_TOML",
                        help="custom detection rules file (.json or "
                             ".toml): token_name/form/sensitive_path "
                             "patterns with severity and recommendation; "
                             "parsed as data only, never executed")
    parser.add_argument("--json",dest="json_out")
    parser.add_argument("--html",dest="html_out",
                        help="write a standalone interactive HTML report "
                             "(severity filter + search, no external "
                             "resources)")
    parser.add_argument("--sarif",dest="sarif_out",
                        help="write a SARIF 2.1.0 report (for CI/code scanning)")
    parser.add_argument("--fail-on",choices=SEVERITIES,metavar="SEVERITY",
                        help="exit 1 if any finding is at this severity or "
                             "higher (critical|high|medium|low|info), for CI")
    parser.add_argument("--check-token-rotation",action="store_true",
                        default=None,
                        help="fetch the target page twice in a row (GET only) "
                             "and report whether its CSRF token rotated, "
                             "stayed static, or was absent")
    parser.add_argument("--diff",dest="diff_path",metavar="PREVIOUS_JSON",
                        help="compare findings against a previous --json "
                             "report: print new/fixed/remaining, include "
                             "the diff in a new --json report, and exit 1 "
                             "if a new finding is high/critical (see "
                             "--diff-fail-on)")
    parser.add_argument("--diff-fail-on",choices=SEVERITIES,metavar="SEVERITY",
                        help="with --diff, exit 1 if any *new* finding is "
                             "at this severity or higher (default: high)")

def _resolve(cli_value, config, key, default=None):
    """CLI flag wins, then config file, then built-in default."""
    if cli_value is not None:
        return cli_value
    return config.get(key, default)

def main(argv=None):
    p=argparse.ArgumentParser(prog="csrfhunter",description="Authorized CSRF auditor")
    sub=p.add_subparsers(dest="cmd",required=True)
    d=sub.add_parser("demo",help="offline demo on built-in sample pages")
    _add_report_args(d)
    s=sub.add_parser("scan",help="crawl and audit a site you are authorized to test")
    s.add_argument("url"); s.add_argument("--i-am-authorized",action="store_true")
    s.add_argument("--max-pages",type=int)
    s.add_argument("--max-depth",type=int)
    s.add_argument("--max-scripts",type=int,
                   help="max same-origin external scripts to fetch "
                        "(default: 20)")
    s.add_argument("--concurrency",type=int,metavar="N",
                   help="max requests in flight while crawling, 1-32 "
                        "(default: 4; 1 = sequential). Same-origin "
                        "only; the session cookie is still stripped "
                        "on cross-origin/downgrade redirects")
    s.add_argument("--timeout",type=float,metavar="SECONDS",
                   help="per-request timeout in seconds, 0.1-120 "
                        "(default: 10)")
    s.add_argument("--max-page-bytes",type=int,metavar="BYTES",
                   help="max response body bytes read per page/script, "
                        "1024-50000000 (default: 2000000); longer "
                        "bodies are truncated, not read whole")
    s.add_argument("--cookie",help="session cookie for authenticated crawling "
                                   "(visible in shell history/process list; "
                                   "prefer --cookie-env)")
    s.add_argument("--cookie-env",nargs="?",const=SESSION_COOKIE_ENV,
                   metavar="VAR_NAME",
                   help="read the session cookie from environment variable "
                        f"VAR_NAME (default: {SESSION_COOKIE_ENV}); the value "
                        "is never printed in reports or errors")
    _add_report_args(s)
    a=p.parse_args(argv)
    cookie=None
    if a.cmd=="scan":
        if not a.i_am_authorized:
            print("Refusing to scan: pass --i-am-authorized to confirm you own this "
                  "target or have explicit permission to test it.",file=sys.stderr); return 2
        if not a.url.startswith(("http://","https://")):
            print(f"Error: URL must start with http:// or https://: {a.url}",file=sys.stderr); return 2
    # Config and rules are loaded and strictly validated before any
    # network access; a bad file is a usage error (2), never a scan.
    config={}
    if a.config:
        try:
            config=load_config(a.config)
        except ValueError as e:
            print(f"Error: {e}",file=sys.stderr); return 2
    # Validate CLI numeric options with the same ranges as the config.
    cli_numbers={k:getattr(a,k) for k in
                 ("max_pages","max_depth","max_scripts","concurrency",
                  "timeout","max_page_bytes")
                 if a.cmd=="scan" and getattr(a,k) is not None}
    try:
        validate_config(cli_numbers, where="command line")
    except ValueError as e:
        print(f"Error: {e}",file=sys.stderr); return 2
    rules=[]
    rules_path=_resolve(a.rules, config, "rules")
    if rules_path:
        try:
            rules=load_rules(rules_path)
        except ValueError as e:
            print(f"Error: {e}",file=sys.stderr); return 2
    fail_on=_resolve(a.fail_on, config, "fail_on")
    diff_fail_on=_resolve(a.diff_fail_on, config, "diff_fail_on", "high")
    check_rotation=bool(_resolve(a.check_token_rotation, config,
                                 "check_token_rotation", False))
    json_out=_resolve(a.json_out, config, "json")
    html_out=_resolve(a.html_out, config, "html")
    sarif_out=_resolve(a.sarif_out, config, "sarif")
    diff_path=_resolve(a.diff_path, config, "diff")
    if a.cmd=="scan":
        cookie_env=_resolve(a.cookie_env, config, "cookie_env")
        try:
            cookie=resolve_session_cookie(a.cookie, cookie_env)
        except ValueError as e:
            print(f"Error: {e}",file=sys.stderr); return 2
    previous=None
    if diff_path:
        # Load before crawling so a bad path fails fast, with no network.
        try:
            previous=load_previous_findings(diff_path)
        except ValueError as e:
            print(f"Error: {scrub_secrets(str(e), cookie)}",file=sys.stderr)
            return 2
    if a.cmd=="demo":
        forms,findings=analyze_pages(DEMO_PAGES, custom_rules=rules); target="demo (built-in sample pages)"
        if check_rotation:
            _,rotation=check_token_rotation(
                DEMO_ROTATION_PAGES[0], DEMO_ROTATION_PAGES[1],
                "https://demo.example/settings")
            findings=sort_findings(findings+rotation)
    else:
        from .crawler import crawl, fetch
        try:
            pages=crawl(a.url,
                        max_pages=_resolve(a.max_pages,config,"max_pages",25),
                        max_depth=_resolve(a.max_depth,config,"max_depth",2),
                        max_scripts=_resolve(a.max_scripts,config,"max_scripts",20),
                        concurrency=_resolve(a.concurrency,config,"concurrency",4),
                        timeout=_resolve(a.timeout,config,"timeout",10.0),
                        max_page_bytes=_resolve(a.max_page_bytes,config,
                                                "max_page_bytes",2_000_000),
                        cookie=cookie)
        except Exception as e:
            print(f"Error: crawl failed: {scrub_secrets(str(e), cookie)}",
                  file=sys.stderr); return 1
        forms,findings=analyze_pages(pages, custom_rules=rules); target=a.url
        if check_rotation:
            # Two consecutive GET fetches of the same page; no state-changing
            # request is ever sent. Token values are never reported.
            try:
                fetch_kw={"cookie":cookie,
                          "timeout":_resolve(a.timeout,config,"timeout",10.0),
                          "max_page_bytes":_resolve(
                              a.max_page_bytes,config,"max_page_bytes",
                              2_000_000)}
                first=fetch(a.url,**fetch_kw)
                second=fetch(a.url,**fetch_kw)
            except Exception as e:
                print("Error: token-rotation fetch failed: "
                      f"{scrub_secrets(str(e), cookie)}",file=sys.stderr)
                return 1
            _,rotation=check_token_rotation(first["html"],second["html"],
                                            second["url"])
            findings=sort_findings(findings+rotation)
    diff=diff_reports(previous, findings) if previous is not None else None
    # The session cookie is scrubbed from every output, in case a target
    # echoes it back into a page that ends up in a finding.
    print(scrub_secrets(terminal(forms,findings,target), cookie))
    if diff is not None:
        print("\n"+scrub_secrets(format_diff(diff), cookie))
    try:
        if json_out:
            with open(json_out,"w") as fh:
                fh.write(scrub_secrets(
                    to_json(forms,findings,target,diff=diff), cookie))
            print(f"\nJSON report: {json_out}")
        if html_out:
            with open(html_out,"w") as fh:
                fh.write(scrub_secrets(to_html(forms,findings,target), cookie))
            print(f"HTML report: {html_out}")
        if sarif_out:
            with open(sarif_out,"w") as fh:
                fh.write(scrub_secrets(to_sarif(forms,findings,target), cookie))
            print(f"SARIF report: {sarif_out}")
    except OSError as e:
        print(f"Error: could not write report: "
              f"{scrub_secrets(str(e), cookie)}",file=sys.stderr); return 1
    if should_fail(findings,fail_on):
        print(f"\nFailing: findings at or above '{fail_on}' severity "
              f"(--fail-on).",file=sys.stderr)
        return 1
    if diff is not None and diff_should_fail(diff, diff_fail_on):
        print(f"\nFailing: new findings at or above '{diff_fail_on}' "
              f"severity vs previous report (--diff).",file=sys.stderr)
        return 1
    return 0
