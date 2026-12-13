"""Command line interface."""
import argparse, sys
from .analyzer import SEVERITIES, analyze_pages, check_token_rotation, sort_findings
from .report import should_fail, terminal, to_html, to_json, to_sarif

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
    parser.add_argument("--json",dest="json_out")
    parser.add_argument("--html",dest="html_out")
    parser.add_argument("--sarif",dest="sarif_out",
                        help="write a SARIF 2.1.0 report (for CI/code scanning)")
    parser.add_argument("--fail-on",choices=SEVERITIES,metavar="SEVERITY",
                        help="exit 1 if any finding is at this severity or "
                             "higher (critical|high|medium|low|info), for CI")
    parser.add_argument("--check-token-rotation",action="store_true",
                        help="fetch the target page twice in a row (GET only) "
                             "and report whether its CSRF token rotated, "
                             "stayed static, or was absent")

def main(argv=None):
    p=argparse.ArgumentParser(prog="csrfhunter",description="Authorized CSRF auditor")
    sub=p.add_subparsers(dest="cmd",required=True)
    d=sub.add_parser("demo",help="offline demo on built-in sample pages")
    _add_report_args(d)
    s=sub.add_parser("scan",help="crawl and audit a site you are authorized to test")
    s.add_argument("url"); s.add_argument("--i-am-authorized",action="store_true")
    s.add_argument("--max-pages",type=int,default=25); s.add_argument("--max-depth",type=int,default=2)
    s.add_argument("--cookie",help="session cookie for authenticated crawling")
    _add_report_args(s)
    a=p.parse_args(argv)
    if a.cmd=="demo":
        forms,findings=analyze_pages(DEMO_PAGES); target="demo (built-in sample pages)"
        if a.check_token_rotation:
            _,rotation=check_token_rotation(
                DEMO_ROTATION_PAGES[0], DEMO_ROTATION_PAGES[1],
                "https://demo.example/settings")
            findings=sort_findings(findings+rotation)
    else:
        if not a.i_am_authorized:
            print("Refusing to scan: pass --i-am-authorized to confirm you own this "
                  "target or have explicit permission to test it.",file=sys.stderr); return 2
        if not a.url.startswith(("http://","https://")):
            print(f"Error: URL must start with http:// or https://: {a.url}",file=sys.stderr); return 2
        from .crawler import crawl, fetch
        try:
            pages=crawl(a.url,max_pages=a.max_pages,max_depth=a.max_depth,cookie=a.cookie)
        except Exception as e:
            print(f"Error: crawl failed: {e}",file=sys.stderr); return 1
        forms,findings=analyze_pages(pages); target=a.url
        if a.check_token_rotation:
            # Two consecutive GET fetches of the same page; no state-changing
            # request is ever sent. Token values are never reported.
            try:
                first=fetch(a.url,cookie=a.cookie)
                second=fetch(a.url,cookie=a.cookie)
            except Exception as e:
                print(f"Error: token-rotation fetch failed: {e}",file=sys.stderr); return 1
            _,rotation=check_token_rotation(first["html"],second["html"],
                                            second["url"])
            findings=sort_findings(findings+rotation)
    print(terminal(forms,findings,target))
    try:
        if a.json_out:
            with open(a.json_out,"w") as fh: fh.write(to_json(forms,findings,target))
            print(f"\nJSON report: {a.json_out}")
        if a.html_out:
            with open(a.html_out,"w") as fh: fh.write(to_html(forms,findings,target))
            print(f"HTML report: {a.html_out}")
        if a.sarif_out:
            with open(a.sarif_out,"w") as fh: fh.write(to_sarif(forms,findings,target))
            print(f"SARIF report: {a.sarif_out}")
    except OSError as e:
        print(f"Error: could not write report: {e}",file=sys.stderr); return 1
    if should_fail(findings,a.fail_on):
        print(f"\nFailing: findings at or above '{a.fail_on}' severity "
              f"(--fail-on).",file=sys.stderr)
        return 1
    return 0
