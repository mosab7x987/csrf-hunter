"""Command line interface."""
import argparse, sys
from .analyzer import analyze_pages
from .report import terminal, to_json, to_html

DEMO_PAGES=[
 {"url":"https://demo.example/account","set_cookie":["sessionid=abc123; Path=/"],
  "html":"""<html><body>
   <form action="/account/email" method="POST">
     <input name="email" type="email"><input type="submit" value="Change email"></form>
   <form action="/account/delete" method="GET">
     <input name="confirm" value="yes"><input type="submit" value="Delete account"></form>
   <form action="/transfer" method="POST">
     <input name="amount"><input name="to_account"><input type="submit"></form>
  </body></html>"""},
 {"url":"https://demo.example/settings","set_cookie":["sessionid=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"],
  "html":"""<html><body>
   <form action="/settings/profile" method="POST">
     <input type="hidden" name="csrf_token" value="9f2c7ab41e8d4f0aa13c5e6b7d8f9012">
     <input name="display_name"><input type="submit"></form>
   <form action="/search" method="GET"><input name="q"><input type="submit"></form>
  </body></html>"""},
]

def main(argv=None):
    p=argparse.ArgumentParser(prog="csrfhunter",description="Authorized CSRF auditor")
    sub=p.add_subparsers(dest="cmd",required=True)
    d=sub.add_parser("demo",help="offline demo on built-in sample pages")
    d.add_argument("--json",dest="json_out"); d.add_argument("--html",dest="html_out")
    s=sub.add_parser("scan",help="crawl and audit a site you are authorized to test")
    s.add_argument("url"); s.add_argument("--i-am-authorized",action="store_true")
    s.add_argument("--max-pages",type=int,default=25); s.add_argument("--max-depth",type=int,default=2)
    s.add_argument("--cookie",help="session cookie for authenticated crawling")
    s.add_argument("--json",dest="json_out"); s.add_argument("--html",dest="html_out")
    a=p.parse_args(argv)
    if a.cmd=="demo":
        forms,findings=analyze_pages(DEMO_PAGES); target="demo (built-in sample pages)"
    else:
        if not a.i_am_authorized:
            print("Refusing to scan: pass --i-am-authorized to confirm you own this "
                  "target or have explicit permission to test it.",file=sys.stderr); return 2
        if not a.url.startswith(("http://","https://")):
            print(f"Error: URL must start with http:// or https://: {a.url}",file=sys.stderr); return 2
        from .crawler import crawl
        try:
            pages=crawl(a.url,max_pages=a.max_pages,max_depth=a.max_depth,cookie=a.cookie)
        except Exception as e:
            print(f"Error: crawl failed: {e}",file=sys.stderr); return 1
        forms,findings=analyze_pages(pages); target=a.url
    print(terminal(forms,findings,target))
    try:
        if a.json_out:
            with open(a.json_out,"w") as fh: fh.write(to_json(forms,findings,target))
            print(f"\nJSON report: {a.json_out}")
        if a.html_out:
            with open(a.html_out,"w") as fh: fh.write(to_html(forms,findings,target))
            print(f"HTML report: {a.html_out}")
    except OSError as e:
        print(f"Error: could not write report: {e}",file=sys.stderr); return 1
    return 0
