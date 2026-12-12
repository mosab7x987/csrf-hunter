import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from csrfhunter.analyzer import parse_page, analyze_form, analyze_cookies, analyze_pages, score
from csrfhunter.poc import generate_poc
from csrfhunter.cli import DEMO_PAGES, main

def forms(html,url="https://x.example/p"): return parse_page(html,url)[0]

def test_missing_token_critical_for_email_change():
    f=forms('<form action="/account/email" method="POST"><input name="email"></form>')[0]
    ids=[x.id for x in analyze_form(f)]
    assert "csrf-missing-token" in ids
    assert any(x.severity=="critical" for x in analyze_form(f))

def test_protected_form_clean():
    f=forms('<form action="/settings" method="POST"><input type="hidden" name="csrf_token" value="9f2c7ab41e8d4f0aa13c5e6b7d8f9012"><input name="name"></form>')[0]
    assert analyze_form(f)==[]

def test_empty_token_flagged():
    f=forms('<form action="/x" method="POST"><input type="hidden" name="_token" value=""><input name="a"></form>')[0]
    assert "csrf-empty-token" in [x.id for x in analyze_form(f)]

def test_get_delete_flagged():
    f=forms('<form action="/account/delete" method="GET"><input name="confirm"></form>')[0]
    assert "csrf-get-state-change" in [x.id for x in analyze_form(f)]

def test_password_form_no_token():
    f=forms('<form action="/login" method="POST"><input name="u"><input name="p" type="password"></form>')[0]
    assert "csrf-password-no-token" in [x.id for x in analyze_form(f)]

def test_cookie_samesite():
    assert analyze_cookies(["sessionid=1; Path=/"])
    assert analyze_cookies(["sessionid=1; Secure; HttpOnly; SameSite=Lax"])==[]

def test_poc_generated():
    f=forms('<form action="/transfer" method="POST"><input name="amount"></form>')[0]
    poc=generate_poc(f)
    assert "https://x.example/transfer" in poc and "document.forms[0].submit()" in poc

def test_demo_findings_and_score():
    fs,findings=analyze_pages(DEMO_PAGES)
    assert len(fs)==5 and len(findings)>=5
    assert all(f.poc for f in findings if f.id=="csrf-missing-token")
    s,g=score(findings); assert s<60 and g in "DF"

def test_scan_refuses_without_authorization(capsys=None):
    assert main(["scan","https://example.com"])==2
