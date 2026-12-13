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

def _redirect_cookie(from_url, to_url):
    import urllib.request
    from csrfhunter.crawler import CookieSafeRedirectHandler
    req = urllib.request.Request(from_url, headers={"Cookie": "sessionid=secret"})
    handler = CookieSafeRedirectHandler()
    new = handler.redirect_request(req, None, 302, "Found", {}, to_url)
    headers = {k.lower(): v for k, v in new.headers.items()}
    headers.update({k.lower(): v for k, v in new.unredirected_hdrs.items()})
    return headers.get("cookie")

def test_cookie_stripped_on_cross_origin_redirect():
    assert _redirect_cookie("https://a.example/x", "https://b.example/y") is None

def test_cookie_stripped_on_https_downgrade():
    assert _redirect_cookie("https://a.example/x", "http://a.example/y") is None

def test_cookie_kept_on_same_origin_redirect():
    assert _redirect_cookie("https://a.example/x", "https://a.example/y") == "sessionid=secret"

# --- v1.2.0 ---
from csrfhunter.analyzer import (analyze_meta_tokens, estimate_token_entropy_bits,
                                 is_session_cookie, is_token_name, parse_meta_tokens)
STRONG="9f2c7ab41e8d4f0aa13c5e6b7d8f9012"
def ids(html,url="https://x.example/p"): return [x.id for x in analyze_form(forms(html,url)[0])]

def test_cookie_samesite_none_without_secure():
    f=analyze_cookies(["PHPSESSID=1; Path=/; SameSite=None; HttpOnly"])
    assert [x.id for x in f]==["cookie-samesite-none-insecure"] and f[0].severity=="high"
    f=analyze_cookies(["connect.sid=1; SameSite=None; Secure; HttpOnly"])
    assert [x.id for x in f]==["cookie-samesite-none"] and f[0].severity=="info"

def test_cookie_value_words_do_not_mask_missing_attrs():
    # v1.1 substring check: value containing 'secure'/'samesite' suppressed findings
    f=analyze_cookies(["sessionid=samesite-secure-httponly; Path=/"])
    assert {x.id for x in f}=={"cookie-no-samesite","cookie-no-httponly"}

def test_cookie_invalid_samesite_and_non_session_ignored():
    assert "cookie-samesite-invalid" in [x.id for x in
        analyze_cookies(["JSESSIONID=1; SameSite=Foo; Secure; HttpOnly"])]
    assert analyze_cookies(["theme=dark; Path=/"])==[]
    assert analyze_cookies(["csrftoken=1; Path=/"])==[]
    assert is_session_cookie("laravel_session") and is_session_cookie("auth_token")
    assert not is_session_cookie("author_name")

def test_token_entropy_estimate_and_low_entropy_flagged():
    assert estimate_token_entropy_bits(STRONG)>100
    assert estimate_token_entropy_bits("a"*32)==0
    html=f'<form action="/x" method="POST"><input type="hidden" name="csrf_token" value="{"ab"*16}"><input name="a"></form>'
    assert "csrf-weak-token" in ids(html)
    html=f'<form action="/x" method="POST"><input type="hidden" name="csrf_token" value="{"0123456789abcdef"*2}"><input name="a"></form>'
    assert "csrf-weak-token" in ids(html)  # repeated pattern despite length
    html=f'<form action="/x" method="POST"><input type="hidden" name="csrf_token" value="{STRONG}"><input name="a"></form>'
    assert ids(html)==[]

def test_token_in_action_url_flagged_and_redacted():
    f=forms(f'<form action="/x?csrf_token={STRONG}" method="POST"><input name="a"></form>')[0]
    found=[x for x in analyze_form(f) if x.id=="csrf-token-in-url"]
    assert found and STRONG not in found[0].action and STRONG not in found[0].detail
    assert "REDACTED" in found[0].action

def test_get_form_token_will_leak_in_url():
    html=f'<form action="/search" method="GET"><input type="hidden" name="_token" value="{STRONG}"><input name="q"></form>'
    assert ids(html)==["csrf-token-in-url"]

def test_token_in_link_url_flagged_and_redacted():
    pages=[{"url":"https://x.example/","set_cookie":[],
            "html":f'<a href="/go?authenticity_token={STRONG}">go</a>'}]
    _,found=analyze_pages(pages)
    assert [x.id for x in found]==["csrf-token-in-url"]
    assert STRONG not in found[0].action

def test_get_sensitive_action_verbs():
    for action in ("/user/5/delete","/items/update","/wallet/transfer",
                   "/x?action=delete","/admin/users/3/revoke"):
        assert "csrf-get-state-change" in ids(
            f'<form action="{action}" method="GET"><input name="confirm"></form>'), action
    # verb must be a path segment, not a substring of an innocent word
    assert ids('<form action="/deleted-items" method="GET"><input name="q"></form>')==[]
    assert ids('<form action="/search" method="GET"><input name="q"></form>')==[]

def test_method_override_without_token():
    html='<form action="/posts/1" method="POST"><input type="hidden" name="_method" value="DELETE"><input name="t"></form>'
    found=analyze_form(forms(html)[0])
    assert "csrf-method-override-no-token" in [x.id for x in found]
    assert any(x.severity=="critical" for x in found)
    assert "csrf-missing-token" not in [x.id for x in found]  # not double-counted
    html='<form action="/posts/1?_method=PUT" method="GET"><input name="t"></form>'
    assert "csrf-method-override-no-token" in ids(html)
    html=f'<form action="/posts/1" method="POST"><input type="hidden" name="_method" value="DELETE"><input type="hidden" name="_token" value="{STRONG}"></form>'
    assert ids(html)==[]

def test_broader_token_names_recognized():
    for name in ("csrfmiddlewaretoken","authenticity_token","__RequestVerificationToken",
                 "_wpnonce","form_token","security_token","xsrf-token","token"):
        assert is_token_name(name), name
        html=f'<form action="/x" method="POST"><input type="hidden" name="{name}" value="{STRONG}"><input name="a"></form>'
        assert ids(html)==[], name
    # credential fields are not anti-CSRF tokens
    for name in ("access_token","api_token","refresh_token"):
        assert not is_token_name(name), name

def test_meta_token_recognized_and_downgrades_missing():
    html=(f'<html><head><meta name="csrf-token" content="{STRONG}"></head><body>'
          '<form action="/settings/profile" method="POST"><input name="name"></form></body></html>')
    found=ids(html)
    assert "csrf-meta-token-only" in found and "csrf-missing-token" not in found
    assert parse_meta_tokens(html)[0]["name"]=="csrf-token"

def test_meta_csrf_param_names_the_field():
    html=(f'<html><head><meta name="csrf-param" content="authenticity_token">'
          f'<meta name="csrf-token" content="{STRONG}"></head><body>'
          f'<form action="/x" method="POST"><input type="hidden" name="authenticity_token" value="{STRONG}"></form></body></html>')
    assert ids(html)==[]

def test_weak_or_empty_meta_token_flagged_once_per_page():
    pages=[{"url":"https://x.example/","set_cookie":[],
            "html":'<meta name="csrf-token" content="abc">'
                   '<form action="/a" method="POST"><input name="x"></form>'
                   '<form action="/b" method="POST"><input name="y"></form>'}]
    _,found=analyze_pages(pages)
    assert [x.id for x in found].count("csrf-weak-token")==1
    assert analyze_meta_tokens([{"name":"csrf-token","content":""}])[0].id=="csrf-empty-token"
    assert analyze_meta_tokens([{"name":"csrf-token","content":STRONG}])==[]
