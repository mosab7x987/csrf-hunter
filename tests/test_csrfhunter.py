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

# --- v1.3.0 ---
import json as _json
from csrfhunter import __version__
from csrfhunter.analyzer import (analyze_json_endpoints,
                                 analyze_samesite_lax_context,
                                 check_token_rotation, discover_json_endpoints,
                                 meets_severity_threshold)
from csrfhunter.report import should_fail, to_sarif

def _page(script, url="https://x.example/p"):
    return f"<html><body><script>{script}</script></body></html>"

def _json_ids(script, url="https://x.example/p"):
    eps=discover_json_endpoints(_page(script), url)
    return eps, [x.id for x in analyze_json_endpoints(eps, url)]

def test_version_is_1_3_0():
    assert __version__=="1.3.0"

def test_json_fetch_simple_content_type_no_custom_header():
    eps, found=_json_ids(
        "fetch('/api/account/email',{method:'POST',"
        "headers:{'Content-Type':'text/plain'},body:JSON.stringify({})})")
    assert len(eps)==1 and eps[0].method=="POST" and eps[0].custom_headers==[]
    assert "csrf-json-simple-content-type" in found
    f=[x for x in analyze_json_endpoints(eps) if x.id=="csrf-json-simple-content-type"][0]
    assert f.severity=="high"  # sensitive path segment 'account'/'email'
    assert "no request was sent" in f.detail

def test_json_fetch_string_body_defaults_to_text_plain():
    # JSON.stringify without a header is text/plain in browsers: simple type.
    eps, found=_json_ids(
        "fetch('/api/notes',{method:'POST',body:JSON.stringify({t:1})})")
    assert eps[0].content_type=="text/plain" and eps[0].content_type_inferred
    assert "csrf-json-simple-content-type" in found

def test_json_custom_header_is_a_protective_signal():
    eps, found=_json_ids(
        "fetch('/api/settings',{method:'POST',headers:"
        "{'Content-Type':'application/json','X-CSRF-Token':tok},"
        "body:JSON.stringify({})})")
    assert eps[0].custom_headers==["X-CSRF-Token"]
    assert found==["csrf-json-endpoints-discovered"]  # inventory only

def test_json_content_type_reliance_is_info_only():
    eps, found=_json_ids(
        "fetch('/api/notes',{method:'POST',headers:"
        "{'Content-Type':'application/json'},body:'{}'})")
    f=[x for x in analyze_json_endpoints(eps)
       if x.id=="csrf-json-content-type-reliance"]
    assert f and f[0].severity=="info"
    assert "csrf-json-simple-content-type" not in found

def test_json_axios_defaults_and_ajax_and_xhr():
    eps, found=_json_ids(
        "axios.defaults.headers.common['X-Requested-With']='XMLHttpRequest';"
        "axios.post('/api/transfer',{amount:1});")
    assert eps[0].custom_headers==["X-Requested-With"]
    assert found==["csrf-json-endpoints-discovered"]
    eps, found=_json_ids(
        "$.ajax({url:'/api/profile',type:'POST',"
        "contentType:'application/x-www-form-urlencoded',data:{}});")
    assert "csrf-json-simple-content-type" in found
    eps, found=_json_ids(
        "var x=new XMLHttpRequest();x.open('DELETE','/api/items/3');"
        "x.setRequestHeader('X-CSRFToken',tok);x.send();")
    assert eps[0].method=="DELETE" and eps[0].custom_headers==["X-CSRFToken"]
    assert found==["csrf-json-endpoints-discovered"]

def test_json_get_state_change_and_unknown_method_inventory_only():
    eps, found=_json_ids("fetch('/api/items/3/delete');")
    assert "csrf-json-get-state-change" in found
    eps, found=_json_ids("var u='/api/widgets/list';")
    assert eps[0].method=="UNKNOWN"
    assert found==["csrf-json-endpoints-discovered"]

def test_json_endpoint_token_in_url_redacted():
    eps, found=_json_ids(
        f"fetch('/api/notes?csrf_token={STRONG}',{{method:'POST',"
        "headers:{'Content-Type':'text/plain'},body:'{}'})")
    assert STRONG not in eps[0].url and "REDACTED" in eps[0].url
    for f in analyze_json_endpoints(eps):
        assert STRONG not in f.action and STRONG not in f.detail

def test_json_external_script_body_scanned():
    eps=discover_json_endpoints(
        '<script src="/app.js"></script>', "https://x.example/p",
        scripts=[{"url":"https://x.example/app.js",
                  "content":"fetch('/api/pay',{method:'POST',"
                            "headers:{'Content-Type':'text/plain'},body:'{}'})"}])
    assert [e.url for e in eps]==["https://x.example/api/pay"]

def _token_page(value, name="csrf_token"):
    return (f'<form action="/x" method="POST">'
            f'<input type="hidden" name="{name}" value="{value}"></form>')

def test_token_rotation_static_rotated_absent_and_redacted():
    obs, found=check_token_rotation(_token_page(STRONG), _token_page(STRONG),
                                    "https://x.example/p")
    assert obs[0]["status"]=="static" and found[0].severity=="info"
    assert "not a vulnerability by itself" in found[0].detail
    assert STRONG not in found[0].detail
    other="a1b2c3d4e5f60718293a4b5c6d7e8f90"
    obs, found=check_token_rotation(_token_page(STRONG), _token_page(other))
    assert obs[0]["status"]=="rotated"
    assert STRONG not in found[0].detail and other not in found[0].detail
    obs, found=check_token_rotation("<p>hi</p>", "<p>hi</p>")
    assert obs[0]["status"]=="absent"
    assert found[0].id=="csrf-token-rotation-absent"
    obs, _=check_token_rotation(_token_page(""), _token_page(""))
    assert obs[0]["status"]=="empty"

def test_token_rotation_meta_token():
    a=f'<meta name="csrf-token" content="{STRONG}">'
    b='<meta name="csrf-token" content="a1b2c3d4e5f60718293a4b5c6d7e8f90">'
    obs, _=check_token_rotation(a, b)
    assert obs==[{"name":"csrf-token","source":"meta tag","status":"rotated"}]

def test_samesite_lax_get_window_context():
    lax=["sessionid=1; Path=/; Secure; HttpOnly; SameSite=Lax"]
    f=analyze_samesite_lax_context(lax, "https://x.example/",
                                   get_state_change=True)
    assert [x.id for x in f]==["cookie-samesite-lax-get-window"]
    assert f[0].severity=="info" and "top-level" in f[0].detail
    # no state-changing GET -> no note; Strict -> no note
    assert analyze_samesite_lax_context(lax, get_state_change=False)==[]
    strict=["sessionid=1; Secure; HttpOnly; SameSite=Strict"]
    assert analyze_samesite_lax_context(strict, get_state_change=True)==[]
    # missing SameSite defaults to Lax in browsers: note still applies
    f=analyze_samesite_lax_context(["sessionid=1; Path=/"],
                                   get_state_change=True)
    assert f and "default to Lax" in f[0].detail

def test_lax_note_integrated_in_analyze_pages():
    pages=[{"url":"https://x.example/","html":
            '<form action="/account/delete" method="GET">'
            '<input name="confirm"></form>',
            "set_cookie":["sessionid=1; Secure; HttpOnly; SameSite=Lax"]}]
    _, found=analyze_pages(pages)
    assert "cookie-samesite-lax-get-window" in [x.id for x in found]
    pages[0]["html"]=(f'<form action="/settings" method="POST">'
                      f'<input type="hidden" name="csrf_token" value="{STRONG}">'
                      '<input name="name"></form>')
    _, found=analyze_pages(pages)
    assert found==[]

def test_fail_on_threshold_helper_and_cli():
    _, found=analyze_pages(DEMO_PAGES)
    assert meets_severity_threshold(found, "critical")
    assert meets_severity_threshold(found, "info")
    assert should_fail(found, "high") and not should_fail(found, None)
    info_only=[x for x in found if x.severity=="info"]
    assert info_only and not should_fail(info_only, "low")
    assert should_fail(info_only, "info")
    try:
        meets_severity_threshold(found, "severe"); assert False
    except ValueError:
        pass
    assert main(["demo","--fail-on","critical"])==1
    assert main(["demo"])==0

def test_sarif_structure_and_redaction():
    pages=[{"url":"https://x.example/","set_cookie":["sessionid=1; Path=/"],
            "html":'<form action="/account/email" method="POST">'
                   '<input name="email"></form>'
                   f'<a href="/go?csrf_token={STRONG}">go</a>'}]
    fs, found=analyze_pages(pages)
    log=_json.loads(to_sarif(fs, found, "https://x.example/"))
    assert log["version"]=="2.1.0" and "sarif-2.1.0" in log["$schema"]
    run=log["runs"][0]
    driver=run["tool"]["driver"]
    assert driver["name"]=="CSRF Hunter" and driver["version"]=="1.3.0"
    rule_ids={r["id"] for r in driver["rules"]}
    assert rule_ids=={x.id for x in found}
    assert len(run["results"])==len(found)
    for r in run["results"]:
        assert r["ruleId"] in rule_ids
        assert r["level"] in ("error","warning","note")
        assert r["message"]["text"]
        uri=r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri and STRONG not in uri
        assert r["partialFingerprints"]["csrfHunter/v1"]
    assert STRONG not in to_sarif(fs, found, "https://x.example/")
    empty=_json.loads(to_sarif([], [], "demo"))
    assert empty["runs"][0]["results"]==[]

def _serve(handler_cls):
    import http.server, threading
    server=http.server.HTTPServer(("127.0.0.1",0), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"

def test_rotation_and_script_fetch_against_local_server():
    import http.server
    state={"n":0}
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            if self.path=="/app.js":
                body=(b"fetch('/api/pay',{method:'POST',"
                      b"headers:{'Content-Type':'text/plain'},body:'{}'})")
                ctype="application/javascript"
            else:
                state["n"]+=1
                body=(f'<html><head><script src="/app.js"></script></head>'
                      f'<body><form action="/x" method="POST">'
                      f'<input type="hidden" name="csrf_token" '
                      f'value="tok-{state["n"]:032d}"></form></body></html>'
                      ).encode()
                ctype="text/html"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Set-Cookie",
                             "sessionid=1; Secure; HttpOnly; SameSite=Lax")
            self.end_headers(); self.wfile.write(body)
    server, base=_serve(Handler)
    try:
        from csrfhunter.crawler import crawl, fetch
        first=fetch(base+"/"); second=fetch(base+"/")
        obs, _=check_token_rotation(first["html"], second["html"], base+"/")
        assert obs[0]["status"]=="rotated"
        pages=crawl(base+"/", max_pages=1, max_depth=0)
        assert pages[0]["scripts"] and "/api/pay" in pages[0]["scripts"][0]["content"]
        _, found=analyze_pages(pages)
        assert "csrf-json-simple-content-type" in [x.id for x in found]
    finally:
        server.shutdown()
