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

def test_version_is_1_4_0():
    assert __version__=="1.4.0"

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
    assert found==["csrf-json-endpoints-discovered",
                   "csrf-json-custom-header-mitigation"]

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
    assert found==["csrf-json-endpoints-discovered",
                   "csrf-json-custom-header-mitigation"]
    eps, found=_json_ids(
        "$.ajax({url:'/api/profile',type:'POST',"
        "contentType:'application/x-www-form-urlencoded',data:{}});")
    assert "csrf-json-simple-content-type" in found
    eps, found=_json_ids(
        "var x=new XMLHttpRequest();x.open('DELETE','/api/items/3');"
        "x.setRequestHeader('X-CSRFToken',tok);x.send();")
    assert eps[0].method=="DELETE" and eps[0].custom_headers==["X-CSRFToken"]
    assert found==["csrf-json-endpoints-discovered",
                   "csrf-json-custom-header-mitigation"]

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
    assert driver["name"]=="CSRF Hunter" and driver["version"]=="1.4.0"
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

# --- v1.4.0 ---
import contextlib, io, os, tempfile
from csrfhunter.analyzer import (analyze_graphql_mutations,
                                 discover_custom_headers,
                                 discover_graphql_mutations, is_csrf_header,
                                 is_custom_header)
from csrfhunter.cli import (SESSION_COOKIE_ENV, resolve_session_cookie,
                            scrub_secrets)
from csrfhunter.report import (diff_reports, diff_should_fail, format_diff,
                               load_previous_findings, to_json)

def _tmpdir(tmp_path=None):
    return pathlib.Path(tmp_path) if tmp_path else pathlib.Path(
        tempfile.mkdtemp())

def test_env_cookie_resolution_and_errors_never_leak():
    secret="sessionid=env-secret-value-123"
    assert SESSION_COOKIE_ENV=="CSRF_HUNTER_SESSION_COOKIE"
    assert resolve_session_cookie(
        None, SESSION_COOKIE_ENV,
        environ={SESSION_COOKIE_ENV: secret})==secret
    assert resolve_session_cookie(
        None, "MY_COOKIE", environ={"MY_COOKIE": secret})==secret
    assert resolve_session_cookie(secret, None, environ={})==secret
    assert resolve_session_cookie(None, None, environ={}) is None
    for cookie, var, env in (
            (secret, SESSION_COOKIE_ENV, {SESSION_COOKIE_ENV: secret}),
            (None, "MISSING_VAR", {}),
            (None, "EMPTY_VAR", {"EMPTY_VAR": "  "}),
            (None, "NL_VAR", {"NL_VAR": secret+"\nInjected: x"})):
        try:
            resolve_session_cookie(cookie, var, environ=env); assert False
        except ValueError as e:
            assert secret not in str(e) and "env-secret-value-123" not in str(e)
    # CLI: both flags / missing variable are usage errors (2), no leak.
    err=io.StringIO()
    with contextlib.redirect_stderr(err):
        assert main(["scan","http://127.0.0.1:9/","--i-am-authorized",
                     "--cookie",secret,"--cookie-env"])==2
        assert main(["scan","http://127.0.0.1:9/","--i-am-authorized",
                     "--cookie-env","CSRF_HUNTER_DEFINITELY_UNSET_VAR"])==2
    assert secret not in err.getvalue()
    assert "CSRF_HUNTER_DEFINITELY_UNSET_VAR" in err.getvalue()

def test_scrub_secrets_removes_cookie_and_values():
    cookie="sessionid=env-secret-value-123; theme=dark"
    text=f"echo {cookie} and env-secret-value-123 end"
    scrubbed=scrub_secrets(text, cookie)
    assert "env-secret-value-123" not in scrubbed
    assert "REDACTED" in scrubbed
    assert scrub_secrets(text, None)==text

def test_env_cookie_scan_local_server_never_leaks(tmp_path=None):
    import http.server
    secret="env-secret-value-123"
    seen={}
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            seen["cookie"]=self.headers.get("Cookie")
            # The page echoes the cookie value back as a field name, so it
            # would land in a finding detail without scrubbing.
            body=(f'<html><body><form action="/account/email" method="POST">'
                  f'<input name="{secret}"><input name="email"></form>'
                  f'</body></html>').encode()
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.send_header("Set-Cookie",
                             "sessionid=1; Secure; HttpOnly; SameSite=Lax")
            self.end_headers(); self.wfile.write(body)
    server, base=_serve(Handler)
    tmp=_tmpdir(tmp_path)
    old=os.environ.get(SESSION_COOKIE_ENV)
    os.environ[SESSION_COOKIE_ENV]=f"sessionid={secret}"
    out, err=io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code=main(["scan",base+"/","--i-am-authorized","--cookie-env",
                       "--max-pages","1","--max-depth","0",
                       "--json",str(tmp/"r.json"),
                       "--html",str(tmp/"r.html"),
                       "--sarif",str(tmp/"r.sarif")])
    finally:
        server.shutdown()
        if old is None: os.environ.pop(SESSION_COOKIE_ENV, None)
        else: os.environ[SESSION_COOKIE_ENV]=old
    assert code==0
    assert seen["cookie"]==f"sessionid={secret}"  # authenticated crawl
    assert secret not in out.getvalue() and secret not in err.getvalue()
    assert "REDACTED" in out.getvalue()  # echoed value was scrubbed
    for name in ("r.json","r.html","r.sarif"):
        assert secret not in (tmp/name).read_text(), name

def test_env_cookie_stripped_on_cross_origin_redirect_local():
    import http.server
    received={}
    class Target(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            received["target_cookie"]=self.headers.get("Cookie")
            body=b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.end_headers(); self.wfile.write(body)
    target_server, target_base=_serve(Target)
    class Source(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            if self.path=="/redir":
                self.send_response(302)
                self.send_header("Location", target_base+"/landing")
                self.end_headers(); return
            if self.path=="/self":
                self.send_response(302)
                self.send_header("Location","/landing")
                self.end_headers(); return
            received["self_cookie"]=self.headers.get("Cookie")
            body=b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.end_headers(); self.wfile.write(body)
    source_server, source_base=_serve(Source)
    try:
        from csrfhunter.crawler import fetch
        cookie=resolve_session_cookie(
            None, SESSION_COOKIE_ENV,
            environ={SESSION_COOKIE_ENV:"sessionid=env-secret-value-123"})
        fetch(source_base+"/redir", cookie=cookie)
        # Different port = different origin: cookie must be stripped.
        assert received["target_cookie"] is None
        fetch(source_base+"/self", cookie=cookie)
        assert received["self_cookie"]=="sessionid=env-secret-value-123"
    finally:
        source_server.shutdown(); target_server.shutdown()

def _graphql(script, url="https://x.example/p"):
    muts=discover_graphql_mutations(_page(script), url)
    return muts, analyze_graphql_mutations(muts, url)

def test_graphql_mutation_no_custom_header_is_static_signal():
    muts, found=_graphql(
        "fetch('/graphql',{method:'POST',headers:"
        "{'Content-Type':'application/json'},body:JSON.stringify({query:"
        "'mutation DeleteAccount { deleteAccount { id } }'})});"
        "const Q=gql`query Me { me { id } }`;")
    assert len(muts)==1  # the query is not a mutation
    assert muts[0].operation_name=="DeleteAccount"
    assert muts[0].root_fields==["deleteAccount"]
    assert muts[0].endpoint=="https://x.example/graphql"
    by_id={x.id:x for x in found}
    assert by_id["csrf-graphql-mutation-no-custom-header"].severity=="low"
    assert "not a confirmed vulnerability" in \
        by_id["csrf-graphql-mutation-no-custom-header"].detail
    assert "no request was sent" in \
        by_id["csrf-graphql-mutation-no-custom-header"].detail
    assert "csrf-graphql-mutations-discovered" in by_id

def test_graphql_mutation_with_custom_header_mitigation():
    muts, found=_graphql(
        "fetch('/graphql',{method:'POST',headers:"
        "{'Content-Type':'application/json','X-CSRF-Token':tok},"
        "body:JSON.stringify({query:'mutation Pay { pay { id } }'})})")
    assert muts[0].effective_headers==["X-CSRF-Token"]
    ids=[x.id for x in found]
    assert "csrf-graphql-mutation-no-custom-header" not in ids
    mit=[x for x in found if x.id=="csrf-graphql-custom-header-mitigation"][0]
    assert mit.severity=="info" and "does not prove" in mit.detail
    # Apollo client setup header + gql template with variables.
    muts, found=_graphql(
        "const client=new ApolloClient({uri:'/graphql',headers:"
        "{'Apollo-Require-Preflight':'true'}});"
        "client.mutate({mutation:gql`mutation UpdateProfile($n:String!)"
        "{ updateProfile(name:$n){ id } }`});")
    assert len(muts)==1 and muts[0].operation_name=="UpdateProfile"
    assert muts[0].root_fields==["updateProfile"]
    assert "Apollo-Require-Preflight" in muts[0].effective_headers
    assert "csrf-graphql-mutation-no-custom-header" not in \
        [x.id for x in found]

def test_graphql_cross_origin_excluded_external_and_html_included():
    muts, _=_graphql(
        "fetch('https://api.other.example/graphql',{method:'POST',"
        "body:JSON.stringify({query:'mutation X { doThing }'})})")
    assert muts==[]  # cross-origin endpoint: out of scope
    muts=discover_graphql_mutations(
        '<script src="/app.js"></script>', "https://x.example/p",
        scripts=[{"url":"https://x.example/app.js",
                  "content":"fetch('/graphql',{method:'POST',body:"
                            "JSON.stringify({query:'mutation { "
                            "deleteItem { id } }'})})"}])
    assert len(muts)==1 and muts[0].operation_name==""
    assert muts[0].root_fields==["deleteItem"]
    assert "anonymous" in muts[0].label
    muts=discover_graphql_mutations(
        '<form action="/graphql" method="POST">'
        '<input type="hidden" name="query" '
        'value="mutation Wipe { wipeAll }"></form>'
        '<script type="application/graphql">'
        'mutation Purge { purgeCache }</script>',
        "https://x.example/p")
    assert {m.operation_name for m in muts}=={"Wipe","Purge"}

def test_graphql_get_and_simple_content_type_escalate():
    muts, found=_graphql(
        "fetch('/graphql?query=mutation%20Delete%20{deleteItem}')")
    # URL-encoded operation text is not decoded; use a plain GET call site:
    muts, found=_graphql(
        "fetch('/graphql',{method:'GET',headers:{},"
        "body:'mutation Delete { deleteItem }'})")
    get=[x for x in found if x.id=="csrf-graphql-mutation-via-get"]
    assert get and get[0].severity=="medium"
    muts, found=_graphql(
        "fetch('/graphql',{method:'POST',headers:"
        "{'Content-Type':'text/plain'},"
        "body:JSON.stringify({query:'mutation Pay { pay }'})})")
    f=[x for x in found
       if x.id=="csrf-graphql-mutation-no-custom-header"][0]
    assert f.severity=="medium" and "text/plain" in f.detail

def test_global_custom_headers_mitigate_only_their_client():
    html='<script src="/a.js"></script>'
    scripts=[
        {"url":"https://x.example/a.js",
         "content":"axios.interceptors.request.use(c=>{"
                   "c.headers['X-CSRF-Token']=tok;return c});"},
        {"url":"https://x.example/b.js",
         "content":"axios.post('/api/transfer',{amount:1});"
                   "fetch('/api/notes',{method:'POST',headers:"
                   "{'Content-Type':'text/plain'},body:'{}'});"}]
    headers=discover_custom_headers(html, "https://x.example/p", scripts)
    assert {"name":"X-CSRF-Token","client":"axios"} in headers["global"]
    eps=discover_json_endpoints(html, "https://x.example/p", scripts)
    by_url={e.url:e for e in eps}
    assert by_url["https://x.example/api/transfer"].global_headers==\
        ["X-CSRF-Token"]
    assert by_url["https://x.example/api/notes"].global_headers==[]
    found=analyze_json_endpoints(eps, "https://x.example/p")
    mit=[x for x in found if x.id=="csrf-json-custom-header-mitigation"]
    assert len(mit)==1 and "globally for axios" in mit[0].detail
    assert "does not prove the server checks it" in mit[0].detail
    # The fetch endpoint is still flagged: axios headers do not cross over.
    assert any(x.id=="csrf-json-simple-content-type"
               and x.action.endswith("/api/notes") for x in found)
    assert is_custom_header("X-Requested-With")
    assert is_custom_header("Apollo-Require-Preflight")
    assert not is_custom_header("Content-Type")
    assert is_csrf_header("X-CSRF-Token") and is_csrf_header("X-XSRF-TOKEN")
    assert not is_csrf_header("X-Api-Version")

def test_call_site_header_does_not_mitigate_other_endpoints():
    eps, found=_json_ids(
        "fetch('/api/a',{method:'POST',headers:"
        "{'X-Requested-With':'XMLHttpRequest','Content-Type':'text/plain'},"
        "body:'{}'});"
        "fetch('/api/b',{method:'POST',headers:"
        "{'Content-Type':'text/plain'},body:'{}'});")
    found_objs=analyze_json_endpoints(eps)
    mit=[x for x in found_objs
         if x.id=="csrf-json-custom-header-mitigation"]
    assert len(mit)==1 and mit[0].action.endswith("/api/a")
    assert "X-Requested-With" in mit[0].detail
    assert any(x.id=="csrf-json-simple-content-type"
               and x.action.endswith("/api/b") for x in found_objs)

def _finding(fid, sev, action, title=None):
    return {"id":fid,"title":title or fid,"severity":sev,
            "page_url":"https://x.example/","action":action,
            "detail":"d","recommendation":"r","poc":""}

def test_diff_new_fixed_remaining_and_severity_change():
    previous=[_finding("a","high","https://x.example/a"),
              _finding("b","low","https://x.example/b"),
              _finding("c","medium","https://x.example/c"),
              _finding("dup","info","https://x.example/d"),
              _finding("dup","info","https://x.example/d")]
    current=[_finding("a","critical","https://x.example/a"),  # sev changed
             _finding("c","medium","https://x.example/c"),
             _finding("dup","info","https://x.example/d"),
             _finding("e","high","https://x.example/e")]     # new
    diff=diff_reports(previous, current)
    assert diff["summary"]=={"new":1,"fixed":2,"remaining":3}
    assert [e["id"] for e in diff["new"]]==["e"]
    assert {e["id"] for e in diff["fixed"]}=={"b","dup"}
    changed=[e for e in diff["remaining"] if e["id"]=="a"][0]
    assert changed["severity"]=="critical"
    assert changed["previous_severity"]=="high"
    assert diff_should_fail(diff, "high")
    assert not diff_should_fail(diff, "critical")
    assert diff_should_fail(diff, "info")
    text=format_diff(diff)
    assert "1 new, 2 fixed, 3 remaining" in text and "was HIGH" in text
    empty=diff_reports([], [])
    assert empty["summary"]=={"new":0,"fixed":0,"remaining":0}
    assert not diff_should_fail(empty, "info")

def test_diff_cli_exit_codes_and_json(tmp_path=None):
    tmp=_tmpdir(tmp_path)
    forms, findings=analyze_pages(DEMO_PAGES)
    previous=_json.loads(to_json(forms, findings, "demo"))
    exact=tmp/"exact.json"; exact.write_text(_json.dumps(previous))
    out=io.StringIO()
    with contextlib.redirect_stdout(out):
        assert main(["demo","--diff",str(exact)])==0
    assert "0 new, 0 fixed" in out.getvalue()
    # Everything new (empty previous): new critical/high -> exit 1.
    empty=tmp/"empty.json"; empty.write_text('{"findings": []}')
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        assert main(["demo","--diff",str(empty)])==1
    # Only a new high finding: default gate (high) fails,
    # --diff-fail-on critical passes.
    trimmed=dict(previous)
    trimmed["findings"]=[f for f in previous["findings"]
                         if f["id"]!="csrf-get-state-change"]
    trimmed_path=tmp/"trimmed.json"
    trimmed_path.write_text(_json.dumps(trimmed))
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        assert main(["demo","--diff",str(trimmed_path)])==1
        assert main(["demo","--diff",str(trimmed_path),
                     "--diff-fail-on","critical"])==0
    # Diff is embedded in a new JSON report.
    new_json=tmp/"new.json"
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["demo","--diff",str(trimmed_path),
                     "--diff-fail-on","critical",
                     "--json",str(new_json)])==0
    embedded=_json.loads(new_json.read_text())["diff"]
    assert embedded["summary"]["new"]==1
    assert embedded["new"][0]["id"]=="csrf-get-state-change"
    # Bad previous reports are usage errors, before any output report.
    bad=tmp/"bad.json"; bad.write_text("not json")
    wrong=tmp/"wrong.json"; wrong.write_text('{"x": 1}')
    err=io.StringIO()
    with contextlib.redirect_stderr(err):
        assert main(["demo","--diff",str(bad)])==2
        assert main(["demo","--diff",str(wrong)])==2
        assert main(["demo","--diff",str(tmp/"missing.json")])==2
    assert "previous report" in err.getvalue()
    try:
        load_previous_findings(str(bad)); assert False
    except ValueError:
        pass

def test_demo_includes_graphql_and_mitigation_signals():
    _, found=analyze_pages(DEMO_PAGES)
    ids=[x.id for x in found]
    assert "csrf-graphql-mutation-no-custom-header" in ids
    assert "csrf-graphql-mutations-discovered" in ids
    assert "csrf-json-custom-header-mitigation" in ids
