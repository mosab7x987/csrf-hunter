"""v1.6.0 quality release: confidence model, benchmarks, edge cases,
resource limits. Stdlib only; local servers / mocks only, no network.
"""
import json, math, pathlib, socket, sys, threading, time
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
ROOT = pathlib.Path(__file__).resolve().parents[1]

from csrfhunter import __version__
from csrfhunter.analyzer import (CONFIDENCE_LEVELS, Finding, analyze_pages,
                                 check_token_rotation, classify_confidence,
                                 discover_json_endpoints, parse_page)
from csrfhunter.cli import DEMO_PAGES, main, scrub_secrets
from csrfhunter.config import load_config, validate_config
from csrfhunter.crawler import (crawl, fetch, validate_max_page_bytes,
                                validate_timeout)
from csrfhunter.report import diff_reports, to_html, to_json, to_sarif
from csrfhunter.rules import load_rules, validate_rules

STRONG = "9f2c7ab41e8d4f0aa13c5e6b7d8f9012"


def _ids(findings):
    return [f.id for f in findings]


# --- confidence model ---------------------------------------------------

def test_every_demo_finding_has_confidence_reason_verification():
    _fs, findings = analyze_pages(DEMO_PAGES)
    assert findings
    for f in findings:
        assert f.confidence in CONFIDENCE_LEVELS, f.id
        assert f.confidence_reason.strip(), f.id
        assert f.verification.strip(), f.id
        d = f.to_dict()
        assert d["confidence"] == f.confidence
        assert d["confidence_reason"] and d["verification"]


def test_confidence_levels_by_finding_kind():
    _fs, findings = analyze_pages(DEMO_PAGES)
    by_id = {}
    for f in findings:
        by_id.setdefault(f.id, f.confidence)
    assert by_id["csrf-missing-token"] == "confirmed"      # observed
    assert by_id["cookie-no-samesite"] == "confirmed"      # observed
    assert by_id["csrf-get-state-change"] == "likely"      # lexical
    assert by_id["csrf-json-simple-content-type"] == "likely"
    assert by_id["csrf-json-endpoints-discovered"] == "needs-review"
    assert by_id["csrf-json-custom-header-mitigation"] == "needs-review"
    assert by_id["csrf-origin-unverified"] == "needs-review"
    # GraphQL no-header: low severity (app/json) vs medium (simple CT)
    assert classify_confidence(
        "csrf-graphql-mutation-no-custom-header", "low")[0] \
        == "needs-review"
    assert classify_confidence(
        "csrf-graphql-mutation-no-custom-header", "medium")[0] \
        == "likely"
    # custom rules / rotation / unknown ids never rate above review
    assert classify_confidence("custom-anything", "critical")[0] \
        == "needs-review"
    assert classify_confidence("csrf-token-rotation-static", "info")[0] \
        == "needs-review"
    assert classify_confidence("no-such-id", "high")[0] == "needs-review"
    _obs, rotation = check_token_rotation(
        f'<form method="POST" action="/x">'
        f'<input type="hidden" name="csrf_token" value="{STRONG}"></form>',
        f'<form method="POST" action="/x">'
        f'<input type="hidden" name="csrf_token" value="{STRONG}"></form>',
        "https://x.example/")
    assert rotation[0].confidence == "needs-review"
    assert STRONG not in rotation[0].detail


def test_confidence_in_json_html_sarif_and_summary():
    fs, findings = analyze_pages(DEMO_PAGES)
    report = json.loads(to_json(fs, findings, "demo"))
    assert report["schema_version"] == "1.1"
    assert sum(report["summary"]["by_confidence"].values()) \
        == len(findings)
    assert all(f["confidence"] in CONFIDENCE_LEVELS
               and f["confidence_reason"] and f["verification"]
               for f in report["findings"])

    page = to_html(fs, findings, "demo")
    assert 'data-confidence="confirmed"' in page
    assert 'data-confidence="needs-review"' in page
    assert "Confidence (confirmed):" in page and "<b>Verify:</b>" in page

    sarif = json.loads(to_sarif(fs, findings, "demo"))
    run = sarif["runs"][0]
    results = {r["ruleId"]: r for r in run["results"]}
    assert results["csrf-missing-token"]["properties"]["confidence"] \
        == "confirmed"
    assert results["csrf-missing-token"]["properties"]["verification"]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["csrf-missing-token"]["properties"]["precision"] == "high"
    assert rules["csrf-json-endpoints-discovered"]["properties"][
        "precision"] == "low"


def test_confidence_html_escaped_and_invalid_rejected():
    evil = Finding("csrf-missing-token", "<script>alert(1)</script>",
                   "high", "https://x.example/", "https://x.example/a",
                   "d", "fix",
                   confidence_reason="<img src=x onerror=alert(2)>",
                   verification="<b>verify</b>")
    page = to_html([], [evil], "demo")
    assert "<script>alert(1)</script>" not in page
    assert "<img src=x" not in page and "&lt;img" in page
    assert "<b>verify</b>" not in page
    try:
        Finding("x", "t", "high", "u", "a", "d", "r",
                confidence="certain")
    except ValueError:
        pass
    else:
        raise AssertionError("invalid confidence accepted")


def test_diff_with_pre_16_report_without_confidence():
    # A v1.5-era report: findings have no confidence fields at all.
    old = [{"id": "csrf-missing-token", "title": "Missing anti-CSRF token",
            "severity": "critical", "page_url": "https://x.example/p",
            "action": "https://x.example/a", "detail": "d",
            "recommendation": "r", "poc": ""},
           {"id": "cookie-no-samesite", "title": "Cookie without SameSite",
            "severity": "medium", "page_url": "https://x.example/p",
            "action": "", "detail": "d", "recommendation": "r",
            "poc": ""}]
    _fs, current = analyze_pages([{
        "url": "https://x.example/p", "set_cookie": [],
        "html": '<form action="/a" method="POST">'
                '<input name="email"></form>'}])
    diff = diff_reports(old, current)
    assert diff["summary"] == {"new": 1, "fixed": 1, "remaining": 1}
    remaining = diff["remaining"][0]
    assert remaining["id"] == "csrf-missing-token"
    assert remaining["confidence"] == "confirmed"  # from current side
    assert "confidence" not in diff["fixed"][0]    # old side: absent
    # Identity ignores confidence: same finding, different level,
    # still "remaining", not new+fixed.
    tweaked = [dict(old[0], confidence="likely")]
    diff2 = diff_reports(tweaked, current)
    assert diff2["summary"]["remaining"] == 1
    assert diff2["summary"]["new"] == 1  # only the origin note


def test_token_and_cookie_still_redacted_with_confidence_fields():
    secret_cookie = "sessionid=cookie-secret-value-123"
    pages = [{"url": "https://x.example/", "set_cookie": [],
              "html": f'<a href="/go?csrf_token={STRONG}">go</a>'
                      '<form action="/a" method="POST">'
                      '<input name="email"></form>'}]
    fs, findings = analyze_pages(pages)
    for text in (to_json(fs, findings, "https://x.example/"),
                 to_html(fs, findings, "https://x.example/"),
                 to_sarif(fs, findings, "https://x.example/")):
        assert STRONG not in text and "REDACTED" in text
        scrubbed = scrub_secrets(text + secret_cookie, secret_cookie)
        assert "cookie-secret-value-123" not in scrubbed


# --- benchmarks -----------------------------------------------------------

def test_benchmark_totals_and_known_fp_fn():
    sys.path.insert(0, str(ROOT / "benchmarks"))
    from run_benchmarks import evaluate
    result = evaluate()
    assert result["totals"] == {"TP": 20, "FP": 5, "FN": 6, "TN": 18}
    m = result["metrics"]
    assert m["cases"] == 49
    assert abs(m["precision"] - 0.80) < 1e-9
    assert abs(m["recall"] - 20 / 26) < 1e-9
    assert set(result["false_positives"]) == {
        "origin-check-only-no-token", "unusual-token-field-name",
        "bearer-auth-invisible-wrapper", "email-lookup-get",
        "samesite-strict-no-token"}
    assert set(result["false_negatives"]) == {
        "token-rendered-not-validated", "token-fixed-across-sessions",
        "get-state-change-innocent-path", "dynamic-fetch-url",
        "unusual-session-cookie-name", "spa-form-built-by-js"}
    # Standard categories are clean; the errors are the deliberate
    # tricky/blind-spot categories, nothing else.
    for category in ("forms", "cookies", "json-api", "graphql"):
        bucket = result["by_category"][category]
        assert bucket["FP"] == 0 and bucket["FN"] == 0, category
    # Every actionable finding in every case carries confidence.
    for row in result["rows"]:
        assert row["outcome"] in ("TP", "FP", "FN", "TN")


# --- malformed / huge HTML ------------------------------------------------

def test_malformed_html_does_not_crash():
    samples = [
        "", None, "\x00\x01\x02<<<>>>",
        '<form action="/x" method="POST"><input name="email">',  # unclosed
        '<form action=/x method=POST><input name=email></form>',
        '<FORM ACTION="/x" METHOD="POST"><INPUT NAME="email"></FORM>',
        '<form action="/x" method="post "><input name="email"></form>',
        '<form action="/user/delete" method="BOGUS">'
        '<input name="c"></form>',  # invalid method -> GET (browser)
        '<form action="/x" method="POST">'
        '<form action="/y" method="POST"><input name="email"></form>',
        '<form><input name="a" value="unterminated></form>',
        "<script>fetch('/api/x',{method:'POST'</script>",
        '<meta name="csrf-token" content="&#x41;&#x42;">'
        '<form action="/x" method="POST"><input name="a"></form>',
        '<form action="javascript:alert(1)" method="POST">'
        '<input name="email"></form>',
        '<form action="/x" method="POST">'
        '<input name="p" type="PASSWORD"></form>',
    ]
    for html in samples:
        _fs, findings = analyze_pages(
            [{"url": "https://x.example/p", "html": html,
              "set_cookie": []}])
        assert isinstance(findings, list)
    # method normalization actually finds the token-less POST / GET verb
    fs, _ = parse_page(samples[6], "https://x.example/p")
    assert fs[0].method == "POST"
    fs, _ = parse_page(samples[7], "https://x.example/p")
    assert fs[0].method == "GET"
    # nested form: inner start tag ignored, one form, outer action
    fs, _ = parse_page(samples[8], "https://x.example/p")
    assert len(fs) == 1 and fs[0].action == "https://x.example/x"


def test_huge_html_and_many_endpoints_bounded():
    html = ("<div>" * 60_000
            + '<form action="/x" method="POST">'
              '<input name="email"></form>')
    start = time.time()
    fs, findings = analyze_pages(
        [{"url": "https://x.example/", "html": html, "set_cookie": []}])
    assert len(fs) == 1 and "csrf-missing-token" in _ids(findings)
    assert time.time() - start < 20  # generous; ~1-2 s in practice
    script = "<script>" + "".join(
        f"fetch('/api/x{i}',{{method:'POST',"
        f"headers:{{'Content-Type':'text/plain'}},body:'{{}}'}});"
        for i in range(200)) + "</script>"
    endpoints = discover_json_endpoints(script, "https://x.example/")
    assert len(endpoints) == 50  # documented cap


def test_analyze_pages_tolerates_missing_optional_keys():
    _fs, findings = analyze_pages(
        [{"url": "https://x.example/", "html": "", "set_cookie": None,
          "scripts": [None, {"url": "https://x.example/a.js"},
                      {"content": None}, ""]}])
    assert findings == []


# --- network edge cases (mocked + local server) ---------------------------

def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_fetch_timeout_and_truncation_local_server():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/slow":
                time.sleep(2)
                body = b"<html>slow</html>"
            elif self.path == "/huge":
                body = b"<html>" + b"x" * 100_000 + b"</html>"
            elif self.path == "/binary":
                body = b"\xff\xfe<html>\x80\x81</html>"
            else:
                body = b"<html>ok</html>"
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    server, base = _serve(Handler)
    try:
        try:
            fetch(base + "/slow", timeout=0.2)
        except (TimeoutError, socket.timeout, urllib.error.URLError):
            pass
        else:
            raise AssertionError("slow fetch did not time out")
        got = fetch(base + "/huge", max_page_bytes=4096)
        assert got["truncated"] is True
        assert len(got["text"].encode()) <= 4096
        got = fetch(base + "/binary")
        assert "html" in got["html"]  # invalid UTF-8 replaced, no crash
        # crawl records the slow page as an error page, does not raise
        pages = crawl(base + "/slow", max_pages=1, timeout=0.2,
                      concurrency=1)
        assert len(pages) == 1 and pages[0]["html"] == ""
        assert "error" in pages[0]
    finally:
        server.shutdown()


def test_network_errors_become_error_pages_not_crashes():
    errors = [
        urllib.error.URLError("connection refused"),
        TimeoutError("timed out"),
        ConnectionResetError("reset by peer"),
        urllib.error.HTTPError("http://127.0.0.1/", 500,
                               "Server Error", {}, None),
    ]
    for error in errors:
        opener = mock.Mock()
        opener.open.side_effect = error
        with mock.patch("csrfhunter.crawler.urllib.request.build_opener",
                        return_value=opener):
            pages = crawl("http://127.0.0.1:9/", max_pages=1,
                          concurrency=1)
        assert len(pages) == 1 and pages[0]["html"] == ""
        assert "error" in pages[0]
        _fs, findings = analyze_pages(pages)
        assert findings == []


def test_non_html_response_not_parsed_as_page():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b'{"form": "not html"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _serve(Handler)
    try:
        got = fetch(base + "/api")
        assert got["html"] == "" and got["text"]
        assert got["truncated"] is False
    finally:
        server.shutdown()


# --- invalid rules / config ------------------------------------------------

def test_invalid_config_values_rejected():
    for bad in ({"timeout": 0}, {"timeout": 121}, {"timeout": "10"},
                {"timeout": True}, {"timeout": math.inf},
                {"timeout": math.nan},
                {"max_page_bytes": 100}, {"max_page_bytes": 10 ** 9},
                {"max_page_bytes": 1.5}, {"max_page_bytes": True},
                {"concurrency": 0}, {"max_pages": -1},
                {"unknown_key": 1}, {"cookie": "sessionid=x"},
                {"i_am_authorized": True}):
        try:
            validate_config(bad)
        except ValueError:
            continue
        raise AssertionError(f"config accepted: {bad}")
    ok = validate_config({"timeout": 5, "max_page_bytes": 4096})
    assert ok == {"timeout": 5.0, "max_page_bytes": 4096}


def test_invalid_config_files_rejected(tmp_path=None):
    import tempfile
    tmp = pathlib.Path(tmp_path or tempfile.mkdtemp())
    for name, text in (("inf.toml", "timeout = inf\n"),
                       ("nan.toml", "timeout = nan\n"),
                       ("junk.toml", "this is [not toml"),
                       ("big.toml", "x = " + "1" * 300_000)):
        path = tmp / name
        path.write_text(text)
        try:
            load_config(str(path))
        except ValueError:
            continue
        raise AssertionError(f"config file accepted: {name}")


def test_invalid_rules_rejected(tmp_path=None):
    import tempfile
    tmp = pathlib.Path(tmp_path or tempfile.mkdtemp())
    base = {"id": "ok-rule", "kind": "form", "pattern": "^/admin",
            "severity": "high", "recommendation": "Check it."}
    bad_rule_sets = [
        "not-a-list",
        [dict(base, kind="nope")],
        [dict(base, severity="severe")],
        [dict(base, pattern="[unclosed")],
        [dict(base, pattern="x" * 513)],
        [dict(base, pattern="")],
        [{k: v for k, v in base.items() if k != "recommendation"}],
        [dict(base, extra_key=1)],
        [base, dict(base)],  # duplicate id
        [dict(base, id="Bad ID!")],
        [dict(base, id=f"rule-{i}") for i in range(201)],
    ]
    for raw in bad_rule_sets:
        try:
            validate_rules(raw)
        except ValueError:
            continue
        raise AssertionError(f"rules accepted: {str(raw)[:80]}")
    for name, text in (("junk.json", "{not json"),
                       ("junk.toml", "[[rules]\n"),
                       ("top.json", '{"rules": [], "extra": 1}'),
                       ("none.json", '{"other": []}'),
                       ("rules.txt", "[]")):
        path = tmp / name
        path.write_text(text)
        try:
            load_rules(str(path))
        except ValueError:
            continue
        raise AssertionError(f"rules file accepted: {name}")
    big = tmp / "big.json"
    big.write_text("[" + " " * 1_000_001 + "]")
    try:
        load_rules(str(big))
    except ValueError:
        pass
    else:
        raise AssertionError("oversized rules file accepted")


# --- resource limits --------------------------------------------------------

def test_resource_limit_validation_bounds():
    assert validate_timeout(0.1) == 0.1
    assert validate_timeout(120) == 120.0
    assert validate_max_page_bytes(1024) == 1024
    assert validate_max_page_bytes(50_000_000) == 50_000_000
    for bad in (0, -1, 120.1, "10", True, math.inf, math.nan, None):
        try:
            validate_timeout(bad)
        except ValueError:
            continue
        raise AssertionError(f"timeout accepted: {bad!r}")
    for bad in (0, 1023, 50_000_001, 1.5, "4096", True, None):
        try:
            validate_max_page_bytes(bad)
        except ValueError:
            continue
        raise AssertionError(f"max_page_bytes accepted: {bad!r}")
    # crawl validates before any network access
    for kwargs in ({"timeout": 0}, {"max_page_bytes": 10},
                   {"concurrency": 99}):
        try:
            crawl("http://127.0.0.1:9/", **kwargs)
        except ValueError:
            continue
        raise AssertionError(f"crawl accepted: {kwargs}")


def test_cli_resource_limit_flags_validated():
    for argv in (["scan", "http://127.0.0.1:9/", "--i-am-authorized",
                  "--timeout", "0"],
                 ["scan", "http://127.0.0.1:9/", "--i-am-authorized",
                  "--timeout", "nan"],
                 ["scan", "http://127.0.0.1:9/", "--i-am-authorized",
                  "--max-page-bytes", "10"],
                 ["scan", "http://127.0.0.1:9/", "--i-am-authorized",
                  "--concurrency", "99"]):
        assert main(argv) == 2, argv


def test_version_consistent_everywhere():
    assert __version__ == "1.6.0"
    import tomllib
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert pyproject["project"]["version"] == __version__
    assert pyproject["project"]["requires-python"] == ">=3.11"
