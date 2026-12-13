"""Terminal, JSON, SARIF and dark HTML reports."""
import hashlib, html as _h, json, re
from collections import Counter
from . import __version__
from .analyzer import (SEVERITY_ORDER, meets_severity_threshold,
                       redact_url_tokens, score)

def should_fail(findings, threshold):
    """CI gate: True if any finding is at `threshold` severity or higher."""
    if not threshold:
        return False
    return meets_severity_threshold(findings, threshold)

def summary(forms, findings):
    s,g=score(findings)
    counts={}; confidence={}
    for f in findings:
        counts[f.severity]=counts.get(f.severity,0)+1
        level=getattr(f,"confidence","") or "needs-review"
        confidence[level]=confidence.get(level,0)+1
    return {"forms":len(forms),"findings":len(findings),"by_severity":counts,
            "by_confidence":confidence,"score":s,"grade":g}

def terminal(forms, findings, target):
    sm=summary(forms,findings)
    lines=[f"Target {target}",f"Forms analyzed {sm['forms']}  Findings {sm['findings']}  "
           f"Score {sm['score']}/100  Grade {sm['grade']}",""]
    for f in findings:
        lines.append(f"[{f.severity.upper():8}] {f.title} — {f.action or f.page_url}")
        lines.append(f"           {f.detail}")
        lines.append(f"           Confidence: {getattr(f,'confidence','needs-review')}"
                     f" — {getattr(f,'confidence_reason','')}")
        lines.append(f"           Verify: {getattr(f,'verification','')}")
        lines.append(f"           Fix: {f.recommendation}")
    if not findings: lines.append("No CSRF issues found. Nice work.")
    return "\n".join(lines)

# Version of the JSON report structure itself (not the tool version).
# Bump the major part on breaking field changes, the minor part on
# additive ones, so consumers can gate on it. 1.1 (v1.6.0) added the
# per-finding confidence/confidence_reason/verification fields and
# summary.by_confidence; 1.0 reports remain valid diff inputs.
SCHEMA_VERSION="1.1"

def to_json(forms, findings, target, diff=None):
    report={"tool":"CSRF Hunter","version":__version__,
            "schema_version":SCHEMA_VERSION,
            "target":redact_url_tokens(target),
            "summary":summary(forms,findings),
            "findings":[f.to_dict() for f in findings]}
    if diff is not None:
        report["diff"]=diff
    return json.dumps(report,indent=2)

# --- diff against a previous JSON report -----------------------------------
#
# A finding's identity is (id, page_url, action, title): stable across
# runs of the same target, and token values never appear in it (URLs are
# redacted in findings). Severity is deliberately not part of the key, so
# a finding whose severity changed is "remaining" with the change noted,
# not one fixed + one new. Duplicates are matched as a multiset.

def _finding_dict(f):
    return f.to_dict() if hasattr(f, "to_dict") else dict(f)

def _finding_key(d):
    return (d.get("id",""), redact_url_tokens(d.get("page_url","")),
            redact_url_tokens(d.get("action","")), d.get("title",""))

def _diff_entry(d, previous_severity=None):
    entry={"id":d.get("id",""),"title":d.get("title",""),
           "severity":d.get("severity",""),
           "page_url":redact_url_tokens(d.get("page_url","")),
           "action":redact_url_tokens(d.get("action",""))}
    if d.get("confidence"):
        entry["confidence"]=d["confidence"]
    if previous_severity is not None \
            and previous_severity!=entry["severity"]:
        entry["previous_severity"]=previous_severity
    return entry

def diff_reports(previous_findings, current_findings):
    """Compare current findings against a previous report's findings.

    Both sides accept Finding objects or plain dicts (as in a saved JSON
    report). Returns {"new": [...], "fixed": [...], "remaining": [...],
    "summary": {"new": n, "fixed": n, "remaining": n}} where entries are
    {id, title, severity, page_url, action} (plus previous_severity on a
    remaining finding whose severity changed). Lists are sorted by
    severity, highest first.
    """
    previous=[_finding_dict(f) for f in previous_findings or []]
    current=[_finding_dict(f) for f in current_findings or []]
    prev_by_key={}
    for d in previous:
        prev_by_key.setdefault(_finding_key(d), []).append(d)
    new=[]; remaining=[]
    for d in current:
        bucket=prev_by_key.get(_finding_key(d))
        if bucket:
            remaining.append(_diff_entry(d, bucket.pop(0).get("severity","")))
        else:
            new.append(_diff_entry(d))
    fixed=[_diff_entry(d) for bucket in prev_by_key.values() for d in bucket]
    def by_severity(entries):
        return sorted(entries, key=lambda e: (
            SEVERITY_ORDER.get(e["severity"], len(SEVERITY_ORDER)),
            e["id"], e["action"], e["title"]))
    new, fixed, remaining=by_severity(new), by_severity(fixed), \
        by_severity(remaining)
    return {"new":new, "fixed":fixed, "remaining":remaining,
            "summary":{"new":len(new), "fixed":len(fixed),
                       "remaining":len(remaining)}}

def diff_should_fail(diff, threshold="high"):
    """True if any *new* finding is at `threshold` severity or higher."""
    if not diff or not threshold:
        return False
    if threshold not in SEVERITY_ORDER:
        raise ValueError(f"unknown severity: {threshold!r}")
    limit=SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER.get(e.get("severity"),
                                  len(SEVERITY_ORDER))<=limit
               for e in diff.get("new", []))

def load_previous_findings(path):
    """Findings list from a previous `--json` report file.

    Raises ValueError with a secret-free message on any problem.
    """
    try:
        with open(path) as fh:
            data=json.load(fh)
    except OSError as e:
        raise ValueError(f"could not read previous report '{path}': "
                         f"{e.strerror or e}") from None
    except json.JSONDecodeError as e:
        raise ValueError(f"previous report '{path}' is not valid JSON "
                         f"(line {e.lineno}, column {e.colno})") from None
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"previous report '{path}' has no 'findings' list; "
                         "expected a CSRF Hunter --json report")
    findings=[]
    for item in data["findings"]:
        if not isinstance(item, dict) or not item.get("id"):
            raise ValueError(f"previous report '{path}' contains a finding "
                             "without an 'id'; expected a CSRF Hunter "
                             "--json report")
        findings.append(item)
    return findings

def format_diff(diff, limit=50):
    """Human-readable new/fixed/remaining section for the terminal."""
    sm=diff["summary"]
    lines=[f"Diff vs previous report: {sm['new']} new, {sm['fixed']} fixed, "
           f"{sm['remaining']} remaining"]
    for label, key in (("New", "new"), ("Fixed", "fixed"),
                       ("Remaining", "remaining")):
        entries=diff[key]
        if not entries:
            continue
        lines.append(f"{label}:")
        for e in entries[:limit]:
            sev=e["severity"].upper() or "?"
            change=(f" (was {e['previous_severity'].upper()})"
                    if e.get("previous_severity") else "")
            lines.append(f"  [{sev:8}] {e['title']}{change} — "
                         f"{e['action'] or e['page_url']}")
        if len(entries)>limit:
            lines.append(f"  …and {len(entries)-limit} more")
    return "\n".join(lines)

_SARIF_LEVEL={"critical":"error","high":"error","medium":"warning",
              "low":"note","info":"note"}
# SARIF rule precision from the finding confidence model: confirmed
# conditions are high-precision, needs-review prompts are low.
_SARIF_PRECISION={"confirmed":"high","likely":"medium",
                  "needs-review":"low"}

def to_sarif(forms, findings, target):
    """SARIF 2.1.0 log for CI/code-scanning upload.

    One rule per finding id, one result per finding. Locations are the
    (token-redacted) action/page URLs; there is no source file or line
    for a crawled page, so no region is emitted. Severity is preserved
    in result properties because SARIF levels are coarser.
    """
    rules={}; results=[]
    for f in findings:
        level=_SARIF_LEVEL.get(f.severity,"note")
        if f.id not in rules:
            rules[f.id]={
                "id":f.id,
                "name":"".join(p.capitalize() for p in re.split(r"[^a-z0-9]+", f.id) if p),
                "shortDescription":{"text":f.title},
                "fullDescription":{"text":f.detail},
                "help":{"text":f.recommendation},
                "defaultConfiguration":{"level":level},
                "properties":{"tags":["security","csrf"],
                              "severity":f.severity,
                              "confidence":getattr(f,"confidence","needs-review"),
                              "precision":_SARIF_PRECISION.get(
                                  getattr(f,"confidence",""),"low")},
            }
        uri=redact_url_tokens(f.action or f.page_url or target)
        fingerprint=hashlib.sha256(
            f"{f.id}|{uri}|{f.title}".encode()).hexdigest()
        results.append({
            "ruleId":f.id,
            "level":level,
            "message":{"text":f"{f.title}: {f.detail}"},
            "locations":[{"physicalLocation":{
                "artifactLocation":{"uri":uri}}}],
            "partialFingerprints":{"csrfHunter/v1":fingerprint},
            "properties":{"severity":f.severity,
                          "confidence":getattr(f,"confidence","needs-review"),
                          "confidenceReason":getattr(f,"confidence_reason",""),
                          "verification":getattr(f,"verification",""),
                          "recommendation":f.recommendation,
                          "pageUrl":redact_url_tokens(f.page_url)},
        })
    log={
        "$schema":"https://json.schemastore.org/sarif-2.1.0.json",
        "version":"2.1.0",
        "runs":[{
            "tool":{"driver":{
                "name":"CSRF Hunter",
                "version":__version__,
                "informationUri":"https://github.com/mosab7x987/csrf-hunter",
                "rules":list(rules.values()),
            }},
            "results":results,
            "properties":{"target":redact_url_tokens(target),
                          "summary":summary(forms, findings)},
        }],
    }
    return json.dumps(log, indent=2)

def to_html(forms, findings, target):
    """Standalone interactive HTML report.

    One self-contained file: inline CSS/JS only, no external fonts,
    scripts, images or links are loaded (a CSP meta tag enforces it),
    so it works offline and can be shared as-is. Severity filter
    buttons and a text search filter the finding cards client-side;
    the script only toggles card visibility and never injects finding
    text into the DOM. Every finding field is HTML-escaped, URLs are
    token-redacted, and PoC drafts already carry REDACTED token
    placeholders (see poc.generate_poc). The session cookie is
    additionally scrubbed by the CLI before writing.
    """
    sm = summary(forms, findings)
    colors = {"critical": "#f87171", "high": "#fb923c", "medium": "#facc15",
              "low": "#38bdf8", "info": "#94a3b8"}
    counts = Counter(f.severity for f in findings)
    buttons = ['<button type="button" class="filter active" '
               'data-filter="all" aria-pressed="true">'
               f'All ({len(findings)})</button>']
    for sev in ("critical", "high", "medium", "low", "info"):
        if counts.get(sev):
            buttons.append(
                f'<button type="button" class="filter" data-filter="{sev}" '
                f'aria-pressed="false">{sev.capitalize()} '
                f'({counts[sev]})</button>')
    rows = ""
    for f in findings:
        sev = f.severity if f.severity in colors else "info"
        action = redact_url_tokens(f.action or f.page_url)
        page = redact_url_tokens(f.page_url)
        poc = (f"<details><summary>HTML PoC draft</summary>"
               f"<pre>{_h.escape(f.poc)}</pre></details>") if f.poc else ""
        confidence = getattr(f, "confidence", "") or "needs-review"
        if confidence not in ("confirmed", "likely", "needs-review"):
            confidence = "needs-review"
        reason = getattr(f, "confidence_reason", "") or ""
        verification = getattr(f, "verification", "") or ""
        search_text = " ".join([f.id, f.title, sev, confidence, action,
                                page, f.detail, reason, verification,
                                f.recommendation]).lower()
        rows += f"""<article class="card" data-severity="{sev}" data-confidence="{confidence}" data-search="{_h.escape(search_text, quote=True)}">
        <span class="sev" style="background:{colors[sev]}">{sev.upper()}</span>
        <span class="conf">confidence: {confidence}</span>
        <span class="fid mono">{_h.escape(f.id)}</span>
        <h3>{_h.escape(f.title)}</h3><p class="mono">{_h.escape(action)}</p>
        <p class="mono dim">Page: {_h.escape(page)}</p>
        <p>{_h.escape(f.detail)}</p>
        <p class="dim"><b>Confidence ({confidence}):</b> {_h.escape(reason)}</p>
        <p class="dim"><b>Verify:</b> {_h.escape(verification)}</p>
        <p><b>Fix:</b> {_h.escape(f.recommendation)}</p>{poc}</article>"""
    empty = '<p id="no-findings">No CSRF issues found.</p>' if not findings else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>CSRF Hunter Report</title>
<style>
body{{background:#0f172a;color:#e2e8f0;font-family:system-ui,Arial,sans-serif;margin:40px auto;max-width:900px;padding:0 20px}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:18px;margin:14px 0}}
.sev{{color:#0f172a;font-weight:800;padding:2px 10px;border-radius:999px;font-size:12px}}
.fid{{margin-left:8px;font-size:12px}}
.conf{{margin-left:8px;font-size:12px;border:1px solid #475569;border-radius:999px;padding:2px 10px;color:#cbd5e1}}
.mono{{font-family:ui-monospace,monospace;color:#5eead4;word-break:break-all}}
.dim{{color:#94a3b8;font-size:13px}}
pre{{overflow:auto;background:#020617;padding:12px;border-radius:8px}}
.score{{font-size:56px;font-weight:800;color:#5eead4;margin:8px 0}}
.controls{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:18px 0 6px}}
.filter{{background:#1e293b;color:#e2e8f0;border:1px solid #475569;border-radius:999px;padding:6px 14px;cursor:pointer;font-size:14px}}
.filter.active{{background:#5eead4;color:#0f172a;border-color:#5eead4;font-weight:700}}
#search{{flex:1;min-width:180px;background:#020617;color:#e2e8f0;border:1px solid #475569;border-radius:8px;padding:8px 12px;font-size:14px}}
#visible-count{{color:#94a3b8;font-size:13px}}
</style></head><body>
<h1>CSRF Hunter Report</h1><p class="mono">{_h.escape(redact_url_tokens(target))}</p>
<p class="score">{sm['score']}/100 <small>Grade {_h.escape(str(sm['grade']))}</small></p>
<p>{sm['forms']} forms analyzed &middot; {sm['findings']} findings &middot; CSRF Hunter {_h.escape(__version__)}</p>
<div class="controls" role="group" aria-label="Filter findings by severity">
{''.join(buttons)}
<input id="search" type="search" placeholder="Search findings (title, URL, id, text)..." aria-label="Search findings">
</div>
<p id="visible-count" aria-live="polite"></p>
<main id="findings">{rows}{empty}
<p id="no-matches" hidden>No findings match the current filter/search.</p></main>
<footer><p>Generated by CSRF Hunter &mdash; authorized testing only. Token values and session cookies are redacted from this report.</p></footer>
<script>
(function () {{
  var active = "all";
  var cards = Array.prototype.slice.call(document.querySelectorAll(".card"));
  var buttons = Array.prototype.slice.call(document.querySelectorAll(".filter"));
  var search = document.getElementById("search");
  var count = document.getElementById("visible-count");
  var noMatches = document.getElementById("no-matches");
  function apply() {{
    var q = (search.value || "").trim().toLowerCase();
    var visible = 0;
    cards.forEach(function (card) {{
      var ok = (active === "all" || card.getAttribute("data-severity") === active)
        && (!q || card.getAttribute("data-search").indexOf(q) !== -1);
      card.style.display = ok ? "" : "none";
      if (ok) visible += 1;
    }});
    count.textContent = "Showing " + visible + " of " + cards.length + " findings";
    noMatches.hidden = visible !== 0 || cards.length === 0;
  }}
  buttons.forEach(function (btn) {{
    btn.addEventListener("click", function () {{
      active = btn.getAttribute("data-filter");
      buttons.forEach(function (b) {{
        var on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      }});
      apply();
    }});
  }});
  search.addEventListener("input", apply);
  apply();
}})();
</script></body></html>"""
