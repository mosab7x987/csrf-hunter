"""Terminal, JSON, SARIF and dark HTML reports."""
import hashlib, html as _h, json, re
from . import __version__
from .analyzer import meets_severity_threshold, redact_url_tokens, score

def should_fail(findings, threshold):
    """CI gate: True if any finding is at `threshold` severity or higher."""
    if not threshold:
        return False
    return meets_severity_threshold(findings, threshold)

def summary(forms, findings):
    s,g=score(findings)
    counts={}
    for f in findings: counts[f.severity]=counts.get(f.severity,0)+1
    return {"forms":len(forms),"findings":len(findings),"by_severity":counts,
            "score":s,"grade":g}

def terminal(forms, findings, target):
    sm=summary(forms,findings)
    lines=[f"Target {target}",f"Forms analyzed {sm['forms']}  Findings {sm['findings']}  "
           f"Score {sm['score']}/100  Grade {sm['grade']}",""]
    for f in findings:
        lines.append(f"[{f.severity.upper():8}] {f.title} — {f.action or f.page_url}")
        lines.append(f"           {f.detail}")
        lines.append(f"           Fix: {f.recommendation}")
    if not findings: lines.append("No CSRF issues found. Nice work.")
    return "\n".join(lines)

def to_json(forms, findings, target):
    return json.dumps({"tool":"CSRF Hunter","target":target,
        "summary":summary(forms,findings),
        "findings":[f.to_dict() for f in findings]},indent=2)

_SARIF_LEVEL={"critical":"error","high":"error","medium":"warning",
              "low":"note","info":"note"}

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
                              "precision":"medium"},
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
    sm=summary(forms,findings)
    colors={"critical":"#f87171","high":"#fb923c","medium":"#facc15","low":"#38bdf8","info":"#94a3b8"}
    rows=""
    for f in findings:
        poc=f"<details><summary>HTML PoC</summary><pre>{_h.escape(f.poc)}</pre></details>" if f.poc else ""
        rows+=f"""<div class="card"><span class="sev" style="background:{colors.get(f.severity,'#888')}">{f.severity.upper()}</span>
        <h3>{_h.escape(f.title)}</h3><p class="mono">{_h.escape(f.action or f.page_url)}</p>
        <p>{_h.escape(f.detail)}</p><p><b>Fix:</b> {_h.escape(f.recommendation)}</p>{poc}</div>"""
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>CSRF Hunter Report</title>
<style>body{{background:#0f172a;color:#e2e8f0;font-family:system-ui,Arial;margin:40px auto;max-width:900px;padding:0 20px}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:18px;margin:14px 0}}
.sev{{color:#0f172a;font-weight:800;padding:2px 10px;border-radius:999px;font-size:12px}}
.mono{{font-family:monospace;color:#5eead4;word-break:break-all}}pre{{overflow:auto;background:#020617;padding:12px;border-radius:8px}}
.score{{font-size:56px;font-weight:800;color:#5eead4}}</style></head><body>
<h1>🎯 CSRF Hunter Report</h1><p class="mono">{_h.escape(target)}</p>
<p class="score">{sm['score']}/100 <small>Grade {sm['grade']}</small></p>
<p>{sm['forms']} forms analyzed · {sm['findings']} findings</p>{rows or '<p>No issues found.</p>'}
<footer><p>Generated by CSRF Hunter — authorized testing only.</p></footer></body></html>"""
