"""Operator-defined custom detection rules (JSON or TOML, data only).

A rules file is parsed with ``json`` / ``tomllib`` and strictly
validated; nothing in it is ever executed, imported or evaluated.
Each rule is a regular-expression pattern matched against one kind of
signal already collected by the analyzer:

- ``token_name``     -- a form-field or <meta> name (values are never
                        read into a finding, only the name is reported)
- ``form``           -- a form's action path (query string excluded, so
                        token values in URLs cannot leak through a match)
- ``sensitive_path`` -- a page URL path, form action path or link path

A match becomes a normal Finding with id ``custom-<rule id>``, so it
flows into the terminal/JSON/HTML/SARIF reports, the score, the diff
and the ``--fail-on`` gate exactly like a built-in finding.

Format (JSON)::

    {"rules": [{"id": "legacy-token", "kind": "token_name",
                "pattern": "^legacy_csrf$", "severity": "medium",
                "title": "Legacy token field",
                "recommendation": "Migrate to the standard token."}]}

Format (TOML)::

    [[rules]]
    id = "legacy-token"
    kind = "token_name"
    pattern = "^legacy_csrf$"
    severity = "medium"
    recommendation = "Migrate to the standard token."

Patterns are the operator's own local configuration; they are length
capped and must compile, but a pathological pattern can still be slow
(ReDoS against your own scan) -- keep them simple. Do not put secrets
in titles/recommendations: they are printed in reports verbatim.
"""
from __future__ import annotations
import json, re
from urllib.parse import urlparse
from .analyzer import SEVERITIES, Finding, _parse, redact_url_tokens

RULE_KINDS = ("token_name", "form", "sensitive_path")
MAX_RULES = 200
MAX_PATTERN_LEN = 512
_RULE_KEYS = frozenset({"id", "kind", "pattern", "severity", "title",
                        "recommendation"})
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$|^[a-z0-9]{2,64}$")
_DEFAULT_TITLES = {
    "token_name": "Custom rule: token field name matched",
    "form": "Custom rule: form action matched",
    "sensitive_path": "Custom rule: sensitive path matched",
}


class Rule:
    """One validated custom rule with its compiled pattern."""
    __slots__ = ("id", "kind", "pattern", "severity", "title",
                 "recommendation", "regex")

    def __init__(self, raw, where):
        if not isinstance(raw, dict):
            raise ValueError(f"{where}: each rule must be a table/object")
        unknown = set(raw) - _RULE_KEYS
        if unknown:
            raise ValueError(f"{where}: unknown rule key(s): "
                             f"{', '.join(sorted(unknown))} (allowed: "
                             f"{', '.join(sorted(_RULE_KEYS))})")
        for key in ("id", "kind", "pattern", "severity", "recommendation"):
            if key not in raw:
                raise ValueError(f"{where}: rule is missing '{key}'")
        rid = raw["id"]
        if not isinstance(rid, str) or not _ID_RE.match(rid):
            raise ValueError(f"{where}: rule id must be 2-64 chars of "
                             "lowercase letters, digits and hyphens, "
                             f"got {rid!r}")
        self.id = rid
        if raw["kind"] not in RULE_KINDS:
            raise ValueError(f"{where}: rule '{rid}' kind must be one of "
                             f"{', '.join(RULE_KINDS)}, got {raw['kind']!r}")
        self.kind = raw["kind"]
        pattern = raw["pattern"]
        if not isinstance(pattern, str) or not pattern.strip():
            raise ValueError(f"{where}: rule '{rid}' pattern must be a "
                             "non-empty string")
        if len(pattern) > MAX_PATTERN_LEN:
            raise ValueError(f"{where}: rule '{rid}' pattern is longer "
                             f"than {MAX_PATTERN_LEN} characters")
        if "\n" in pattern or "\r" in pattern:
            raise ValueError(f"{where}: rule '{rid}' pattern must be a "
                             "single line")
        try:
            self.regex = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            raise ValueError(f"{where}: rule '{rid}' pattern does not "
                             f"compile: {e.msg}") from None
        self.pattern = pattern
        if raw["severity"] not in SEVERITIES:
            raise ValueError(f"{where}: rule '{rid}' severity must be one "
                             f"of {', '.join(SEVERITIES)}, "
                             f"got {raw['severity']!r}")
        self.severity = raw["severity"]
        title = raw.get("title", _DEFAULT_TITLES[self.kind])
        if not isinstance(title, str) or not title.strip() \
                or len(title) > 200 or "\n" in title:
            raise ValueError(f"{where}: rule '{rid}' title must be a "
                             "single-line string of at most 200 characters")
        self.title = title.strip()
        rec = raw["recommendation"]
        if not isinstance(rec, str) or not rec.strip() or len(rec) > 500:
            raise ValueError(f"{where}: rule '{rid}' recommendation must "
                             "be a non-empty string of at most 500 "
                             "characters")
        self.recommendation = rec.strip()


def validate_rules(raw_rules, where="rules"):
    """Validate a parsed rules list -> [Rule]. Raises ValueError."""
    if not isinstance(raw_rules, list):
        raise ValueError(f"{where}: expected a list of rules")
    if len(raw_rules) > MAX_RULES:
        raise ValueError(f"{where}: at most {MAX_RULES} rules are allowed")
    rules, seen = [], set()
    for i, raw in enumerate(raw_rules):
        rule = Rule(raw, f"{where}[{i}]")
        if rule.id in seen:
            raise ValueError(f"{where}: duplicate rule id '{rule.id}'")
        seen.add(rule.id)
        rules.append(rule)
    return rules


def load_rules(path):
    """Load and validate a .json or .toml rules file -> [Rule].

    Raises ValueError with a secret-free message on any problem. The
    file is treated purely as data; no code in it can run.
    """
    lower = str(path).lower()
    if not lower.endswith((".json", ".toml")):
        raise ValueError(f"rules file '{path}' must end in .json or .toml")
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        raise ValueError(f"could not read rules file '{path}': "
                         f"{e.strerror or e}") from None
    if len(data) > 1_000_000:
        raise ValueError(f"rules file '{path}' is larger than 1 MB")
    if lower.endswith(".json"):
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise ValueError(f"rules file '{path}' is not valid JSON "
                             f"({e})") from None
        if isinstance(parsed, dict):
            unknown = set(parsed) - {"rules"}
            if unknown:
                raise ValueError(f"rules file '{path}': unknown top-level "
                                 f"key(s): {', '.join(sorted(unknown))} "
                                 "(only 'rules' is allowed)")
            raw_rules = parsed.get("rules")
        else:
            raw_rules = parsed
    else:
        import tomllib
        try:
            parsed = tomllib.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
            raise ValueError(f"rules file '{path}' is not valid TOML "
                             f"({e})") from None
        unknown = set(parsed) - {"rules"}
        if unknown:
            raise ValueError(f"rules file '{path}': unknown top-level "
                             f"key(s): {', '.join(sorted(unknown))} "
                             "(only [[rules]] tables are allowed)")
        raw_rules = parsed.get("rules")
    if raw_rules is None:
        raise ValueError(f"rules file '{path}' has no 'rules' list")
    return validate_rules(raw_rules, where=f"rules file '{path}'")


def _finding(rule, page_url, action, detail):
    return Finding(f"custom-{rule.id}", rule.title, rule.severity,
                   redact_url_tokens(page_url),
                   redact_url_tokens(action), detail,
                   rule.recommendation)


def apply_custom_rules(pages, rules):
    """Findings for operator rules over already-collected pages.

    ``pages`` is the same list analyze_pages takes. Matches are
    deduplicated per (rule, page, action, matched name/path). Token
    *values* are never inspected for reporting: token_name rules see
    field/meta names only, and path rules see URL paths only.
    """
    if not rules:
        return []
    by_kind = {kind: [r for r in rules if r.kind == kind]
               for kind in RULE_KINDS}
    out, seen = [], set()

    def emit(rule, page_url, action, key, detail):
        dedup = (rule.id, page_url, action, key)
        if dedup in seen:
            return
        seen.add(dedup)
        out.append(_finding(rule, page_url, action, detail))

    for pg in pages:
        page_url = pg["url"]
        parsed = _parse(pg.get("html", ""), page_url)
        for rule in by_kind["token_name"]:
            names = []
            for form in parsed.forms:
                names += [(i.get("name") or "", form.action)
                          for i in form.inputs if i.get("name")]
            names += [(m["name"], page_url) for m in parsed.metas]
            for name, action in names:
                if rule.regex.search(name):
                    emit(rule, page_url, action, name.lower(),
                         f"Custom rule '{rule.id}' matched the field/meta "
                         f"name '{name}' (value withheld). This is an "
                         "operator-defined pattern, not a built-in check; "
                         "verify manually what it means on this target.")
        for rule in by_kind["form"]:
            for form in parsed.forms:
                path = urlparse(form.action).path or "/"
                if rule.regex.search(path):
                    emit(rule, page_url, form.action, path,
                         f"Custom rule '{rule.id}' matched the "
                         f"{form.method} form action path '{path}'. "
                         "Operator-defined pattern; verify manually.")
        for rule in by_kind["sensitive_path"]:
            candidates = [(page_url, page_url)]
            candidates += [(form.action, form.action)
                           for form in parsed.forms]
            candidates += [(link, link) for link in parsed.links]
            for url, action in candidates:
                path = urlparse(url).path or "/"
                if rule.regex.search(path):
                    emit(rule, page_url, action, path,
                         f"Custom rule '{rule.id}' matched the path "
                         f"'{path}'. Operator-defined pattern; verify "
                         "manually whether this path changes state and "
                         "how it is protected.")
    return out
