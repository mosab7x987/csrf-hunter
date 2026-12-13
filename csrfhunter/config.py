"""Optional TOML config file for common CLI options.

Example (see examples/csrf-hunter.toml)::

    max_pages = 50
    max_depth = 3
    concurrency = 8
    timeout = 10.0          # seconds per request, 0.1-120
    max_page_bytes = 2000000
    fail_on = "high"
    check_token_rotation = true
    cookie_env = "CSRF_HUNTER_SESSION_COOKIE"   # variable NAME only
    rules = "custom-rules.json"
    json = "report.json"
    html = "report.html"
    sarif = "report.sarif"

Rules of the format, enforced strictly:

- Flat top-level keys only; unknown keys are rejected.
- **No secrets in the file.** There is deliberately no ``cookie`` key:
  the session cookie stays in an environment variable (``cookie_env``
  holds only the variable's *name*) or on the command line. Keys that
  look like secrets are rejected with an explanation.
- **No authorization in the file.** ``i_am_authorized`` is not a config
  key; ``--i-am-authorized`` must be passed explicitly on every scan.
- Command-line flags always override config values.
"""
from __future__ import annotations
import math, re
from .analyzer import SEVERITIES

# key -> (kind, low, high) ; kind: int / bool / severity / path / env_name
CONFIG_KEYS = {
    "max_pages": ("int", 1, 1000),
    "max_depth": ("int", 0, 10),
    "max_scripts": ("int", 0, 200),
    "concurrency": ("int", 1, 32),
    "timeout": ("number", 0.1, 120),
    "max_page_bytes": ("int", 1024, 50_000_000),
    "fail_on": ("severity", None, None),
    "diff_fail_on": ("severity", None, None),
    "check_token_rotation": ("bool", None, None),
    "cookie_env": ("env_name", None, None),
    "rules": ("path", None, None),
    "diff": ("path", None, None),
    "json": ("path", None, None),
    "html": ("path", None, None),
    "sarif": ("path", None, None),
}
_SECRET_KEY_RE = re.compile(
    r"cookie|token|secret|password|passwd|credential|auth|api[_-]?key|"
    r"session", re.IGNORECASE)
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def validate_config(parsed, where="config"):
    """Validate a parsed TOML mapping -> plain dict. Raises ValueError."""
    if not isinstance(parsed, dict):
        raise ValueError(f"{where}: expected a TOML table of options")
    out = {}
    for key, value in parsed.items():
        if key in CONFIG_KEYS:
            pass  # allowed key (cookie_env is a name only, checked below)
        elif _SECRET_KEY_RE.search(key):
            raise ValueError(
                f"{where}: '{key}' is not allowed in a config file: "
                "secrets must not be stored in config. Use cookie_env "
                "with the *name* of an environment variable instead, "
                "and pass --i-am-authorized explicitly on the command "
                "line (authorization cannot come from a file).")
        if key not in CONFIG_KEYS:
            raise ValueError(f"{where}: unknown key '{key}' (allowed: "
                             f"{', '.join(sorted(CONFIG_KEYS))})")
        kind, low, high = CONFIG_KEYS[key]
        if kind == "number":
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value):
                raise ValueError(f"{where}: '{key}' must be a finite "
                                 f"number, got {value!r}")
            if not low <= value <= high:
                raise ValueError(f"{where}: '{key}' must be between "
                                 f"{low} and {high}, got {value}")
            value = float(value)
        elif kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{where}: '{key}' must be an integer, "
                                 f"got {value!r}")
            if not low <= value <= high:
                raise ValueError(f"{where}: '{key}' must be between "
                                 f"{low} and {high}, got {value}")
        elif kind == "bool":
            if not isinstance(value, bool):
                raise ValueError(f"{where}: '{key}' must be true or "
                                 f"false, got {value!r}")
        elif kind == "severity":
            if value not in SEVERITIES:
                raise ValueError(f"{where}: '{key}' must be one of "
                                 f"{', '.join(SEVERITIES)}, got {value!r}")
        elif kind == "env_name":
            if not isinstance(value, str) or not _ENV_NAME_RE.match(value):
                raise ValueError(f"{where}: 'cookie_env' must be an "
                                 "environment variable name like "
                                 f"'CSRF_HUNTER_SESSION_COOKIE', got "
                                 f"{value!r} (never the cookie value)")
        elif kind == "path":
            if not isinstance(value, str) or not value.strip() \
                    or "\n" in value or "\r" in value or len(value) > 1024:
                raise ValueError(f"{where}: '{key}' must be a non-empty "
                                 "single-line path string")
            value = value.strip()
        out[key] = value
    return out


def load_config(path):
    """Load and validate a TOML config file -> dict. Raises ValueError
    with a secret-free message on any problem."""
    if not str(path).lower().endswith(".toml"):
        raise ValueError(f"config file '{path}' must end in .toml")
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        raise ValueError(f"could not read config file '{path}': "
                         f"{e.strerror or e}") from None
    if len(data) > 262_144:
        raise ValueError(f"config file '{path}' is larger than 256 KB")
    import tomllib
    try:
        parsed = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ValueError(f"config file '{path}' is not valid TOML "
                         f"({e})") from None
    return validate_config(parsed, where=f"config file '{path}'")
