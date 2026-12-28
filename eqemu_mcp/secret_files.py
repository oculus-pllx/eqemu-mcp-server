"""Decide which files hold server secrets. Such files are never returned, whatever tool or path asks for them.

Three rules, any one is enough:
1. the name, asked for or behind a link (eqemu_config.json, login.json, .env, private keys and similar);
2. the content: a password, token or key with a value in it, a private key, a Discord webhook;
3. the content: one of this server's own secrets, wherever it was copied to.
"""

import json
import os
import re
from pathlib import Path

from .config import DB_CONFIG, MCP_TOKEN, SERVER_PATH

REFUSED = "this file holds server secrets and is never returned"
REDACTED = "***REDACTED***"

# A shorter value (such as "eqemu") would also match ordinary text.
_MIN_KNOWN_LENGTH = 8
# Files that hold this server's own secrets.
_OWN_CONFIGS = ("eqemu_config.json", "login.json", "install_config.yaml")

_SECRET_NAME = re.compile(
    r"""^(
        \.?(eqemu_config|login|install_config)\.(json|ya?ml)([._~-].*)?   # and copies: .bak, .old, ~
      | \.env(\..*)? | .*\.env
      | \.?my\.cnf | \.mylogin\.cnf | \.netrc | \.pgpass | \.npmrc | \.git-credentials | \.htpasswd
      | (id_(rsa|dsa|ecdsa|ed25519).*) | .*\.(pem|key|p12|pfx|jks|kdbx|ppk)
      | credentials(\.json)? | auth\.json | \.credentials\.json
    )$""",
    re.IGNORECASE | re.VERBOSE,
)
_SECRET_FOLDERS = {".ssh", ".aws", ".gnupg", "dais-tls"}

# The lengths are bounded so that one very long line cannot keep the search busy.
_WORD = (r"[\w.-]{0,40}(?:password|passwd|passphrase|secret|token|webhook|credential"
         r"|(?:api|encryption|private|secret|access|shared|jwt|app)[_-]?key)[\w-]{0,40}|(?:[\w.-]{1,40}[_-])?(?:pass|pwd)")
# The same words without what may stand before them, for patterns that may begin anywhere in a line.
_WORD_END = (r"(?:(?:password|passwd|passphrase|secret|token|webhook|credential"
             r"|(?:api|encryption|private|secret|access|shared|jwt|app)[_-]?key)[\w-]{0,40}|(?<![a-z])(?:pass|pwd)\b)")
_VALUE = r"""(?:"(?P<dq>(?:[^"\\\n]|\\.)*)"|'(?P<sq>[^'\n]*)'|(?P<bare>[^\s"'#;,}\]]+))"""
# "password": "x" is a config file in any file type: no script language writes it this way.
_JSON_PAIR = re.compile(rf'"(?:{_WORD})"\s*:\s*{_VALUE}', re.IGNORECASE)
# password = x and password: x, one per line, only in files that are not program code.
_LINE_PAIR = re.compile(rf"^[ \t]*(?:export[ \t]+|-[ \t]+)?(?:{_WORD})[ \t]*[:=][ \t]*{_VALUE}", re.IGNORECASE | re.MULTILINE)
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.DOTALL)
_WEBHOOK = re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\S+", re.IGNORECASE)

# $db_password = "x" and password => "x" in program code: only a quoted literal counts, not a variable or a call.
_CODE_PAIR = re.compile(rf"{_WORD_END}\s{{0,20}}=>?\s*(?:\"(?P<dq>[^\"\n]*)\"|'(?P<sq>[^'\n]*)'(?P<bare>))", re.IGNORECASE)

_SCRIPT_SUFFIXES = {".pl", ".pm", ".lua", ".py"}
# The server's public C++ source is full of SQL and field names such as password = '{}'.
_SOURCE_SUFFIXES = {".cpp", ".cc", ".c", ".h", ".hpp", ".cmake"}
_NOT_A_SECRET = re.compile(r"^(null|none|true|false|\d{1,3}|\*+\w*\*+|[(<\[]redacted[)>\]]|\[?redacted\]?)$", re.IGNORECASE)

# Log lines: name, then a separator or a colour change, then the value. "password for account x" stays as it is.
_LOG_PAIR = re.compile(
    rf"(?P<name>{_WORD_END})(?P<gap>[\s\"']*(?:\x1b\[[0-9;]*m|[:=>])(?:\x1b\[[0-9;]*m|[\s:=>\"'])*)(?P<value>[^\s\"'\x1b]+)",
    re.IGNORECASE,
)
_LOG_MYSQL = re.compile(r"(\bmysql\w{0,20}\b.{0,500}?\s-p)\S+", re.IGNORECASE)
_LOG_KEY = re.compile(r"\b[0-9a-f]{64}\b", re.IGNORECASE)


def _is_secret_value(value: str | None) -> bool:
    return bool(value and value.strip()) and not _NOT_A_SECRET.match(value.strip())


def _pair_has_value(match: re.Match) -> bool:
    return any(_is_secret_value(match.group(group)) for group in ("dq", "sq", "bare"))


def secret_name(path: Path | str) -> bool:
    """True when a file name, or a folder on the way to it, is one that holds secrets."""
    parts = Path(path).parts
    return bool(parts) and (bool(_SECRET_NAME.match(parts[-1])) or any(p.lower() in _SECRET_FOLDERS for p in parts))


def is_secret_key(name: str) -> bool:
    """True when a config key's name says its value is a secret."""
    return any(word in name.lower() for word in ("pass", "pwd", "key", "secret", "token", "webhook", "credential"))


def _values_of_json(node) -> set[str]:
    found: set[str] = set()
    if isinstance(node, dict):
        for name, value in node.items():
            if isinstance(value, str) and is_secret_key(name):
                found.add(value)
            else:
                found |= _values_of_json(value)
    elif isinstance(node, list):
        for value in node:
            found |= _values_of_json(value)
    return found


def known_secrets() -> set[str]:
    """This server's own secret values, read fresh so a changed password counts at once. Never log or return them."""
    found = {str(DB_CONFIG.get("password") or ""), MCP_TOKEN}
    for name in _OWN_CONFIGS:
        try:
            text = (SERVER_PATH / name).read_text(errors="replace")
        except OSError:
            continue
        try:
            found |= _values_of_json(json.loads(text))
        except ValueError:
            for pattern in (_JSON_PAIR, _LINE_PAIR):
                for match in pattern.finditer(text):
                    found.add(match.group("dq") or match.group("sq") or match.group("bare") or "")
    return {value for value in found if len(value) >= _MIN_KNOWN_LENGTH and _is_secret_value(value)}


def secret_content(text: str, suffix: str = "", known: set[str] | None = None) -> bool:
    """True when the text holds a secret. `suffix` is the file's extension, `known` this server's own secrets."""
    text = text.replace("\x00", "")  # a UTF-16 copy reads as text with a NUL after every letter
    known = known_secrets() if known is None else known
    if any(value in text for value in known):
        return True
    if _PRIVATE_KEY.search(text):
        return True
    suffix = suffix.lower()
    if suffix == ".md":  # public documentation shows example configs and webhooks
        return False
    if _WEBHOOK.search(text):
        return True
    if suffix in _SOURCE_SUFFIXES:
        return False
    if any(_pair_has_value(match) for match in _JSON_PAIR.finditer(text)):
        return True
    pattern = _CODE_PAIR if suffix in _SCRIPT_SUFFIXES else _LINE_PAIR
    return any(_pair_has_value(match) for match in pattern.finditer(text))


def holds_secrets(path: Path, known: set[str] | None = None) -> bool:
    """True when a file must not be returned. A file that cannot be read counts as secret."""
    real = Path(os.path.realpath(path))
    if secret_name(path.name) or secret_name(real):
        return True
    try:
        return secret_content(real.read_text(errors="replace"), real.suffix, known)
    except OSError:
        return True


def scrub(text: str) -> str:
    """Log text with secrets replaced. Logs are not refused as a whole: one leaked line would hide all the others."""
    text = text.replace("\x00", "")
    for value in sorted(known_secrets(), key=len, reverse=True):
        text = text.replace(value, REDACTED)
    text = _PRIVATE_KEY.sub(REDACTED, text)
    text = _WEBHOOK.sub(REDACTED, text)
    text = _LOG_KEY.sub(REDACTED, text)
    text = _LOG_MYSQL.sub(rf"\g<1>{REDACTED}", text)
    return _LOG_PAIR.sub(lambda m: m["name"] + m["gap"] + REDACTED if _is_secret_value(m["value"]) else m[0], text)
