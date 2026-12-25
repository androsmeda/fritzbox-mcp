"""Hide secrets in what a tool returns or logs. Deliberately narrow: it masks only
 - values under secret-named keys (exact names or *_token, *_password, ...),
 - secret values this process holds (registered, e.g. the API token), wherever they appear,
 - Bearer/Token header values,
 - the password in a URL's user:password@ part (postgresql://app:pw@db/x, redis://:pw@redis),
 - a session id or token in a URL's query (/devicehostlist.lua?sid=...).
Ordinary data such as a device named "secrets-vault" or a natural_key list must come through unchanged, because the
model copies what it sees back into plans. redact_text is the aggressive variant for error bodies only.
"""
import re
from typing import Any

SECRET_KEYS = {"token", "password", "passwd", "passphrase", "secret", "secret_key", "api_key", "apikey", "api-key",
               "authorization", "cookie", "psk", "private_key", "pepper", "credentials", "key_material"}
SECRET_SUFFIX = ("_token", "_password", "_passwd", "_passphrase", "_secret", "_api_key", "_psk", "_private_key")
SECRET_TEXT = re.compile(r"(?i)((?:password|passwd|passphrase|secret|token|api[_ -]?key|psk)[^\w<]{0,12}\s*)"
                         r"(?!<hidden>)(\S{6,128})")
BEARER = re.compile(r"(?i)\b(Bearer|Token)\s+(?!<hidden>)[A-Za-z0-9._~+/=-]{8,}")
# scheme://[user]:password@ -> scheme://[user]:<hidden>@ ; the user name stays, it is useful and not secret
URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]*:)(?!<hidden>@)[^\s/@]+@")
URL_QUERY = re.compile(r"(?i)([?&](?:sid|[\w.-]*(?:token|password|secret))=)(?!<hidden>)[^&\s\"'#<>]+")
MASK = "<hidden>"
_known: set[str] = set()


def register_secret(value: str | None) -> None:
    if value and len(value) >= 6:
        _known.add(value)


def secret_key(name) -> bool:
    n = str(name).lower()
    return n in SECRET_KEYS or n.endswith(SECRET_SUFFIX)


def scrub(s: str) -> str:
    for v in _known:
        s = s.replace(v, MASK)
    s = URL_CREDS.sub(lambda m: f"{m.group(1)}{MASK}@", s)
    s = URL_QUERY.sub(lambda m: m.group(1) + MASK, s)
    return BEARER.sub(lambda m: f"{m.group(1)} {MASK}", s)


def redact_text(s: str) -> str:
    return SECRET_TEXT.sub(lambda m: m.group(1) + MASK, scrub(s))


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: (MASK if secret_key(k) and obj[k] not in (None, "", False) else redact(obj[k])) for k in obj}
    if isinstance(obj, (list, tuple)):
        return [redact(x) for x in obj]
    if isinstance(obj, str):
        return scrub(obj)
    return obj
