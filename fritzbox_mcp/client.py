"""TR-064 client (SOAP over HTTPS with digest auth).

Reads are actions named Get*, X_AVM-DE_Get* or X_Get* (WANIPConnection X_GetDNSServers); anything else is a change and is sent only from apply (write=True).
Answer fields that look secret (passwords, Wi-Fi keys, PSKs, PINs) come back as <hidden>.

Fritz.request reaches any other HTTP path: on the web interface (FRITZ_WEB_URL) with a session id from login_sid.lua's
challenge-response (PBKDF2, or MD5 on old firmware), or on the TR-064 port with digest auth. A POST is sent only from
apply (write=True); which GETs count as reads is the service's rule.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import ssl
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

import httpx

from fritzbox_mcp.core.errors import ToolFailure
from fritzbox_mcp.core.redact import MASK, redact, redact_text, register_secret

from .config import Config

DEV_NS = "{urn:dslforum-org:device-1-0}"
SVC_NS = "{urn:dslforum-org:service-1-0}"
SECRET = re.compile(r"(?i)pass|pwd|kennwort|psk|key(?!index)|secret|pin\b|wep|token")
# GetConfigFile exports the whole configuration, encrypted with a password the caller picks: not a read
READ = re.compile(r"^(Get|X_AVM-DE_Get|X_Get)(?!ConfigFile$)")
NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ARG = re.compile(r"^New[A-Za-z0-9_-]{1,64}$")
EMPTY_SID = "0" * 16
MAX_BODY = 100_000          # characters of an HTTP answer returned; the rest is cut and flagged
TEXTUAL = re.compile(r"^(text/|application/(json|xml|javascript|x-javascript)|[^;]*\+(xml|json))")
XML_SECRET = re.compile(r"<([A-Za-z_][\w.:-]*)(\s[^>]*)?>((?:<!\[CDATA\[.*?\]\]>|[^<])+)</\1>", re.DOTALL)
_STR = r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'"
# name="value", "name": "value" and name = value in XML attributes, HTML and the scripts of a web page
ASSIGN = re.compile(rf"(?<![\w.:/-])([\w.:/-]+)([\"']?\]?\s*[:=]\s*)({_STR}|[^\s\"'<>,;&}}]+)")
# <input name="pskvalue" value="...">: the name and the value are two attributes of one tag
TAG = re.compile(r"<[A-Za-z][^<>]*>")
TAG_NAME = re.compile(r"(?i)\b(?:name|id)\s*=\s*[\"']?([^\"'\s>]+)")
TAG_VALUE = re.compile(rf"(?i)(\b(?:value|content)\s*=\s*)({_STR}|[^\s>]+)")
PAIR_NAMES, PAIR_VALUES = ("name", "id", "key"), ("value", "val")
UPNP = {401: "invalid action", 402: "invalid arguments", 501: "action failed", 606: "not authorized (the user lacks the right)",
        713: "no such entry (index out of range)", 714: "no such entry", 718: "conflict: that port mapping already exists",
        820: "internal error"}


def check_path(path) -> str:
    """A path on the box: starts with /, no '..', '.', or empty segments, no %, #, \\, ?, whitespace or control characters
    (the query goes in params, so nothing can be smuggled past the read rules by encoding or normalisation)."""
    segs = path.split("/")[1:] if isinstance(path, str) else []
    if (not isinstance(path, str) or not path.startswith("/") or len(path) > 512 or re.search(r"[%#\\?\s]", path)
            or any(ord(c) < 32 or ord(c) == 127 for c in path) or any(x in (".", "..") for x in segs) or "" in segs[:-1]):
        raise ToolFailure("bad path", cause=f"{str(path)[:100]!r}: start with /, no '..', '.', '//', '%', '#', '\\', '?' or spaces; "
                          "put the query in params", retry="no", stop="")
    return path


def check_fields(where: str, d) -> dict[str, str]:
    """params or form: an object of names to scalar values; sid is added by the server."""
    if d is None:
        return {}
    if not isinstance(d, dict):
        raise ToolFailure(f"{where} must be an object", cause="", retry="no", stop="")
    out = {}
    for k, v in d.items():
        if not isinstance(k, str) or not 0 < len(k) <= 128 or any(ord(c) < 32 for c in k):
            raise ToolFailure(f"bad {where} name {str(k)[:40]!r}", cause="", retry="no", stop="")
        if k.lower() == "sid":
            raise ToolFailure(f"{where}: leave sid out", cause="the server logs in and adds its own session id", retry="no", stop="")
        if isinstance(v, bool):
            v = int(v)
        if not isinstance(v, (str, int, float)):
            raise ToolFailure(f"{where}.{k} must be a string or number", cause="", retry="no", stop="")
        out[k] = str(v)
    return out


def mask_json(o, secret: bool = False):
    """Masks the values under secret-looking names, lists of them included, and the value of a {name, value} pair with
    such a name. Objects below a secret-looking name are read by their own names."""
    if isinstance(o, dict):
        pair = next((v for k, v in o.items() if str(k).lower() in PAIR_NAMES and isinstance(v, str) and SECRET.search(v)), None)
        return {k: mask_json(v, bool(SECRET.search(str(k))) or (pair is not None and str(k).lower() in PAIR_VALUES)) for k, v in o.items()}
    if isinstance(o, list):
        return [mask_json(x, secret) for x in o]
    return MASK if secret and o not in (None, "", False, 0) else o


def _mask_assign(m: re.Match) -> str:
    name, sep, value = m.groups()
    if not SECRET.search(name) or value in ('""', "''", "null", "true", "false"):
        return m.group(0)
    q = value[0] if value[0] in "\"'" else ""
    return f"{name}{sep}{q}{MASK}{q}"


def _mask_tag(m: re.Match) -> str:
    tag = m.group(0)
    name = TAG_NAME.search(tag)
    return TAG_VALUE.sub(lambda v: f'{v.group(1)}"{MASK}"', tag) if name and SECRET.search(name.group(1)) else tag


def _mask_text(t: str) -> str:
    """The whole text at once: a caller that wants less cuts the masked text, never the raw one."""
    t = XML_SECRET.sub(lambda m: f"<{m.group(1)}{m.group(2) or ''}>{MASK}</{m.group(1)}>" if SECRET.search(m.group(1)) else m.group(0), t)
    return redact_text(ASSIGN.sub(_mask_assign, TAG.sub(_mask_tag, t)))


def answer(r: httpx.Response) -> dict:
    """An HTTP answer as data: status, content type, and the body (JSON parsed, text cut at MAX_BODY), secrets masked."""
    ctype = r.headers.get("content-type", "").split(";")[0].strip().lower()
    out: dict = {"status": r.status_code, "content_type": ctype or None, "bytes": len(r.content)}
    if r.headers.get("location"):
        out["location"] = redact_text(r.headers["location"])
    if ctype and not TEXTUAL.match(ctype):
        out["body"] = None
        out["note"] = "binary answer, not shown"
        return out
    text = r.text
    if "json" in ctype or text.lstrip()[:1] in ("{", "["):
        try:
            j = redact(mask_json(json.loads(text.lstrip("\ufeff"))))
            masked = json.dumps(j, ensure_ascii=False, default=str)
            if len(masked) <= MAX_BODY:
                out["json"] = j
                return out
        except ValueError:
            masked = _mask_text(text)
    else:
        masked = _mask_text(text)
    out["body"] = masked[:MAX_BODY]
    if len(masked) > MAX_BODY:
        out["truncated"] = f"cut at {MAX_BODY} of {len(masked)} characters"
    return out


def _verify(cfg: Config, url: str, transport) -> ssl.SSLContext | bool:
    """False (LAN default), or an SSLContext that trusts only the pinned certificate."""
    if transport is not None or not (cfg.cert_sha256 or cfg.ca_file):
        return False
    try:
        if cfg.ca_file:
            ctx = ssl.create_default_context(cafile=cfg.ca_file)
        else:
            u = urlsplit(url)
            pem = ssl.get_server_certificate((u.hostname, u.port or 443), timeout=cfg.timeout)
            der = ssl.PEM_cert_to_DER_cert(pem)
            if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), cfg.cert_sha256):
                raise ssl.SSLError("certificate fingerprint does not match FRITZ_CERT_SHA256")
            ctx = ssl.create_default_context(cadata=pem)
        ctx.check_hostname = False   # the pinned certificate is the identity; the box's name varies (fritz.box, IP)
        return ctx
    except (OSError, ValueError) as e:
        raise ToolFailure("FRITZ!Box is unreachable", cause=f"certificate check failed: {type(e).__name__}: {redact_text(str(e))[:200]}",
                          retry="no", stop="check FRITZ_URL, FRITZ_CERT_SHA256 / FRITZ_CA_FILE") from None


class Fritz:
    def __init__(self, cfg: Config, transport: httpx.BaseTransport | None = None):
        if not cfg.configured:
            raise ToolFailure("FRITZ!Box is not configured", cause="FRITZ_USER or FRITZ_PASSWORD is missing in this MCP server's environment",
                              retry="no", stop="set them in the user environment, restart the MCP client")
        register_secret(cfg.password)
        self.cfg = cfg
        # default: the box sits on the LAN with a self-signed certificate, so it isn't verified.
        # Optional FRITZ_CERT_SHA256 / FRITZ_CA_FILE pin the certificate instead.
        self.http = httpx.Client(base_url=cfg.url, timeout=cfg.timeout, transport=transport, verify=_verify(cfg, cfg.url, transport),
                                 auth=httpx.DigestAuth(cfg.user, cfg.password))
        self.web = httpx.Client(base_url=cfg.web_url, timeout=cfg.timeout, transport=transport, verify=_verify(cfg, cfg.web_url, transport))
        self._svcs: dict[str, dict] | None = None
        self._sid: str | None = None

    def _send(self, method, path, *, client: httpx.Client | None = None, **kw) -> httpx.Response:
        try:
            r = (client or self.http).request(method, path, **kw)
        except httpx.HTTPError as e:
            raise ToolFailure("FRITZ!Box is unreachable", cause=f"{type(e).__name__}: {redact_text(str(e))[:200]}",
                              retry="safe for reads; after a change, read the state before retrying", stop="check FRITZ_URL and the LAN") from None
        if r.status_code == 401:
            raise ToolFailure("FRITZ!Box refused the login", cause="FRITZ_USER/FRITZ_PASSWORD wrong, or the box locked logins after failures",
                              retry="no", stop="check the user in the FRITZ!Box (System > FRITZ!Box Users)")
        return r

    def fetch(self, path: str) -> bytes:
        path, _, query = path.partition("?")     # list paths from the box carry their own ?sid=
        r = self._send("GET", check_path(path), params=query or None)
        if r.status_code >= 400:
            raise ToolFailure(f"FRITZ!Box answered {r.status_code} for {path}", cause="", retry="no", stop="")
        return r.content

    def services(self) -> dict[str, dict]:
        if self._svcs is None:
            root = ET.fromstring(self.fetch("/tr64desc.xml"))
            self._svcs = {}
            for s in root.iter(f"{DEV_NS}service"):
                st = s.findtext(f"{DEV_NS}serviceType")
                self._svcs[st] = {"control": s.findtext(f"{DEV_NS}controlURL"), "scpd": s.findtext(f"{DEV_NS}SCPDURL")}
        return self._svcs

    def service(self, name: str) -> str:
        if ":" not in name:
            name += ":1"
        hits = [st for st in self.services() if st.endswith(":service:" + name)]
        if len(hits) != 1:
            raise ToolFailure(f"unknown service '{name}'", cause="see fritzbox_services", retry="no", stop="")
        return hits[0]

    def actions(self, name: str) -> dict:
        """{action: {"in": [names], "out": [names], "types": {in-name: {type, allowed?, min?, max?, default?}}}}, the types from
        the SCPD's serviceStateTable (each argument's relatedStateVariable)."""
        st = self.service(name)
        root = ET.fromstring(self.fetch(self.services()[st]["scpd"]))
        vars_ = {}
        for v in root.iter(f"{SVC_NS}stateVariable"):
            t = {"type": v.findtext(f"{SVC_NS}dataType")}
            allowed = [x.text for x in v.iter(f"{SVC_NS}allowedValue") if x.text is not None]
            if allowed:
                t["allowed"] = allowed
            for k, tag in (("min", "minimum"), ("max", "maximum"), ("default", "defaultValue")):
                if (x := v.findtext(f".//{SVC_NS}{tag}")) is not None:
                    t[k] = x
            vars_[v.findtext(f"{SVC_NS}name")] = t
        out = {}
        for a in root.iter(f"{SVC_NS}action"):
            args = [(x.findtext(f"{SVC_NS}name"), x.findtext(f"{SVC_NS}direction"), x.findtext(f"{SVC_NS}relatedStateVariable"))
                    for x in a.iter(f"{SVC_NS}argument")]
            out[a.findtext(f"{SVC_NS}name")] = {"in": [n for n, d, _ in args if d == "in"], "out": [n for n, d, _ in args if d == "out"],
                                                "types": {n: vars_[r] for n, d, r in args if d == "in" and r in vars_}}
        return out

    def call(self, service: str, action: str, args: dict | None = None, *, write: bool = False) -> dict:
        if not NAME.match(action):
            raise ToolFailure("bad action name", cause=action, retry="no", stop="")
        if not READ.match(action) and not write:
            raise ToolFailure(f"'{action}' changes the box", cause="only Get*/X_AVM-DE_Get*/X_Get* actions are reads; changes go through fritzbox_plan",
                              retry="no", stop="")
        args = args or {}
        for k in args:
            if not ARG.match(k):
                raise ToolFailure(f"bad argument name '{k}'", cause="TR-064 arguments look like NewName", retry="no", stop="")
        st = self.service(service)
        body = "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in args.items())
        env = ('<?xml version="1.0" encoding="utf-8"?><s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
               f'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:{action} xmlns:u="{st}">{body}</u:{action}></s:Body></s:Envelope>')
        r = self._send("POST", self.services()[st]["control"], content=env.encode(),
                       headers={"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{st}#{action}"'})
        if r.status_code >= 400:
            m = re.search(r"<errorCode>(\d+)</errorCode>.*?<errorDescription>([^<]*)", r.text, re.DOTALL)
            code = int(m.group(1)) if m else None
            raise ToolFailure(f"FRITZ!Box refused {service} {action}" + (f" (UPnP {code} {m.group(2)})" if m else f" (HTTP {r.status_code})"),
                              cause=UPNP.get(code, "see the UPnP error"), retry="read the state first; do not repeat a change blindly",
                              stop="fix the arguments or the user's rights")
        out = {}
        for el in ET.fromstring(r.content).iter():
            if el.tag.endswith("Response"):
                for c in el:
                    k = c.tag.split("}")[-1]
                    out[k] = MASK if SECRET.search(k) and (c.text or "") else (c.text or "")
        return out

    # -- the web interface: session id, then any path ------------------------------------------
    def _session(self, r: httpx.Response) -> dict:
        try:
            root = ET.fromstring(r.content)
        except ET.ParseError:
            raise ToolFailure("login_sid.lua gave no SessionInfo", cause=f"HTTP {r.status_code}", retry="no",
                              stop="check FRITZ_WEB_URL (the web interface, not the TR-064 port)") from None
        return {k: root.findtext(k) or "" for k in ("SID", "Challenge", "BlockTime")}

    def login(self) -> str:
        """A web session id by AVM's documented challenge-response (login_sid.lua version 2: PBKDF2-SHA256, else MD5)."""
        first = self._session(self._send("GET", "/login_sid.lua", client=self.web, params={"version": "2"}))
        ch, pw = first["Challenge"], self.cfg.password
        if ch.startswith("2$"):
            _, i1, s1, i2, s2 = ch.split("$")
            h1 = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(s1), int(i1))
            resp = f"{s2}${hashlib.pbkdf2_hmac('sha256', h1, bytes.fromhex(s2), int(i2)).hex()}"
        else:
            pw = "".join(c if ord(c) < 256 else "." for c in pw)
            resp = f"{ch}-{hashlib.md5(f'{ch}-{pw}'.encode('utf-16-le')).hexdigest()}"
        s = self._session(self._send("POST", "/login_sid.lua", client=self.web, params={"version": "2"},
                                     data={"username": self.cfg.user, "response": resp}))
        if not s["SID"] or s["SID"] == EMPTY_SID:
            block = f"; logins blocked for {s['BlockTime']} s" if s["BlockTime"] not in ("", "0") else ""
            raise ToolFailure("FRITZ!Box refused the web login", cause=f"FRITZ_USER/FRITZ_PASSWORD wrong, or the user lacks web access{block}",
                              retry="no", stop="check the user in the FRITZ!Box (System > FRITZ!Box Users)")
        register_secret(s["SID"])
        self._sid = s["SID"]
        return s["SID"]

    def request(self, method: str, path: str, params: dict | None = None, form: dict | None = None, *, base: str = "web",
             write: bool = False) -> dict:
        """One HTTP request on the box; returns answer(). base 'web' logs in and adds sid (to the form of a POST, else to
        the query) and logs in again once if the box answers 403; base 'tr064' uses the TR-064 port with digest auth."""
        method = str(method).upper()
        if method not in ("GET", "POST"):
            raise ToolFailure("method is GET or POST", cause=str(method)[:20], retry="no", stop="")
        if method == "POST" and not write:
            raise ToolFailure("a POST can change the box", cause="it goes through fritzbox_plan {op:'http'}", retry="no", stop="")
        if base not in ("web", "tr064"):
            raise ToolFailure("base is 'web' or 'tr064'", cause=str(base)[:20], retry="no", stop="")
        check_path(path)
        params, form = check_fields("params", params), check_fields("form", form)
        if form and method == "GET":
            raise ToolFailure("a GET takes params, not form", cause="", retry="no", stop="")
        if base == "tr064":
            return answer(self._send(method, path, params=params or None, data=form or None))
        for again in (False, True):
            sid = self._sid or self.login()
            q, d = (params, {**form, "sid": sid}) if method == "POST" else ({**params, "sid": sid}, None)
            r = self._send(method, path, client=self.web, params=q or None, data=d)
            if r.status_code != 403 or again:
                break
            self._sid = None
        return answer(r)
