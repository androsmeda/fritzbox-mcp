"""TR-064 client (SOAP over HTTPS with digest auth).

Reads are actions named Get*, X_AVM-DE_Get* or X_Get* (WANIPConnection X_GetDNSServers); anything else is a change and is sent only from apply (write=True).
Answer fields that look secret (passwords, Wi-Fi keys, PSKs, PINs) come back as <hidden>.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import httpx
from fritzbox_mcp.core.errors import ToolFailure
from fritzbox_mcp.core.redact import MASK, redact_text, register_secret

from .config import Config

DEV_NS = "{urn:dslforum-org:device-1-0}"
SVC_NS = "{urn:dslforum-org:service-1-0}"
SECRET = re.compile(r"(?i)pass|psk|key(?!index)|secret|pin\b|wep|token")
READ = re.compile(r"^(Get|X_AVM-DE_Get|X_Get)")
NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ARG = re.compile(r"^New[A-Za-z0-9_-]{1,64}$")
UPNP = {401: "invalid action", 402: "invalid arguments", 501: "action failed", 606: "not authorized (the user lacks the right)",
        713: "no such entry (index out of range)", 714: "no such entry", 718: "conflict: that port mapping already exists",
        820: "internal error"}


class Fritz:
    def __init__(self, cfg: Config, transport: httpx.BaseTransport | None = None):
        if not cfg.configured:
            raise ToolFailure("FRITZ!Box is not configured", cause="FRITZ_USER or FRITZ_PASSWORD is missing in this MCP server's environment",
                              retry="no", stop="set them in the user environment, restart the MCP client")
        register_secret(cfg.password)
        self.cfg = cfg
        # the box sits on the LAN with a self-signed certificate, so it isn't verified
        self.http = httpx.Client(base_url=cfg.url, timeout=cfg.timeout, transport=transport, verify=False,
                                 auth=httpx.DigestAuth(cfg.user, cfg.password))
        self._svcs: dict[str, dict] | None = None

    def _send(self, method, path, **kw) -> httpx.Response:
        try:
            r = self.http.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise ToolFailure("FRITZ!Box is unreachable", cause=f"{type(e).__name__}: {redact_text(str(e))[:200]}",
                              retry="safe for reads; after a change, read the state before retrying", stop="check FRITZ_URL and the LAN") from None
        if r.status_code == 401:
            raise ToolFailure("FRITZ!Box refused the login", cause="FRITZ_USER/FRITZ_PASSWORD wrong, or the box locked logins after failures",
                              retry="no", stop="check the user in the FRITZ!Box (System > FRITZ!Box Users)")
        return r

    def fetch(self, path: str) -> bytes:
        if not path.startswith("/") or ".." in path:
            raise ToolFailure("bad path", cause=path, retry="no", stop="")
        r = self._send("GET", path)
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
            m = re.search(r"<errorCode>(\d+)</errorCode>.*?<errorDescription>([^<]*)", r.text, re.S)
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
