"""A small stateful fake of a FRITZ!Box's TR-064 interface: digest challenge, tr64desc.xml, SCPDs, SOAP control URLs,
and the host and mesh list files; and of its web interface on the default port: login_sid.lua (PBKDF2, or MD5 with
md5_login), the AHA interface and data.lua, each needing a valid sid."""
import hashlib
import json
import re
import secrets
from urllib.parse import parse_qsl

import httpx

USER, PASSWORD = "mcp", "fritz-pass-1234"
WLAN_KEY = "supersecretwifikey99"

SERVICES = ["DeviceInfo:1", "DeviceConfig:1", "LANHostConfigManagement:1", "WANCommonInterfaceConfig:1", "WANIPConnection:1",
            "WANPPPConnection:1", "Hosts:1", "X_AVM-DE_HostFilter:1", "WLANConfiguration:1", "WLANConfiguration:2", "WLANConfiguration:3", "X_AVM-DE_Dect:1"]
URL_SID = "sid=0123456789abcdef"
AIN = "087610000001"
ACTIONS = {"DeviceConfig:1": {"Reboot": ([], []), "X_AVM-DE_CreateUrlSID": ([], ["NewX_AVM-DE_UrlSID"])},
           "X_AVM-DE_Dect:1": {"GetNumberOfDectEntries": ([], ["NewNumberOfEntries"]), "X_AVM-DE_SetDectEnable": (["NewEnable"], []),
                                "GetGenericDectEntry": (["NewIndex"], ["NewModel"]), "X_AVM-DE_SetDectMode": (["NewMode"], [])}}
# stateVariable bodies for the SCPD's serviceStateTable; an argument NewX relates to the variable X
STATE = {"X_AVM-DE_Dect:1": {"Enable": "<dataType>boolean</dataType>",
                             "Index": "<dataType>ui2</dataType><allowedValueRange><minimum>0</minimum><maximum>5</maximum></allowedValueRange>",
                             "Mode": "<dataType>string</dataType><defaultValue>eco</defaultValue>"
                                     "<allowedValueList><allowedValue>eco</allowedValue><allowedValue>full</allowedValue></allowedValueList>"}}


def _st(name):
    base, ver = name.split(":")
    return f"urn:dslforum-org:service:{base}:{ver}"


def _desc():
    svcs = "".join(f"<service><serviceType>{_st(s)}</serviceType><controlURL>/upnp/control/{s.replace(':', '')}</controlURL>"
                   f"<SCPDURL>/scpd/{s.replace(':', '')}.xml</SCPDURL></service>" for s in SERVICES)
    return f'<root xmlns="urn:dslforum-org:device-1-0"><device><serviceList>{svcs}</serviceList></device></root>'


def _scpd(name):
    acts = ACTIONS.get(name, {})
    body = "".join(f"<action><name>{a}</name><argumentList>"
                   + "".join(f"<argument><name>{x}</name><direction>in</direction><relatedStateVariable>{x[3:]}</relatedStateVariable></argument>"
                             for x in ins)
                   + "".join(f"<argument><name>{x}</name><direction>out</direction></argument>" for x in outs)
                   + "</argumentList></action>" for a, (ins, outs) in acts.items())
    table = "".join(f'<stateVariable sendEvents="no"><name>{n}</name>{v}</stateVariable>' for n, v in STATE.get(name, {}).items())
    return (f'<scpd xmlns="urn:dslforum-org:service-1-0"><actionList>{body}</actionList>'
            f'<serviceStateTable>{table}</serviceStateTable></scpd>')


def _soap(action, st, out):
    fields = "".join(f"<{k}>{v}</{k}>" for k, v in out.items())
    return httpx.Response(200, text=f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                                    f'<u:{action}Response xmlns:u="{st}">{fields}</u:{action}Response></s:Body></s:Envelope>')


def _fault(code, desc):
    return httpx.Response(500, text=f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><UPnPError>'
                                    f'<errorCode>{code}</errorCode><errorDescription>{desc}</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>')


class FakeFritz:
    def __init__(self):
        self.calls: list[tuple[str, dict]] = []
        self.wan = {"WANIPConnection": "Connected"}  # service: status; a service that is not here answers with a fault
        self.forwards = [{"NewExternalPort": "51820", "NewProtocol": "UDP", "NewInternalClient": "192.168.178.20", "NewInternalPort": "51820",
                          "NewEnabled": "1", "NewPortMappingDescription": "WireGuard", "NewRemoteHost": ""}]
        self.wlan = {1: {"NewSSID": "Home", "NewEnable": "1"}, 2: {"NewSSID": "Home 5G", "NewEnable": "1"}, 3: {"NewSSID": "Guest", "NewEnable": "0"}}
        self.blocked: set[str] = set()
        self.sids: set[str] = set()
        self.logins = 0
        self.md5_login = False
        self.switch_on = False
        self.web_calls: list[tuple[str, str, dict, dict]] = []
        self.transport = httpx.MockTransport(self.handle)

    # -- web interface ---------------------------------------------------------------------
    def _challenge(self):
        return "1234567z" if self.md5_login else "2$10$5a1711$10$bd1c3a"

    def _expected(self, ch):
        if ch.startswith("2$"):
            _, i1, s1, i2, s2 = ch.split("$")
            h1 = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), bytes.fromhex(s1), int(i1))
            return f"{s2}${hashlib.pbkdf2_hmac('sha256', h1, bytes.fromhex(s2), int(i2)).hex()}"
        return f"{ch}-{hashlib.md5(f'{ch}-{PASSWORD}'.encode('utf-16-le')).hexdigest()}"

    def _session(self, sid, ch=""):
        return httpx.Response(200, headers={"content-type": "text/xml"},
                              text=f"<SessionInfo><SID>{sid}</SID><Challenge>{ch}</Challenge><BlockTime>0</BlockTime></SessionInfo>")

    def web(self, req: httpx.Request) -> httpx.Response:
        path, q = req.url.path, dict(req.url.params)
        form = dict(parse_qsl(req.content.decode())) if req.method == "POST" else {}
        self.web_calls.append((req.method, path, q, form))
        if path == "/login_sid.lua":
            if req.method == "GET":
                return self._session("0" * 16, self._challenge())
            if form.get("username") == USER and form.get("response") == self._expected(self._challenge()):
                self.logins += 1
                sid = secrets.token_hex(8)
                self.sids.add(sid)
                return self._session(sid)
            return self._session("0" * 16, self._challenge())
        if (form.get("sid") if req.method == "POST" else q.get("sid")) not in self.sids:
            return httpx.Response(403, text="Forbidden")
        if path == "/webservices/homeautoswitch.lua":
            cmd = q.get("switchcmd")
            if cmd == "getswitchlist":
                return httpx.Response(200, headers={"content-type": "text/plain"}, text=AIN + "\n")
            if cmd == "getdevicelistinfos":
                return httpx.Response(200, headers={"content-type": "text/xml"},
                                      text=f'<devicelist version="1"><device identifier="{AIN}"><name>Lamp</name>'
                                           f'<switch><state>{int(self.switch_on)}</state></switch></device></devicelist>')
            if cmd in ("setswitchon", "setswitchoff") and q.get("ain") == AIN:
                self.switch_on = cmd == "setswitchon"
                return httpx.Response(200, headers={"content-type": "text/plain"}, text=f"{int(self.switch_on)}\n")
            return httpx.Response(400, text="bad switchcmd")
        if path == "/data.lua" and req.method == "POST":
            return httpx.Response(200, headers={"content-type": "application/json"},
                                  text=json.dumps({"pid": form.get("page"), "data": {"wlan": {"ssid": "Home", "pskvalue": WLAN_KEY}}}))
        if path == "/query.lua":
            return httpx.Response(200, headers={"content-type": "application/json"}, text=json.dumps({"uptime": "7200"}))
        return httpx.Response(404, text="not found")

    def handle(self, req: httpx.Request) -> httpx.Response:
        if req.url.port in (None, 443):
            return self.web(req)
        auth = req.headers.get("authorization", "")
        if not auth.startswith("Digest ") or f'username="{USER}"' not in auth:
            return httpx.Response(401, headers={"WWW-Authenticate": 'Digest realm="F!Box SOAP-Auth", nonce="abc123", algorithm=MD5, qop="auth"'})
        path = req.url.path
        if req.method == "GET":
            if path == "/tr64desc.xml":
                return httpx.Response(200, text=_desc())
            m = re.fullmatch(r"/scpd/(.+)\.xml", path)
            if m:
                name = next(s for s in SERVICES if s.replace(":", "") == m.group(1))
                return httpx.Response(200, text=_scpd(name))
            if path == "/hostlist.xml":
                return httpx.Response(200, text="<List><Item><IPAddress>192.168.178.20</IPAddress><MACAddress>AA:BB:CC:00:00:20</MACAddress>"
                                                "<Active>1</Active><HostName>nas</HostName><InterfaceType>Ethernet</InterfaceType></Item>"
                                                "<Item><IPAddress>192.168.178.161</IPAddress><MACAddress>AA:BB:CC:00:01:61</MACAddress><Active>0</Active>"
                                                "<HostName>plug</HostName><InterfaceType>802.11</InterfaceType><X_AVM-DE_Disallow>1</X_AVM-DE_Disallow></Item></List>")
            if path == "/igddesc.xml":
                return httpx.Response(200, headers={"content-type": "text/xml"},
                                      text='<root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>FRITZ!Box 5590</friendlyName></device></root>')
            if path == "/meshlist.json":
                return httpx.Response(200, text=json.dumps({"nodes": [{"device_name": "fritz.box", "device_model": "FRITZ!Box 5590", "mesh_role": "master",
                                                                       "node_interfaces": [{"name": "LAN:1", "type": "LAN", "node_links": [{"cur_data_rate_rx": 1000000}]}]}]}))
            return httpx.Response(404)
        m = re.fullmatch(r"/upnp/control/(.+)", path)
        name = next(s for s in SERVICES if s.replace(":", "") == m.group(1))
        st = _st(name)
        action = req.headers["soapaction"].strip('"').split("#")[1]
        body = req.content.decode()
        args = dict(re.findall(r"<(New[\w-]+)>([^<]*)</New[\w-]+>", body))
        self.calls.append((f"{name} {action}", args))
        svc = name.split(":")[0]
        if svc == "DeviceInfo" and action == "GetInfo":
            return _soap(action, st, {"NewModelName": "FRITZ!Box 5590 Fiber", "NewSoftwareVersion": "256.08.00", "NewUpTime": "7200"})
        if svc in self.wan:
            if action == "GetStatusInfo":
                return _soap(action, st, {"NewConnectionStatus": self.wan[svc]})
            if action == "GetExternalIPAddress":
                return _soap(action, st, {"NewExternalIPAddress": "203.0.113.7" if self.wan[svc] == "Connected" else ""})
            if action == "GetPortMappingNumberOfEntries":
                return _soap(action, st, {"NewPortMappingNumberOfEntries": str(len(self.forwards))})
            if action == "GetGenericPortMappingEntry":
                i = int(args["NewPortMappingIndex"])
                return _soap(action, st, self.forwards[i]) if i < len(self.forwards) else _fault(713, "SpecifiedArrayIndexInvalid")
            if action == "AddPortMapping":
                self.forwards.append({k: args[k] for k in ("NewExternalPort", "NewProtocol", "NewInternalClient", "NewInternalPort", "NewEnabled",
                                                           "NewPortMappingDescription", "NewRemoteHost")})
                return _soap(action, st, {})
            if action == "DeletePortMapping":
                self.forwards = [f for f in self.forwards if (f["NewExternalPort"], f["NewProtocol"]) != (args["NewExternalPort"], args["NewProtocol"])]
                return _soap(action, st, {})
            if action == "ForceTermination":
                return _soap(action, st, {})
        if svc == "WANCommonInterfaceConfig":
            if action == "X_AVM-DE_GetOnlineMonitor":
                if not getattr(self, "online_monitor", True):
                    return _fault(401, "Invalid Action")
                # bytes per second, as fiber models report them (1000 / 500 Mbit/s)
                return _soap(action, st, {"NewSyncGroupMode": "FIBER", "Newmax_ds": "125000000", "Newmax_us": "62500000"})
            # on fiber the box answers the Layer1 rates with a 1 Mbit/s placeholder
            return _soap(action, st, {"NewPhysicalLinkStatus": "Up", "NewLayer1DownstreamMaxBitRate": "1000000", "NewLayer1UpstreamMaxBitRate": "1000000"})
        if svc == "LANHostConfigManagement":
            return _soap(action, st, {"NewDHCPServerEnable": "1", "NewMinAddress": "192.168.178.100", "NewMaxAddress": "192.168.178.200"})
        if svc == "Hosts":
            if action == "X_AVM-DE_GetHostListPath":
                return _soap(action, st, {"NewX_AVM-DE_HostListPath": "/hostlist.xml"})
            if action == "X_AVM-DE_GetMeshListPath":
                return _soap(action, st, {"NewX_AVM-DE_MeshListPath": "/meshlist.json"})
            if action == "X_AVM-DE_WakeOnLANByMACAddress":
                return _soap(action, st, {})
        if svc == "WLANConfiguration":
            idx = int(name.split(":")[1])
            if action == "GetInfo":
                return _soap(action, st, {**self.wlan[idx], "NewChannel": "6", "NewBeaconType": "11i", "NewX_AVM-DE_PossibleBeaconTypes": "x"})
            if action == "GetTotalAssociations":
                return _soap(action, st, {"NewTotalAssociations": "4"})
            if action == "GetSecurityKeys":
                return _soap(action, st, {"NewKeyPassphrase": WLAN_KEY, "NewWEPKey0": ""})
            if action == "SetEnable":
                self.wlan[idx]["NewEnable"] = args["NewEnable"]
                return _soap(action, st, {})
        if svc == "X_AVM-DE_HostFilter" and action == "DisallowWANAccessByIP":
            (self.blocked.add if args["NewDisallow"] == "1" else self.blocked.discard)(args["NewIPv4Address"])
            return _soap(action, st, {})
        if svc == "DeviceConfig" and action == "Reboot":
            return _soap(action, st, {})
        if svc == "DeviceConfig" and action == "X_AVM-DE_CreateUrlSID":
            return _soap(action, st, {"NewX_AVM-DE_UrlSID": URL_SID})
        if svc == "X_AVM-DE_Dect":
            return _soap(action, st, {"NewNumberOfEntries": "2"} if action.startswith("Get") else {})
        return _fault(401, "Invalid Action")
