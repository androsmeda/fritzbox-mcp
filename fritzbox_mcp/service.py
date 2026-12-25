"""FRITZ!Box tools: reads over TR-064, and changes as plan -> apply.

Changes:
  {op: "port-forward", external_port: 51820, protocol: "UDP", internal_client: "192.168.178.20", internal_port: 51820,
   description: "WireGuard", enabled: true}                  add, or replace a different mapping on the same port (that is a removal too)
  {op: "port-forward-delete", external_port: 51820, protocol: "UDP"}       a removal (FRITZ_MCP_DELETE)
  {op: "wifi", index: 3, enable: false}                       WLANConfiguration:<index> on or off
  {op: "block-internet", ip: "192.168.178.61", blocked: true}     cut one device off the internet (LAN still works)
  {op: "wake", mac: "AA:BB:CC:DD:EE:FF"}                      Wake-on-LAN
  {op: "reconnect"}                                           drop and redial the internet line (a new public IP if dynamic)
  {op: "reboot"}                                              the whole home network goes down for about 3 minutes
  {op: "call", service: "X_AVM-DE_Dect", action: "...", args: {NewX: ".."}}    any other TR-064 action; apply returns its answer
  {op: "http", method: "POST", path: "/data.lua", form: {page: ".."}}   any HTTP request on the box (web interface by default,
                                                              base "tr064" for the TR-064 port); apply returns the answer

HTTP reads (fritzbox_http_get) are GETs, except: data.lua and login_sid.lua, the AHA interface
(/webservices/homeautoswitch.lua) with a switchcmd not starting with "get", and any GET with a parameter named apply...,
btn..., submit..., delete... or remove...; those go through {op: "http"}. query.lua is refused for secret-looking variables. An http op
counts as a removal when "delete" or "remove" appears in its path, a params or form name, or its switchcmd/cmd/action
value. That is a best-effort reading of AVM's names, not a guarantee.
"""
from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from typing import Any

from fritzbox_mcp.core.engine import Engine, Switch
from fritzbox_mcp.core.errors import ToolFailure
from fritzbox_mcp.core.result import ok, warn

from .client import READ, SECRET, Fritz, check_fields, check_path, mask_json
from .config import Config

MAC = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
REMOVES = re.compile(r"(?i)delete|remove")
CHANGES = re.compile(r"(?i)apply|btn|submit|delete|remove")
CMD_KEYS = ("switchcmd", "cmd", "action")
HOST_COLS = ["IPAddress", "MACAddress", "Active", "HostName", "InterfaceType", "X_AVM-DE_Port", "X_AVM-DE_Speed",
             "X_AVM-DE_Guest", "X_AVM-DE_Disallow"]


def _port(where, v, name) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 65535:
        raise ToolFailure(f"{where}: {name} must be 1-65535", cause="", retry="no", stop="")
    return v


def http_read_refusal(path: str, params: dict) -> str | None:
    """Why a GET is not a read (it then goes through the plan op), or None."""
    p = path.lower().rstrip("/")
    segs = re.split(r"[/;]", p)                  # /data.lua/x and /data.lua;x may still reach the script
    if "data.lua" in segs:
        return "data.lua answers POSTs and some pages change settings; send it as a plan {op:'http', method:'POST'}"
    if "login_sid.lua" in segs:
        return "login_sid.lua manages the session (the server logs in itself); use a plan {op:'http'} if you mean it"
    if "homeautoswitch" in p:
        cmds = [v for k, v in params.items() if k.lower() == "switchcmd"]
        bad = [c for c in cmds if not c.lower().startswith("get")]           # two spellings would send two commands
        if bad or not cmds:
            cmd = bad[0] if bad else ""
            return (f"AHA switchcmd '{cmd[:40]}' is not a read (only get* commands are); send it as a plan "
                    "{op:'http', method:'GET', path:'/webservices/homeautoswitch.lua', params:{...}}")
    if any(CHANGES.match(k) for k in params):
        return "a parameter that applies or removes something; send it as a plan {op:'http', method:'GET'}"
    if "query.lua" in segs and any(SECRET.search(v) for v in params.values()):
        return ("query.lua answers under the name the caller picks, so a secret could not be recognised in the answer; "
                "leave out the variable that looks like a password or key")
    return None


def _proto(where, v) -> str:
    p = str(v or "").upper()
    if p not in ("TCP", "UDP"):
        raise ToolFailure(f"{where}: protocol is TCP or UDP", cause="", retry="no", stop="")
    return p


class Service:
    def __init__(self, cfg: Config | None = None, transport=None):
        self.cfg = cfg or Config.from_env()
        self.transport = transport
        self.engine = Engine("fritzbox", "fritzbox", max_items=100, switches={
            "delete": Switch(self.cfg.delete, "FRITZ_MCP_DELETE", "removes things", "removals are off")})
        self.audit, self.plans = self.engine.audit, self.engine.plans
        self._fritz: Fritz | None = None
        self._wan_svc: str | None = None

    @property
    def fritz(self) -> Fritz:
        if self._fritz is None:
            self._fritz = Fritz(self.cfg, self.transport)
        return self._fritz

    def _wan(self, write: bool = False) -> str:
        """WANIPConnection on fibre/cable, WANPPPConnection on DSL. Some boxes answer on both, so the connected one wins,
        and only that one is remembered. With none connected, reads get the first that answers and writes are refused."""
        if self._wan_svc is None:
            first = None
            for s in ("WANIPConnection", "WANPPPConnection"):
                try:
                    st = self.fritz.call(s, "GetStatusInfo")
                except ToolFailure:
                    continue
                if st.get("NewConnectionStatus") == "Connected":
                    self._wan_svc = s
                    return s
                first = first or s
            if first is None:
                raise ToolFailure("no WAN connection service answered", cause="neither WANIPConnection nor WANPPPConnection", retry="no", stop="")
            if write:
                raise ToolFailure("no WAN connection is up, so it is unclear which service to change",
                                  cause="neither WANIPConnection nor WANPPPConnection reports Connected", retry="no",
                                  stop="wait until fritzbox_status shows Connected, then make a new plan")
            return first
        return self._wan_svc

    def _list_path(self, action: str, key: str) -> bytes:
        path = self.fritz.call("Hosts", action).get(key, "")
        if not path.startswith("/"):
            raise ToolFailure("the box returned no list path", cause=action, retry="safe", stop="")
        return self.fritz.fetch(path)

    def _forwards(self) -> list[dict]:
        wan = self._wan()
        n = int(self.fritz.call(wan, "GetPortMappingNumberOfEntries").get("NewPortMappingNumberOfEntries") or 0)
        out = []
        for i in range(n):
            e = self.fritz.call(wan, "GetGenericPortMappingEntry", {"NewPortMappingIndex": i})
            out.append({"index": i, "external_port": int(e.get("NewExternalPort") or 0), "protocol": e.get("NewProtocol"),
                        "internal_client": e.get("NewInternalClient"), "internal_port": int(e.get("NewInternalPort") or 0),
                        "enabled": e.get("NewEnabled") == "1", "description": e.get("NewPortMappingDescription"),
                        "remote_host": e.get("NewRemoteHost") or None})
        return out

    def _wlans(self) -> list[str]:
        return sorted((st.split(":service:")[-1] for st in self.fritz.services() if ":service:WLANConfiguration:" in st),
                      key=lambda s: int(s.rsplit(":", 1)[-1]))

    # -- reads ------------------------------------------------------------------------------
    def status(self) -> dict:
        f = self.fritz
        info = f.call("DeviceInfo", "GetInfo")
        wan = self._wan()
        st = f.call(wan, "GetStatusInfo")
        ext = f.call(wan, "GetExternalIPAddress").get("NewExternalIPAddress")
        try:
            link = f.call("WANCommonInterfaceConfig", "GetCommonLinkProperties")
        except ToolFailure:
            link = {}
        down = int(link.get("NewLayer1DownstreamMaxBitRate") or 0)
        up = int(link.get("NewLayer1UpstreamMaxBitRate") or 0)
        try:  # the provisioned rate in bytes/s; on fiber the Layer1 fields hold a 1 Mbit/s placeholder
            mon = f.call("WANCommonInterfaceConfig", "X_AVM-DE_GetOnlineMonitor", {"NewSyncGroupIndex": 0})
            down = int(mon.get("Newmax_ds") or 0) * 8 or down
            up = int(mon.get("Newmax_us") or 0) * 8 or up
        except ToolFailure:
            pass
        lan = f.call("LANHostConfigManagement", "GetInfo")
        data = {"model": info.get("NewModelName"), "firmware": info.get("NewSoftwareVersion"),
                "uptime_h": round(int(info.get("NewUpTime") or 0) / 3600, 1), "wan_service": wan,
                "connection": st.get("NewConnectionStatus"), "public_ip": ext,
                "link": {"status": link.get("NewPhysicalLinkStatus"), "down_mbit": round(down / 1e6), "up_mbit": round(up / 1e6)},
                "dhcp": {"on": lan.get("NewDHCPServerEnable") == "1", "from": lan.get("NewMinAddress"), "to": lan.get("NewMaxAddress")},
                "delete_enabled": self.cfg.delete}
        bad = st.get("NewConnectionStatus") != "Connected"
        return (warn if bad else ok)(f"{data['model']} {data['firmware']}: internet {data['connection']}, public IP {ext}", data=data,
                                     next_actions=["fritzbox_hosts", "fritzbox_port_forwards", "fritzbox_wifi"])

    def hosts(self, active_only: bool = False, query: str = "") -> dict:
        root = ET.fromstring(self._list_path("X_AVM-DE_GetHostListPath", "NewX_AVM-DE_HostListPath"))
        rows = []
        for it in root.iter("Item"):
            r = {c.replace("X_AVM-DE_", "").lower(): (it.findtext(c) or "") for c in HOST_COLS}
            r["active"] = r["active"] == "1"
            r["guest"] = r["guest"] == "1"
            r["internet_blocked"] = r.pop("disallow") == "1"
            rows.append(r)
        if active_only:
            rows = [r for r in rows if r["active"]]
        if query:
            q = query.lower()
            rows = [r for r in rows if q in " ".join(str(v) for v in r.values()).lower()]

        def ipkey(r):
            try:
                return (0, int(ipaddress.ip_address(r["ipaddress"])))
            except ValueError:
                return (1, 0)
        rows.sort(key=ipkey)
        return ok(f"{len(rows)} devices, {sum(r['active'] for r in rows)} active", data={"items": rows})

    def mesh(self) -> dict:
        m = json.loads(self._list_path("X_AVM-DE_GetMeshListPath", "NewX_AVM-DE_MeshListPath"))
        rows = []
        for n in m.get("nodes", []):
            links = [{"via": f"{i.get('name', '')}:{i.get('type', '')}", "rate_mbit": [round((l.get("cur_data_rate_rx") or 0) / 1000),
                                                                                      round((l.get("cur_data_rate_tx") or 0) / 1000)]}
                     for i in n.get("node_interfaces", []) for l in i.get("node_links", [])[:1]]
            rows.append({"name": n.get("device_name"), "model": n.get("device_model"), "role": n.get("mesh_role"),
                         "is_meshed": n.get("is_meshed"), "links": links})
        return ok(f"{len(rows)} mesh nodes", data={"items": rows})

    def wifi(self) -> dict:
        rows = []
        for svc in self._wlans():
            i = self.fritz.call(svc, "GetInfo")
            try:
                assoc = int(self.fritz.call(svc, "GetTotalAssociations").get("NewTotalAssociations") or 0)
            except ToolFailure:
                assoc = None
            rows.append({"index": int(svc.rsplit(":", 1)[-1]), "ssid": i.get("NewSSID"), "enabled": i.get("NewEnable") == "1",
                         "status": i.get("NewStatus"), "channel": i.get("NewChannel"), "standard": i.get("NewStandard"),
                         "security": i.get("NewBeaconType"), "clients": assoc})
        return ok(f"{len(rows)} Wi-Fi interfaces, {sum(r['enabled'] for r in rows)} on", data={"items": rows})

    def port_forwards(self) -> dict:
        rows = self._forwards()
        return ok(f"{len(rows)} port forwards", data={"items": rows})

    def services(self) -> dict:
        names = sorted(st.split(":service:")[-1] for st in self.fritz.services())
        return ok(f"{len(names)} TR-064 services", data={"items": names})

    def actions(self, service: str) -> dict:
        acts = self.fritz.actions(service)
        return ok(f"{len(acts)} actions on {service}",
                  data={"items": [{"action": a, "read": bool(READ.match(a)),
                                   "in": [{"name": n, **io["types"].get(n, {})} for n in io["in"]], "out": io["out"]}
                                  for a, io in sorted(acts.items())]})

    def get(self, service: str, action: str, args: dict | None = None) -> dict:
        return ok(f"{service} {action}", data=self.fritz.call(service, action, args))

    def http_get(self, path: str, params: dict | None = None, base: str = "web") -> dict:
        check_path(path)
        params = check_fields("params", params)
        why = http_read_refusal(path, params)
        if why:
            raise ToolFailure(f"GET {path} is not a read", cause=why, retry="no", stop="")
        a = self.fritz.request("GET", path, params, base=base)
        return (ok if a["status"] < 400 else warn)(f"GET {path}: HTTP {a['status']}", data=a)

    # -- plan ---------------------------------------------------------------------------------
    def _plan_one(self, where, ch, warnings) -> list[dict]:
        op = ch.get("op")
        if op in ("port-forward", "port-forward-delete"):
            self._wan(write=True)  # the plan must compare with the service apply will change
            ext, proto = _port(where, ch.get("external_port"), "external_port"), _proto(where, ch.get("protocol"))
            cur = next((f for f in self._forwards() if f["external_port"] == ext and f["protocol"] == proto), None)
            if op == "port-forward-delete":
                if not cur:
                    warnings.append(f"{where}: no forward on {proto} {ext}")
                    return []
                return [{"op": "delete-forward", "cls": "delete", "ext": ext, "proto": proto, "show": {"remove": cur}}]
            try:
                client = str(ipaddress.IPv4Address(str(ch.get("internal_client") or "")))
            except ValueError:
                raise ToolFailure(f"{where}: internal_client must be a LAN IPv4 address", cause="", retry="no", stop="") from None
            if not ipaddress.IPv4Address(client).is_private:
                raise ToolFailure(f"{where}: internal_client must be a LAN address", cause=client, retry="no", stop="")
            want = {"external_port": ext, "protocol": proto, "internal_client": client,
                    "internal_port": _port(where, ch.get("internal_port", ext), "internal_port"),
                    "enabled": bool(ch.get("enabled", True)), "description": str(ch.get("description") or f"mcp {proto} {ext}")[:60]}
            if cur and all(cur.get(k) == v for k, v in want.items()):
                warnings.append(f"{where}: {proto} {ext} already forwards to {client}:{want['internal_port']}")
                return []
            warnings.append(f"{where}: opens {proto} {ext} from the internet to {client}:{want['internal_port']}")
            out = []
            if cur:
                warnings.append(f"{where}: replaces the existing forward to {cur['internal_client']}:{cur['internal_port']}")
                out.append({"op": "delete-forward", "cls": "delete", "ext": ext, "proto": proto, "show": {"replace": cur}})
            out.append({"op": "add-forward", "cls": "change", "want": want, "show": {"add": want}})
            return out
        if op == "wifi":
            idx, en = ch.get("index"), ch.get("enable")
            svc = f"WLANConfiguration:{idx}"
            if svc not in self._wlans() or not isinstance(en, bool):
                raise ToolFailure(f"{where}: index is one of {[int(s.rsplit(':', 1)[1]) for s in self._wlans()]} and enable true/false",
                                  cause="see fritzbox_wifi", retry="no", stop="")
            i = self.fritz.call(svc, "GetInfo")
            if (i.get("NewEnable") == "1") is en:
                warnings.append(f"{where}: {i.get('NewSSID')} is already {'on' if en else 'off'}")
                return []
            if not en:
                warnings.append(f"{where}: devices on '{i.get('NewSSID')}' drop off, and so does a mesh repeater whose uplink uses it")
            return [{"op": "wifi", "cls": "change", "svc": svc, "enable": en, "show": {"ssid": i.get("NewSSID"), "enable": en}}]
        if op == "block-internet":
            try:
                ip = str(ipaddress.IPv4Address(str(ch.get("ip") or "")))
            except ValueError:
                raise ToolFailure(f"{where}: ip must be an IPv4 address", cause="", retry="no", stop="") from None
            b = ch.get("blocked")
            if not isinstance(b, bool):
                raise ToolFailure(f"{where}: blocked is true/false", cause="", retry="no", stop="")
            if b and ip in self.cfg.key_hosts:
                warnings.append(f"{where}: {ip} is {self.cfg.key_hosts[ip]} (FRITZ_MCP_KEY_HOSTS); its services lose the internet")
            return [{"op": "block", "cls": "change", "ip": ip, "blocked": b, "show": {"ip": ip, "internet": "blocked" if b else "allowed"}}]
        if op == "wake":
            mac = str(ch.get("mac") or "")
            if not MAC.match(mac):
                raise ToolFailure(f"{where}: mac looks like AA:BB:CC:DD:EE:FF", cause="", retry="no", stop="")
            return [{"op": "wake", "cls": "change", "mac": mac.upper(), "show": {"mac": mac.upper()}}]
        if op == "reconnect":
            self._wan(write=True)
            warnings.append(f"{where}: the internet drops for a few seconds and the public IP may change; tunnels and VPN peers reconnect")
            return [{"op": "reconnect", "cls": "change", "show": {}}]
        if op == "reboot":
            warnings.append(f"{where}: the whole home network (Wi-Fi, DHCP, DNS, every uplink through the box) is down for about 3 minutes")
            return [{"op": "reboot", "cls": "change", "show": {}}]
        if op == "call":
            svc, action, args = ch.get("service"), ch.get("action"), ch.get("args") or {}
            if not isinstance(svc, str) or not isinstance(action, str) or not isinstance(args, dict):
                raise ToolFailure(f"{where}: needs service, action and args (an object)", cause="see fritzbox_actions", retry="no", stop="")
            acts = self.fritz.actions(svc)
            if action not in acts:
                raise ToolFailure(f"{where}: {svc} has no action {action}", cause="see fritzbox_actions", retry="no", stop="")
            extra = set(args) - set(acts[action]["in"])
            if extra:
                raise ToolFailure(f"{where}: {action} takes {acts[action]['in']}", cause=f"unknown: {sorted(extra)}", retry="no", stop="")
            cls = "delete" if re.search(r"(?i)delete|remove", action) else "change"
            return [{"op": "call", "cls": cls, "svc": svc, "action": action, "args": {k: str(v) for k, v in args.items()},
                     "show": {"service": svc, "action": action, "args": mask_json(args)}}]
        if op == "http":
            method, path, base = str(ch.get("method") or "").upper(), ch.get("path"), ch.get("base") or "web"
            if method not in ("GET", "POST") or base not in ("web", "tr064"):
                raise ToolFailure(f"{where}: method is GET or POST, base 'web' (default) or 'tr064'", cause="", retry="no", stop="")
            check_path(path)
            params, form = check_fields("params", ch.get("params")), check_fields("form", ch.get("form"))
            if form and method == "GET":
                raise ToolFailure(f"{where}: a GET takes params, not form", cause="", retry="no", stop="")
            words = [path, *params, *form, *(v for k, v in {**params, **form}.items() if k.lower() in CMD_KEYS)]
            cls = "delete" if any(REMOVES.search(w) for w in words) else "change"
            show = {"method": method, "base": base, "path": path, **({"params": mask_json(params)} if params else {}), **({"form": mask_json(form)} if form else {})}
            return [{"op": "http", "cls": cls, "method": method, "base": base, "path": path, "params": params, "form": form, "show": show}]
        raise ToolFailure(f"{where}: unknown op '{op}'", cause="op is port-forward, port-forward-delete, wifi, block-internet, wake, "
                          "reconnect, reboot, call or http", retry="no", stop="")

    def _snapshot(self, o: dict) -> Any:
        if o["op"] in ("add-forward", "delete-forward"):
            key = (o["want"]["external_port"], o["want"]["protocol"]) if o["op"] == "add-forward" else (o["ext"], o["proto"])
            return [f for f in self._forwards() if (f["external_port"], f["protocol"]) == key] if o["op"] == "delete-forward" else None
        if o["op"] == "wifi":
            return self.fritz.call(o["svc"], "GetInfo").get("NewEnable")
        return None

    # -- plan / apply (core.engine) ---------------------------------------------------
    def plan(self, changes: list[dict]) -> dict:
        if not isinstance(changes, list) or not changes or len(changes) > 20:
            raise ToolFailure("changes must be a list of 1-20 changes", cause="", retry="no", stop="")
        ops: list[dict] = []
        warnings: list[str] = []
        for i, ch in enumerate(changes):
            if not isinstance(ch, dict):
                raise ToolFailure(f"change {i + 1}: not an object", cause="", retry="no", stop="")
            ops += self._plan_one(f"change {i + 1}", ch, warnings)
        return self.engine.plan(ops, warnings, snapshot=self._snapshot, extra={"delete_enabled": self.cfg.delete})

    def apply(self, plan_id: str, expect: str) -> dict:
        return self.engine.apply(plan_id, expect, snapshot=self._snapshot, do=self._do,
                                 stop_hint="read the state (fritzbox_status and the list tools), then make a new plan; do not retry blindly")

    def _do(self, o: dict) -> Any:
        """Performs one op; call and http return the box's answer (secret-looking fields masked), the others None."""
        f, k = self.fritz, o["op"]
        if k == "add-forward":
            w = o["want"]
            f.call(self._wan(write=True), "AddPortMapping", {"NewRemoteHost": "", "NewExternalPort": w["external_port"], "NewProtocol": w["protocol"],
                                                    "NewInternalPort": w["internal_port"], "NewInternalClient": w["internal_client"],
                                                    "NewEnabled": int(w["enabled"]), "NewPortMappingDescription": w["description"],
                                                    "NewLeaseDuration": 0}, write=True)
        elif k == "delete-forward":
            f.call(self._wan(write=True), "DeletePortMapping", {"NewRemoteHost": "", "NewExternalPort": o["ext"], "NewProtocol": o["proto"]}, write=True)
        elif k == "wifi":
            f.call(o["svc"], "SetEnable", {"NewEnable": int(o["enable"])}, write=True)
        elif k == "block":
            f.call("X_AVM-DE_HostFilter", "DisallowWANAccessByIP", {"NewIPv4Address": o["ip"], "NewDisallow": int(o["blocked"])}, write=True)
        elif k == "wake":
            f.call("Hosts", "X_AVM-DE_WakeOnLANByMACAddress", {"NewMACAddress": o["mac"]}, write=True)
        elif k == "reconnect":
            f.call(self._wan(write=True), "ForceTermination", write=True)
        elif k == "reboot":
            f.call("DeviceConfig", "Reboot", write=True)
        elif k == "call":
            return f.call(o["svc"], o["action"], o["args"], write=True)
        elif k == "http":
            return f.request(o["method"], o["path"], o["params"], o["form"], base=o["base"], write=True)
        else:
            raise ToolFailure("unknown operation in plan", cause=k, retry="no", stop="report it")
