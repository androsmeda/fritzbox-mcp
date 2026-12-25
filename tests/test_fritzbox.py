import json

import pytest
from fake_fritz import AIN, PASSWORD, URL_SID, USER, WLAN_KEY, FakeFritz

from fritzbox_mcp.config import Config
from fritzbox_mcp.core.errors import ToolFailure
from fritzbox_mcp.server import build
from fritzbox_mcp.service import Service


@pytest.fixture
def fake():
    return FakeFritz()


@pytest.fixture
def mk(tmp_path, monkeypatch, fake):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path / "state"))

    def make(delete=False):
        return Service(Config(url="https://fritz.test:49443", user=USER, password=PASSWORD, delete=delete), transport=fake.transport)
    return make


def go(s, r):
    assert r["status"] in ("success", "warning"), r
    return s.apply(r["data"]["plan_id"], r["data"]["expect"])


def changes(fake):
    return [c for c, _ in fake.calls if not c.split(" ")[1].startswith(("Get", "X_AVM-DE_Get", "X_Get"))]


def test_reads(mk, fake):
    s = mk()
    st = s.status()["data"]
    assert st["model"] == "FRITZ!Box 5590 Fiber" and st["connection"] == "Connected" and st["public_ip"] == "203.0.113.7"
    assert st["link"] == {"status": "Up", "down_mbit": 1000, "up_mbit": 500} and st["dhcp"]["from"] == "192.168.178.100"
    fake.online_monitor = False  # an older box without the online monitor: the Layer1 fields are used
    assert s.status()["data"]["link"] == {"status": "Up", "down_mbit": 1, "up_mbit": 1}
    h = s.hosts()["data"]["items"]
    assert [x["hostname"] for x in h] == ["nas", "plug"] and h[1]["internet_blocked"] is True
    assert s.hosts(active_only=True)["data"]["items"][0]["ipaddress"] == "192.168.178.20"
    assert s.mesh()["data"]["items"][0]["model"] == "FRITZ!Box 5590"
    w = s.wifi()["data"]["items"]
    assert [x["ssid"] for x in w] == ["Home", "Home 5G", "Guest"] and w[2]["enabled"] is False and w[0]["clients"] == 4
    assert s.port_forwards()["data"]["items"][0]["description"] == "WireGuard"
    assert "X_AVM-DE_Dect:1" in s.services()["data"]["items"]
    acts = s.actions("X_AVM-DE_Dect")["data"]["items"]
    assert {a["action"]: a["read"] for a in acts} == {"GetGenericDectEntry": True, "GetNumberOfDectEntries": True,
                                                      "X_AVM-DE_SetDectEnable": False, "X_AVM-DE_SetDectMode": False}
    by = {a["action"]: a for a in acts}
    assert by["GetGenericDectEntry"]["in"] == [{"name": "NewIndex", "type": "ui2", "min": "0", "max": "5"}]
    assert by["GetGenericDectEntry"]["out"] == ["NewModel"]
    assert by["X_AVM-DE_SetDectMode"]["in"] == [{"name": "NewMode", "type": "string", "allowed": ["eco", "full"], "default": "eco"}]
    assert by["X_AVM-DE_SetDectEnable"]["in"] == [{"name": "NewEnable", "type": "boolean"}]
    assert not changes(fake)


def test_secrets_are_masked_and_get_is_read_only(mk, fake):
    s = mk()
    out = json.dumps(s.get("WLANConfiguration:1", "GetSecurityKeys"))
    assert WLAN_KEY not in out and "NewKeyPassphrase" in out
    with pytest.raises(ToolFailure):
        s.get("DeviceConfig", "Reboot")
    with pytest.raises(ToolFailure):
        s.get("Hosts", "GetGenericHostEntry", {"Index": 0})            # argument names are NewX
    mcp, _ = build(s)
    import asyncio
    txt = json.dumps(asyncio.run(mcp.call_tool("fritzbox_get", {"service": "WLANConfiguration:1", "action": "GetSecurityKeys"})), default=str)
    assert WLAN_KEY not in txt and PASSWORD not in txt


def test_bad_login(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path))
    s = Service(Config(user="someone", password="x" * 8), transport=fake.transport)
    with pytest.raises(ToolFailure) as e:
        s.status()
    assert "login" in e.value.summary


def test_port_forward_add_replace_delete(mk, fake):
    s = mk()
    with pytest.raises(ToolFailure):
        s.plan([{"op": "port-forward", "external_port": 8443, "protocol": "TCP", "internal_client": "8.8.8.8"}])
    p = s.plan([{"op": "port-forward", "external_port": 8443, "protocol": "tcp", "internal_client": "192.168.178.20", "internal_port": 443,
                 "description": "test"}])
    assert p["data"]["expect"] == "1 change, 0 delete" and any("opens TCP 8443" in w for w in p["data"]["warnings"])
    go(s, p)
    assert fake.forwards[-1]["NewInternalPort"] == "443" and fake.forwards[-1]["NewProtocol"] == "TCP"
    assert s.plan([{"op": "port-forward", "external_port": 8443, "protocol": "TCP", "internal_client": "192.168.178.20",
                    "internal_port": 443, "description": "test"}])["summary"] == "nothing to change"
    p = s.plan([{"op": "port-forward", "external_port": 8443, "protocol": "TCP", "internal_client": "192.168.178.64", "internal_port": 443}])
    assert p["data"]["expect"] == "1 change, 1 delete"                          # a replace removes the old mapping first
    with pytest.raises(ToolFailure):
        s.apply(p["data"]["plan_id"], p["data"]["expect"])
    s = mk(delete=True)
    go(s, s.plan([{"op": "port-forward-delete", "external_port": 8443, "protocol": "TCP"}]))
    assert [f["NewExternalPort"] for f in fake.forwards] == ["51820"]


IP, PPP = "WANIPConnection", "WANPPPConnection"
WAN_WRITES = [{"op": "port-forward", "external_port": 8443, "protocol": "TCP", "internal_client": "192.168.178.20"},
              {"op": "port-forward-delete", "external_port": 51820, "protocol": "UDP"}, {"op": "reconnect"}]


@pytest.mark.parametrize("wan, want", [({IP: "Connecting", PPP: "Connected"}, PPP), ({IP: "Connected"}, IP), ({PPP: "Connected"}, PPP)])
def test_wan_uses_the_connected_service(mk, fake, wan, want):
    fake.wan = wan
    s = mk(delete=True)
    st = s.status()
    assert st["status"] == "success" and st["data"]["wan_service"] == want and st["data"]["public_ip"] == "203.0.113.7"
    assert len(s.port_forwards()["data"]["items"]) == 1
    go(s, s.plan(WAN_WRITES))
    assert changes(fake) == [f"{want}:1 {a}" for a in ("AddPortMapping", "DeletePortMapping", "ForceTermination")]


@pytest.mark.parametrize("wan, first", [({IP: "Connecting", PPP: "Disconnected"}, IP), ({PPP: "Connecting"}, PPP)])
def test_wan_none_connected(mk, fake, wan, first):
    fake.wan = wan
    s = mk(delete=True)
    st = s.status()
    assert st["status"] == "warning" and st["data"]["wan_service"] == first
    for ch in WAN_WRITES:
        with pytest.raises(ToolFailure) as e:
            s.plan([ch])
        assert "no WAN connection is up" in e.value.summary
    fake.wan = {IP: "Connecting", PPP: "Connected"}                  # the fallback was not remembered
    assert s.status()["data"]["wan_service"] == PPP
    fake.wan[PPP] = "Disconnected"                                   # the connected one is, also through a drop
    assert s.status()["data"]["wan_service"] == PPP


def test_wan_apply_refused_when_the_line_dropped(mk, fake):
    fake.wan = {IP: "Connecting", PPP: "Connected"}
    p = mk().plan([{"op": "reconnect"}])
    fake.wan[PPP] = "Disconnected"
    with pytest.raises(ToolFailure) as e:
        mk().apply(p["data"]["plan_id"], p["data"]["expect"])        # a new Service has no remembered WAN service
    assert "no WAN connection is up" in e.value.summary
    assert not changes(fake)


def test_wan_none_answering(mk, fake):
    fake.wan = {}
    s = mk()
    for f in (s.status, s.port_forwards, lambda: s.plan([{"op": "reconnect"}])):
        with pytest.raises(ToolFailure) as e:
            f()
        assert "no WAN connection service answered" in e.value.summary


def test_delete_forward_drift(mk, fake):
    s = mk(delete=True)
    p = s.plan([{"op": "port-forward-delete", "external_port": 51820, "protocol": "UDP"}])
    fake.forwards[0]["NewInternalClient"] = "192.168.178.21"
    with pytest.raises(ToolFailure) as e:
        s.apply(p["data"]["plan_id"], p["data"]["expect"])
    assert "changed" in e.value.summary and fake.forwards


def test_wifi_block_wake_reboot_call(mk, fake):
    s = mk()
    with pytest.raises(ToolFailure):
        s.plan([{"op": "wifi", "index": 9, "enable": True}])
    p = s.plan([{"op": "wifi", "index": 3, "enable": True}, {"op": "block-internet", "ip": "192.168.178.161", "blocked": True},
                {"op": "wake", "mac": "aa:bb:cc:00:00:20"}, {"op": "reboot"},
                {"op": "call", "service": "X_AVM-DE_Dect", "action": "X_AVM-DE_SetDectEnable", "args": {"NewEnable": 1}}])
    assert p["data"]["expect"] == "5 change, 0 delete" and any("3 minutes" in w for w in p["data"]["warnings"])
    go(s, p)
    assert fake.wlan[3]["NewEnable"] == "1" and "192.168.178.161" in fake.blocked
    assert changes(fake) == ["WLANConfiguration:3 SetEnable", "X_AVM-DE_HostFilter:1 DisallowWANAccessByIP",
                             "Hosts:1 X_AVM-DE_WakeOnLANByMACAddress", "DeviceConfig:1 Reboot", "X_AVM-DE_Dect:1 X_AVM-DE_SetDectEnable"]
    with pytest.raises(ToolFailure):
        s.plan([{"op": "call", "service": "X_AVM-DE_Dect", "action": "X_AVM-DE_SetDectEnable", "args": {"NewBogus": 1}}])


def test_wifi_off_warns_and_drift(mk, fake):
    s = mk()
    p = s.plan([{"op": "wifi", "index": 1, "enable": False}])
    assert any("drop off" in w for w in p["data"]["warnings"])
    fake.wlan[1]["NewEnable"] = "0"
    with pytest.raises(ToolFailure) as e:
        s.apply(p["data"]["plan_id"], p["data"]["expect"])
    assert "changed" in e.value.summary


def test_client_refuses_changes_outside_apply(mk):
    s = mk()
    with pytest.raises(ToolFailure):
        s.fritz.call("DeviceConfig", "Reboot")


def test_read_rule():
    from fritzbox_mcp.client import READ
    assert all(READ.match(a) for a in ("GetInfo", "X_AVM-DE_GetHostListPath", "X_GetDNSServers"))
    assert not any(READ.match(a) for a in ("SetEnable", "X_AVM-DE_SetDectEnable", "X_SetSomething", "ForceTermination", "Reboot"))


def test_notes_and_key_hosts(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path / "state"))
    cfg = Config.from_env({"FRITZ_URL": "https://fritz.test:49443/", "FRITZ_USER": USER, "FRITZ_PASSWORD": PASSWORD,
                           "FRITZ_MCP_NOTES": "The NAS at .20 runs the VPN.", "FRITZ_MCP_KEY_HOSTS": " 192.168.178.20=the NAS, 192.168.178.30 ,"})
    assert cfg.url == "https://fritz.test:49443" and cfg.key_hosts == {"192.168.178.20": "the NAS", "192.168.178.30": "192.168.178.30"}
    s = Service(cfg, transport=fake.transport)
    mcp, _ = build(s)
    assert mcp.instructions.endswith("About this network: The NAS at .20 runs the VPN.")
    w = s.plan([{"op": "block-internet", "ip": "192.168.178.20", "blocked": True}])["data"]["warnings"]
    assert any("is the NAS" in x for x in w)
    assert not s.plan([{"op": "block-internet", "ip": "192.168.178.61", "blocked": True}])["data"]["warnings"]


AHA = "/webservices/homeautoswitch.lua"


def test_http_get_logs_in_and_reads(mk, fake):
    s = mk()
    r = s.http_get(AHA, {"switchcmd": "getswitchlist"})
    assert r["status"] == "success" and r["data"]["body"].strip() == AIN and fake.logins == 1
    sid = fake.web_calls[-1][2]["sid"]
    assert sid in fake.sids
    x = s.http_get(AHA, {"switchcmd": "getdevicelistinfos"})["data"]
    assert x["content_type"] == "text/xml" and "<name>Lamp</name>" in x["body"] and fake.logins == 1   # the session is reused
    fake.sids.clear()                                              # the session expired: 403, one new login, the read goes through
    assert s.http_get("/query.lua", {"network": "uptime"})["data"]["json"] == {"uptime": "7200"} and fake.logins == 2
    assert s.http_get("/nope.lua")["status"] == "warning"           # a 404 comes back as data
    igd = s.http_get("/igddesc.xml", base="tr064")["data"]         # the TR-064 port, digest auth, no sid
    assert "FRITZ!Box 5590" in igd["body"]
    mcp, _ = build(s)
    import asyncio
    txt = json.dumps(asyncio.run(mcp.call_tool("fritzbox_http_get", {"path": AHA, "params": {"switchcmd": "getswitchlist"}})), default=str)
    assert AIN in txt and PASSWORD not in txt and not any(x in txt for x in fake.sids)
    assert not changes(fake) and fake.switch_on is False


def test_http_get_md5_login(mk, fake):
    fake.md5_login = True
    assert mk().http_get(AHA, {"switchcmd": "getswitchlist"})["data"]["body"].strip() == AIN and fake.logins == 1


def test_http_get_refuses_changes_and_bad_paths(mk, fake):
    s = mk()
    for path, params in [(AHA, {"switchcmd": "setswitchon", "ain": AIN}), (AHA, {"switchcmd": "sethkrtsoll", "ain": AIN, "param": 40}),
                         (AHA, {"SwitchCmd": "setswitchtoggle"}), (AHA, {}), (AHA + "/", {"switchcmd": "setlevel"}),
                         ("/data.lua", {"page": "overview"}), ("/login_sid.lua", {"logout": 1}),
                         ("relative", {}), ("/a/../data.lua", {}), ("/a/./data.lua", {}), ("//evil.example/x", {}), ("/a//b", {}),
                         ("/data%2elua", {}), ("/x#y", {}), ("/a\\b", {}), ("/q.lua?sid=1", {}), ("/q.lua", {"sid": "1"})]:
        with pytest.raises(ToolFailure):
            s.http_get(path, params)
    with pytest.raises(ToolFailure) as e:
        s.http_get(AHA, {"switchcmd": "setswitchon", "ain": AIN})
    assert "op:'http'" in e.value.cause
    with pytest.raises(ToolFailure):
        s.fritz.request("POST", "/data.lua", form={"page": "overview"})  # the client sends a POST only from apply
    assert fake.switch_on is False and not [c for c in fake.web_calls if c[1] != "/login_sid.lua"]


def test_http_op_plan_apply(mk, fake):
    s = mk()
    p = s.plan([{"op": "http", "method": "GET", "path": AHA, "params": {"switchcmd": "setswitchon", "ain": AIN}},
                {"op": "http", "method": "post", "path": "/data.lua", "form": {"page": "overview", "xhr": 1}}])
    d = p["data"]
    assert d["expect"] == "2 change, 0 delete"
    assert d["ops"][0] == {"op": "http", "items": 1, "method": "GET", "base": "web", "path": AHA,
                           "params": {"switchcmd": "setswitchon", "ain": AIN}}
    assert d["ops"][1]["form"] == {"page": "overview", "xhr": "1"}
    assert fake.switch_on is False and fake.logins == 0              # planning sends nothing
    r = go(s, p)
    assert fake.switch_on is True
    a = r["data"]["applied"]
    assert a[0]["result"]["body"].strip() == "1" and a[1]["result"]["json"]["data"]["wlan"]["ssid"] == "Home"
    assert WLAN_KEY not in json.dumps(r)                            # pskvalue is masked
    post = [c for c in fake.web_calls if c[1] == "/data.lua"][0]
    assert post[0] == "POST" and post[3]["sid"] in fake.sids and "sid" not in post[2]
    with pytest.raises(ToolFailure):
        s.plan([{"op": "http", "method": "PUT", "path": "/data.lua"}])
    with pytest.raises(ToolFailure):
        s.plan([{"op": "http", "method": "GET", "path": "/x", "form": {"a": 1}}])
    with pytest.raises(ToolFailure):
        s.plan([{"op": "http", "method": "POST", "path": "/a/../b"}])


def test_http_op_removal_needs_the_delete_switch(mk, fake):
    s = mk()
    for ch in [{"op": "http", "method": "POST", "path": "/data.lua", "form": {"page": "portfw", "delete": "rule1"}},
               {"op": "http", "method": "GET", "path": AHA, "params": {"switchcmd": "removetemplate"}}]:
        p = s.plan([ch])
        assert p["data"]["expect"] == "0 change, 1 delete"
        with pytest.raises(ToolFailure):
            s.apply(p["data"]["plan_id"], p["data"]["expect"])
    assert not [c for c in fake.web_calls if c[1] != "/login_sid.lua"]
    s = mk(delete=True)
    r = go(s, s.plan([{"op": "http", "method": "POST", "path": "/data.lua", "form": {"page": "portfw", "delete": "rule1"}}]))
    assert r["data"]["applied"][0]["result"]["status"] == 200


def test_call_returns_its_answer(mk, fake):
    s = mk()
    r = go(s, s.plan([{"op": "call", "service": "DeviceConfig", "action": "X_AVM-DE_CreateUrlSID"}]))
    assert r["data"]["applied"] == [{"op": "call", "items": 1, "result": {"NewX_AVM-DE_UrlSID": URL_SID}}]


def test_defaults_without_settings():
    cfg = Config.from_env({})
    assert cfg.url == "https://fritz.box:49443" and cfg.notes == "" and cfg.key_hosts == {} and not cfg.configured
    assert cfg.web_url == "https://fritz.box"
    assert Config.from_env({"FRITZ_URL": "http://[fd00::1]:49000", "FRITZ_WEB_URL": "https://box.lan/"}).web_url == "https://box.lan"
    assert Config(url="http://[fd00::1]:49000").web_url == "http://[fd00::1]"
    from fritzbox_mcp.server import INSTRUCTIONS, instructions
    assert instructions("") == INSTRUCTIONS


def test_certificate_pinning(tmp_path):
    import datetime
    import hashlib
    import http.server
    import ssl
    import threading

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from fritzbox_mcp.client import Fritz

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fritz.box")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    good = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"https://127.0.0.1:{srv.server_address[1]}"
    try:
        def cfg(**kw):
            return Config(url=url, web_url=url, user=USER, password=PASSWORD, timeout=5, **kw)
        with pytest.raises(ToolFailure) as e:
            Fritz(cfg(cert_sha256="00" * 32))
        assert "unreachable" in e.value.summary
        assert Fritz(cfg(cert_sha256=good)).web.get("/").text == "ok"
        assert Fritz(cfg(ca_file=str(tmp_path / "c.pem"))).web.get("/").text == "ok"
        assert Fritz(cfg()).web.get("/").text == "ok"   # default: unverified, still works
    finally:
        srv.shutdown()
