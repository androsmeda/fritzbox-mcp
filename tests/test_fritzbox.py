import json

import pytest
from fake_fritz import PASSWORD, USER, WLAN_KEY, FakeFritz
from fritzbox_mcp.config import Config
from fritzbox_mcp.server import build
from fritzbox_mcp.service import Service
from fritzbox_mcp.core.errors import ToolFailure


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


def test_defaults_without_settings():
    cfg = Config.from_env({})
    assert cfg.url == "https://fritz.box:49443" and cfg.notes == "" and cfg.key_hosts == {} and not cfg.configured
    from fritzbox_mcp.server import INSTRUCTIONS, instructions
    assert instructions("") == INSTRUCTIONS
