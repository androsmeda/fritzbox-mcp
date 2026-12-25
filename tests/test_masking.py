"""What the read tools must not send, and what must not come back in clear. Every value here is made up."""
import json

import httpx
import pytest
from fake_fritz import AIN, PASSWORD, USER, FakeFritz

from fritzbox_mcp.client import MAX_BODY, READ, answer, mask_json
from fritzbox_mcp.config import Config
from fritzbox_mcp.core.errors import ToolFailure
from fritzbox_mcp.core.redact import MASK, redact
from fritzbox_mcp.service import Service, http_read_refusal

AHA = "/webservices/homeautoswitch.lua"
S = "fake-value-7f3a"


@pytest.fixture
def fake():
    return FakeFritz()


@pytest.fixture
def svc(tmp_path, monkeypatch, fake):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path / "state"))
    return Service(Config(url="https://fritz.test:49443", user=USER, password=PASSWORD), transport=fake.transport)


def body(text, ctype="text/html"):
    return json.dumps(answer(httpx.Response(200, headers={"content-type": ctype}, content=text.encode())), ensure_ascii=False)


# -- reads that would change something ------------------------------------------------------------
@pytest.mark.parametrize("params", [{"SwitchCmd": "getswitchlist", "switchcmd": "setswitchon", "ain": AIN},
                                    {"switchcmd": "getswitchlist", "SWITCHCMD": "setswitchon"}, {}, {"switchcmd": ""}, {"switchcmd": " getx"}])
def test_every_spelling_of_the_command_must_be_a_read(svc, fake, params):
    with pytest.raises(ToolFailure, match="not a read"):
        svc.http_get(AHA, params)
    assert not fake.switch_on and not fake.web_calls


@pytest.mark.parametrize("path", ["/data.lua", "/data.lua/", "/data.lua/x", "/DATA.LUA;x", "/login_sid.lua/x"])
def test_scripts_with_a_path_behind_them(path):
    assert http_read_refusal(path, {})


@pytest.mark.parametrize("name", ["apply", "btnSave", "btn_reboot", "submit", "delete_1", "removeEntry"])
def test_a_get_that_applies_something_is_a_change(name):
    assert http_read_refusal("/internet/x.lua", {name: ""})


def test_ordinary_reads_pass():
    for path, params in ((AHA, {"switchcmd": "getswitchlist"}), ("/query.lua", {"up": "logic:status/uptime"}), ("/api/v0/devices", {"page": "2"}),
                         ("/igddesc.xml", {})):
        assert http_read_refusal(path, params) is None


@pytest.mark.parametrize("var", ["wlan:settings/pskvalue", "ddns:settings/account0/password", "emailnotify:settings/passwd", "x:settings/pwd"])
def test_query_lua_cannot_rename_a_secret(svc, fake, var):
    with pytest.raises(ToolFailure, match="not a read"):
        svc.http_get("/query.lua", {"x": var})
    assert not fake.web_calls


def test_the_configuration_export_is_not_a_read(svc):
    assert not READ.match("X_AVM-DE_GetConfigFile") and READ.match("X_AVM-DE_GetHostListPath") and READ.match("GetInfo")
    with pytest.raises(ToolFailure, match="changes the box"):
        svc.get("DeviceConfig", "X_AVM-DE_GetConfigFile", {"NewX_AVM-DE_Password": "x"})


# -- masking ----------------------------------------------------------------------------------------
def test_session_ids_in_an_address():
    assert redact({"NewX_AVM-DE_HostListPath": f"/devicehostlist.lua?sid={S}"}) == {"NewX_AVM-DE_HostListPath": f"/devicehostlist.lua?sid={MASK}"}
    assert redact({"u": "/x.lua?page=2&side=a"}) == {"u": "/x.lua?page=2&side=a"}


def test_json_lists_and_pairs():
    assert mask_json({"passwords": [S, S], "keys": {"ssid": "Home", "psk": S}}) == {"passwords": [MASK, MASK], "keys": {"ssid": "Home", "psk": MASK}}
    assert mask_json([{"name": "pskvalue", "value": S}, {"name": "ssid", "value": "Home"}]) == [
        {"name": "pskvalue", "value": MASK}, {"name": "ssid", "value": "Home"}]
    keep = {"ssid": "Home", "enabled": True, "password": "", "key_index": 0}
    assert mask_json(keep) == keep


@pytest.mark.parametrize("text", [f'<input type="text" name="pskvalue" value="{S}">', f"<input value='{S}' id='wlan_key'>", f'var x = {{"pskvalue": "{S}"}};',
                                  f'g_pwd = "{S}";', f'<user password="{S}"/>', f"<WlanKey><![CDATA[{S}]]></WlanKey>", f"<psk>\n{S}\n</psk>",
                                  f'["wlan:settings/pskvalue"] = "{S}"', 'wlanKey: "ab1"'])
def test_secrets_in_pages_and_xml(text):
    out = body(f"<html>{text}</html>")
    assert S not in out and "ab1" not in out and MASK in out


def test_ordinary_page_text_stays():
    text = '<input name="ssid" value="Home"> <name>Lamp</name> var uptime = "7200"; <a href="/x.lua?page=2">more</a>'
    assert json.loads(body(text))["body"] == text


def test_a_long_answer_is_masked_before_it_is_cut():
    out = json.loads(body(json.dumps({"pad": ["x"] * (MAX_BODY // 5), "pin": "ab1"}), "application/json"))
    assert "truncated" in out and out["body"].startswith('{"pad"')
    pad = "y" * (MAX_BODY - 9)                     # the cut falls inside the value
    for text in (f"{pad}<psk>{S}</psk>", "{" + f"{pad[1:]}<psk>{S}</psk>"):         # the second looks like JSON and is not
        assert "fake" not in json.loads(body(text))["body"]
    assert "ab1" not in body("\ufeff" + json.dumps({"pin": "ab1"}), "application/json")


def test_a_plan_does_not_show_the_secret_it_sends(svc):
    r = svc.plan([{"op": "http", "method": "POST", "path": "/data.lua", "form": {"page": "wSet", "pskvalue": S}}])
    assert S not in json.dumps(r) and "wSet" in json.dumps(r)
