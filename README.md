# fritzbox-mcp

An MCP server for a FRITZ!Box router. It talks TR-064 (SOAP over HTTPS on port 49443, with digest auth) and the box's web interface, and gives a model eleven tools: reads for the line, devices, mesh, Wi-Fi and port forwards, raw access to any TR-064 action or HTTP path, and a two-step plan and apply for changes. It runs over stdio for a local MCP client, or over streamable HTTP behind an MCP gateway.

## Tools

| Tool | What it returns |
| --- | --- |
| `fritzbox_status` | Model, firmware, uptime, internet connection, public IP, line rate, DHCP range |
| `fritzbox_hosts` | Every device the box knows: IP, MAC, name, active, LAN or Wi-Fi, guest, internet blocked |
| `fritzbox_mesh` | Mesh nodes and their links |
| `fritzbox_wifi` | Wi-Fi interfaces by index: SSID, on or off, channel, security, client count (never the keys) |
| `fritzbox_port_forwards` | Port forwards from the internet |
| `fritzbox_services` | The box's TR-064 services |
| `fritzbox_actions` | One service's actions, which of them are reads, and each input argument with its type, allowed values, range and default |
| `fritzbox_get` | Any read action, with arguments |
| `fritzbox_http_get` | Any GET on the box: the smart-home (AHA) interface, `query.lua`, UPnP descriptions, other web pages |
| `fritzbox_plan`, `fritzbox_apply` | Changes, in two steps |

TR-064 reads are actions named `Get*`, `X_AVM-DE_Get*` or `X_Get*`. The configuration export (`X_AVM-DE_GetConfigFile`) is not one of them and goes through a plan. Answer fields that look secret (passwords, Wi-Fi keys, PSKs, PINs) come back as `<hidden>`, and so do the configured password and the web session id wherever they appear. HTTP answers get the same treatment for JSON keys, name/value pairs, XML elements and attributes, and form fields and assignments in web pages with such names.

`fritzbox_http_get(path, params, base)` covers what TR-064 doesn't. With `base` set to `web` (the default) it goes to the web interface at `FRITZ_WEB_URL`. The server logs in through `login_sid.lua` with AVM's challenge-response (PBKDF2, or MD5 on old firmware), using the same `FRITZ_USER` and `FRITZ_PASSWORD`, and adds the session id itself, so leave `sid` out. The session is reused, and the server logs in again once if the box answers 403. With `base` set to `tr064`, the request goes to the TR-064 port with digest auth, which is where `/igddesc.xml` and `/tr64desc.xml` live. The path must start with `/` and can't contain `..`, `.` or empty segments, `%`, `#`, `\`, `?` or spaces. The query goes in `params`. A GET with a parameter such as `apply`, `btn...` or `delete...` needs a plan, and `query.lua` is refused for variables that look like a password or key. JSON answers come back parsed. Text is cut at 100,000 characters, and binary answers aren't shown.

Smart-home reads look like `fritzbox_http_get("/webservices/homeautoswitch.lua", {"switchcmd": "getdevicelistinfos"})`, and the same goes for `getswitchlist`, `getswitchstate`, `gettemperature` and `getbasicdevicestats` with an `ain`. Some requests are refused here and have to go through a plan instead:

- AHA commands that don't start with `get` (`setswitchon`, `setswitchtoggle`, `sethkrtsoll`, `setsimpleonoff`, `setlevel`, `setcolor` and so on).
- `data.lua`. It only takes POSTs, and some of its pages change settings.
- `login_sid.lua`, which the server uses for its own session.

On fiber models, `GetCommonLinkProperties` reports the line as 1 Mbit/s. `fritzbox_status` reads the provisioned rate from `X_AVM-DE_GetOnlineMonitor` instead and falls back to the Layer 1 fields on boxes without it.

## Changes

`fritzbox_plan` writes nothing. It returns what would change and an `expect` text such as `1 change, 0 delete`. `fritzbox_apply(plan_id, expect)` makes the change once. Plans are signed with a key that lives only in the running process, expire after 15 minutes, and are refused if what they touch has changed since.

| Op | What it does |
| --- | --- |
| `port-forward` | Adds a forward to a LAN address. If the port already forwards somewhere else, the old mapping is removed first, which counts as a removal |
| `port-forward-delete` | Removes a forward |
| `wifi` | Turns a Wi-Fi interface on or off |
| `block-internet` | Cuts one device off the internet; the LAN keeps working |
| `wake` | Wake-on-LAN |
| `reconnect` | Drops and redials the line |
| `reboot` | Restarts the box; the home network is down for about 3 minutes |
| `call` | Any other TR-064 action, checked against the service's own action list. Actions named Delete or Remove count as removals. The apply returns the action's output arguments |
| `http` | Any HTTP request on the box: `{op: "http", method: "GET" or "POST", path, params?, form?, base?}`. Use it for AHA commands that change state, `data.lua` and other POSTs. The plan shows the request as it will be sent, and the apply returns the answer (masked and size-capped like `fritzbox_http_get`) |

An `http` op counts as a removal when `delete` or `remove` shows up in its path, in a `params` or `form` name, or in its `switchcmd`, `cmd` or `action` value. That's a best guess from AVM's naming, so read the request in the plan before you approve it.

Removals need `FRITZ_MCP_DELETE=1`. Everything else needs only the apply, which your MCP client should ask you to approve. The plan warns when a change can cut the model's own connection (reboot, reconnect, Wi-Fi off) or hits a device listed in `FRITZ_MCP_KEY_HOSTS`. Port forwards and `reconnect` are refused if no WAN connection has been up since the server started. Every plan and apply goes to an audit log in the state directory.

## FRITZ!Box user

Make a separate user in the box (System > FRITZ!Box Users) with the right to change FRITZ!Box settings, and turn on "Allow access for applications" under Home Network > Network > Network Settings. Adding port forwards through TR-064 can also need the box's setting that lets applications change port sharing. For the web interface and the smart-home commands, the same user also needs the "Smart Home" right.

## Settings

| Variable | Meaning |
| --- | --- |
| `FRITZ_URL` | Default `https://fritz.box:49443`. The box's certificate is self-signed, so by default it isn't verified; use this only on your LAN (set `FRITZ_CERT_SHA256` or `FRITZ_CA_FILE` to pin it) |
| `FRITZ_CERT_SHA256` | Optional. SHA-256 fingerprint of the box's certificate (hex, colons allowed). When set, only that certificate is trusted, so a spoofed `fritz.box` can't capture the login. Unset keeps the unverified LAN default |
| `FRITZ_CA_FILE` | Optional. PEM file with the box's certificate (or its CA) to trust instead |
| `FRITZ_USER`, `FRITZ_PASSWORD` | The FRITZ!Box user. The password is never printed |
| `FRITZ_WEB_URL` | The web interface, for `fritzbox_http_get` and the `http` op. Defaults to `FRITZ_URL`'s scheme and host without the port, e.g. `https://fritz.box` |
| `FRITZ_MCP_DELETE=1` | Allows removals |
| `FRITZ_MCP_TIMEOUT` | Seconds, default 30 |
| `FRITZ_MCP_NOTES` | Optional text added to the server's instructions, for what the model should know about your network ("the NAS at .20 runs the VPN; the repeater in the attic carries the office") |
| `FRITZ_MCP_KEY_HOSTS` | Optional `ip=name` pairs, comma separated. Blocking one of these devices' internet gets a warning in the plan |
| `MCP_STATE_DIR` | Where plans and the audit log go |

On Windows, a variable set with `setx` is read from the registry, so a running client picks it up without a restart.

## Running it locally

With [uv](https://docs.astral.sh/uv/) installed, add this to your MCP client's config:

```json
"fritzbox": {
  "command": "uvx",
  "args": ["--from", "git+https://github.com/androsmeda/fritzbox-mcp", "fritzbox-mcp"],
  "env": {"FRITZ_USER": "mcp", "FRITZ_PASSWORD": "..."}
}
```

## Behind a gateway

With `MCP_TRANSPORT=http` the server listens on `MCP_HTTP_HOST:MCP_HTTP_PORT` (default `0.0.0.0:8000`) at `/mcp`. It refuses to start unless these are set:

- `MCP_HTTP_TOKEN`: at least 32 printable characters. Every request needs exactly one `Authorization: Bearer <token>` header.
- `MCP_HTTP_ALLOWED_HOSTS`: the host names the gateway uses, such as `fritzbox-mcp:8000`.

`MCP_HTTP_TOOLS=read` (the default) serves only the read tools and removes plan and apply before the server starts. `MCP_HTTP_TOOLS=all` serves all eleven, and the gateway decides who reaches them. Either way, only `initialize`, `ping`, `tools/list` and `tools/call` are answered. The server speaks plain HTTP, so keep its port on the gateway's internal network.

The image is `ghcr.io/androsmeda/fritzbox-mcp`, tagged with the commit SHA:

```sh
docker run -d --name fritzbox-mcp --network gateway-net \
  -e FRITZ_URL=https://192.168.178.1:49443 -e FRITZ_USER=mcp -e FRITZ_PASSWORD=... \
  -e MCP_HTTP_TOKEN=... -e MCP_HTTP_ALLOWED_HOSTS=fritzbox-mcp:8000 \
  -v /path/to/state:/state ghcr.io/androsmeda/fritzbox-mcp:<sha>
```

It runs as uid 99, gid 100, so the state folder must be writable by that user.

## Tests

```sh
uv run pytest
```

The tests run against a fake box (`tests/fake_fritz.py`) that speaks digest auth, the TR-064 description and SCPDs, SOAP, the host and mesh list files, and the web interface's login, AHA and `data.lua` endpoints, so they never call a real box.

## License

MIT
