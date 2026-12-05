"""Settings from the environment. The password is never printed. On Windows, a user environment variable set in the
registry is read too, so a running client needs no restart after `setx`.

  FRITZ_URL            default https://fritz.box:49443 (TR-064 over TLS; the box's certificate is self-signed)
  FRITZ_WEB_URL        the web interface (login_sid.lua, AHA, data.lua); default FRITZ_URL's scheme and host without the port
  FRITZ_USER, FRITZ_PASSWORD   a FRITZ!Box user with the rights the actions need (settings, and "apps" for TR-064)
  FRITZ_CERT_SHA256    optional SHA-256 fingerprint of the box's certificate (hex, colons allowed); when set, only that
                       certificate is trusted. Unset (default): the certificate is not verified (LAN use)
  FRITZ_CA_FILE        optional PEM file with the certificate (or CA) to trust instead of skipping verification
  FRITZ_MCP_DELETE=1   allows removals (deleting a port forward). Other changes need no switch, only an approved apply.
  FRITZ_MCP_TIMEOUT    seconds, default 30
  FRITZ_MCP_NOTES      optional text added to the server instructions: what matters on your network
  FRITZ_MCP_KEY_HOSTS  optional "ip=name,ip=name": devices whose internet block gets a warning in the plan
"""
import os
from urllib.parse import urlsplit
from dataclasses import dataclass, field


def _user_env(name: str) -> str:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
            return str(winreg.QueryValueEx(k, name)[0])
    except (ImportError, OSError):
        return ""


class Env:
    def get(self, name, default=None):
        v = os.environ.get(name)
        return v if v and not v.startswith("${") else (_user_env(name) or default)

    def switch(self, name):
        return _user_env(name) or os.environ.get(name)


@dataclass
class Config:
    url: str = "https://fritz.box:49443"
    user: str = field(default="", repr=False)
    password: str = field(default="", repr=False)
    delete: bool = False
    timeout: float = 30.0
    notes: str = ""
    key_hosts: dict[str, str] = field(default_factory=dict)
    web_url: str = ""
    cert_sha256: str = ""
    ca_file: str = ""

    def __post_init__(self):
        if not self.web_url:
            u = urlsplit(self.url)
            host = f"[{u.hostname}]" if u.hostname and ":" in u.hostname else u.hostname
            self.web_url = f"{u.scheme}://{host}" if u.scheme and host else ""
        self.web_url = self.web_url.rstrip("/")

    @property
    def configured(self) -> bool:
        return bool(self.url and self.user and self.password)

    @classmethod
    def from_env(cls, env=None) -> "Config":
        e = Env() if env is None else env
        sw = getattr(e, "switch", e.get)
        try:
            timeout = float(e.get("FRITZ_MCP_TIMEOUT") or 30)
        except ValueError:
            timeout = 30.0
        hosts = {}
        for pair in (e.get("FRITZ_MCP_KEY_HOSTS") or "").split(","):
            ip, _, name = pair.partition("=")
            if ip.strip():
                hosts[ip.strip()] = name.strip() or ip.strip()
        return cls(url=(e.get("FRITZ_URL") or "https://fritz.box:49443").rstrip("/"), user=e.get("FRITZ_USER") or "",
                   password=e.get("FRITZ_PASSWORD") or "", delete=sw("FRITZ_MCP_DELETE") == "1", timeout=timeout,
                   notes=(e.get("FRITZ_MCP_NOTES") or "").strip(), key_hosts=hosts,
                   web_url=(e.get("FRITZ_WEB_URL") or "").rstrip("/"),
                   cert_sha256=(e.get("FRITZ_CERT_SHA256") or "").replace(":", "").strip().lower(),
                   ca_file=(e.get("FRITZ_CA_FILE") or "").strip())
