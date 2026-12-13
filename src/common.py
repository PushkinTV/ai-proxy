# -*- coding: utf-8 -*-
"""Paths, settings storage and constants shared by the Claude Proxy modules."""
import base64
import copy
import ctypes
import hashlib
import json
import logging
import os
import re
import sys
from ctypes import wintypes
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import unquote

APPNAME = "Claude Proxy"
VERSION = "3.7.0"
DATA = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "ClaudeProxy"
CONFIG = DATA / "config.json"
EXE = DATA / "ClaudeProxy.exe"
FROZEN = getattr(sys, "frozen", False)

DEFAULT_PORT = 18080
# Anthropic's own address blocks: api.anthropic.com, claude.ai and claude.com all resolve here.
ANTHROPIC_NETS = ["160.79.104.0/23", "2607:6bc0::/48"]
# What the user can send through a proxy. The hosts go into the PAC file (system proxy settings), which
# browsers and apps that follow the Windows proxy settings read; the rest of their traffic is untouched.
# Each service has its own proxy (routes in the settings) and its own way to block going around it:
# Claude by a firewall rule for Anthropic's addresses, ChatGPT by the hosts file (OpenAI sits behind
# Cloudflare addresses shared with other sites, so those cannot be blocked by address).
SERVICES = {
    "claude": {"title": "Claude",
               "domains": ["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "claude.site", "clau.de", "claudemcpcontent.com",
                           "hcaptcha.com", "datadoghq.com", "browser-intake-us5-datadoghq.com"]},
    "chatgpt": {"title": "ChatGPT",
                "domains": ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com",
                            "sora.com", "challenges.cloudflare.com", "cdn.openaimerge.com",
                            "o207216.ingest.sentry.io", "o33249.ingest.sentry.io"]},
    "google": {"title": "Antigravity / Google",
               "domains": ["antigravity.google", "antigravity.googleapis.com", "antigravity-pa.googleapis.com",
                           "antigravity-unleash.goog", "daily-cloudcode-pa.googleapis.com",
                           "cloudcode-pa.googleapis.com", "aicode.googleapis.com",
                           "generativelanguage.googleapis.com", "gemini.google.com", "aistudio.google.com",
                           "alkalimakersuite-pa.clients6.google.com", "makersuite.google.com", "labs.google",
                           "aisandbox-pa.googleapis.com", "proactivebackend-pa.googleapis.com",
                           "waa-pa.clients6.google.com", "gemini.gstatic.com", "deepmind.google",
                           "accounts.google.com", "oauth2.googleapis.com", "consent.google.com",
                           "myaccount.google.com"]},
}
# "custom" is the user's own list of sites (custom_domains in the settings). SERVICE_KEYS defines the
# display and PAC priority order; SERVICE_PORTS fixes the local port offset of each service so existing
# ports (18080 Claude, 18081 ChatGPT, 18082 custom) never shift when new services are added.
SERVICE_KEYS = ("claude", "chatgpt", "google", "custom")
SERVICE_PORTS = {"claude": 0, "chatgpt": 1, "custom": 2, "google": 3}
DEFAULT_ON = {"claude": True, "chatgpt": False, "google": False, "custom": True}
PRESET_FILE = "preset.dat"

CFG = {}  # the running configuration, filled by main()

log = logging.getLogger("claude_proxy")
log.setLevel(logging.INFO)


def setup_logging():
    """Connection log: only host:port of each connection, never its content."""
    DATA.mkdir(parents=True, exist_ok=True)
    h = RotatingFileHandler(str(DATA / "proxy.log"), maxBytes=512 * 1024, backupCount=2, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)


def service_port(name, cfg=None):
    cfg = CFG if cfg is None else cfg
    return cfg.get("listen_port", DEFAULT_PORT) + SERVICE_PORTS[name]


def proxy_url(port=None):
    """The local address Claude's clients are bound to."""
    return "http://127.0.0.1:%d" % (port or CFG.get("listen_port", DEFAULT_PORT))


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_byte))]


def _dpapi(data, decrypt=False):
    """Windows DPAPI: the result can be decrypted only by this Windows user on this computer."""
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel.LocalFree.restype = wintypes.HLOCAL
    buf = ctypes.create_string_buffer(data, len(data))
    src = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    out = _Blob()
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.restype = wintypes.BOOL
    if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        kernel.LocalFree(ctypes.cast(out.data, wintypes.HLOCAL))


# ---------- settings ----------
# proxies: [{id, name, socks_host, socks_port, socks_user, socks_pass, expected_exit_ip, exit_country}]
# routes: {service: proxy id}, services: {service: on/off}, custom_domains: [...], autostart, listen_port

PROXY_KEYS = ("socks_host", "socks_port", "socks_user", "expected_exit_ip", "exit_country")


def load_config():
    with CONFIG.open(encoding="utf-8") as f:
        d = json.load(f)
    if "proxies" not in d:
        # settings of versions 2 and 3.0: one proxy for everything, its fields at the top level
        p = {"id": "p1", "name": "США" if d.get("exit_country") == "US" else "Прокси 1",
             "password_protected": d.pop("password_protected")}
        p.update((k, d.pop(k)) for k in PROXY_KEYS if k in d)
        d["proxies"] = [p]
        d["routes"] = {k: "p1" for k in SERVICE_KEYS}
    for p in d["proxies"]:
        p["socks_pass"] = _dpapi(base64.b64decode(p.pop("password_protected")), True).decode("utf-8")
    for old in ("require_vpn", "browsers"):   # options of earlier versions: a VPN is always required now
        d.pop(old, None)
    d.setdefault("routes", {})
    d.setdefault("listen_port", DEFAULT_PORT)
    return d


def save_config(d):
    DATA.mkdir(parents=True, exist_ok=True)
    stored = copy.deepcopy(d)
    for p in stored["proxies"]:
        p["password_protected"] = base64.b64encode(_dpapi(p.pop("socks_pass").encode("utf-8"))).decode("ascii")
    tmp = CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(stored, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, CONFIG)


def proxy_of(name, cfg=None):
    """The proxy chosen for a service, or None: the service then does not connect at all."""
    cfg = CFG if cfg is None else cfg
    pid = (cfg.get("routes") or {}).get(name)
    return next((p for p in cfg.get("proxies") or [] if p["id"] == pid), None)


def new_proxy_id(cfg=None):
    cfg = CFG if cfg is None else cfg
    used = {p["id"] for p in cfg.get("proxies") or []}
    return next("p%d" % i for i in range(1, len(used) + 2) if "p%d" % i not in used)


def service_on(name, cfg=None):
    """Settings written by version 2 have no "services": there Claude is on and the rest is off."""
    cfg = CFG if cfg is None else cfg
    return bool((cfg.get("services") or {}).get(name, DEFAULT_ON[name]))


def service_domains(name, cfg=None):
    cfg = CFG if cfg is None else cfg
    return SERVICES[name]["domains"] if name in SERVICES else list(cfg.get("custom_domains") or [])


def active_map(cfg=None):
    """{host: local port} for the services that are on: what the PAC file sends to the bridge.
    A site listed twice belongs to the first service that has it."""
    cfg = CFG if cfg is None else cfg
    out = {}
    for name in SERVICE_KEYS:
        if service_on(name, cfg):
            for d in service_domains(name, cfg):
                out.setdefault(d, service_port(name, cfg))
    return out


def pac_tag(cfg=None):
    """Changes whenever the PAC file would: browsers keep a PAC file for hours and read it again only
    when its address changes, so the tag is part of the address."""
    return hashlib.md5(json.dumps(active_map(cfg), sort_keys=True).encode("utf-8")).hexdigest()[:8]


def clean_domains(text):
    """Site names from what a person typed or pasted: one per line or separated by commas and spaces.
    A scheme, a path, a port and a leading "*." or "www." are dropped; what is not a host name is skipped."""
    out = []
    for raw in re.split(r"[\s,;]+", text.lower()):
        d = raw.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lstrip("*.").rstrip(".")
        if d.startswith("www."):
            d = d[4:]
        if re.fullmatch(r"[a-z0-9а-яё]([a-z0-9а-яё-]*[a-z0-9а-яё])?(\.[a-z0-9а-яё]([a-z0-9а-яё-]*[a-z0-9а-яё])?)+", d):
            try:
                out.append(d.encode("idna").decode("ascii"))
            except UnicodeError:
                pass
    return list(dict.fromkeys(out))


# ---------- the "ready" build: settings inside the program file ----------

_MASK = b"ClaudeProxy preset"


def _mask(data):
    return bytes(b ^ _MASK[i % len(_MASK)] for i, b in enumerate(data))


def pack_preset(d):
    """Masked, not encrypted: it only keeps the passwords out of a plain-text search of the file.
    Whoever has a ready build can get the proxy logins and passwords out of it. (Once installed, the
    program stores them encrypted for that Windows user, like any other settings.)"""
    return base64.b64encode(_mask(json.dumps(d, ensure_ascii=False).encode("utf-8")))


def load_preset(path=None):
    """Settings built into this copy of the program by "build.cmd preset", or None for the empty build."""
    if path is None:
        if not FROZEN:
            return None
        path = Path(sys._MEIPASS) / PRESET_FILE
    try:
        d = json.loads(_mask(base64.b64decode(Path(path).read_bytes())).decode("utf-8"))
    except (OSError, ValueError):
        return None
    d.setdefault("listen_port", DEFAULT_PORT)
    return d


def parse_proxy_string(s):
    """Split a pasted proxy line into host/port/user/password.

    Accepts socks5://user:pass@host:port, user:pass@host:port, host:port@user:pass,
    host:port:user:pass and user:pass:host:port. Returns a dict or None.
    """
    s = s.strip()
    scheme = False
    for p in ("socks5h://", "socks5://", "socks://"):
        if s.lower().startswith(p):
            s, scheme = s[len(p):], True
            break
    s = s.rstrip("/")

    def hostport(x):
        host, sep, port = x.rpartition(":")
        if sep and host and port.isdigit() and 0 < int(port) < 65536:
            return host.strip("[]"), int(port)
        return None

    if "@" in s:
        left, _, right = s.rpartition("@")
        hp, creds = hostport(right), left
        if hp is None:
            hp, creds = hostport(left.split("@")[0]), right
        if hp is None or ":" not in creds:
            return None
        user, _, pw = creds.partition(":")
        if scheme:
            user, pw = unquote(user), unquote(pw)
    else:
        parts = s.split(":")
        if len(parts) < 4:
            return None
        if parts[1].isdigit():                      # host:port:user:pass (password may contain ':')
            host, port, user, pw = s.split(":", 3)
            hp = hostport(host + ":" + port)
        elif parts[-1].isdigit():                   # user:pass:host:port
            creds, host, port = s.rsplit(":", 2)
            hp = hostport(host + ":" + port)
            user, _, pw = creds.partition(":")
        else:
            return None
        if hp is None:
            return None
    if not user or not pw:
        return None
    return {"socks_host": hp[0], "socks_port": hp[1], "socks_user": user, "socks_pass": pw}
