# -*- coding: utf-8 -*-
"""Local HTTP proxy on 127.0.0.1 that sends every connection through one of the user's SOCKS5 proxies.

Every service (Claude, ChatGPT, the user's own sites) has a local port of its own, and what arrives
at a port goes to the proxy chosen for that service. Claude Code (HTTPS_PROXY) and the Claude desktop
app with Cowork (egressProxyUrl policy) are bound to Claude's port; browsers and apps that follow the
Windows proxy settings get the PAC file served at /proxy.pac, which sends each host to its port.
Nothing is ever sent directly: when the switch is off, no proxy is chosen, the SOCKS5 proxy is
unreachable, or the route to it would bypass the VPN, the client gets an error. Host names go to
the SOCKS5 proxy unresolved, so DNS for them happens on its side.
"""
import asyncio
import ipaddress
import ssl
import re
import json
import os
from pathlib import Path
import sys
import queue
import socket
import subprocess
import threading
import time
from urllib.parse import urlsplit

from common import ANTHROPIC_NETS, CFG, SERVICES, active_map, log, proxy_of, service_on

SHOW_PATH = "/__show__"
PAC_PATH = "/proxy.pac"
APP_HEADER = "X-Claude-Proxy: 2"
NO_WINDOW = 0x08000000
# A proxy is reached only through a VPN, never straight from the home address: the direct road is
# what gets blocked, and it shows the proxy to the provider. The user may allow it in the settings
# (allow_direct) for the day there is no working VPN at all. Tests switch the check off to reach
# their fake proxies on 127.0.0.1.
REQUIRE_VPN = True


def vpn_required():
    return REQUIRE_VPN and not CFG.get("allow_direct")


class State:
    def __init__(self):
        self.enabled = threading.Event()
        self.lock = threading.Lock()
        self.active = 0
        self.total = 0
        self.last_error = ""
        self.checks = {}         # proxy id -> dict(ok, ip, secs, when, err, fails) of its last check
        self.route = ""          # local address the last SOCKS5 connection left from
        self.hosts = {}
        self.by_service = {}     # service key -> connections since start
        self.busy_ports = set()  # services whose local port another program holds
        self.conns = set()
        self.by_proxy = {}
        self.exit_cache = {}
        self.probes = {}
        self.openai_leaks = []
        self.scan_failed = False
        self.bridge_loop = None
        self.net = {}            # local ip -> {"name", "desc", "hw"}
        self.net_ok = None       # None: not scanned yet, False: scanning does not work here
        self.net_try = 0.0
        self.leaks = []          # ["claude (PID 123)", ...]; None when the scan failed
        self.google_leaks = []   # ["Antigravity (PID 123)", ...]; None when the scan failed
        self.firewall = None     # {"rule": bool, "off_profiles": [...], "guard": ..., "google_guard": ...}
        self.ui_queue = queue.Queue()


STATE = State()


# ---------- network: which adapter a connection leaves through, direct connections to Anthropic ----------

SCAN_PS = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ad = @{}
Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $ad[[int]$_.ifIndex] = $_ }
$ips = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object {
  $a = $ad[[int]$_.InterfaceIndex]
  @{ ip = ($_.IPAddress -replace '%%.*$', ''); name = $_.InterfaceAlias; desc = $(if ($a) { $a.InterfaceDescription } else { '' }); hw = $(if ($a) { [bool]$a.HardwareInterface } else { $null }) }
})
$leaks = @()
$google_leaks = @()
$openai_leaks = @()
$scan_failed = $false
if ('%(leaks)s' -eq 'yes' -or '%(gleaks)s' -eq 'yes' -or '%(oleaks)s' -eq 'yes') {
  $names = @{}
  Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $names[[int]$_.Id]=$_.ProcessName }
  try {
    foreach ($t in @(Get-NetTCPConnection -State Established -ErrorAction Stop)) {
      $ip = $t.RemoteAddress -replace '^::ffff:', ''
      if ($ip -eq '::1' -or $ip -like '127.*' -or $ip -in '0.0.0.0','::') {continue}
      $name = $names[[int]$t.OwningProcess]
      $item = @{pid=[int]$t.OwningProcess; name=$name}
      if ('%(leaks)s' -eq 'yes' -and ($ip -match '^160\.79\.10[45]\.' -or $ip -like '2607:6bc0:*' -or $name -match '^(claude|claude-ssh-broker|claude-ssh-proxy)$')) {$leaks += $item}
      if ('%(gleaks)s' -eq 'yes' -and $name -match '^(Antigravity|language_server|agy)$') {$google_leaks += $item}
      if ('%(oleaks)s' -eq 'yes' -and $name -match '^(ChatGPT|codex)$') {$openai_leaks += $item}
    }
  } catch { $scan_failed = $true }
}
$fw = $null
if ('%(fw)s' -eq 'yes') {
  # the firewall COM API reads rules without admin rights (Get-NetFirewallRule returns nothing then)
  $p = New-Object -ComObject HNetCfg.FwPolicy2
  $ok = $false
  try { $r = $p.Rules.Item('%(rule)s'); $ok = [bool]($r.Enabled -and $r.Action -eq 0 -and $r.Direction -eq 2) } catch { }
  $off = @(foreach ($t in @(@(1, 'Domain'), @(2, 'Private'), @(4, 'Public'))) {
    if (($p.CurrentProfileTypes -band $t[0]) -and -not $p.FirewallEnabled($t[0])) { $t[1] } })
  $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $guard = $null
  try { $guard = Invoke-ClaudeGuard check $sid } catch { }
  $google_guard = $null
  try { $google_guard = Invoke-GoogleGuard check $sid } catch { }
  $openai_guard = $null
  try { $openai_guard = Invoke-OpenAIGuard check $sid } catch { }
  $fw = @{ openai_guard = $openai_guard; rule = $ok; off_profiles = $off; guard = $guard; google_guard = $google_guard }
}
@{ ips = $ips; openai_leaks = $openai_leaks; scan_failed = $scan_failed; leaks = $leaks; google_leaks = $google_leaks; fw = $fw } | ConvertTo-Json -Depth 4 -Compress
"""

FW_RULE = "ClaudeProxy_block_direct_Anthropic"


def guard_source():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return (base / "client_guard.ps1").read_text(encoding="utf-8-sig")


def scan(leaks=True, firewall=True, google_leaks=False, openai_leaks=False):
    """One PowerShell pass: local addresses with their adapters, plus (optionally) direct connections
    to Anthropic / Antigravity and the firewall rule state. Returns the parsed dict or None if PowerShell failed."""
    script = SCAN_PS % {"oleaks": "yes" if openai_leaks else "no", "leaks": "yes" if leaks else "no", "gleaks": "yes" if google_leaks else "no",
                        "fw": "yes" if firewall else "no", "rule": FW_RULE}
    try:
        if firewall:
            script = guard_source() + "\n" + script
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                           capture_output=True, timeout=60, creationflags=NO_WINDOW)
        if r.returncode:
            raise OSError("PowerShell exit %d: %s" % (r.returncode, r.stderr.decode("utf-8", "replace")[:300]))
        d = json.loads(r.stdout.decode("utf-8-sig").strip() or "{}")
    except Exception as e:
        log.warning("network scan failed: %s", e)
        return None
    return d


def set_net(d):
    if d is not None:
        STATE.net = {x["ip"]: x for x in (d.get("ips") or [])}
        STATE.net_ok = True
    else:
        STATE.net = {}
        STATE.net_ok = False


def apply_scan(d):
    set_net(d)
    STATE.scan_failed = d is None or d.get("scan_failed", False)
    STATE.openai_leaks = list(dict.fromkeys("%s (PID %d)" % (x["name"], x["pid"]) for x in ((d or {}).get("openai_leaks") or [])))
    if d is None:
        STATE.leaks = None
        STATE.google_leaks = None
        STATE.firewall = None
        return
    me = os.getpid()
    STATE.leaks = list(dict.fromkeys("%s (PID %d)" % (x["name"], x["pid"]) for x in (d.get("leaks") or []) if x.get("pid") != me))
    STATE.google_leaks = list(dict.fromkeys("%s (PID %d)" % (x["name"], x["pid"]) for x in (d.get("google_leaks") or []) if x.get("pid") != me))
    if d.get("fw") is not None:
        STATE.firewall = d["fw"]


def adapter_label(ip):
    info = STATE.net.get(ip)
    if not info:
        return ip
    return "«%s»" % info["name"]


def classify(ip):
    """'vpn' or 'direct' for the local address a connection to the SOCKS5 proxy leaves from, or
    'unknown' before the first scan and for an address not in the list yet (a VPN that just came up)."""
    info = STATE.net.get(ip)
    if info is None or info.get("hw") is None:
        return "unknown"
    if info["hw"]:
        return "direct"
    # Virtual switches and host-only interfaces are not evidence of a VPN.
    adapter = (info.get("name", "") + " " + info.get("desc", "")).lower()
    if re.search(r"hyper-v|vethernet|virtualbox|vmware|loopback|wan miniport|docker|vswitch", adapter):
        return "direct"
    return "vpn" if re.search(r"\b(happ-xray|happ tunnel|wintun|wireguard|amnezi[a-z]*|openvpn|tap-windows|sing-box|tailscale|warp)\b", adapter) else "unknown"


_rescan_lock = threading.Lock()


def rescan_net():
    """Refresh the adapter list now (at most once per 5 s); used when a new address shows up."""
    with _rescan_lock:
        if time.time() - STATE.net_try < 5:
            return
        STATE.net_try = time.time()
        set_net(scan(leaks=False, firewall=False))


class DirectPathRefused(OSError):
    pass


async def ensure_vpn(ip):
    kind = classify(ip)
    if kind == "unknown":
        await asyncio.get_running_loop().run_in_executor(None, rescan_net)
        kind = classify(ip)
    if kind == "direct":
        raise DirectPathRefused("VPN выключен: к прокси пришлось бы идти напрямую через %s" % adapter_label(ip))
    if kind == "unknown":
        raise DirectPathRefused("сеть меняется, не понял, через что идти к прокси (%s) — повторите через несколько секунд" % ip)


def route_source(family, addr):
    """Local address the OS would use to reach addr. A UDP connect() sends no packets."""
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        s.connect(addr)
        return s.getsockname()[0]
    finally:
        s.close()


# ---------- SOCKS5 ----------

SOCKS_ERRORS = {1: "общий сбой прокси", 2: "прокси запретил соединение", 3: "сеть недоступна",
                4: "узел недоступен", 5: "в соединении отказано", 6: "истекло время",
                7: "команда не поддерживается", 8: "тип адреса не поддерживается"}


def describe_error(e):
    if isinstance(e, (asyncio.TimeoutError, TimeoutError)):
        return "прокси не ответил вовремя"
    if isinstance(e, ConnectionRefusedError):
        return "прокси-сервер не принимает соединения"
    if isinstance(e, socket.gaierror):
        return "не удалось найти адрес прокси-сервера"
    return str(e) or e.__class__.__name__


async def socks_open(host, port, proxy):
    """A connection to host:port through the given proxy (an item of "proxies" in the settings)."""
    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(loop.getaddrinfo(proxy["socks_host"], proxy["socks_port"], type=socket.SOCK_STREAM), 15)
    family, _, _, _, addr = infos[0]
    need_vpn = vpn_required()
    if need_vpn:
        # decide before the first packet: the TCP connection itself would reveal the home address
        source = route_source(family, addr)
        await ensure_vpn(source)
    local = (source, 0) if need_vpn else None
    r, w = await asyncio.wait_for(asyncio.open_connection(addr[0], addr[1], family=family, local_addr=local), 15)
    try:
        local_ip = (w.get_extra_info("sockname") or ("",))[0]
        STATE.route = local_ip
        if need_vpn:
            await ensure_vpn(local_ip)
        w.write(b"\x05\x01\x02")
        await w.drain()
        ver, method = await asyncio.wait_for(r.readexactly(2), 15)
        if ver != 5 or method != 2:
            raise OSError("прокси не принял вход по логину и паролю")
        u = proxy["socks_user"].encode()
        p = proxy["socks_pass"].encode()
        w.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await w.drain()
        _, status = await asyncio.wait_for(r.readexactly(2), 15)
        if status != 0:
            raise OSError("прокси отверг логин или пароль")
        try:
            ip = ipaddress.ip_address(host)
            addr_bytes = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        except ValueError:
            h = host.encode("idna")
            addr_bytes = b"\x03" + bytes([len(h)]) + h
        w.write(b"\x05\x01\x00" + addr_bytes + int(port).to_bytes(2, "big"))
        await w.drain()
        head = await asyncio.wait_for(r.readexactly(4), 20)
        if head[1] != 0:
            raise OSError("прокси не смог соединиться с %s:%s (%s)" % (host, port, SOCKS_ERRORS.get(head[1], "код %d" % head[1])))
        atyp = head[3]
        if atyp == 1:
            await r.readexactly(6)
        elif atyp == 4:
            await r.readexactly(18)
        elif atyp == 3:
            n = (await r.readexactly(1))[0]
            await r.readexactly(n + 2)
        return r, w
    except BaseException:
        w.close()
        raise


# ---------- HTTP proxy ----------

def enable_keepalive(writer, idle_ms=15000, interval_ms=15000):
    """Keep long-lived AI SSE streams (Antigravity/Claude) alive across NAT/VPN idle timeouts."""
    try:
        sock = writer.get_extra_info("socket")
        if sock is None:
            return
        raw = getattr(sock, "_sock", sock)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "SIO_KEEPALIVE_VALS") and hasattr(raw, "ioctl"):
            raw.ioctl(socket.SIO_KEEPALIVE_VALS, (1, idle_ms, interval_ms))
    except OSError:
        pass


async def pipe(src, dst):
    try:
        while True:
            data = await src.read(65536)
            if not data:
                break
            dst.write(data)
            await dst.drain()
    except Exception:
        pass
    finally:
        try:
            dst.close()
        except Exception:
            pass


def split_host_port(target, default_port):
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = rest.lstrip(":") or default_port
        return host, int(port)
    if target.count(":") == 1:
        host, port = target.rsplit(":", 1)
        return host, int(port)
    return target, default_port


async def reply(writer, status, body=b"", ctype=None):
    try:
        head = "HTTP/1.1 %s\r\n%s\r\nContent-Length: %d\r\nConnection: close\r\n" % (status, APP_HEADER, len(body))
        if ctype:
            head += "Content-Type: %s\r\nCache-Control: no-store\r\n" % ctype
        writer.write(head.encode() + b"\r\n" + body)
        await writer.drain()
    except Exception:
        pass
    writer.close()


def manual_system_proxy():
    """(enabled, server, bypass) of the manual proxy in Windows Internet Options."""
    import winreg
    vals = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            for name in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
                try:
                    vals[name] = winreg.QueryValueEx(k, name)[0]
                except OSError:
                    pass
    except OSError:
        pass
    return vals.get("ProxyEnable", 0), vals.get("ProxyServer", ""), vals.get("ProxyOverride", "")


def fallback_js(enabled, server, bypass):
    """What browsers would do for non-Claude hosts without our PAC: the manual system proxy when one
    is on (a VPN in "system proxy" mode), otherwise DIRECT. Returns JS for the end of the PAC."""
    if not enabled or not server:
        return '  return "DIRECT";\n'
    entries = dict(x.split("=", 1) for x in server.split(";") if "=" in x)
    if entries:
        if "https" in entries:
            target = "PROXY " + entries["https"]
        elif "http" in entries:
            target = "PROXY " + entries["http"]
        elif "socks" in entries:
            target = "SOCKS " + entries["socks"]
        else:
            return '  return "DIRECT";\n'
    else:
        target = "PROXY " + server
    js = ""
    for pat in (x.strip() for x in bypass.split(";") if x.strip()):
        if pat == "<local>":
            js += '  if (isPlainHostName(host)) return "DIRECT";\n'
        else:
            js += "  if (shExpMatch(host, %s)) return \"DIRECT\";\n" % json.dumps(pat.lower())
    return js + "  return %s;\n" % json.dumps(target)


def pac_script():
    """Each host of a service that is on goes to the local port of that service."""
    return ("function FindProxyForURL(url, host) {\n"
            "  host = host.toLowerCase();\n"
            "  var ours = %s;\n"
            "  for (var d in ours) {\n"
            "    if (host == d || dnsDomainIs(host, \".\" + d)) return \"PROXY 127.0.0.1:\" + ours[d];\n"
            "  }\n"
            "%s}\n") % (json.dumps(active_map()), fallback_js(*manual_system_proxy()))


async def handle(reader, writer, svc="claude"):
    """One client connection that arrived at the local port of the service svc."""
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        lines = head.split(b"\r\n")
        method, target, version = lines[0].decode("latin-1").split(" ", 2)
    except Exception:
        writer.close()
        return

    if target.startswith("/"):
        if target == SHOW_PATH:
            STATE.ui_queue.put("show")
            await reply(writer, "200 OK")
        elif target.split("?")[0] == PAC_PATH:
            await reply(writer, "200 OK", pac_script().encode(), "application/x-ns-proxy-autoconfig")
        else:
            await reply(writer, "404 Not Found")
        return

    incoming_service = svc
    if not STATE.enabled.is_set() or not service_on(svc):
        await reply(writer, "503 Claude-Proxy switched off")
        return
    proxy = proxy_of(svc)
    if proxy is None:
        STATE.last_error = "для сервиса не выбран прокси"
        await reply(writer, "502 No proxy chosen")
        return

    is_connect = method.upper() == "CONNECT"
    try:
        if is_connect:
            host, port = split_host_port(target, 443)
            first = b""
        else:
            u = urlsplit(target)
            if not u.hostname:
                raise ValueError(target)
            host, port = u.hostname, u.port or 80
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
            keep = [l for l in lines[1:] if l and not l.lower().startswith((b"proxy-connection:", b"proxy-authorization:", b"connection:"))]
            first = ("%s %s %s\r\n" % (method, path, version)).encode("latin-1") + b"".join(l + b"\r\n" for l in keep) + b"Connection: close\r\n\r\n"
    except ValueError:
        await reply(writer, "400 Bad Request")
        return

    if host.lower() in ("localhost", "127.0.0.1", "::1"):
        await reply(writer, "403 Loopback target must bypass proxy")
        return

    # Tool subprocesses may inherit the parent app's proxy. Resolve known first-party
    # destinations to their assigned service even if they arrive at another port.
    target_host = host.lower().rstrip(".")
    # Keep shared identity, CAPTCHA and telemetry on the originating protected profile.
    shared = ("accounts.google.com", "oauth2.googleapis.com", "consent.google.com",
              "myaccount.google.com", "hcaptcha.com", "challenges.cloudflare.com",
              "datadoghq.com", "browser-intake-us5-datadoghq.com")
    for owner, service in SERVICES.items():
        if service_on(owner) and any(d not in shared and (target_host == d or target_host.endswith("." + d)) for d in service["domains"]):
            svc = owner
            break
    proxy = proxy_of(svc)
    if proxy is None:
        await reply(writer, "502 No proxy chosen")
        return
    proxy = dict(proxy)
    with STATE.lock:
        STATE.hosts[host] = STATE.hosts.get(host, 0) + 1
        STATE.by_service[svc] = STATE.by_service.get(svc, 0) + 1
    log.info("%s %s %s:%s via %s", svc, "CONNECT" if is_connect else method, host, port, proxy.get("name", "?"))
    try:
        await require_verified_exit(proxy)
        ur, uw = await asyncio.wait_for(socks_open(host, port, proxy), 30)
    except Exception as e:
        STATE.last_error = describe_error(e)
        log.warning("upstream failed for %s:%s: %s", host, port, describe_error(e))
        await reply(writer, "502 Bad Gateway")
        return

    if (not STATE.enabled.is_set() or not service_on(svc) or not service_on(incoming_service) or proxy_of(svc) != proxy
            or not exit_verified(proxy)):
        # switched off while the SOCKS5 handshake was running
        uw.close()
        await reply(writer, "503 Claude-Proxy switched off")
        return

    if is_connect:
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
    else:
        uw.write(first)
        await uw.drain()

    enable_keepalive(writer)
    enable_keepalive(uw)
    pair = (writer, uw)
    with STATE.lock:
        STATE.active += 1
        STATE.total += 1
        STATE.conns.add(pair)
        STATE.by_proxy[pair] = proxy["id"]
    try:
        await asyncio.gather(pipe(reader, uw), pipe(ur, writer))
    finally:
        with STATE.lock:
            STATE.active -= 1
            STATE.conns.discard(pair)
            STATE.by_proxy.pop(pair, None)


def drop_all_connections(pid=None):
    with STATE.lock:
        pairs = [pair for pair in STATE.conns if pid is None or STATE.by_proxy.get(pair) == pid]
    for a, b in pairs:
        for w in (a, b):
            try:
                if STATE.bridge_loop:
                    STATE.bridge_loop.call_soon_threadsafe(w.close)
                else:
                    w.close()
            except Exception:
                pass


# ---------- exit address check ----------

async def upgrade_tls(writer, host):
    context = await asyncio.to_thread(ssl.create_default_context)
    if hasattr(writer, "start_tls"):
        await writer.start_tls(context, server_hostname=host, ssl_handshake_timeout=10)
    else:
        # Python 3.10 has loop.start_tls, but StreamWriter.start_tls arrived in 3.11.
        transport = await asyncio.get_running_loop().start_tls(
            writer.transport, writer.transport.get_protocol(), context,
            server_side=False, server_hostname=host, ssl_handshake_timeout=10)
        if transport is None:
            raise OSError("TLS connection closed")
        writer._transport = transport


async def http_get_via_socks(host, path, proxy):
    r, w = await socks_open(host, 443, proxy)
    try:
        await upgrade_tls(w, host)
        w.write(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ClaudeProxy\r\nConnection: close\r\n\r\n" % (path, host)).encode())
        await w.drain()
        head = (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 20))[:-4]
        # read the body by its length: since 11.11.2026 the SOCKS5 proxy does not pass the server's
        # close on, so waiting for the end of the connection hangs until the timeout
        length = None
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length" and value.strip().isdigit():
                length = int(value.strip())
        if length is not None and length > 1024:
            raise OSError("слишком большой ответ проверки IP")
        if b"transfer-encoding: chunked" in head.lower():
            body = bytearray()
            while True:
                size = int((await r.readline()).split(b";", 1)[0].strip(), 16)
                if size == 0:
                    break
                if size < 0 or len(body) + size > 1024:
                    raise OSError("некорректный размер ответа")
                body.extend(await r.readexactly(size))
                if await r.readexactly(2) != b"\r\n":
                    raise OSError("некорректный ответ проверки IP")
        elif length is not None:
            body = await asyncio.wait_for(r.readexactly(length), 20)
        else:
            body = bytearray()
            while len(body) <= 1024:
                block = await asyncio.wait_for(r.read(1025-len(body)), 15)
                if not block:
                    break
                body.extend(block)
            if len(body) > 1024:
                raise OSError("слишком большой ответ проверки IP")
    finally:
        w.close()
    status = head.split(b"\r\n", 1)[0].split(b" ")
    if len(status) < 2 or status[1] != b"200":
        raise OSError("сервис проверки ответил: %s" % head.split(b"\r\n", 1)[0].decode("latin-1", "replace"))
    return body.decode("utf-8", "replace").strip()


def exit_verified(proxy):
    if not proxy.get("expected_exit_ip"):
        return not REQUIRE_VPN
    cached = STATE.exit_cache.get(proxy["id"])
    return bool(cached and cached[0] == proxy and cached[1] == proxy["expected_exit_ip"]
                and time.monotonic() - cached[2] < 90)


async def verify_configured(proxy):
    snapshot = dict(proxy)
    pid = snapshot["id"]
    task = STATE.probes.get(pid)
    if task and task[0] == snapshot and not task[1].done():
        return await asyncio.shield(task[1])

    async def probe():
        try:
            ip, secs = await asyncio.wait_for(check_exit(snapshot), 25)
            if STATE.probes.get(pid, (None,))[0] == snapshot:
                STATE.exit_cache[pid] = (snapshot, ip, time.monotonic())
                if snapshot.get("expected_exit_ip") and ip != snapshot["expected_exit_ip"]:
                    drop_all_connections(pid)
            return ip, secs
        finally:
            if STATE.probes.get(pid, (None, None))[1] is asyncio.current_task():
                STATE.probes.pop(pid, None)

    future = asyncio.create_task(probe())
    STATE.probes[pid] = (snapshot, future)
    return await asyncio.shield(future)


async def require_verified_exit(proxy):
    if exit_verified(proxy):
        return
    if not proxy.get("expected_exit_ip"):
        raise OSError("сохраните прокси заново для проверки выходного IP")
    cached = STATE.exit_cache.get(proxy["id"])
    if not cached or cached[0] != proxy or time.monotonic() - cached[2] >= 90:
        await verify_configured(proxy)
    if not exit_verified(proxy):
        raise OSError("выходной IP не подтверждён, соединение заблокировано")


async def check_exit(proxy):
    """Exit address of a SOCKS5 proxy as seen from the internet."""
    t0 = time.time()
    ip = await http_get_via_socks("api.ipify.org", "/", proxy)
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise OSError("сервис проверки вернул не IP-адрес")
    return ip, time.time() - t0


async def lookup_country(proxy):
    """Two-letter country code of the exit address; best effort, '' when unknown."""
    try:
        return (await asyncio.wait_for(http_get_via_socks("ipinfo.io", "/country", proxy), 20))[:2]
    except Exception:
        return ""


def test_proxy(proxy):
    """Blocking check used by the proxy dialog: (ip, country)."""
    async def run():
        ip, _ = await asyncio.wait_for(check_exit(proxy), 45)
        return ip, await lookup_country(proxy)
    return asyncio.run(run())


class ProxyThread(threading.Thread):
    def __init__(self, socks):
        """socks: {service: listening socket} — one local port per service."""
        super().__init__(daemon=True)
        self.socks = socks
        self.loop = asyncio.new_event_loop()

    def run(self):
        asyncio.set_event_loop(self.loop)
        STATE.bridge_loop = self.loop

        def quiet(loop, context):
            exc = context.get("exception")
            if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
                return
            log.warning("asyncio: %s", context.get("message") or exc)

        self.loop.set_exception_handler(quiet)
        for svc, sock in self.socks.items():
            self.loop.run_until_complete(asyncio.start_server(
                lambda r, w, svc=svc: handle(r, w, svc), sock=sock, limit=256 * 1024))
            log.info("listening on 127.0.0.1:%s for %s", sock.getsockname()[1], svc)
        self.loop.run_forever()

    def submit(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop)


def watch_loop(every=30):
    while True:
        # direct connections and the firewall rules matter while Claude or Antigravity/Google is bound
        claude = service_on("claude")
        google = service_on("google")
        openai = service_on("chatgpt")
        if not claude and not google and not openai:
            STATE.firewall = None
        apply_scan(scan(leaks=claude, firewall=(claude or google or openai), google_leaks=google, openai_leaks=openai))
        STATE.ui_queue.put("refresh")
        time.sleep(every)
