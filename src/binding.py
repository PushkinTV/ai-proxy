# -*- coding: utf-8 -*-
"""Point Claude clients at the local bridge and block direct access to Anthropic.

User level, no admin rights:
  * Claude Code (console, VS Code extension): env HTTPS_PROXY/HTTP_PROXY/NO_PROXY in ~/.claude/settings.json;
  * Codex (codex.py): the feature that makes its engine follow the Windows proxy settings, while ChatGPT is on;
  * browsers: the system PAC file (Internet Options "use setup script") served by the bridge. Only
    the hosts of the services that are switched on (Claude, ChatGPT, the user's own sites) go to the
    bridge; everything else keeps its usual route. ChatGPT and the user's sites have this binding only.
Admin level, one UAC prompt for whatever is needed:
  * ChatGPT: its names are pointed nowhere in the hosts file, so nothing reaches OpenAI around the bridge;
  * the Claude desktop app: policy HKCU\\SOFTWARE\\Policies\\Claude\\egressProxyUrl. Per the app's own
    documentation it pins the app, the engine behind Chat/Cowork/Code and the Cowork VM to this proxy,
    and requests fail instead of going direct when the proxy is down;
  * a Windows Firewall rule that blocks Anthropic's address blocks for every program. The bridge never
    connects there itself (it only talks to the SOCKS5 server), so it stays the only way through.
Bindings stay in place when the program exits: Claude then fails instead of going around the proxy.
"""
import ctypes
import json
import os
import re
import stat
import subprocess
import sys
import winreg
from ctypes import wintypes

import codex
from bridge import FW_RULE, NO_WINDOW, guard_source, scan
import install
from common import ANTHROPIC_NETS, DATA, FROZEN, active_map, log, pac_tag, proxy_url, service_on

CLAUDE_SETTINGS = os.path.join(os.path.expanduser("~"), ".claude", "settings.json")
POLICY_KEY = r"SOFTWARE\Policies\Claude"
POLICY_VALUE = "egressProxyUrl"


# ---------- Claude Code ----------

def managed_env(port):
    url = proxy_url(port)
    return {"HTTPS_PROXY": url, "HTTP_PROXY": url, "NO_PROXY": "localhost,127.0.0.1,::1"}


def _read_settings():
    try:
        with open(CLAUDE_SETTINGS, encoding="utf-8") as f:
            d = json.load(f)
    except FileNotFoundError:
        return {}
    if not isinstance(d, dict) or not isinstance(d.get("env", {}), dict):
        raise ValueError("неожиданный формат файла %s" % CLAUDE_SETTINGS)
    return d


def _write_settings(d):
    os.makedirs(os.path.dirname(CLAUDE_SETTINGS), exist_ok=True)
    tmp = CLAUDE_SETTINGS + ".claudeproxy.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, CLAUDE_SETTINGS)


def bind_claude_code(port):
    d = _read_settings()
    env = d.get("env") or {}
    want = managed_env(port)
    backup = DATA / "claude-code-env.json"
    if not backup.exists():
        # values someone else had set, returned on unbind
        backup.write_text(json.dumps({k: env[k] for k in want if k in env and env[k] != want[k]}), encoding="utf-8")
    if any(env.get(k) != v for k, v in want.items()):
        env.update(want)
        d["env"] = env
        _write_settings(d)
        log.info("Claude Code bound to %s", want["HTTPS_PROXY"])


def unbind_claude_code(port):
    d = _read_settings()
    env = d.get("env") or {}
    backup = DATA / "claude-code-env.json"
    try:
        prev = json.loads(backup.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        prev = {}
    changed = False
    for k, v in managed_env(port).items():
        if env.get(k) == v:  # values changed by someone else since are left alone
            if k in prev:
                env[k] = prev[k]
            else:
                env.pop(k)
            changed = True
    if changed:
        if env:
            d["env"] = env
        else:
            d.pop("env", None)
        _write_settings(d)
        log.info("Claude Code unbound")
    try:
        backup.unlink()
    except FileNotFoundError:
        pass


def claude_code_bound(port):
    try:
        env = _read_settings().get("env") or {}
    except Exception:
        return False
    return all(env.get(k) == v for k, v in managed_env(port).items())


# ---------- browsers: system PAC ----------

class _ConnOptionValue(ctypes.Union):
    _fields_ = [("dwValue", wintypes.DWORD), ("pszValue", ctypes.c_void_p), ("ftValue", wintypes.FILETIME)]


class _ConnOption(ctypes.Structure):
    _fields_ = [("dwOption", wintypes.DWORD), ("Value", _ConnOptionValue)]


class _ConnOptionList(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("pszConnection", wintypes.LPWSTR), ("dwOptionCount", wintypes.DWORD),
                ("dwOptionError", wintypes.DWORD), ("pOptions", ctypes.POINTER(_ConnOption))]


PER_CONNECTION_OPTION, SETTINGS_CHANGED, REFRESH = 75, 39, 37
CONN_FLAGS, CONN_AUTOCONFIG_URL = 1, 4
PROXY_TYPE_AUTO_PROXY_URL = 4


def _wininet():
    w = ctypes.WinDLL("wininet", use_last_error=True)
    for fn in (w.InternetQueryOptionW, w.InternetSetOptionW):
        fn.restype = wintypes.BOOL
    w.InternetQueryOptionW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    w.InternetSetOptionW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    return w


def system_pac():
    """(flags, autoconfig url) of the LAN connection, as Internet Options shows them."""
    w = _wininet()
    opts = (_ConnOption * 2)()
    opts[0].dwOption, opts[1].dwOption = CONN_FLAGS, CONN_AUTOCONFIG_URL
    lst = _ConnOptionList(ctypes.sizeof(_ConnOptionList), None, 2, 0, opts)
    size = wintypes.DWORD(ctypes.sizeof(lst))
    if not w.InternetQueryOptionW(None, PER_CONNECTION_OPTION, ctypes.byref(lst), ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    p = opts[1].Value.pszValue
    url = ctypes.wstring_at(p) if p else ""
    if p:
        ctypes.windll.kernel32.GlobalFree(ctypes.c_void_p(p))
    return opts[0].Value.dwValue, url


def set_system_pac(flags, url):
    w = _wininet()
    opts = (_ConnOption * 2)()
    opts[0].dwOption, opts[1].dwOption = CONN_FLAGS, CONN_AUTOCONFIG_URL
    opts[0].Value.dwValue = flags
    buf = ctypes.create_unicode_buffer(url)
    opts[1].Value.pszValue = ctypes.cast(buf, ctypes.c_void_p).value
    lst = _ConnOptionList(ctypes.sizeof(_ConnOptionList), None, 2, 0, opts)
    if not w.InternetSetOptionW(None, PER_CONNECTION_OPTION, ctypes.byref(lst), ctypes.sizeof(lst)):
        raise ctypes.WinError(ctypes.get_last_error())
    w.InternetSetOptionW(None, SETTINGS_CHANGED, None, 0)
    w.InternetSetOptionW(None, REFRESH, None, 0)


def pac_url(port, tag=None):
    """The address browsers get carries the tag of the current host list (common.pac_tag): they keep a
    PAC file for hours and read it again only when the address changes."""
    url = proxy_url(port) + "/proxy.pac"
    return url if tag is None else url + "?v=" + tag


def _our_pac(url, port):
    return url.split("?", 1)[0] == pac_url(port)


def bind_browsers(port):
    """True when bound, or the reason it was not (another program already uses a PAC file)."""
    flags, url = system_pac()
    want = pac_url(port, pac_tag())
    if url == want and flags & PROXY_TYPE_AUTO_PROXY_URL:
        return True
    if url and not _our_pac(url, port) and flags & PROXY_TYPE_AUTO_PROXY_URL:
        return "в Windows уже задан другой PAC-файл (%s)" % url
    # a manual system proxy (VPN in "system proxy" mode) stays on: the PAC sends other hosts to it
    set_system_pac(flags | PROXY_TYPE_AUTO_PROXY_URL, want)
    log.info("browsers bound via system PAC, %d hosts", len(active_map()))
    return True


def unbind_browsers(port):
    flags, url = system_pac()
    if _our_pac(url, port):
        set_system_pac(flags & ~PROXY_TYPE_AUTO_PROXY_URL, "")
        log.info("browsers unbound")


def browsers_bound(port):
    try:
        flags, url = system_pac()
    except OSError:
        return False
    return url == pac_url(port, pac_tag()) and bool(flags & PROXY_TYPE_AUTO_PROXY_URL)


# ---------- ChatGPT: no direct road (hosts file) ----------
# OpenAI's addresses belong to Cloudflare and serve other sites too, so a firewall rule cannot close
# them. Instead the names are pointed nowhere in the hosts file: a program that tries to connect
# directly gets no address. Through the bridge everything still works, because a client of an HTTP
# proxy does not resolve the name itself — the proxy server does. The hosts file knows no wildcards,
# so this lists the names ChatGPT, its app and Codex cannot work without.

HOSTS = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
HOSTS_MARK = b"# >>> ClaudeProxy"
HOSTS_BEGIN = HOSTS_MARK + b": ChatGPT only through the proxy (to remove: switch ChatGPT off in Claude Proxy)"
HOSTS_END = b"# <<< ClaudeProxy"
CHATGPT_BLOCK = ["chatgpt.com", "www.chatgpt.com", "ws.chatgpt.com", "ab.chatgpt.com", "cdn.chatgpt.com",
                 "openai.com", "www.openai.com", "api.openai.com", "auth.openai.com", "auth0.openai.com",
                 "chat.openai.com", "platform.openai.com", "cdn.oaistatic.com", "files.oaiusercontent.com",
                 "sora.com", "www.sora.com", "desktop.chat.openai.com", "setup.auth.openai.com",
                 "cdn.openaimerge.com", "persistent.oaistatic.com", "codex-cloud-environments.chatgpt.com"]
_HOSTS_BLOCK_RE = re.compile(rb"(\r?\n)*" + re.escape(HOSTS_MARK) + rb".*?" + re.escape(HOSTS_END) + rb"[^\r\n]*(\r?\n)*", re.S)


def hosts_block_present(whole=True):
    """whole: every name is there (the block protects); otherwise: anything of ours is in the file."""
    try:
        with open(HOSTS, "rb") as f:
            m = _HOSTS_BLOCK_RE.search(f.read())
    except OSError:
        return False
    return bool(m) and (not whole or all(prefix + h.encode() in m.group(0).splitlines() for h in CHATGPT_BLOCK for prefix in (b"0.0.0.0 ", b":: ")))


def set_hosts_block(on):
    """Runs elevated. The other lines of the file are kept as they are."""
    try:
        with open(HOSTS, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        data = b""
    new = _HOSTS_BLOCK_RE.sub(b"", data)
    if new.strip() and not new.endswith(b"\n"):
        new += b"\r\n"
    if on:
        lines = [HOSTS_BEGIN] + [x for h in CHATGPT_BLOCK for x in (b"0.0.0.0 " + h.encode(), b":: " + h.encode())] + [HOSTS_END]
        new = new.rstrip(b"\r\n") + (b"\r\n\r\n" if new.strip() else b"") + b"\r\n".join(lines) + b"\r\n"
    if new != data:
        backup = HOSTS + ".before-claudeproxy"
        if data and not os.path.exists(backup):
            with open(backup, "wb") as f:
                f.write(data)
        readonly = os.path.exists(HOSTS) and not os.access(HOSTS, os.W_OK)   # some people protect the file this way
        if readonly:
            os.chmod(HOSTS, stat.S_IWRITE)
        try:
            with open(HOSTS, "wb") as f:
                f.write(new)
        finally:
            if readonly:
                os.chmod(HOSTS, stat.S_IREAD)
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=NO_WINDOW)


# ---------- legacy: --proxy-server flag of the first version ("Claude → США") ----------

LEGACY_SHORTCUT_PS = r"""
$s = New-Object -ComObject WScript.Shell
$p = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Anthropic\Claude.lnk'
if (Test-Path -LiteralPath $p) {
  $l = $s.CreateShortcut($p)
  $a = ($l.Arguments -replace '\s*--proxy-server=http://127\.0\.0\.1:\d+', '').Trim()
  if ($a -ne $l.Arguments) { $l.Arguments = $a; $l.Save() }
}
"""


def remove_legacy_desktop_flag():
    """The first version started the desktop app with --proxy-server; the policy replaces it."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
            val, typ = winreg.QueryValueEx(k, "Claude")
            new = re.sub(r"\s*--proxy-server=http://127\.0\.0\.1:\d+", "", val).strip()
            if new != val:
                winreg.SetValueEx(k, "Claude", 0, typ, new)
    except OSError:
        pass
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", LEGACY_SHORTCUT_PS],
                       capture_output=True, timeout=30, creationflags=NO_WINDOW)
    except Exception as e:
        log.warning("legacy desktop shortcut: %s", e)


# ---------- admin level: desktop app policy + firewall rule ----------

def policy_bound(port):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, POLICY_KEY) as k:
            return winreg.QueryValueEx(k, POLICY_VALUE)[0] == proxy_url(port)
    except OSError:
        return False


def set_policy(sid, url, port):
    """Runs elevated. Writes into the hive of the user who asked (HKEY_USERS\\<sid>), which differs
    from the elevated HKCU when a standard user typed an administrator's password."""
    path = sid + "\\" + POLICY_KEY
    if url:
        with winreg.CreateKeyEx(winreg.HKEY_USERS, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, POLICY_VALUE, 0, winreg.REG_SZ, url)
        return
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as k:
            try:
                if winreg.QueryValueEx(k, POLICY_VALUE)[0] == proxy_url(port):
                    winreg.DeleteValue(k, POLICY_VALUE)
            except FileNotFoundError:
                pass
            subkeys, values, _ = winreg.QueryInfoKey(k)
        if not subkeys and not values:
            winreg.DeleteKey(winreg.HKEY_USERS, path)
    except FileNotFoundError:
        pass


def set_firewall(on):
    """Runs elevated."""
    netsh = ["netsh", "advfirewall", "firewall"]
    if not on:
        subprocess.run(netsh + ["delete", "rule", "name=" + FW_RULE], capture_output=True, creationflags=NO_WINDOW)
    else:
        # Update an existing block in place. Never open a gap when repairing a newer client.
        updated = subprocess.run(netsh + ["set", "rule", "name=" + FW_RULE, "dir=out", "new", "action=block",
                                 "enable=yes", "profile=any", "remoteip=" + ",".join(ANTHROPIC_NETS)],
                                 capture_output=True, creationflags=NO_WINDOW)
        if updated.returncode == 0:
            return
        r = subprocess.run(netsh + ["add", "rule", "name=" + FW_RULE, "dir=out", "action=block", "enable=yes",
                                    "profile=any", "remoteip=" + ",".join(ANTHROPIC_NETS)],
                           capture_output=True, creationflags=NO_WINDOW)
        if r.returncode:
            raise OSError(r.stdout.decode("oem", "replace").strip() or "netsh: код %d" % r.returncode)


def set_client_guard(sid, on):
    if not re.fullmatch(r"S-1-5-\d+(?:-\d+)+", sid):
        raise ValueError("некорректный SID пользователя")
    cmd = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + guard_source() +
           "\ntry { Invoke-ClaudeGuard " + ("on" if on else "off") + " '" + sid +
           "' } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }")
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                            capture_output=True, timeout=80, creationflags=NO_WINDOW)
    if result.returncode:
        raise OSError(result.stderr.decode("utf-8", "replace").strip() or "не удалось настроить защиту клиентов")


def set_google_guard(sid, on):
    set_service_guard(sid, on, "Google")


def set_openai_guard(sid, on):
    set_service_guard(sid, on, "OpenAI")


def set_service_guard(sid, on, service):
    if service not in ("Google", "OpenAI"):
        raise ValueError("Invalid service")
    if not re.fullmatch(r"S-1-5-\d+(?:-\d+)+", sid):
        raise ValueError("некорректный SID пользователя")
    cmd = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + guard_source() +
           "\ntry { Invoke-" + service + "Guard " + ("on" if on else "off") + " '" + sid +
           "' } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }")
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                            capture_output=True, timeout=80, creationflags=NO_WINDOW)
    if result.returncode:
        raise OSError(result.stderr.decode("utf-8", "replace").strip() or "не удалось настроить защиту " + service)


def admin_parts_present(port):
    """{service: False} for the admin-level parts that are in place now — what a removal has to
    switch off through run_elevated. Empty when no UAC prompt is needed at all."""
    out = {}
    d = scan(leaks=False, firewall=True)
    fw = (d or {}).get("fw") or {}
    guard = fw.get("guard")
    google_guard = fw.get("google_guard")
    if policy_bound(port) or d is None or fw.get("rule") or guard is None or guard.get("owned"):
        out["claude"] = False
    if d is None or (fw.get("openai_guard") or {}).get("owned") or hosts_block_present(whole=False):
        out["chatgpt"] = False
    if d is None or (google_guard and google_guard.get("owned")):
        out["google"] = False
    return out


def elevated_main(argv):
    """Entry point of the elevated copy: --elevated <sid> <port> <result file> claude=on|off chatgpt=on|off google=on|off.
    Only the services named are touched."""
    sid, port, result = argv[0], int(argv[1]), argv[2]
    ops = dict(x.split("=", 1) for x in argv[3:])
    errors = []
    if "claude" in ops:
        on = ops["claude"] == "on"
        try:
            set_policy(sid, proxy_url(port) if on else None, port)
        except Exception as e:
            errors.append("настройка настольного Claude: %s" % e)
        try:
            set_firewall(on)
        except Exception as e:
            errors.append("брандмауэр: %s" % e)
        try:
            set_client_guard(sid, on)
        except Exception as e:
            errors.append("защита клиентов Claude: %s" % e)
    if "chatgpt" in ops:
        try:
            set_openai_guard(sid, ops["chatgpt"] == "on")
        except Exception as e:
            errors.append("защита ChatGPT/Codex: %s" % e)
        try:
            set_hosts_block(ops["chatgpt"] == "on")
        except Exception as e:
            errors.append("файл hosts (блокировка обхода для ChatGPT): %s" % e)
    if "google" in ops:
        try:
            set_google_guard(sid, ops["google"] == "on")
        except Exception as e:
            errors.append("защита Antigravity/Google: %s" % e)
    with open(result, "w", encoding="utf-8") as f:
        json.dump({"errors": errors}, f, ensure_ascii=False)
    return 1 if errors else 0


def current_sid():
    out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, creationflags=NO_WINDOW).stdout
    sid = out.decode("oem", "replace").strip().rsplit(",", 1)[-1].strip('"')
    if not sid.startswith("S-1-"):
        raise OSError("не удалось определить пользователя Windows")
    return sid


class _ShellExecuteInfo(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]


def run_elevated(ops, port, timeout=180):
    """Apply ({service: True}) or remove ({service: False}) admin-level parts through one UAC prompt:
    Claude's desktop policy with the firewall rule, ChatGPT's block in the hosts file.
    Returns a list of errors."""
    if not ops:
        return []
    result = DATA / "elevated-result.json"
    try:
        result.unlink()
    except FileNotFoundError:
        pass
    args = ["--elevated", current_sid(), str(port), str(result)] + ["%s=%s" % (k, "on" if v else "off") for k, v in ops.items()]
    if FROZEN:
        exe, params = sys.executable, subprocess.list2cmdline(args)
    else:
        exe = os.path.join(os.path.dirname(sys.executable), "python.exe")
        params = subprocess.list2cmdline([os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.pyw")] + args)
    sei = _ShellExecuteInfo()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = 0x40 | 0x100  # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    sei.lpVerb, sei.lpFile, sei.lpParameters, sei.nShow = "runas", exe, params, 0
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        return ["в правах администратора отказано" if err == 1223 else str(ctypes.WinError(err))]
    kernel.WaitForSingleObject(sei.hProcess, timeout * 1000)
    kernel.CloseHandle(sei.hProcess)
    try:
        errors = json.loads(result.read_text(encoding="utf-8"))["errors"]
        result.unlink()
    except (OSError, ValueError, KeyError):
        return ["программа с правами администратора не сообщила результат"]
    log.info("admin-level %s: %s", ", ".join("%s %s" % (k, "on" if v else "off") for k, v in ops.items()), "; ".join(errors) or "ok")
    return errors


# ---------- all together ----------

def bind_user(port):
    """User-level part for the services switched on in the settings: Claude Code when Claude is on,
    the system PAC with the hosts of every service that is on. Returns {part: error text} for what failed."""
    errors = {}
    try:
        install.protected_shortcut(service_on("claude"))
    except OSError as e:
        errors["shortcut"] = str(e)
    try:
        install.google_shortcuts(service_on("google"))
    except OSError as e:
        errors["google_shortcut"] = str(e)
    try:
        if service_on("claude"):
            bind_claude_code(port)
        else:
            unbind_claude_code(port)
    except Exception as e:
        if service_on("claude"):
            errors["code"] = str(e)
    try:
        if service_on("chatgpt"):
            codex.bind()
        else:
            codex.unbind()
    except Exception as e:
        if service_on("chatgpt"):
            errors["codex"] = str(e)
    try:
        if active_map():
            r = bind_browsers(port)
            if r is not True:
                errors["browser"] = r
        else:
            unbind_browsers(port)
    except Exception as e:
        errors["browser"] = str(e)
    return errors


def unbind_user(port):
    errors = {}
    for name, fn in (("code", unbind_claude_code), ("browser", unbind_browsers), ("codex", lambda port: codex.unbind())):
        try:
            fn(port)
        except Exception as e:
            errors[name] = str(e)
    try:
        install.protected_shortcut(False)
    except OSError as e:
        errors["shortcut"] = str(e)
    try:
        install.google_shortcuts(False)
        install.remove_google_browser_shortcut()
    except OSError as e:
        errors["google_shortcut"] = str(e)
    remove_legacy_desktop_flag()
    return errors
