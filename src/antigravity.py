# -*- coding: utf-8 -*-
"""Bind and launch Antigravity desktop app through the local Google/Antigravity proxy port.

Electron (Antigravity.exe) honors Chromium proxy flags, while its Go child process (language_server.exe)
reads HTTPS_PROXY/HTTP_PROXY/NO_PROXY from its environment. Loopback (127.0.0.1 / localhost / ::1) MUST
bypass the proxy because Antigravity's own UI is served by language_server.exe on https://127.0.0.1:<port>/.
"""
import json
import os
from pathlib import Path
import subprocess
import time

from bridge import NO_WINDOW
from common import DATA, EXE, log, proxy_url

BACKUP = "antigravity-shortcuts.json"


def find_antigravity():
    candidates = []
    for env_key in ("LOCALAPPDATA", "PROGRAMFILES"):
        base = os.environ.get(env_key)
        if base:
            candidates.append(Path(base) / "Programs" / "antigravity" / "Antigravity.exe")
            candidates.append(Path(base) / "Programs" / "Antigravity IDE" / "Antigravity.exe")
            candidates.append(Path(base) / "Antigravity" / "Antigravity.exe")
    for path in candidates:
        if path.is_file():
            return path
    return None


def antigravity_env(port, base=None):
    env = dict(os.environ if base is None else base)
    url = proxy_url(port)
    no_proxy = "localhost,127.0.0.1,::1"
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[k] = url
    for k in ("NO_PROXY", "no_proxy"):
        env[k] = no_proxy
    return env


def antigravity_arguments(port):
    # Loopback MUST stay direct: Antigravity loads its Hub UI from https://127.0.0.1:<dynamic_port>/.
    return [
        "--proxy-server=" + proxy_url(port),
        "--proxy-bypass-list=127.0.0.1;localhost;[::1];<local>",
        "--disable-quic",
    ]


def unproxied_running(port):
    """True when an Antigravity main process is already running without our --proxy-server flag."""
    want = "--proxy-server=" + proxy_url(port)
    ps = (
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n"
        "$procs = @(Get-CimInstance Win32_Process -Filter \"Name='Antigravity.exe'\" -ErrorAction SilentlyContinue | "
        "Where-Object { $_.CommandLine -notmatch '--type=' })\n"
        "if ($procs.Count -eq 0) { 'none' } "
        "elseif (@($procs | Where-Object { $_.CommandLine -notlike $env:CP_WANT }).Count -gt 0) { 'unproxied' } "
        "else { 'ok' }"
    )
    env = dict(os.environ, CP_WANT="*" + want + "*")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           env=env, capture_output=True, timeout=15, creationflags=NO_WINDOW)
        return r.stdout.decode("utf-8", "replace").strip() == "unproxied"
    except Exception:
        return False


def stop_running():
    ps = (
        "Get-Process Antigravity, language_server -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
        "for ($i = 0; $i -lt 20 -and (Get-Process Antigravity, language_server -ErrorAction SilentlyContinue); $i++) { "
        "Start-Sleep -Milliseconds 250 }"
    )
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                   capture_output=True, timeout=15, creationflags=NO_WINDOW)


def launch(port, extra_args=(), restart_if_unproxied=False):
    exe = find_antigravity()
    if not exe:
        raise FileNotFoundError("Приложение Antigravity не найдено на этом компьютере.")
    if restart_if_unproxied:
        stop_running()
        time.sleep(0.3)
    subprocess.Popen(
        [str(exe), *antigravity_arguments(port), *extra_args],
        env=antigravity_env(port),
        cwd=str(exe.parent),
        close_fds=True,
    )
    log.info("Antigravity launched via %s", proxy_url(port))
