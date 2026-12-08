"""Per-user protected browser window. Its fixed HTTP proxy also covers third-party origins."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import winreg

from common import DATA, proxy_url

SHORTCUT = "Claude — защищённый браузер.lnk"
GOOGLE_SHORTCUT = "Google - US.lnk"
GOOGLE_URLS = ("https://gemini.google.com/", "https://aistudio.google.com/apps")


def find_chrome():
    subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, subkey) as key:
                path = Path(winreg.QueryValueEx(key, None)[0].strip('"'))
            if path.is_file():
                return path
        except OSError:
            pass
    for folder in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        if os.environ.get(folder):
            path = Path(os.environ[folder]) / "Google/Chrome/Application/chrome.exe"
            if path.is_file():
                return path
    return None


def browser_arguments(profile, port, url="https://claude.ai/", bypass="<-loopback>"):
    rules = "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1" + (", EXCLUDE localhost" if "localhost" in bypass else "")
    urls = [url] if isinstance(url, str) else list(url)
    return ["--user-data-dir=" + str(profile), "--proxy-server=" + proxy_url(port),
            "--proxy-bypass-list=" + bypass, "--host-resolver-rules=" + rules,
            "--disable-quic", "--disable-extensions", "--disable-background-networking",
            "--disable-sync", "--no-first-run", "--no-default-browser-check", *urls]


def prepare_profile(profile):
    # Set the preference before Chrome creates its network context. A command-line flag alone
    # still produced direct STUN packets on Chrome 157.
    prefs = profile / "Default" / "Preferences"
    prefs.parent.mkdir(parents=True, exist_ok=True)
    if prefs.exists():
        settings = json.loads(prefs.read_text(encoding="utf-8"))
        if settings.get("webrtc", {}).get("ip_handling_policy") != "disable_non_proxied_udp":
            raise ValueError("В защищённом профиле изменена настройка WebRTC. Закройте его окна и восстановите настройку профиля.")
        return
    if (profile / "Local State").exists():
        raise ValueError("У защищённого профиля пропал файл Preferences. Проверьте профиль перед запуском.")
    with tempfile.NamedTemporaryFile(dir=prefs.parent, mode="w", encoding="utf-8", delete=False) as f:
        json.dump({"webrtc": {"ip_handling_policy": "disable_non_proxied_udp"}}, f)
    try:
        try:
            os.rename(f.name, prefs)  # Windows refuses to overwrite a concurrent launch's file.
        except FileExistsError:
            prepare_profile(profile)
    finally:
        Path(f.name).unlink(missing_ok=True)


def launch(port, url="https://claude.ai/", bypass="<-loopback>"):
    chrome = find_chrome()
    if not chrome:
        raise FileNotFoundError("Для защищённого окна установите Google Chrome.")
    legacy = DATA.parent / "ClaudeProxy-browser"
    if url == "https://claude.ai/" and legacy.is_dir():
        profile = legacy
    else:
        profile = DATA / ("protected-chrome-%d" % port)
    prepare_profile(profile)
    subprocess.Popen([str(chrome), *browser_arguments(profile, port, url=url, bypass=bypass)], close_fds=True)
