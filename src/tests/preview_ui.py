# -*- coding: utf-8 -*-
"""Shows the windows in a few typical states and saves screenshots, without touching the system:
no bridge, no bindings, no settings file. For looking at the design while changing it.
Run: python tests\\preview_ui.py [folder for the screenshots]   (from the src folder)"""
import concurrent.futures
import ctypes
import os
import sys
import tempfile
import time
from ctypes import wintypes
from importlib.machinery import SourceFileLoader
from pathlib import Path

os.environ["LOCALAPPDATA"] = tempfile.mkdtemp(prefix="claude-proxy-preview-")
SRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SRC))

import binding  # noqa: E402
import bridge  # noqa: E402
import common  # noqa: E402
from PIL import ImageGrab  # noqa: E402

app = SourceFileLoader("app", str(SRC / "app.pyw")).load_module()
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="claude-proxy-shots-"))
BOUND = {"code": True, "desktop": True, "browser": True, "block": True}
USA = {"id": "p1", "name": "США", "socks_host": "198.51.100.10", "socks_port": 1080, "socks_user": "user",
       "socks_pass": "secret", "expected_exit_ip": "198.51.100.10", "exit_country": "US"}
SERVER = {"id": "p2", "name": "Сервер", "socks_host": "203.0.113.20", "socks_port": 1080, "socks_user": "user",
          "socks_pass": "secret", "expected_exit_ip": "203.0.113.20", "exit_country": "FI"}


class NoTray:
    icon = None

    def update(self, color, text):
        pass

    def stop(self):
        pass


class NoProxy:
    def submit(self, coro):
        coro.close()
        return concurrent.futures.Future()


app.Tray = NoTray
app.save_config = lambda d: None
binding.bind_user = lambda port: {}
binding.run_elevated = lambda ops, port, timeout=180: []
binding.admin_parts_present = lambda port: {}
binding.claude_code_bound = lambda port: BOUND["code"]
binding.policy_bound = lambda port: BOUND["desktop"]
binding.browsers_bound = lambda port: BOUND["browser"]
binding.hosts_block_present = lambda whole=True: BOUND["block"]


def shoot(window, name):
    for _ in range(6):
        window.update()
        time.sleep(0.1)
    rect = wintypes.RECT()
    hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
    # the visible frame, without the invisible resize border GetWindowRect includes
    if ctypes.windll.dwmapi.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(rect), ctypes.sizeof(rect)):
        ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect))
    path = OUT / (name + ".png")
    ImageGrab.grab(bbox=(rect.left, rect.top, rect.right, rect.bottom), all_screens=True).save(path)
    print(path)


def state(services, routes, proxies=(USA, SERVER), sites=(), down=(), firewall=True, bound=None, on=True, counts=None):
    common.CFG.clear()
    common.CFG.update(listen_port=18080, autostart=True, custom_domains=list(sites),
                      proxies=[dict(p) for p in proxies], routes=dict(routes),
                      services=dict({"claude": False, "chatgpt": False, "google": False, "custom": bool(sites)}, **services))
    BOUND.update({"code": True, "desktop": True, "browser": True, "block": True}, **(bound or {}))
    s = bridge.STATE
    s.enabled.set() if on else s.enabled.clear()
    s.net = {"172.19.0.1": {"name": "happ-xray", "hw": False}}
    s.net_ok, s.route, s.active, s.leaks, s.google_leaks = True, "172.19.0.1", 3, [], []
    s.by_service = counts or {}
    s.firewall = {"rule": firewall, "off_profiles": [],
                  "guard": {"ready": firewall, "owned": firewall, "missing": 0 if firewall else 1},
                  "openai_guard": {"ready": firewall, "found": 2},
                  "google_guard": {"ready": firewall, "owned": firewall, "missing": 0 if firewall else 1}}
    now = time.time()
    s.checks = {p["id"]: ({"ok": False, "ip": "", "secs": 0, "when": now, "err": "прокси не ответил вовремя", "fails": 3}
                          if p["id"] in down else
                          {"ok": True, "ip": p["expected_exit_ip"], "secs": 0.8, "when": now - 12, "err": "", "fails": 0})
                for p in proxies}


def main():
    app.ctk.set_appearance_mode("dark")
    root = app.hidden_root(app.ctk.CTk)
    both = {"claude": "p1", "chatgpt": "p2", "google": "p1", "custom": "p2"}
    state({"claude": True}, both)
    window = app.App(root, NoProxy(), {})
    root.geometry("+120+40")
    window.show()
    scenes = (
        ("1_claude_chatgpt_google", lambda: state({"claude": True, "chatgpt": True, "google": True}, both, counts={"claude": 148, "chatgpt": 37, "google": 64})),
        ("2_with_own_sites", lambda: state({"claude": True, "chatgpt": True}, both, sites=["perplexity.ai", "gemini.google.com", "x.ai"])),
        ("3_chatgpt_only", lambda: state({"chatgpt": True}, {"chatgpt": "p2", "custom": "p2"}, proxies=(SERVER,), counts={"chatgpt": 37})),
        ("4_not_protected", lambda: state({"claude": True, "chatgpt": True}, both, firewall=False, bound={"desktop": False, "block": False})),
        ("5_proxy_down", lambda: state({"claude": True, "chatgpt": True}, both, down=("p2",))),
        ("6_paused", lambda: state({"claude": True, "chatgpt": True}, both, on=False)),
    )
    for name, prepare in scenes:
        prepare()
        window.read_bindings()
        window.refresh()
        shoot(root, name)

    def shoot_dialog(name):
        tops = [w for w in root.winfo_children() if isinstance(w, app.ctk.CTkToplevel)]
        if tops:
            shoot(tops[-1], name)
            tops[-1].destroy()

    state({"claude": True, "chatgpt": True}, both)
    root.after(900, lambda: shoot_dialog("7_settings"))
    app.SettingsDialog(window)
    root.after(900, lambda: shoot_dialog("8_first_run"))
    app.ProxyDialog(root, root, first=True)
    root.after(900, lambda: shoot_dialog("9_proxy"))
    app.ProxyDialog(root, root, old=dict(USA))
    root.after(900, lambda: shoot_dialog("10_sites"))
    app.SitesDialog(root, ["perplexity.ai", "gemini.google.com"])
    root.destroy()


if __name__ == "__main__":
    main()
