# -*- coding: utf-8 -*-
"""Claude Proxy: the chosen services (Claude, ChatGPT, the user's own sites) reach the internet only
through the user's SOCKS5 proxies, whatever VPN is on: PC -> VPN -> SOCKS5 proxy -> service.
There can be several proxies, and every service goes through the one chosen for it.

bridge.py is the local proxy on 127.0.0.1, binding.py points the clients at it and blocks the roads
around it, install.py installs the program into the user's profile. The window shows a switch for
every service, the address that service is seen from and the state of its bindings.
"""
import asyncio
import ctypes
import os
import queue
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox

import customtkinter as ctk

import antigravity
import antigravity_patch
import binding
import bridge
import install
import protected_browser
from bridge import STATE
from common import (APPNAME, CFG, CONFIG, DEFAULT_ON, DEFAULT_PORT, EXE, FROZEN, SERVICE_KEYS, SERVICES, VERSION,
                    clean_domains, load_config, load_preset, log, new_proxy_id, parse_proxy_string, proxy_of,
                    save_config, service_on, service_port, setup_logging)

try:
    import pystray
    from PIL import Image, ImageDraw
except Exception:
    pystray = None

GREEN, ORANGE, GREY, RED = "#2fbf71", "#f0a030", "#6b7280", "#ef5350"
BG, CARD, FIELD, LINE = "#141518", "#1d1f23", "#282b31", "#3a3f47"
FG, DIM = "#f0f1f3", "#8a909a"
OK_FG, BAD_FG, WARN_FG = "#5fd38d", "#ff7b72", "#f5b453"
FONT = "Segoe UI"
WIDTH = 380   # width of the text column, before display scaling
ICON = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "icon.ico")
BADGES = {"claude": ("C", "#d97757"), "chatgpt": ("G", "#10a37f"), "google": ("A", "#4285f4"), "custom": ("+", "#5b7cfa")}
TITLES = {"claude": "Claude", "chatgpt": "ChatGPT", "google": "Antigravity / Google", "custom": "Свои сайты"}
ABOUT = {"claude": "Claude Code, приложение Claude и сайт claude.ai",
         "chatgpt": "Сайт chatgpt.com, приложения ChatGPT и Codex",
         "google": "Antigravity, Gemini, AI Studio и вход Google (без YouTube и Диска)",
         "custom": "Любые другие сайты — по вашему списку"}
COUNTRIES = {"US": "США", "GB": "Великобритания", "DE": "Германия", "NL": "Нидерланды", "FI": "Финляндия",
             "FR": "Франция", "PL": "Польша", "TR": "Турция", "KZ": "Казахстан", "RU": "Россия", "SE": "Швеция"}
PICK, ADD = "выбрать прокси", "Добавить прокси…"


def in_thread(work, then, root):
    """Run work() in a thread, then then(result, error) in the Tk thread. The Tk thread polls for the
    result: calling Tk from another thread fails while the main thread sits in wait_window()."""
    box = []

    def run():
        try:
            box.append((work(), None))
        except Exception as e:
            box.append((None, e))

    def poll():
        if box:
            then(*box[0])
        else:
            root.after(100, poll)

    threading.Thread(target=run, daemon=True).start()
    root.after(100, poll)


def ago(ts):
    s = int(time.time() - ts)
    return "%d с" % s if s < 60 else "%d мин" % (s // 60)


def listing(names):
    """"Claude", "Claude и ChatGPT", "Claude, ChatGPT и свои сайты"."""
    return ", ".join(names[:-1]) + " и " + names[-1] if len(names) > 1 else "".join(names)


def where(proxy):
    """" · США" for a proxy whose exit country is known."""
    c = proxy.get("exit_country") or ""
    return " · " + COUNTRIES.get(c, c) if c else ""


def active(key):
    """A service that is on and has something to send (the list of own sites may be empty)."""
    return service_on(key) and (key != "custom" or bool(CFG.get("custom_domains")))


def users_of(proxy):
    return [TITLES[k] for k in SERVICE_KEYS if (CFG.get("routes") or {}).get(k) == proxy["id"]]


def font(size, bold=False):
    return ctk.CTkFont(family=FONT, size=size, weight="bold" if bold else "normal")


def label(master, text="", size=12, bold=False, color=FG, **kw):
    return ctk.CTkLabel(master, text=text, font=font(size, bold), text_color=color, anchor="w", justify="left",
                        height=kw.pop("height", 20), **kw)


def button(master, text, command, primary=False, **kw):
    return ctk.CTkButton(master, text=text, command=command, height=kw.pop("height", 34), corner_radius=8,
                         font=font(12, primary), text_color="white" if primary else FG,
                         fg_color="#238a52" if primary else FIELD, hover_color="#2a9d5f" if primary else LINE, **kw)


def switch(master, command, big=False):
    w, h = (52, 28) if big else (42, 22)
    return ctk.CTkSwitch(master, text="", command=command, width=w, switch_width=w, switch_height=h,
                         progress_color=GREEN, fg_color=LINE, button_color="#f2f2f2", button_hover_color="white")


def check(master, text, var):
    return ctk.CTkCheckBox(master, text=text, variable=var, font=font(12), text_color=FG, fg_color=GREEN,
                           hover_color=GREEN, border_color=DIM, border_width=2, checkbox_width=20,
                           checkbox_height=20, corner_radius=5)


def dialog(root, title):
    """A modal window in the program's colours; returns (window, padded frame for the content)."""
    w = ctk.CTkToplevel(root, fg_color=BG)
    w.title(title)
    w.resizable(False, False)
    w.after(250, lambda: set_icon(w))   # CTkToplevel puts its own icon 200 ms after it is created
    box = ctk.CTkFrame(w, fg_color=BG, corner_radius=0)
    box.pack(padx=22, pady=18)
    return w, box


def run_modal(parent, w):
    w.bind("<Escape>", lambda e: w.destroy())
    if parent.winfo_viewable():
        w.transient(parent)
    w.lift()
    w.attributes("-topmost", True)
    w.after(300, lambda: w.winfo_exists() and w.attributes("-topmost", False))
    w.focus_force()
    w.wait_visibility()
    w.grab_set()
    parent.wait_window(w)


def set_icon(w):
    try:
        if w.winfo_exists():
            w.iconbitmap(ICON)
    except tk.TclError:
        pass


# ---------- dialogs ----------

class ProxyDialog:
    """One proxy: a new one or a change of an existing one. On the first run of the empty build it
    also asks what to send through it. result is the proxy as it is kept in the settings."""
    CONN_KEYS = ("socks_host", "socks_port", "socks_user", "socks_pass")

    def __init__(self, parent, root, old=None, taken=(), first=False):
        self.root, self.old, self.taken, self.result = root, old or {}, set(taken), None
        old = self.old
        w, box = dialog(parent, APPNAME + " — прокси")
        self.w = w
        box.grid_columnconfigure(1, weight=1)

        def entry(var, **kw):
            return ctk.CTkEntry(box, textvariable=var, width=250, height=32, corner_radius=8, fg_color=FIELD,
                                border_color=LINE, border_width=1, text_color=FG, font=font(12), **kw)

        label(box, "Прокси SOCKS5", 15, True).grid(row=0, column=0, columnspan=2, sticky="w")
        label(box, "Данные выдаёт продавец прокси. Строку подключения можно вставить целиком — поля заполнятся сами.",
              color=DIM, wraplength=WIDTH).grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 12))
        self.name = tk.StringVar(value=old.get("name", ""))
        self.line = tk.StringVar()
        label(box, "Название").grid(row=2, column=0, sticky="w", pady=4, padx=(0, 14))
        entry(self.name).grid(row=2, column=1, sticky="we", pady=4)
        label(box, "Строка прокси").grid(row=3, column=0, sticky="w", pady=4, padx=(0, 14))
        entry(self.line).grid(row=3, column=1, sticky="we", pady=4)
        self.line.trace_add("write", lambda *a: self.parse_line())
        self.vars = {}
        for row, (text, key) in enumerate((("Адрес сервера", "socks_host"), ("Порт", "socks_port"),
                                           ("Логин", "socks_user"), ("Пароль", "socks_pass")), 4):
            self.vars[key] = tk.StringVar(value=str(old.get(key, "") or ""))
            label(box, text).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 14))
            entry(self.vars[key], show="•" if key == "socks_pass" else "").grid(row=row, column=1, sticky="we", pady=4)
        row = 8
        self.services = {}
        if first:
            label(box, "Что пустить через этот прокси", 13, True).grid(row=row, column=0, columnspan=2, sticky="w", pady=(14, 4))
            for i, key in enumerate(("claude", "chatgpt", "google"), 1):
                self.services[key] = tk.BooleanVar(value=DEFAULT_ON[key])
                check(box, "%s: %s" % (TITLES[key], ABOUT[key][0].lower() + ABOUT[key][1:]), self.services[key]).grid(
                    row=row + i, column=0, columnspan=2, sticky="w", pady=3)
            row += 4
        label(box, "К прокси программа ходит через включённый VPN; без VPN — только если разрешить это в настройках. "
              "Пароль хранится зашифрованным средствами Windows и работает только у этого пользователя.",
              11, color=DIM, wraplength=WIDTH).grid(row=row, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.status = label(box, "", color=DIM, wraplength=WIDTH)
        self.status.grid(row=row + 1, column=0, columnspan=2, sticky="w", pady=(10, 4))
        bar = ctk.CTkFrame(box, fg_color=BG, corner_radius=0)
        bar.grid(row=row + 2, column=0, columnspan=2, sticky="we", pady=(6, 0))
        self.ok = button(bar, "Проверить и сохранить", self.submit, primary=True, width=170)
        self.ok.pack(side="right")
        button(bar, "Отмена", w.destroy, width=80).pack(side="right", padx=8)
        w.bind("<Return>", lambda e: self.submit())
        run_modal(parent, w)

    def say(self, text, color=DIM):
        self.status.configure(text=text, text_color=color)

    def parse_line(self):
        d = parse_proxy_string(self.line.get())
        if d:
            for k, v in d.items():
                self.vars[k].set(str(v))
            self.say("Строка распознана: %s:%s, логин %s." % (d["socks_host"], d["socks_port"], d["socks_user"]), OK_FG)
        elif self.line.get().strip():
            self.say("Строку не удалось разобрать — заполните поля вручную.", WARN_FG)

    def submit(self):
        if str(self.ok.cget("state")) == "disabled":
            return
        v = {k: (x.get() if k == "socks_pass" else x.get().strip()) for k, x in self.vars.items()}
        try:
            v["socks_port"] = int(v["socks_port"] or 0)
        except ValueError:
            v["socks_port"] = 0
        if not v["socks_host"] or not 0 < v["socks_port"] < 65536:
            return self.say("Укажите адрес сервера и порт (число от 1 до 65535).", BAD_FG)
        if not v["socks_user"] or not v["socks_pass"]:
            return self.say("Укажите логин и пароль.", BAD_FG)
        if len(v["socks_user"].encode()) > 255 or len(v["socks_pass"].encode()) > 255:
            return self.say("Логин и пароль должны быть короче 256 байт.", BAD_FG)
        name = self.name.get().strip() or v["socks_host"]
        if name in self.taken or name in (PICK, ADD):
            return self.say("Прокси с названием «%s» уже есть — назовите иначе." % name, BAD_FG)
        if self.services and not any(x.get() for x in self.services.values()):
            return self.say("Отметьте хотя бы один сервис, который пустить через прокси.", BAD_FG)
        v = dict(self.old, name=name, **v)
        if self.old and all(v[k] == self.old.get(k) for k in self.CONN_KEYS):
            return self.finish(v)
        self.ok.configure(state="disabled")
        self.say("Проверяю соединение через прокси…")

        def work():
            bridge.rescan_net()
            return bridge.test_proxy(v)

        def then(res, err):
            if not self.w.winfo_exists():
                return
            self.ok.configure(state="normal")
            if err:
                text = "Не получилось: %s." % bridge.describe_error(err)
                if isinstance(err, bridge.DirectPathRefused):
                    text += " Включите VPN и повторите (или разрешите в настройках ходить без VPN)."
                return self.say(text, BAD_FG)
            v["expected_exit_ip"], v["exit_country"] = res
            self.finish(v)

        in_thread(work, then, self.root)

    def finish(self, v):
        self.result = v
        self.w.destroy()


class SettingsDialog:
    """The list of proxies, autostart and the way out. Every change is applied at once through app."""

    def __init__(self, app):
        self.app, self.root, self.unbind = app, app.root, False
        w, box = dialog(self.root, APPNAME + " — настройки")
        self.w = w
        head = ctk.CTkFrame(box, fg_color=BG, corner_radius=0)
        head.pack(fill="x")
        label(head, "Прокси", 15, True).pack(side="left")
        button(head, "+ Добавить", self.add, height=28, width=100).pack(side="right")
        label(box, "Какой сервис через какой прокси идёт, выбирается в главном окне.", color=DIM,
              wraplength=WIDTH + 60).pack(anchor="w", pady=(2, 8))
        self.rows = ctk.CTkFrame(box, fg_color=BG, corner_radius=0, width=WIDTH + 60)
        self.rows.pack(fill="x")
        self.fill()
        self.autostart = tk.BooleanVar(value=CFG.get("autostart", True))
        check(box, "Запускать вместе с Windows", self.autostart).pack(anchor="w", pady=(14, 0))
        self.autostart.trace_add("write", lambda *a: app.set_autostart(self.autostart.get()))
        self.direct = tk.BooleanVar(value=bool(CFG.get("allow_direct")))
        check(box, "Разрешить идти к прокси без VPN, с домашнего адреса", self.direct).pack(anchor="w", pady=(8, 0))
        self.direct.trace_add("write", lambda *a: app.set_allow_direct(self.direct.get()))
        label(box, "На случай, когда рабочего VPN нет. Провайдер увидит, что вы ходите на прокси, и может "
              "его заблокировать; сайты всё равно видят только адрес прокси. Пока VPN включён, программа идёт через него.",
              11, color=DIM, wraplength=WIDTH + 30).pack(anchor="w", padx=(30, 0), pady=(2, 0))
        bar = ctk.CTkFrame(box, fg_color=BG, corner_radius=0)
        bar.pack(fill="x", pady=(16, 0))
        button(bar, "Отвязать всё и выйти…", self.ask_unbind, width=170).pack(side="left")
        button(bar, "Закрыть", w.destroy, width=90).pack(side="right")
        run_modal(self.root, w)

    def fill(self):
        for c in self.rows.winfo_children():
            c.destroy()
        if not CFG["proxies"]:
            label(self.rows, "Прокси пока нет — добавьте первый.", color=DIM).pack(anchor="w", pady=6)
        for p in CFG["proxies"]:
            f = ctk.CTkFrame(self.rows, fg_color=CARD, corner_radius=10)
            f.pack(fill="x", pady=3)
            f.grid_columnconfigure(0, weight=1)
            label(f, p["name"], 13, True).grid(row=0, column=0, sticky="w", padx=12, pady=(8, 0))
            used = users_of(p)
            sub = "%s:%s" % (p["socks_host"], p["socks_port"])
            if p.get("expected_exit_ip"):
                sub += "\nвыходит с %s%s" % (p["expected_exit_ip"], where(p))
            sub += "\n" + ("через него: " + listing(used) if used else "не используется")
            label(f, sub, 11, color=DIM, wraplength=WIDTH - 110).grid(row=1, column=0, sticky="w", padx=12, pady=(0, 8))
            button(f, "Изменить", lambda p=p: self.edit(p), height=28, width=84).grid(row=0, column=1, rowspan=2, padx=(6, 4))
            button(f, "Удалить", lambda p=p: self.delete(p), height=28, width=76).grid(row=0, column=2, rowspan=2, padx=(0, 10))

    def add(self):
        dlg = ProxyDialog(self.w, self.root, taken=[p["name"] for p in CFG["proxies"]])
        if dlg.result:
            self.app.save_proxy(dict(dlg.result, id=new_proxy_id()))
            self.fill()
        self.w.grab_set()

    def edit(self, p):
        dlg = ProxyDialog(self.w, self.root, old=p, taken=[x["name"] for x in CFG["proxies"] if x is not p])
        if dlg.result:
            self.app.save_proxy(dlg.result)
            self.fill()
        self.w.grab_set()

    def delete(self, p):
        used = users_of(p)
        text = "Удалить прокси «%s»?" % p["name"]
        if used:
            text += "\n\nЧерез него идёт %s. Без прокси %s подключаться, пока не выберете другой." % (
                listing(used), "он не будет" if len(used) == 1 else "они не будут")
        if messagebox.askyesno(APPNAME, text, parent=self.w):
            self.app.delete_proxy(p)
            self.fill()

    def ask_unbind(self):
        if messagebox.askyesno(APPNAME, "Вернуть всё к обычному подключению и закрыть программу?\n\n"
                               "Прокси уберётся из Claude Code, настольного Claude и браузеров, блокировки обхода "
                               "снимутся (Windows спросит разрешение). Claude и ChatGPT пойдут через ваш обычный "
                               "интернет или VPN — уже не с адреса прокси.\n\n"
                               "При следующем запуске программа снова привяжет то, что включено.", parent=self.w):
            self.unbind = True
            self.w.destroy()


class SitesDialog:
    """The user's own list of sites that go through a proxy."""

    def __init__(self, root, domains):
        self.result = None
        w, box = dialog(root, APPNAME + " — свои сайты")
        self.w = w
        label(box, "Свои сайты через прокси", 15, True).pack(anchor="w")
        label(box, "По одному в строке, например perplexity.ai. Поддомены включаются сами. Действует в браузерах "
              "и программах, которые слушаются настроек прокси Windows.", color=DIM, wraplength=WIDTH).pack(anchor="w", pady=(2, 10))
        self.text = ctk.CTkTextbox(box, width=WIDTH, height=170, corner_radius=8, fg_color=FIELD, text_color=FG,
                                   border_color=LINE, border_width=1, font=font(12))
        self.text.pack()
        self.text.insert("1.0", "\n".join(domains))
        bar = ctk.CTkFrame(box, fg_color=BG, corner_radius=0)
        bar.pack(fill="x", pady=(12, 0))
        button(bar, "Сохранить", self.submit, primary=True, width=110).pack(side="right")
        button(bar, "Отмена", w.destroy, width=80).pack(side="right", padx=8)
        self.text.focus_set()
        run_modal(root, w)

    def submit(self):
        self.result = clean_domains(self.text.get("1.0", "end"))
        self.w.destroy()


# ---------- tray ----------

def tray_image(color):
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((4, 4, 60, 60), fill=color, outline="white", width=4)
    d.ellipse((22, 22, 42, 42), fill="white")
    return img


class Tray:
    """Notification-area icon; its callbacks only post messages to the Tk thread."""

    def __init__(self):
        self.icon = None
        self.color = None
        if pystray is None:
            return
        post = STATE.ui_queue.put
        menu = pystray.Menu(
            pystray.MenuItem("Открыть", lambda icon, item: post("show"), default=True),
            pystray.MenuItem(lambda item: "Выключить" if STATE.enabled.is_set() else "Включить",
                             lambda icon, item: post("toggle")),
            pystray.MenuItem("Проверить", lambda icon, item: post("check")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Выход", lambda icon, item: post("quit")),
        )
        try:
            self.icon = pystray.Icon("claude_proxy", tray_image(GREY), APPNAME, menu)
            threading.Thread(target=self.icon.run, daemon=True).start()
        except Exception as e:
            log.warning("tray icon failed: %s", e)
            self.icon = None

    def update(self, color, text):
        if not self.icon:
            return
        try:
            if color != self.color:
                self.icon.icon = tray_image(color)
                self.color = color
            self.icon.title = (APPNAME + ": " + text)[:127]
        except Exception:
            pass

    def stop(self):
        if self.icon:
            try:
                self.icon.stop()
            except Exception:
                pass


# ---------- main window ----------

# rows of bindings under a service: (key, what it is)
ROWS = {"claude": (("code", "Claude Code"), ("desktop", "приложение Claude и Cowork"),
                   ("browser", "claude.ai в браузере"), ("guard", "прямой интернет для клиентов"),
                   ("shortcut", "ярлык защищённого окна"), ("firewall", "блокировка обхода (брандмауэр)")),
        "chatgpt": (("browser", "сайт и приложения"), ("codex", "Codex"), ("block", "блокировка обхода (файл hosts)"), ("openai_guard", "защита ChatGPT и Codex")),
        "google": (("browser", "Gemini / Google в браузере"), ("google_guard", "прямой интернет для Antigravity"),
                   ("google_shortcut", "ярлыки Antigravity и браузера")),
        "custom": (("browser", "сайты в браузере"),)}
ALL_OK = {"claude": "✓ клиенты привязаны · для сайта откройте защищённое окно",
          "chatgpt": "✓ прокси и правила клиентов настроены",
          "google": "✓ Antigravity привязан · в Пуске ярлык «Google - US»"}
ADMIN_ROWS = {"claude": ("desktop", "firewall", "guard"), "chatgpt": ("block", "openai_guard"), "google": ("google_guard",)}
RANK = {GREEN: 0, ORANGE: 1, RED: 2}


class App:
    def __init__(self, root, proxy, bind_errors):
        self.root = root
        self.proxy = proxy
        self.port = CFG["listen_port"]
        self.bind_errors = bind_errors   # user-level errors from binding.bind_user
        self.admin_errors = []           # from the last UAC run
        self.busy = ""                   # text while a binding change runs
        self.bstate = {}
        self.shown = {}                  # what every widget shows now, see put()
        self.small, self.big = font(11), font(13, True)   # the address line of a card: off / on
        self.checking = {}               # proxy id -> when its check started
        self.fails = {}                  # proxy id -> failed checks in a row
        self.patch_monitor = antigravity_patch.PatchMonitor()
        self.patch_reports = None
        self.patch_busy = False
        root.title(APPNAME)
        root.resizable(False, False)
        root.configure(fg_color=BG)
        self.tray = Tray()
        root.protocol("WM_DELETE_WINDOW", self.hide)
        root.bind("<Unmap>", self.on_unmap)
        page = ctk.CTkFrame(root, fg_color=BG, corner_radius=0)
        page.pack(padx=18, pady=(14, 16))

        # the overall state and the main switch
        hero = ctk.CTkFrame(page, fg_color=CARD, corner_radius=14)
        hero.pack(fill="x")
        hero.grid_columnconfigure(0, weight=1)
        self.state = label(hero, "", 20, True, height=30, wraplength=WIDTH - 110)
        self.state.grid(row=0, column=0, sticky="w", padx=16, pady=(14, 0))
        self.main_switch = switch(hero, self.toggle, big=True)
        self.main_switch.grid(row=0, column=1, padx=16, pady=(14, 0), sticky="e")
        self.status = label(hero, "", 12, wraplength=WIDTH - 32)
        self.status.grid(row=1, column=0, columnspan=2, sticky="w", padx=16, pady=(4, 0))
        self.info = label(hero, "", 11, color=DIM, wraplength=WIDTH - 32)
        self.info.grid(row=2, column=0, columnspan=2, sticky="w", padx=16, pady=(6, 14))

        label(page, "ЧТО ЧЕРЕЗ КАКОЙ ПРОКСИ ИДЁТ", 10, True, DIM).pack(anchor="w", padx=4, pady=(16, 4))
        self.cards = {}
        for key in SERVICE_KEYS:
            f = ctk.CTkFrame(page, fg_color=CARD, corner_radius=12)
            f.pack(fill="x", pady=4)
            f.grid_columnconfigure(1, weight=1)
            letter, color = BADGES[key]
            ctk.CTkLabel(f, text=letter, width=36, height=36, corner_radius=9, fg_color=color, text_color="white",
                         font=font(17, True)).grid(row=0, column=0, rowspan=4, padx=(14, 12), pady=12, sticky="n")
            label(f, TITLES[key], 14, True).grid(row=0, column=1, sticky="w", pady=(11, 0))
            sw = switch(f, lambda key=key: self.toggle_service(key))
            sw.grid(row=0, column=2, rowspan=2, padx=(8, 14))
            addr = label(f, "", 13, True)
            addr.grid(row=1, column=1, sticky="w")
            note = label(f, "", 11, color=DIM, wraplength=WIDTH - 104)
            note.grid(row=2, column=1, columnspan=2, sticky="w")
            tools = ctk.CTkFrame(f, fg_color=CARD, corner_radius=0)
            tools.grid(row=3, column=1, columnspan=2, sticky="w", pady=(6, 12))
            label(tools, "Прокси", 11, color=DIM).pack(side="left", padx=(0, 8))
            menu = ctk.CTkOptionMenu(tools, values=[ADD], command=lambda name, key=key: self.set_route(key, name),
                                     width=150, height=28, corner_radius=8, font=font(12), dropdown_font=font(12),
                                     fg_color=FIELD, button_color=LINE, button_hover_color=GREY, text_color=FG,
                                     dropdown_fg_color=FIELD, dropdown_hover_color=LINE, dropdown_text_color=FG,
                                     dynamic_resizing=False)
            menu.pack(side="left")
            extra = None
            open_btn = None
            if key in ("claude", "google"):
                cmd = self.open_claude_browser if key == "claude" else self.open_google_browser
                open_btn = button(tools, "Браузер", cmd, height=28, width=80)
                open_btn.pack(side="left", padx=(8, 0))
            if key in ADMIN_ROWS:
                extra = button(tools, "Исправить", self.fix, height=28, width=90)
            elif key == "custom":
                extra = button(tools, "Список сайтов", self.edit_sites, height=28, width=110)
                extra.pack(side="left", padx=(8, 0))
            self.cards[key] = {"switch": sw, "addr": addr, "note": note, "menu": menu, "extra": extra, "open_btn": open_btn}
            if key == "google":
                patch_tools = ctk.CTkFrame(f, fg_color=CARD, corner_radius=0)
                patch_tools.grid(row=4, column=1, columnspan=2, sticky="we", padx=(0, 14), pady=(0, 12))
                patch_tools.grid_columnconfigure(0, weight=1)
                self.patch_status = label(patch_tools, "Проверяю патч приложения и CLI…", 11,
                                          color=DIM, wraplength=WIDTH - 104)
                self.patch_status.grid(row=0, column=0, columnspan=2, sticky="w")
                self.patch_button = button(patch_tools, "Проверить патч", self.patch_antigravity,
                                           height=28, width=170)
                self.patch_button.grid(row=1, column=0, sticky="w", pady=(6, 0))

        bar = ctk.CTkFrame(page, fg_color=BG, corner_radius=0)
        bar.pack(fill="x", pady=(12, 0))
        for i, (text, cmd) in enumerate((("Проверить", self.check_now), ("Настройки", self.settings), ("Выход", self.quit))):
            bar.grid_columnconfigure(i, weight=1, uniform="bar")
            button(bar, text, cmd).grid(row=0, column=i, sticky="we", padx=(0 if i == 0 else 4, 0 if i == 2 else 4))

        self.recheck_bindings()
        self.refresh()
        self.poll_queue()
        self.schedule_check(1000)
        self.root.after(1500, self.schedule_patch_check)

    def put(self, widget, **kw):
        """configure() only what has changed: the window is refreshed every second, and redrawing
        every widget each time makes it flicker."""
        old = self.shown.setdefault(widget, {})
        new = {k: v for k, v in kw.items() if old.get(k) != v}
        if new:
            widget.configure(**new)
            old.update(new)

    # window
    def hide(self):
        if self.tray.icon:
            self.root.withdraw()
        else:
            self.root.iconify()

    def show(self):
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(200, lambda: self.root.attributes("-topmost", False))
        self.root.focus_force()

    def on_unmap(self, event):
        if event.widget is self.root and self.tray.icon and self.root.state() == "iconic":
            self.root.after(0, self.root.withdraw)

    # switch and checks
    def toggle(self):
        if STATE.enabled.is_set():
            STATE.enabled.clear()
            bridge.drop_all_connections()
            log.info("switched OFF")
        else:
            STATE.enabled.set()
            log.info("switched ON")
            self.forget_checks()
            self.check_now()
        self.refresh()

    def forget_checks(self, pid=None):
        for d in (STATE.checks, self.fails, self.checking):
            d.pop(pid, None) if pid else d.clear()

    def check_now(self):
        """Check the exit address of every proxy that a working service goes through."""
        self.check_antigravity_patch()
        if not STATE.enabled.is_set():
            return
        used = {p["id"]: p for p in (proxy_of(k) for k in SERVICE_KEYS if active(k)) if p}
        for pid, proxy in used.items():
            if time.time() - self.checking.get(pid, 0) < 60:
                continue
            self.checking[pid] = time.time()
            fut = self.proxy.submit(asyncio.wait_for(bridge.verify_configured(proxy), 45))
            fut.add_done_callback(lambda f, pid=pid: self.check_done(pid, f))

    def check_done(self, pid, f):
        try:
            ip, secs = f.result()
            ok, err = True, ""
        except Exception as e:
            ip, secs, ok, err = "", 0, False, bridge.describe_error(e)
        fails = self.fails.get(pid, 0)
        if ok:
            if fails:
                log.info("check of %s OK again after %d failure(s)", pid, fails)
            fails = 0
        else:
            fails += 1
            STATE.last_error = err
            log.warning("check of %s failed (%d in a row): %s", pid, fails, err)
        self.fails[pid] = fails
        STATE.checks[pid] = {"ok": ok, "ip": ip, "secs": secs, "when": time.time(), "err": err, "fails": fails}
        self.checking.pop(pid, None)
        STATE.ui_queue.put("refresh")
        if not ok and fails < 3:
            STATE.ui_queue.put("recheck")

    def schedule_check(self, delay_ms):
        def tick():
            self.check_now()
            self.schedule_check(60 * 1000)
        self.root.after(delay_ms, tick)

    def poll_queue(self):
        try:
            while True:
                msg = STATE.ui_queue.get_nowait()
                if msg == "show":
                    self.show()
                elif msg == "toggle":
                    self.toggle()
                elif msg == "check":
                    self.check_now()
                elif msg == "recheck":
                    self.root.after(10000, self.check_now)
                elif msg == "quit":
                    if self.quit():
                        return
        except queue.Empty:
            pass
        self.refresh()
        self.root.after(1000, self.poll_queue)

    # services and proxies
    def show_patch_status(self):
        reports = self.patch_reports
        if reports is None:
            text, color = "Проверяю патч приложения и CLI…", DIM
        else:
            text = antigravity_patch.status_text(reports)
            color = (WARN_FG if any(r["state"] != "patched" for r in reports)
                     else OK_FG if reports else DIM)
        self.put(self.patch_status, text=text, text_color=color)
        needs = any(r["state"] == "stock" for r in reports or [])
        self.put(self.patch_button, text=("Подождите…" if self.patch_busy else
                                         "Применить патч" if needs else "Проверить патч"),
                 state="disabled" if self.patch_busy or self.busy else "normal")

    def check_antigravity_patch(self, force=False, then=None):
        if self.patch_busy:
            return
        self.patch_busy = True
        self.show_patch_status()

        def done(reports, error):
            self.patch_busy = False
            if error:
                self.put(self.patch_status, text="Не удалось проверить патч", text_color=WARN_FG)
                log.warning("Antigravity patch check failed: %s", error)
            else:
                self.patch_reports = reports
            self.show_patch_status()
            if then:
                then(reports, error)
        in_thread(lambda: self.patch_monitor.check(force=force), done, self.root)

    def schedule_patch_check(self):
        self.check_antigravity_patch()
        self.root.after(30000, self.schedule_patch_check)

    def patch_antigravity(self):
        if self.patch_busy or self.busy:
            return

        def checked(reports, error):
            if error:
                messagebox.showerror(APPNAME, str(error), parent=self.root)
                return
            stock = [r for r in reports if r["state"] == "stock"]
            if not stock:
                problems = [r for r in reports if r["state"] != "patched"]
                if problems:
                    messagebox.showwarning(APPNAME, "\n".join(
                        antigravity_patch.NAMES[r["kind"]] + ": " +
                        (r["error"] or antigravity_patch.STATES.get(r["state"], "ошибка"))
                        for r in problems), parent=self.root)
                else:
                    messagebox.showinfo(APPNAME, antigravity_patch.status_text(reports), parent=self.root)
                return
            names = ", ".join(dict.fromkeys(antigravity_patch.NAMES[r["kind"]] for r in stock))
            if not messagebox.askyesno(APPNAME, "Применить патч: %s?\n\n"
                                      "Сохраните работу и закройте указанные приложение или CLI agy.\n"
                                      "Оригинал каждого файла сохранится рядом в .orig для отката.\n"
                                      "После обновления патч можно применить этой же кнопкой." % names,
                                      parent=self.root):
                return
            self.patch_busy = True
            self.show_patch_status()

            def applied(result, apply_error):
                self.patch_busy = False
                if not apply_error:
                    self.patch_reports = result
                self.show_patch_status()
                if apply_error:
                    log.warning("Antigravity patch failed: %s", apply_error)
                    messagebox.showwarning(APPNAME, str(apply_error), parent=self.root)
                    self.check_antigravity_patch(force=True)
                else:
                    log.info("Antigravity patch verified for %d files", len(result))
                    messagebox.showinfo(APPNAME, antigravity_patch.status_text(result) +
                                        "\n\nМожно запускать Antigravity и agy.", parent=self.root)
            in_thread(self.patch_monitor.apply, applied, self.root)

        self.check_antigravity_patch(force=True, then=checked)

    def save(self):
        try:
            save_config(CFG)
        except Exception as e:
            log.warning("cannot save settings: %s", e)
            messagebox.showwarning(APPNAME, "Не удалось сохранить настройки: %s" % e, parent=self.root)

    def apply_user(self):
        """Bring the user-level bindings in line with the switches (no admin rights needed)."""
        self.bind_errors = binding.bind_user(self.port)
        self.read_bindings()
        self.check_now()
        self.refresh()

    def toggle_service(self, key):
        want = bool(self.cards[key]["switch"].get())
        if self.busy:
            return self.refresh()   # puts the switch back
        if key == "custom" and want and not CFG.get("custom_domains"):
            return self.edit_sites()
        if not want and key in ADMIN_ROWS:
            return self.switch_off(key)
        CFG["services"][key] = want
        log.info("%s switched %s", key, "on" if want else "off")
        self.save()
        self.apply_user()
        if want and key in ADMIN_ROWS:
            self.fix(first=True)

    def switch_off(self, key):
        """Claude and ChatGPT have a block against going around the proxy; it comes off through UAC."""
        text = {"claude": "Убрать Claude с прокси?\n\nClaude Code, настольный Claude и claude.ai пойдут как обычно — "
                          "через ваш VPN или домашний интернет. Блокировка в брандмауэре снимется",
                "chatgpt": "Убрать ChatGPT с прокси?\n\nChatGPT и Codex пойдут как обычно — через ваш VPN или "
                           "домашний интернет. Блокировка обхода в файле hosts снимется",
                "google": "Убрать Antigravity / Google с прокси?\n\nAntigravity, Gemini и AI Studio пойдут как обычно — "
                          "через ваш VPN или домашний интернет. Блокировка обхода в брандмауэре снимется"}[key]
        if not messagebox.askyesno(APPNAME, text + " (Windows спросит разрешение администратора).", parent=self.root):
            return self.refresh()
        CFG["services"][key] = False
        log.info("%s switched off", key)
        self.save()
        self.busy = "Отвязываю %s…" % TITLES[key]
        self.refresh()

        def work():
            errors = binding.bind_user(self.port)
            ops = {k: v for k, v in binding.admin_parts_present(self.port).items() if k == key}
            return errors, binding.run_elevated(ops, self.port)

        def then(res, err):
            self.busy = ""
            if err:
                self.admin_errors = [str(err)]
            else:
                self.bind_errors, self.admin_errors = res
            self.read_bindings()
            self.refresh()
            if self.admin_errors:
                messagebox.showwarning(APPNAME, "Не всё удалось вернуть:\n\n%s\n\nПока блокировка не снята, %s не "
                                       "подключится. Включите его обратно или повторите."
                                       % ("\n".join(self.admin_errors), TITLES[key]), parent=self.root)
            else:
                messagebox.showinfo(APPNAME, "%s отвязан от прокси. Перезапустите браузер и открытые окна %s."
                                    % (TITLES[key], TITLES[key]), parent=self.root)

        in_thread(work, then, self.root)

    def open_claude_browser(self):
        if not service_on("claude") or proxy_of("claude") is None:
            messagebox.showinfo(APPNAME, "Сначала выберите прокси (например, «США») и включите переключатель Claude.", parent=self.root)
            return
        try:
            protected_browser.launch(service_port("claude"))
        except Exception as e:
            messagebox.showerror(APPNAME, str(e), parent=self.root)

    def open_google_browser(self):
        if not service_on("google") or proxy_of("google") is None:
            messagebox.showinfo(APPNAME, "Сначала выберите прокси (например, «США») и включите переключатель Antigravity / Google.", parent=self.root)
            return
        try:
            protected_browser.launch(service_port("google"), url=protected_browser.GOOGLE_URLS,
                                     bypass="127.0.0.1;localhost;[::1]")
        except Exception as e:
            messagebox.showerror(APPNAME, str(e), parent=self.root)

    def edit_sites(self):
        dlg = SitesDialog(self.root, CFG.get("custom_domains") or [])
        if dlg.result is not None:
            CFG["custom_domains"] = dlg.result
            CFG["services"]["custom"] = bool(dlg.result)
            log.info("own sites: %d", len(dlg.result))
            self.save()
            self.apply_user()
        self.refresh()

    def set_route(self, key, name):
        if name == ADD:
            self.refresh()   # puts the previous choice back into the menu
            return self.settings()
        proxy = next((p for p in CFG["proxies"] if p["name"] == name), None)
        if proxy is None or CFG["routes"].get(key) == proxy["id"]:
            return self.refresh()
        CFG["routes"][key] = proxy["id"]
        log.info("%s now goes through %s", key, proxy["id"])
        self.save()
        bridge.drop_all_connections()
        self.check_now()
        self.refresh()

    def save_proxy(self, proxy):
        """Add a proxy or replace the one with the same id (from the settings dialog)."""
        old = next((p for p in CFG["proxies"] if p["id"] == proxy["id"]), None)
        if old is None:
            CFG["proxies"].append(proxy)
            for k in SERVICE_KEYS:   # the first proxy serves everything until the user decides otherwise
                if proxy_of(k) is None and len(CFG["proxies"]) == 1:
                    CFG["routes"][k] = proxy["id"]
        else:
            old.clear()
            old.update(proxy)
        log.info("proxy %s saved", proxy["id"])
        self.save()
        self.forget_checks(proxy["id"])
        bridge.drop_all_connections()
        self.check_now()
        self.refresh()

    def delete_proxy(self, proxy):
        CFG["proxies"].remove(proxy)
        for k in SERVICE_KEYS:
            if CFG["routes"].get(k) == proxy["id"]:
                CFG["routes"].pop(k)
        log.info("proxy %s deleted", proxy["id"])
        self.save()
        self.forget_checks(proxy["id"])
        bridge.drop_all_connections()
        self.refresh()

    def set_autostart(self, on):
        CFG["autostart"] = on
        self.save()
        install.set_autostart(on)

    def set_allow_direct(self, on):
        CFG["allow_direct"] = on
        log.info("the road to a proxy without VPN is %s", "allowed" if on else "closed")
        self.save()
        if not on:
            bridge.drop_all_connections()
        self.forget_checks()
        self.check_now()
        self.refresh()

    # bindings
    def read_bindings(self):
        """Read back every binding from where it lives."""
        p = self.port
        self.bstate = {"code": binding.claude_code_bound(p), "desktop": binding.policy_bound(p),
                       "browser": binding.browsers_bound(p), "block": binding.hosts_block_present(),
                       "codex": binding.codex.bound(),
                       "google_shortcut": install.google_shortcuts_bound() if service_on("google") else True}

    def recheck_bindings(self):
        self.read_bindings()
        self.root.after(10000, self.recheck_bindings)

    def row_states(self):
        """{binding: (mark, color, text)}"""
        s, fw = self.bstate, STATE.firewall
        need_admin = "нужны права администратора"
        out = {}
        out["code"] = ("✓", OK_FG, "") if s.get("code") else ("✗", BAD_FG, self.bind_errors.get("code") or "не привязан")
        out["desktop"] = ("✓", OK_FG, "") if s.get("desktop") else ("✗", BAD_FG, need_admin)
        out["block"] = ("✓", OK_FG, "") if s.get("block") else ("✗", BAD_FG, need_admin)
        out["codex"] = ("✓", OK_FG, "") if s.get("codex") is not False else (
            "✗", BAD_FG, self.bind_errors.get("codex") or "не настроен, нажмите «Исправить»")
        guard = (fw or {}).get("guard")
        if fw is None:
            out["guard"] = ("…", DIM, "проверяю")
        elif not guard or not guard.get("ready"):
            out["guard"] = ("✗", BAD_FG, "проверьте новые версии клиентов · нажмите «Исправить»")
        else:
            out["guard"] = ("✓", OK_FG, "")
        out["shortcut"] = (("✗", BAD_FG, self.bind_errors["shortcut"]) if "shortcut" in self.bind_errors
                           else ("✓", OK_FG, ""))
        oai = (fw or {}).get("openai_guard")
        if fw is None:
            out["openai_guard"] = ("…", DIM, "проверяю")
        elif fw.get("off_profiles"):
            out["openai_guard"] = ("⚠", WARN_FG, "отключён брандмауэр Windows")
        elif not oai or not oai.get("ready"):
            out["openai_guard"] = ("✗", BAD_FG, "нажмите «Исправить»")
        elif not oai.get("found", 0):
            out["openai_guard"] = ("✓", OK_FG, "локальные клиенты не найдены")
        else:
            out["openai_guard"] = ("✓", OK_FG, "")
        gguard = (fw or {}).get("google_guard")
        if fw is None:
            out["google_guard"] = ("…", DIM, "проверяю")
        elif fw.get("off_profiles") and gguard and gguard.get("ready"):
            names = {"Domain": "доменная сеть", "Private": "частная сеть", "Public": "общественная сеть"}
            out["google_guard"] = ("⚠", WARN_FG, "правило есть, но брандмауэр Windows выключен (%s)" % ", ".join(names.get(x, x) for x in fw["off_profiles"]))
        elif not gguard or not gguard.get("ready"):
            out["google_guard"] = ("✗", BAD_FG, "проверьте новые версии Antigravity · нажмите «Исправить»")
        else:
            out["google_guard"] = ("✓", OK_FG, "")
        out["google_shortcut"] = (("✗", BAD_FG, self.bind_errors.get("google_shortcut") or "ярлыки сброшены · нажмите «Исправить»")
                                  if ("google_shortcut" in self.bind_errors or not s.get("google_shortcut", True))
                                  else ("✓", OK_FG, ""))
        if fw is None:
            out["firewall"] = ("…", DIM, "проверяю")
        elif not fw.get("rule"):
            out["firewall"] = ("✗", BAD_FG, need_admin)
        elif fw.get("off_profiles"):
            names = {"Domain": "доменная сеть", "Private": "частная сеть", "Public": "общественная сеть"}
            out["firewall"] = ("⚠", WARN_FG, "правило есть, но брандмауэр Windows выключен (%s)" % ", ".join(names.get(x, x) for x in fw["off_profiles"]))
        else:
            out["firewall"] = ("✓", OK_FG, "")
        out["browser"] = ("✓", OK_FG, "") if s.get("browser") else ("✗", BAD_FG, self.bind_errors.get("browser") or "браузеры не привязаны")
        return out

    def weak(self, rows):
        """{service: True} for the services that are on but can still be reached around the proxy."""
        return {k: True for k, parts in ADMIN_ROWS.items()
                if service_on(k) and any(rows[r][0] not in ("✓", "…") for r in parts)}

    def unbound(self, rows):
        """Services whose user-level bindings are not in place: "Исправить" puts them back without UAC."""
        return [k for k in ADMIN_ROWS if service_on(k) and any(rows[r][0] == "✗" for r, _ in ROWS[k] if r not in ADMIN_ROWS[k])]

    def fix(self, first=False):
        """Apply every binding again; through one UAC prompt whatever needs administrator rights."""
        if self.busy:
            return
        ops = self.weak(self.row_states())
        if first:
            # right after switching on: the firewall state may not be read yet, so ask for what is on
            ops = {k: True for k in ADMIN_ROWS if service_on(k) and (k in ops or STATE.firewall is None)}
        if first and ops:
            why = {"claude": "• Claude: настольный Claude и Cowork ходят только через прокси, а брандмауэр "
                             "закрывает прямой интернет для найденных клиентов Claude. Защита WebRTC действует в отдельном окне Chrome.",
                   "chatgpt": "• ChatGPT: файл hosts и брандмауэр закроют прямой доступ для найденных ChatGPT и Codex. "
                              "Некоторые прямые соединения могут перестать работать.",
                   "google": "• Antigravity / Google: брандмауэр закрывает прямой интернет для Antigravity, "
                             "language_server и agy (только через локальный мост). YouTube и Google Диск не затрагиваются."}
            if not messagebox.askokcancel(
                    APPNAME, "Последний шаг: Windows спросит разрешение администратора. Оно нужно, чтобы закрыть "
                    "обход прокси:\n\n%s\n\nЗащищённые окна браузера и Antigravity при недоступном "
                    "прокси не пойдут в обход." % "\n".join(why[k] for k in ops),
                    parent=self.root):
                return
        self.busy = "Применяю привязку…"

        def work():
            return binding.bind_user(self.port), binding.run_elevated(ops, self.port)

        def then(res, err):
            self.busy = ""
            if err:
                self.admin_errors = [str(err)]
            else:
                self.bind_errors, self.admin_errors = res
            STATE.firewall = None  # re-read below
            threading.Thread(target=lambda: (bridge.apply_scan(bridge.scan(
                leaks=service_on("claude"), firewall=any(service_on(k) for k in ADMIN_ROWS), openai_leaks=service_on("chatgpt"),
                google_leaks=service_on("google"))), STATE.ui_queue.put("refresh")), daemon=True).start()
            self.read_bindings()
            self.refresh()
            if self.admin_errors:
                messagebox.showwarning(APPNAME, "Не всё получилось:\n\n" + "\n".join(self.admin_errors), parent=self.root)
            elif ops:
                text = "Готово. Закройте браузер полностью и откройте снова."
                if "claude" in ops:
                    text += ("\n\nЕсли настольный Claude был открыт — закройте его (значок в трее → Quit) "
                             "и откройте снова: настройку прокси он читает при запуске.")
                if "chatgpt" in ops:
                    text += ("\n\nCodex и приложение ChatGPT тоже закройте и откройте снова. Если в браузере стоит "
                             "расширение-VPN или переключатель прокси, сайт идёт через него, а не через программу, "
                             "и не откроется: выключите расширение или откройте chatgpt.com в окне InPrivate / инкогнито.")
                if "google" in ops:
                    text += ("\n\nЗакройте Antigravity полностью и откройте заново с обычного ярлыка Antigravity "
                             "(он теперь запускается через прокси). Для сайта Gemini и входа Google используйте "
                             "ярлык «Google - US» в меню «Пуск» или кнопку «Браузер» в карточке.")
                messagebox.showinfo(APPNAME, text, parent=self.root)

        in_thread(work, then, self.root)

    def service_state(self, key):
        """(color, address line, what is wrong) for a service that is on."""
        if key in STATE.busy_ports:
            return RED, "порт занят", "локальный порт %d занят другой программой" % service_port(key)
        proxy = proxy_of(key)
        if proxy is None:
            return RED, "прокси не выбран", "не выбран прокси"
        chk = STATE.checks.get(proxy["id"])
        expected = proxy.get("expected_exit_ip")
        shown = (expected or proxy["socks_host"]) + where(proxy)
        if not expected:
            return RED, shown, "сохраните прокси заново для проверки выходного IP"
        if chk is None:
            return ORANGE, shown, ""
        if not chk["ok"]:
            cached = STATE.exit_cache.get(proxy["id"])
            if cached and cached[0] == proxy and cached[1] != expected:
                return RED, cached[1], "выходной IP изменился, соединения остановлены"
            if chk.get("fails", 1) < 3:
                return ORANGE, shown, "проверка прокси не прошла (%s), перепроверяю" % chk["err"]
            return RED, shown, "прокси «%s» не отвечает %d проверки подряд (%s)" % (proxy["name"], chk["fails"], chk["err"])
        if expected and chk["ip"] != expected:
            return RED, chk["ip"], "выходной IP изменился, соединения остановлены (ожидался %s)" % expected
        return GREEN, chk["ip"] + where(proxy), ""

    def refresh(self):
        on = STATE.enabled.is_set()
        rows = self.row_states()
        weak = self.weak(rows)
        names = [TITLES[k] if k != "custom" else "свои сайты" for k in SERVICE_KEYS if active(k)]
        states = {k: self.service_state(k) for k in SERVICE_KEYS if active(k)}
        problems = ["%s: %s" % (TITLES[k], s[2]) for k, s in states.items() if s[2]]
        color = max([s[0] for s in states.values()] or [GREEN], key=RANK.get)
        waiting = any(s[0] == ORANGE and not s[2] for s in states.values())
        if not on:
            color, word = GREY, "Пауза"
            head = "Через программу сейчас ничего не проходит: %s не подключатся, пока не включите." % (listing(names) or "выбранные сайты")
        elif not names:
            color, word, head = GREY, "Ничего не выбрано", "Включите ниже, что пустить через прокси."
        elif color == RED:
            word, head = "Есть проблема", ". ".join(p[:1].upper() + p[1:] for p in problems) + "."
            if any("не отвечает" in p for p in problems):
                head += " Проверьте VPN; если он работает — возможно, лёг сам прокси."
        elif problems:
            word, head = "Требует внимания", ". ".join(p[:1].upper() + p[1:] for p in problems) + "."
        elif waiting:
            word, head = "Проверяю связь с прокси…", ""
        else:
            word, head = "Работает", ""
        claude_leaks = STATE.leaks if (on and service_on("claude") and STATE.leaks) else []
        google_leaks = STATE.google_leaks if (on and service_on("google") and STATE.google_leaks) else []
        openai_leaks = STATE.openai_leaks if service_on("chatgpt") else []
        if openai_leaks or claude_leaks or google_leaks:
            color, word = RED, "Есть обход прокси"
            parts = []
            if openai_leaks:
                parts.append("ChatGPT/Codex: %s" % ", ".join(openai_leaks))
            if claude_leaks:
                parts.append("Anthropic: %s" % ", ".join(claude_leaks))
            if google_leaks:
                parts.append("Antigravity: %s" % ", ".join(google_leaks))
            head = "Внешние TCP-соединения вне моста — %s. Проверьте правила и перезапустите клиент." % "; ".join(parts)
        elif on and color == GREEN and (STATE.scan_failed or STATE.firewall is None) and any(active(k) for k in ADMIN_ROWS):
            color, word, head = ORANGE, "Защита не подтверждена", "Нет результата проверки брандмауэра или соединений."
        elif on and color == GREEN and weak:
            color, word = ORANGE, "Работает, но обход не закрыт"
            head = "Нажмите «Исправить» в карточке %s." % listing([TITLES[k] for k in weak])
        elif on and color == GREEN and names and not self.bstate.get("browser"):
            why = rows["browser"][2]
            color, word, head = ORANGE, "Работает, но браузеры не привязаны", why[:1].upper() + why[1:] + "."
        if self.busy:
            head = (self.busy + " " + head).strip()

        self.put(self.state, text="●  " + word, text_color=color)
        self.put(self.status, text=head)
        if head:
            self.status.grid()
        else:
            self.status.grid_remove()
        lines = []
        if STATE.route:
            how = {"vpn": "через VPN", "direct": "напрямую, без VPN, через"}.get(bridge.classify(STATE.route), "через")
            lines.append("До прокси: %s %s" % (how, bridge.adapter_label(STATE.route)))
        if CFG.get("allow_direct"):
            lines.append("Разрешено ходить к прокси без VPN (настройки)")
        done = [c for c in STATE.checks.values() if c.get("ok")]
        if done:
            last = max(done, key=lambda c: c["when"])
            lines.append("Проверено %s назад, ответ за %.1f с" % (ago(last["when"]), last["secs"]))
        lines.append("Соединений сейчас: %d" % STATE.active)
        self.put(self.info, text="\n".join(lines))

        if bool(self.main_switch.get()) != on:
            self.main_switch.select() if on else self.main_switch.deselect()
        proxy_names = [p["name"] for p in CFG["proxies"]]
        for key, card in self.cards.items():
            live = active(key)
            if bool(card["switch"].get()) != live:
                card["switch"].select() if live else card["switch"].deselect()
            # address line and bindings
            if not live:
                self.put(card["addr"], text=ABOUT[key], text_color=DIM, font=self.small)
                card["note"].grid_remove()
            else:
                scolor, shown, _ = states[key]
                self.put(card["addr"], text=shown, text_color=FG if on and scolor != RED else (BAD_FG if on else DIM), font=self.big)
                bad = [(r, t) for r, t in ROWS[key] if rows[r][0] != "✓"]
                if bad:
                    text = "\n".join("%s %s — %s" % (rows[r][0], t, rows[r][2]) for r, t in bad)
                    fg = DIM if all(rows[r][0] == "…" for r, _ in bad) else WARN_FG
                elif key == "custom":
                    sites = CFG["custom_domains"]
                    text, fg = "✓ " + ", ".join(sites[:2]) + (" и ещё %d" % (len(sites) - 2) if len(sites) > 2 else ""), OK_FG
                else:
                    text, fg = ALL_OK[key], OK_FG
                if STATE.by_service.get(key):
                    text += "\nсоединений с запуска: %d" % STATE.by_service[key]
                self.put(card["note"], text=text, text_color=fg)
                card["note"].grid()
            # proxy picker
            chosen = proxy_of(key)
            self.put(card["menu"], values=proxy_names + [ADD])
            want = chosen["name"] if chosen else PICK
            if card["menu"].get() != want:
                card["menu"].set(want)
            if key in ADMIN_ROWS:
                if (key in weak or key in self.unbound(rows)) and not self.busy:
                    card["extra"].pack(side="left", padx=(8, 0))
                else:
                    card["extra"].pack_forget()
        self.tray.update(color, word + (". " + head if head else ""))
        self.show_patch_status()

    # settings, unbinding, exit
    def settings(self):
        self.show()
        dlg = SettingsDialog(self)
        if dlg.unbind:
            return self.unbind_and_quit()
        self.refresh()

    def unbind_and_quit(self):
        self.busy = "Отвязываю…"
        self.refresh()

        def work():
            user = binding.unbind_user(self.port)
            return user, binding.run_elevated(binding.admin_parts_present(self.port), self.port)

        def then(res, err):
            self.busy = ""
            problems = [str(err)] if err else list(res[0].values()) + res[1]
            if problems:
                messagebox.showwarning(APPNAME, "Не всё удалось вернуть:\n\n%s\n\nЕсли Claude или ChatGPT не "
                                       "подключается, запустите Claude Proxy и повторите «Отвязать»." % "\n".join(problems), parent=self.root)
            else:
                messagebox.showinfo(APPNAME, "Всё отвязано от прокси. Перезапустите браузер и открытые окна Claude.", parent=self.root)
            log.info("unbound, exit")
            self.tray.stop()
            self.root.destroy()

        in_thread(work, then, self.root)

    def quit(self):
        self.show()
        blocked = [TITLES[k] for k in ADMIN_ROWS if service_on(k)]
        text = "Закрыть Claude Proxy?"
        if blocked:
            text += ("\n\nПока программа закрыта, %s не подключится: это защита от выхода в обход прокси. Чтобы "
                     "пустить сервис без прокси, выключите его переключатель в окне программы." % listing(blocked))
        if active("custom"):
            text += "\n\nСвои сайты пойдут как обычно — через ваш VPN или домашний интернет."
        if messagebox.askyesno(APPNAME, text, parent=self.root):
            log.info("exit")
            self.tray.stop()
            self.root.destroy()
            return True
        return False


# ---------- start ----------

def listen(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", port))
    except OSError:
        sock.close()
        return None
    sock.listen(128)
    sock.setblocking(False)
    return sock


def poke_running(port, *, show=True):
    """Identify a running copy, optionally asking it to show its window."""
    target = bridge.SHOW_PATH if show else bridge.PAC_PATH
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(("GET %s HTTP/1.1\r\nHost: local\r\n\r\n" % target).encode())
            return bridge.APP_HEADER.encode() in s.recv(4096)
    except OSError:
        return False


def hidden_root(cls=tk.Tk):
    root = cls()
    root.withdraw()
    try:
        root.iconbitmap(default=ICON)
    except tk.TclError:
        pass
    return root


def enable_dpi():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def run_setup_file():
    """The downloaded file was started: copy it into the profile and start the installed copy."""
    root = hidden_root()
    update = EXE.exists()
    ready = load_preset() is not None
    question = ("Обновить установленный Claude Proxy до этой версии?" if update else
                "Установить Claude Proxy?\n\nПрограмма поставится в ваш профиль Windows (права администратора "
                "для этого не нужны)%s." % (": данные прокси уже внутри, вводить ничего не нужно" if ready else
                                             ", затем попросит данные прокси"))
    if messagebox.askyesno(APPNAME, question, parent=root):
        try:
            install.copy_and_start()
        except PermissionError:
            messagebox.showerror(APPNAME, "Claude Proxy сейчас запущен. Закройте его (значок в трее → «Выход») "
                                 "и запустите этот файл ещё раз.", parent=root)
    root.destroy()


def uninstall():
    root = hidden_root()
    if not messagebox.askyesno(APPNAME, "Удалить Claude Proxy?\n\nВсё вернётся к обычному подключению: прокси "
                               "уберётся из настроек Claude Code, настольного Claude и браузеров, блокировки обхода "
                               "снимутся (Windows спросит разрешение администратора, если они стоят).", parent=root):
        return
    try:
        port = load_config().get("listen_port", DEFAULT_PORT)
    except Exception:
        port = DEFAULT_PORT
    if poke_running(port):
        messagebox.showerror(APPNAME, "Сначала закройте Claude Proxy: значок в трее → «Выход». Затем повторите удаление.", parent=root)
        return
    problems = list(binding.unbind_user(port).values())
    problems += binding.run_elevated(binding.admin_parts_present(port), port)
    if problems and not messagebox.askyesno(
            APPNAME, "Не всё удалось вернуть:\n\n%s\n\nВсё равно удалить программу? Тогда Claude или ChatGPT могут "
            "остаться заблокированными, пока не убрать вручную правило брандмауэра «%s», параметр egressProxyUrl в "
            "HKCU\\SOFTWARE\\Policies\\Claude и строки ClaudeProxy в файле hosts." % ("\n".join(problems), bridge.FW_RULE), parent=root):
        return
    install.remove_everything()
    messagebox.showinfo(APPNAME, "Claude Proxy удалён. Перезапустите браузер и открытые окна Claude.", parent=root)
    root.destroy()


def selftest(result):
    """Check of a packed file (build.cmd runs it): it starts, draws the program's widgets and reads
    its built-in settings. Touches nothing: no bridge, no bindings, no settings file."""
    import json
    antigravity_patch.PatchMonitor()._helper()
    import cli_semantic
    import capstone
    if len(cli_semantic.disassemble(bytes.fromhex('31c0c3'),0,3)) != 2:
        raise RuntimeError('Встроенный анализатор инструкций не работает')
    ctk.set_appearance_mode("dark")
    root = hidden_root(ctk.CTk)
    label(root, "тест").pack()
    switch(root, None).pack()
    button(root, "тест", None).pack()
    root.update()
    root.destroy()
    preset = load_preset() or {}
    with open(result, "w", encoding="utf-8") as f:
        json.dump({"version": VERSION, "tray": pystray is not None, "preset": bool(preset), "patch_helper": True,
                   "semantic_decoder": capstone.__version__,
                   "proxies": [p["name"] for p in preset.get("proxies", [])],
                   "services": {k: (proxy_of(k, preset) or {}).get("name") for k in SERVICE_KEYS if preset and service_on(k, preset)}},
                  f, ensure_ascii=False)


def first_settings(root, port):
    """Settings for the first run: built into a ready build, or asked from the user."""
    cfg = load_preset()
    if cfg:
        return cfg
    dlg = ProxyDialog(root, root, first=True)
    if not dlg.result:
        return None
    proxy = dict(dlg.result, id="p1")
    return {"proxies": [proxy], "routes": {k: "p1" for k in SERVICE_KEYS}, "autostart": True, "listen_port": port,
            "services": dict(DEFAULT_ON, **{k: x.get() for k, x in dlg.services.items()})}


def main():
    if "--browser" in sys.argv:
        try:
            if not install.is_installed_copy():
                raise ValueError("Откройте ярлык из установленной программы.")
            cfg = load_config()
            if not service_on("claude", cfg) or proxy_of("claude", cfg) is None:
                raise ValueError("Сначала включите Claude и назначьте ему прокси.")
            protected_browser.launch(service_port("claude", cfg))
        except (ValueError, KeyError, OSError) as exc:
            root = hidden_root()
            messagebox.showerror(APPNAME, str(exc), parent=root)
            root.destroy()
        return
    if "--google-browser" in sys.argv:
        try:
            if not install.is_installed_copy():
                raise ValueError("Откройте ярлык из установленной программы.")
            cfg = load_config()
            if not service_on("google", cfg) or proxy_of("google", cfg) is None:
                raise ValueError("Сначала включите Antigravity / Google и назначьте ему прокси.")
            protected_browser.launch(service_port("google", cfg), url=protected_browser.GOOGLE_URLS,
                                     bypass="127.0.0.1;localhost;[::1]")
        except (ValueError, KeyError, OSError) as exc:
            root = hidden_root()
            messagebox.showerror(APPNAME, str(exc), parent=root)
            root.destroy()
        return
    if "--antigravity" in sys.argv:
        try:
            if not install.is_installed_copy():
                raise ValueError("Откройте ярлык из установленной программы.")
            cfg = load_config()
            if not service_on("google", cfg) or proxy_of("google", cfg) is None:
                raise ValueError("Сначала включите Antigravity / Google и назначьте ему прокси в Claude Proxy.")
            if not poke_running(cfg.get("listen_port", DEFAULT_PORT), show=False):
                raise ValueError("Claude Proxy сейчас не запущен. Сначала запустите Claude Proxy, иначе брандмауэр не выпустит Antigravity в интернет.")
            gport = service_port("google", cfg)
            restart = False
            if antigravity.unproxied_running(gport):
                root = hidden_root()
                restart = messagebox.askyesno(
                    APPNAME,
                    "Antigravity уже запущен без прокси (был открыт раньше).\n\n"
                    "Перезапустить Antigravity сейчас через прокси?",
                    parent=root,
                )
                root.destroy()
                if not restart:
                    return
            antigravity.launch(gport, restart_if_unproxied=restart)
        except (ValueError, KeyError, OSError) as exc:
            root = hidden_root()
            messagebox.showerror(APPNAME, str(exc), parent=root)
            root.destroy()
        return
    if "--elevated" in sys.argv:
        sys.exit(binding.elevated_main(sys.argv[sys.argv.index("--elevated") + 1:]))
    if "--selftest" in sys.argv:
        return selftest(sys.argv[sys.argv.index("--selftest") + 1])
    if "--uninstall" in sys.argv:
        enable_dpi()
        return uninstall()
    if FROZEN and not install.is_installed_copy():
        enable_dpi()
        return run_setup_file()
    setup_logging()

    cfg = None
    if CONFIG.exists():
        try:
            cfg = load_config()
        except Exception as e:
            log.warning("cannot read settings: %s", e)
    port = (cfg or {}).get("listen_port", DEFAULT_PORT)
    sock = listen(port)
    if sock is None:
        if not poke_running(port):
            root = hidden_root()
            messagebox.showerror(APPNAME, "Порт %d занят другой программой. Если это старая версия "
                                 "(«Claude → США»), закройте её через «Выход» и запустите Claude Proxy снова." % port, parent=root)
            root.destroy()
        return

    ctk.set_appearance_mode("dark")
    root = hidden_root(ctk.CTk)
    first = cfg is None
    if first:
        cfg = first_settings(root, port)
        if not cfg:
            sock.close()
            root.destroy()
            return
        try:
            save_config(cfg)
        except Exception as e:
            log.warning("cannot save the first settings: %s", e)
    CFG.update(cfg)
    CFG.setdefault("listen_port", port)
    CFG.setdefault("proxies", [])
    CFG.setdefault("routes", {})
    CFG["services"] = {k: service_on(k) for k in SERVICE_KEYS}
    log.info("version %s, services: %s", VERSION, ", ".join(
        "%s via %s" % (k, (proxy_of(k) or {}).get("id")) for k in SERVICE_KEYS if service_on(k)) or "none")
    # one local port per service; Claude's is the port the single-instance check above has taken
    socks = {"claude": sock}
    for key in SERVICE_KEYS[1:]:
        s = listen(service_port(key))
        if s is None:
            log.warning("port %d for %s is busy", service_port(key), key)
            STATE.busy_ports.add(key)
        else:
            socks[key] = s
    STATE.enabled.set()
    proxy = bridge.ProxyThread(socks)
    proxy.start()
    threading.Thread(target=bridge.watch_loop, daemon=True).start()
    errors = binding.bind_user(port)
    upgrade = not first and (service_on("claude") or service_on("google")) and install.needs_guard_upgrade()
    if first:
        install.register()
        install.set_autostart(CFG.get("autostart", True))
    else:
        install.refresh_version()
    threading.Thread(target=install.install_emergency, daemon=True).start()
    app = App(root, proxy, errors)
    if first:
        app.show()
        root.after(500, lambda: app.fix(first=True))
    elif upgrade:
        app.show()
        root.after(500, lambda: app.fix(first=True))
    elif "--minimized" in sys.argv:
        app.hide()
    else:
        app.show()
    root.mainloop()


if __name__ == "__main__":
    main()
