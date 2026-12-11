# -*- coding: utf-8 -*-
"""Local, read-only update checks; explicit region patching with the bundled agpatch.

No account data, proxy settings or network access are needed. Never download or run
an updated helper automatically, and never stop the user's editors or CLI sessions.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading

import cli_region
from bridge import NO_WINDOW

HELPER_SHA256 = "0998a9b0503bcf3afa49743138d0dd1ff08ed46dc589f324f3bc709220e13790"
HELPER = Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / "agpatch-win-x64.exe"
NAMES = {"app": "Приложение", "cli": "CLI agy"}
STATES = {"patched": "патч установлен", "stock": "нужен патч",
          "unsupported": "нужен новый патчер", "missing": "не найдено", "error": "ошибка проверки"}


def discover():
    """Find both known CLI installs, including a nonstandard agy on PATH."""
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local")))
    candidates = [
        ("app", local / "Programs/antigravity/resources/bin/language_server.exe"),
        ("app", local / "Programs/Antigravity IDE/resources/bin/language_server.exe"),
        ("cli", local / "agy/bin/agy.exe"),
        ("cli", Path.home() / ".gemini/bin/agy.exe"),
        ("cli", Path.home() / ".local/bin/agy.exe"),
    ]
    program_files = os.environ.get("PROGRAMFILES")
    if program_files:
        candidates.extend(("app", Path(program_files) / tail) for tail in (
            "Antigravity/resources/bin/language_server.exe",
            "antigravity/resources/bin/language_server.exe",
            "Programs/antigravity/resources/bin/language_server.exe"))
    on_path = shutil.which("agy.exe") or shutil.which("agy")
    if on_path:
        candidates.append(("cli", Path(on_path)))
    found, seen = [], set()
    for kind, path in candidates:
        key = os.path.normcase(str(path.resolve()))
        if key not in seen and path.is_file():
            seen.add(key)
            found.append((kind, path))
    return found


def stamp(path):
    s = path.stat()
    return s.st_size, s.st_mtime_ns, s.st_ctime_ns


def status_text(reports):
    if not reports:
        return "Приложение и CLI agy не найдены"
    lines = []
    for kind in ("app", "cli"):
        items = [r for r in reports if r["kind"] == kind]
        if not items:
            lines.append(NAMES[kind] + ": не найдено")
            continue
        for i, report in enumerate(items):
            name = NAMES[kind] + (" %d" % (i + 1) if len(items) > 1 else "")
            state = STATES.get(report["state"], STATES["error"])
            if report.get("updated") and report["state"] == "stock":
                state = "обновлено — нужен патч"
            lines.append(name + ": " + state)
    return "\n".join(lines)


class PatchMonitor:
    def __init__(self, helper=HELPER):
        self.helper = Path(helper)
        self.lock = threading.RLock()
        self.cache = {}
        self.verified_helper = None

    def _helper(self):
        current = stamp(self.helper)
        if current != self.verified_helper:
            if hashlib.sha256(self.helper.read_bytes()).hexdigest() != HELPER_SHA256:
                raise ValueError("Контрольная сумма встроенного agpatch не совпала. Патч не запущен.")
            self.verified_helper = current

    def _run(self, path, check):
        self._helper()
        args = [str(self.helper), str(path), "--json", "--no-telegram", "--no-stop"]
        if check:
            args.append("--check")
        result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                                errors="replace", timeout=60, creationflags=NO_WINDOW)
        try:
            data = json.loads(result.stdout)
            targets = data["targets"]
            target = targets[0]
            same_path = os.path.normcase(str(Path(target["path"]).resolve())) == os.path.normcase(str(path.resolve()))
            if len(targets) != 1 or not same_path or target["status"] not in ("stock", "patched", "unsupported"):
                raise ValueError("unexpected target")
            if result.returncode not in (0, 2, 3):
                raise ValueError("unexpected exit code")
        except (ValueError, KeyError, TypeError, IndexError):
            detail = (result.stderr or result.stdout).strip()[-1500:]
            raise RuntimeError(detail or "agpatch не вернул результат проверки")
        if not check and (result.returncode != 0 or target["status"] != "patched"):
            raise RuntimeError("Эта версия не поддерживается встроенным патчером.")
        return target["status"]

    def check(self, force=False):
        with self.lock:
            reports, live = [], set()
            for kind, path in discover():
                key = str(path)
                live.add(key)
                report = {"kind": kind, "path": key, "state": "error", "updated": False, "error": ""}
                old = self.cache.get(key)
                try:
                    current = stamp(path)
                    if not force and old and old[0] == current:
                        reports.append(dict(old[1]))
                        continue
                    primary = cli_region.inspect_primary(path) if kind == "cli" else {"state":"unsupported"}
                    if primary["state"] in ("stock","patched"):
                        report["state"] = primary["state"]
                        report["primary_engine"] = "dataflow"
                    else:
                        report["state"] = self._run(path, check=True)
                    if kind == "cli" and report["state"] in ("stock", "patched"):
                        extra = cli_region.inspect(path)
                        report["cli_gate"] = extra["state"]
                        if extra["state"] == "unsupported":
                            report["state"] = "unsupported"
                            report["error"] = "Дополнительная проверка CLI: " + extra.get("error", "не поддерживается")
                        elif extra["state"] == "stock":
                            report["state"] = "stock"
                    report["updated"] = bool(old and old[0] != current or old and old[1].get("updated"))
                    # Do not cache failures: retry them on the next scheduled check.
                    self.cache[key] = current, dict(report)
                except Exception as e:
                    report["error"] = str(e)
                reports.append(report)
            self.cache = {k: v for k, v in self.cache.items() if k in live}
            return reports

    def apply(self):
        """Reinspect immediately before writing; patch only supported stock binaries.

        --no-stop prevents killing unrelated or unsaved work. A locked executable
        stays unchanged and the UI asks the user to close its session and retry.
        agpatch makes its version-specific .orig backup by default.
        """
        with self.lock:
            reports = self.check(force=True)
            if not reports:
                raise FileNotFoundError("Приложение Antigravity и CLI agy не найдены.")
            failures = []
            for report in reports:
                if report["state"] == "stock":
                    try:
                        if report.get("primary_engine") == "dataflow":
                            cli_region.apply_primary(Path(report["path"]))
                        else:
                            self._run(Path(report["path"]), check=False)
                        if report["kind"] == "cli":
                            cli_region.apply(Path(report["path"]))
                    except Exception as e:
                        failures.append(NAMES[report["kind"]] + ": " + str(e))
                elif report["state"] != "patched":
                    failures.append(NAMES[report["kind"]] + ": " +
                                    (report["error"] or STATES.get(report["state"], STATES["error"])))
            after = self.check(force=True)
            for report in after:
                if report["state"] not in ("patched", "unsupported", "error"):
                    failures.append(NAMES[report["kind"]] + ": патч не прошёл повторную проверку")
            if failures:
                raise RuntimeError("\n".join(failures) +
                                   "\n\nЕсли файл занят, закройте соответствующее приложение или agy и повторите.")
            if any(r["state"] != "patched" for r in after):
                raise RuntimeError("Не удалось подтвердить патч. Повторите проверку.")
            return after
