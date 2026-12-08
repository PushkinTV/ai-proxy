"""Exercise the new Tk button in an isolated UI, with no network or disk writes."""
import json
from pathlib import Path
import sys

import preview_ui as preview

app = preview.app
preview.binding.codex.bound = lambda: True
app.install.google_shortcuts_bound = lambda: True
reports = [{"kind": "app", "state": "patched", "path": "demo-app", "updated": False},
           {"kind": "cli", "state": "stock", "path": "demo-cli", "updated": True}]
checks = []


def checked(self, force=False):
    checks.append(force)
    return [dict(r) for r in reports]


app.antigravity_patch.PatchMonitor.check = checked


def apply(self):
    for r in reports:
        r["state"] = "patched"
    return [dict(r) for r in reports]


app.antigravity_patch.PatchMonitor.apply = apply
messages, failures = [], []
app.messagebox.askyesno = lambda *a, **k: True
app.messagebox.showinfo = lambda *a, **k: messages.append(a[1])
app.messagebox.showwarning = lambda *a, **k: failures.append(a[1])
app.messagebox.showerror = lambda *a, **k: failures.append(a[1])
preview.state({"claude": True, "chatgpt": True, "google": True, "custom": False},
              {"claude": "p1", "chatgpt": "p2", "google": "p1", "custom": "p1"})
app.ctk.set_appearance_mode("dark")
root = app.hidden_root(app.ctk.CTk)
view = app.App(root, preview.NoProxy(), {})


def click():
    try:
        assert view.patch_button.cget("text") == "Применить патч"
        assert "обновлено" in view.patch_status.cget("text")
        assert checks and not any(checks), "scheduled checks must use the file cache"
        view.patch_button.invoke()
    except Exception as e:
        failures.append(str(e))


def finish():
    try:
        assert view.patch_button.cget("text") == "Проверить патч"
        assert view.patch_button.cget("state") == "normal"
        assert view.patch_status.cget("text").count("патч установлен") == 2
        assert len(messages) == 1
        assert checks.count(True) == 1, "only the patch button forces a rescan"
        assert not failures, failures
        result = {"ok": True, "button": view.patch_button.cget("text"),
                  "status": view.patch_status.cget("text"),
                  "height": root.winfo_reqheight(), "screen_height": root.winfo_screenheight()}
    except Exception as e:
        result = {"ok": False, "error": str(e), "failures": failures}
    Path(sys.argv[1]).write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    root.destroy()


root.after(2300, click)
root.after(4500, finish)
root.mainloop()
