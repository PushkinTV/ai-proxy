# -*- coding: utf-8 -*-
"""Per-user installation without admin rights: %LOCALAPPDATA%\\ClaudeProxy, shortcuts, autostart,
an entry in Windows "Installed apps" and its removal."""
import os
import shutil
import subprocess
import sys
import winreg

from bridge import NO_WINDOW
from common import APPNAME, DATA, EXE, FROZEN, VERSION, log

UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeProxy"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
SHORTCUT_NAME = "Claude Proxy.lnk"
EMERGENCY_NAME = "Отвязать Claude аварийно.cmd"
EMERGENCY_SHORTCUT = "Claude Proxy — аварийное отключение.lnk"


def is_installed_copy():
    return FROZEN and os.path.normcase(os.path.abspath(sys.executable)) == os.path.normcase(str(EXE))


def copy_and_start():
    """Copy the running setup file into the profile and start the copy. Raises PermissionError when
    an installed copy is running and holds the file."""
    DATA.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sys.executable, str(EXE))
    subprocess.Popen([str(EXE)], close_fds=True)


def _shell(script, **env):
    e = os.environ.copy()
    e.update(env)
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], env=e,
                          capture_output=True, timeout=60, creationflags=NO_WINDOW)


# Paths go through environment variables, never into the PowerShell code itself.
SHORTCUTS_PS = r"""
$s = New-Object -ComObject WScript.Shell
foreach ($dir in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')) {
  $l = $s.CreateShortcut((Join-Path $dir $env:CP_NAME))
  $l.TargetPath = $env:CP_EXE; $l.WorkingDirectory = Split-Path $env:CP_EXE; $l.Description = 'Claude Proxy'
  $l.Save()
}
"""
REMOVE_SHORTCUTS_PS = r"""
foreach ($dir in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')) {
  Remove-Item -LiteralPath (Join-Path $dir $env:CP_NAME) -Force -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Programs')) $env:CP_EMERGENCY) -Force -ErrorAction SilentlyContinue
"""
EMERGENCY_SHORTCUT_PS = r"""
$p = Join-Path ([Environment]::GetFolderPath('Programs')) $env:CP_NAME
if (-not (Test-Path -LiteralPath $p)) {
  $l = (New-Object -ComObject WScript.Shell).CreateShortcut($p)
  $l.TargetPath = $env:CP_TARGET; $l.WorkingDirectory = Split-Path $env:CP_TARGET
  $l.Description = 'Claude Proxy: remove every binding without the program'
  $l.Save()
}
"""


def install_emergency():
    """A plain .cmd that removes every binding without this program — the way out when it does not
    start. Kept next to the program and in Start; refreshed on every start of the installed copy."""
    if not is_installed_copy():
        return
    try:
        for source, target in (("emergency_unbind.cmd", EMERGENCY_NAME), ("agy_proxy.ps1", "agy-proxy.ps1")):
            with open(os.path.join(sys._MEIPASS, source), "rb") as f:
                data = f.read()
            dst = DATA / target
            if not dst.exists() or dst.read_bytes() != data:
                dst.write_bytes(data)
        dst = DATA / EMERGENCY_NAME
        _shell(EMERGENCY_SHORTCUT_PS, CP_TARGET=str(dst), CP_NAME=EMERGENCY_SHORTCUT)
    except Exception as e:
        log.warning("emergency unbind script: %s", e)


SET_APPID_CS = r"""
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class ShortcutAppId {
  [ComImport, Guid("00021401-0000-0000-C000-000000000046")] class ShellLink { }
  [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
  interface IPropertyStore {
    int GetCount(out uint cProps);
    int GetAt(uint iProp, out PKEY pkey);
    int GetValue(ref PKEY key, out PV pv);
    int SetValue(ref PKEY key, ref PV pv);
    int Commit();
  }
  [StructLayout(LayoutKind.Sequential, Pack = 4)] struct PKEY { public Guid fmtid; public uint pid; }
  [StructLayout(LayoutKind.Explicit)] struct PV {
    [FieldOffset(0)] public ushort vt;
    [FieldOffset(8)] public IntPtr pwszVal;
  }
  [DllImport("ole32.dll")] static extern int PropVariantClear(ref PV pvar);
  public static void Set(string path, string appId) {
    var link = new ShellLink();
    ((IPersistFile)link).Load(path, 2);
    var store = (IPropertyStore)link;
    var key = new PKEY { fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), pid = 5 };
    var pv = new PV { vt = 31, pwszVal = Marshal.StringToCoTaskMemUni(appId) };
    try { store.SetValue(ref key, ref pv); store.Commit(); }
    finally { PropVariantClear(ref pv); }
    ((IPersistFile)link).Save(path, true);
  }
}
"""


def _managed_shortcut(name, args, on, folders=("Programs",), icon="", app_id=""):
    if not is_installed_copy():
        return
    result = _shell(r"""
$ErrorActionPreference = 'Stop'
if ($env:CP_APPID) { Add-Type -TypeDefinition $env:CP_CS -ErrorAction SilentlyContinue }
$w = New-Object -ComObject WScript.Shell
foreach ($folder in ($env:CP_FOLDERS -split ',')) {
  $dir = if ($folder -eq 'Desktop') { [Environment]::GetFolderPath('Desktop') } else { [Environment]::GetFolderPath('Programs') }
  $p = Join-Path $dir $env:CP_NAME
  $exists = Test-Path -LiteralPath $p
  $l = $w.CreateShortcut($p)
  if ($exists -and ($l.TargetPath -ine $env:CP_EXE -or $l.Arguments -ne $env:CP_ARGS)) {
      if ($env:CP_ON -eq '1') { throw 'Shortcut name is already in use' }
      continue
  }
  if ($env:CP_ON -eq '1') {
      $l.TargetPath = $env:CP_EXE; $l.Arguments = $env:CP_ARGS
      $l.WorkingDirectory = Split-Path $env:CP_EXE
      if ($env:CP_ICON) { $l.IconLocation = $env:CP_ICON }
      $l.Save()
      if ($env:CP_APPID) { [ShortcutAppId]::Set($p, $env:CP_APPID) }
  } elseif ($exists) { Remove-Item -LiteralPath $p }
}
""", CP_NAME=name, CP_EXE=str(EXE), CP_ARGS=args, CP_ON="1" if on else "0",
                    CP_FOLDERS=",".join(folders), CP_ICON=icon, CP_APPID=app_id, CP_CS=SET_APPID_CS)
    if result.returncode:
        raise OSError("не удалось настроить ярлык «%s»" % name)


def protected_shortcut(on):
    from protected_browser import SHORTCUT, find_chrome
    chrome = find_chrome()
    icon = (str(chrome) + ",0") if chrome else ""
    _managed_shortcut(SHORTCUT, "--browser", on, folders=("Programs",), icon=icon, app_id="ClaudeProxy.ClaudeBrowser")


def google_shortcuts(on):
    """Keep 'Google - US.lnk' in Start Menu (with its own AppUserModelID so Windows 10 Search never
    deduplicates it) and bind/restore existing Antigravity.lnk shortcuts in-place."""
    import antigravity
    from protected_browser import GOOGLE_SHORTCUT, find_chrome
    for old_name, old_args, old_folders in (
        ("Google — защищённый браузер.lnk", "--google-browser", ("Programs",)),
        ("Antigravity (Google) — защищённый браузер.lnk", "--google-browser", ("Programs",)),
        ("Antigravity — через прокси.lnk", "--antigravity", ("Programs", "Desktop")),
    ):
        try:
            _managed_shortcut(old_name, old_args, False, folders=old_folders)
        except OSError:
            pass
    chrome = find_chrome()
    icon = (str(chrome) + ",0") if chrome else ""
    # Keep Google - US.lnk present whenever Claude Proxy runs (unless completely unbound/uninstalled),
    # so Start Menu Search always indexes it immediately; clicking it while Google is off tells the user to switch it on.
    _managed_shortcut(GOOGLE_SHORTCUT, "--google-browser", True, folders=("Programs",),
                      icon=icon, app_id="ClaudeProxy.GoogleBrowser")
    if not is_installed_copy():
        return
    ag_exe = antigravity.find_antigravity()
    if not ag_exe and on:
        return
    result = _shell(r"""
$ErrorActionPreference = 'Stop'
$w = New-Object -ComObject WScript.Shell
foreach ($dir in [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop')) {
  $p = Join-Path $dir 'Antigravity.lnk'
  $exists = Test-Path -LiteralPath $p
  if ($env:CP_ON -eq '1') {
    # Desktop shortcuts are optional: update an existing one, never recreate a deleted one.
    if (-not $exists -and $dir -eq [Environment]::GetFolderPath('Desktop')) { continue }
    $l = $w.CreateShortcut($p)
    if (-not $exists -or ($l.TargetPath -ieq $env:CP_AG_EXE) -or ($l.TargetPath -ieq $env:CP_EXE -and $l.Arguments -eq '--antigravity')) {
      $l.TargetPath = $env:CP_EXE
      $l.Arguments = '--antigravity'
      $l.WorkingDirectory = Split-Path $env:CP_AG_EXE
      $l.IconLocation = $env:CP_AG_EXE + ',0'
      $l.Description = 'Antigravity (через Claude Proxy)'
      $l.Save()
    }
  } elseif ($exists) {
    $l = $w.CreateShortcut($p)
    if ($l.TargetPath -ieq $env:CP_EXE -and $l.Arguments -eq '--antigravity') {
      if ($env:CP_AG_EXE -and (Test-Path -LiteralPath $env:CP_AG_EXE)) {
        $l.TargetPath = $env:CP_AG_EXE
        $l.Arguments = ''
        $l.WorkingDirectory = Split-Path $env:CP_AG_EXE
        $l.IconLocation = $env:CP_AG_EXE + ',0'
        $l.Description = 'Antigravity'
        $l.Save()
      } else {
        Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
      }
    }
  }
}
""", CP_EXE=str(EXE), CP_AG_EXE=str(ag_exe or ""), CP_ON="1" if on else "0")
    if result.returncode:
        raise OSError("не удалось настроить ярлык Antigravity")


def google_shortcuts_bound():
    """True when the Google protected browser shortcut and Antigravity shortcuts match our binding."""
    if not is_installed_copy():
        return True
    import antigravity
    from protected_browser import GOOGLE_SHORTCUT
    ag_exe = antigravity.find_antigravity()
    result = _shell(r"""
$w = New-Object -ComObject WScript.Shell
$gb = Join-Path ([Environment]::GetFolderPath('Programs')) $env:CP_GB
if (-not (Test-Path -LiteralPath $gb)) { 'no'; exit 0 }
$lg = $w.CreateShortcut($gb)
if ($lg.TargetPath -ine $env:CP_EXE -or $lg.Arguments -ne '--google-browser') { 'no'; exit 0 }
if ($env:CP_AG_EXE) {
  foreach ($dir in [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop')) {
    $p = Join-Path $dir 'Antigravity.lnk'
    if (-not (Test-Path -LiteralPath $p)) {
      if ($dir -eq [Environment]::GetFolderPath('Desktop')) { continue }
      'no'; exit 0
    }
    $l = $w.CreateShortcut($p)
    # An unrelated user shortcut is not one of our bindings.
    if ($dir -eq [Environment]::GetFolderPath('Desktop') -and $l.TargetPath -ine $env:CP_AG_EXE -and $l.TargetPath -ine $env:CP_EXE) { continue }
    if ($l.TargetPath -ine $env:CP_EXE -or $l.Arguments -ne '--antigravity') { 'no'; exit 0 }
  }
}
'yes'
""", CP_EXE=str(EXE), CP_GB=GOOGLE_SHORTCUT, CP_AG_EXE=str(ag_exe or ""))
    return result.returncode == 0 and result.stdout.decode("utf-8", "replace").strip() == "yes"


def register():
    """Shortcuts on the desktop and in Start, and the "Installed apps" entry."""
    if not is_installed_copy():
        return
    _shell(SHORTCUTS_PS, CP_EXE=str(EXE), CP_NAME=SHORTCUT_NAME)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
        for name, value in (("DisplayName", APPNAME), ("DisplayVersion", VERSION), ("Publisher", APPNAME),
                            ("UninstallString", '"%s" --uninstall' % EXE), ("DisplayIcon", str(EXE)),
                            ("InstallLocation", str(DATA))):
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
        for name in ("NoModify", "NoRepair"):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, 1)


def needs_guard_upgrade():
    if not is_installed_copy():
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as key:
            return winreg.QueryValueEx(key, "DisplayVersion")[0] != VERSION
    except OSError:
        return True


def refresh_version():
    """After an update over an installed copy: the version Windows shows in "Installed apps"."""
    if not is_installed_copy():
        return
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "DisplayVersion", 0, winreg.REG_SZ, VERSION)
    except OSError:
        pass


def set_autostart(enabled):
    if not is_installed_copy():
        return
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
        if enabled:
            winreg.SetValueEx(k, "ClaudeProxy", 0, winreg.REG_SZ, '"%s" --minimized' % EXE)
        else:
            try:
                winreg.DeleteValue(k, "ClaudeProxy")
            except FileNotFoundError:
                pass


def autostart_enabled():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, "ClaudeProxy")
        return True
    except OSError:
        return False


def remove_google_browser_shortcut():
    from protected_browser import GOOGLE_SHORTCUT
    _managed_shortcut(GOOGLE_SHORTCUT, "--google-browser", False, folders=("Programs",))


def remove_everything():
    """Shortcuts, autostart, the uninstall entry, settings and logs; the program file a few seconds later."""
    set_autostart(False)
    try:
        protected_shortcut(False)
    except OSError:
        pass
    try:
        google_shortcuts(False)
        remove_google_browser_shortcut()
    except OSError:
        pass
    _shell(REMOVE_SHORTCUTS_PS, CP_NAME=SHORTCUT_NAME, CP_EMERGENCY=EMERGENCY_SHORTCUT)
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    except FileNotFoundError:
        pass
    for name in ("config.json", "config.tmp", "proxy.log", "proxy.log.1", "proxy.log.2",
                 "claude-code-env.json", "elevated-result.json", EMERGENCY_NAME,
                 "config.prev.json", "ClaudeProxy.prev.exe", "update.log"):   # left by update_installed.ps1
        try:
            (DATA / name).unlink()
        except FileNotFoundError:
            pass
    if is_installed_copy():
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          "Start-Sleep -Seconds 3; Remove-Item -LiteralPath $env:CP_EXE -Force -ErrorAction SilentlyContinue; "
                          "Remove-Item -LiteralPath $env:CP_DIR -Force -ErrorAction SilentlyContinue"],
                         env=dict(os.environ, CP_EXE=str(EXE), CP_DIR=str(DATA)), creationflags=NO_WINDOW)
