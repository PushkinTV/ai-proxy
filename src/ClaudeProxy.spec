# -*- mode: python ; coding: utf-8 -*-
# Build: build.cmd in the parent folder (one file, no console, no UPX: packed files trip antiviruses).
# CP_PRESET=1 (set by "build.cmd preset") packs preset.dat too: the ready build with the proxy data inside.
import os

from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs

datas = [('icon.ico', '.'), ('emergency_unbind.cmd', '.'), ('client_guard.ps1', '.')] + collect_data_files('customtkinter')
datas.append(('agpatch-win-x64.exe', '.'))
datas.append(('agy_proxy.ps1', '.'))
datas.append(('licenses/CAPSTONE.txt', 'licenses'))
if os.environ.get('CP_PRESET') == '1':
    datas.append(('preset.dat', '.'))

a = Analysis(
    ['app.pyw'],
    pathex=['.'],
    datas=datas,
    binaries=collect_dynamic_libs('capstone'),
    hiddenimports=['pystray._win32', 'PIL.ImageDraw'],
    excludes=['numpy', 'matplotlib', 'pandas', 'scipy', 'IPython', 'pytest', 'unittest.mock'],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='ClaudeProxy',
    icon='icon.ico',
    version='version_info.txt',
    console=False,
    upx=False,
    debug=False,
    strip=False,
)
