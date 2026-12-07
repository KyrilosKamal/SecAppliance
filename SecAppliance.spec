# -*- mode: python ; coding: utf-8 -*-
#
# PyInstaller spec for a single-file executable.
#
# `onefile=True` makes the EXE below self-contained (datas and binaries are
# bundled and unpacked to a temporary _MEIPASS directory at runtime), which is
# what the code expects: core/report_generator.py reads config/ and
# reporting/templates/ through sys._MEIPASS.
#
# A COLLECT step is intentionally absent: COLLECT belongs to onedir builds and
# cannot be combined with onefile=True. If you ever want an onedir build
# instead, drop `onefile=True` from EXE and re-add a COLLECT block.

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[('config', 'config'), ('reporting/templates', 'reporting/templates')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='SecAppliance',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    onefile=True,
)
