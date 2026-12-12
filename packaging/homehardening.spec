# -*- mode: python ; coding: utf-8 -*-
# PyInstaller onedir spec for the Home Castle PoC.
# Build (from packaging\, in the venv with requirements-dev.txt):   pyinstaller homehardening.spec --noconfirm
# Output: packaging\dist\HomeHardening\HomeHardening.exe   (a folder, not one file: fewer antivirus false positives, faster start)
#
# NOT bundled on purpose: nmap, Npcap (licences; see README), and the model (downloaded on first run, SHA-256 checked).
# llama-server IS bundled if you put the official llama.cpp Windows release files in packaging\vendor\llama\ first.
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent          # repo root
APP = ROOT / "app"
VENDOR_LLAMA = ROOT / "packaging" / "vendor" / "llama"

datas = [
    (str(APP / "ui"), "ui"),
    (str(APP / "config"), "config"),
    (str(APP / "models_manifest.json"), "."),
    (str(APP / "prompts"), "prompts"),
    (str(APP / "schemas"), "schemas"),
]
if VENDOR_LLAMA.is_dir():
    datas.append((str(VENDOR_LLAMA), "llama"))
else:
    print("WARNING: build\\vendor\\llama not found; the build will rely on llama-server being found next to the exe or in config.")

a = Analysis(
    [str(APP / "main.py")],
    pathex=[str(APP)],
    datas=datas,
    hiddenimports=["webview.platforms.edgechromium", "webview.platforms.winforms", "hardware", "select_model", "gpu_free", "psutil",
                   "errors", "settings", "devices", "findings", "netident", "history", "report", "auditlog", "reminder", "single_instance", "chips"],
    excludes=["tkinter", "unittest", "pydoc", "test", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="HomeHardening",
    console=False,          # no black console window
    uac_admin=False,        # the app runs as a normal user; only the optional scan step can ask for elevation
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="HomeHardening")
