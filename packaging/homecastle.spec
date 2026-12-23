# -*- mode: python ; coding: utf-8 -*-
# PyInstaller onedir spec for Home Castle.
# Build (from packaging\, in the venv with requirements-dev.txt):   pyinstaller homecastle.spec --noconfirm
# Output: packaging\dist\HomeCastle\HomeCastle.exe
#
# NOT bundled on purpose: the model (downloaded on first run, SHA-256 checked). Discovery is built in.
# llama-server IS bundled if you put the official llama.cpp Windows release files in packaging\vendor\llama\ first.
from pathlib import Path

from PyInstaller.utils.hooks import collect_dynamic_libs, collect_submodules

ROOT = Path(SPECPATH).resolve().parent          # repo root
APP = ROOT / "app"
VENDOR_LLAMA = ROOT / "packaging" / "vendor" / "llama"

datas = [
    (str(APP / "ui"), "ui"),
    (str(APP / "config"), "config"),
    (str(APP / "models_manifest.json"), "."),
    (str(APP / "prompts"), "prompts"),
    (str(APP / "schemas"), "schemas"),
    (str(APP / "catalog"), "catalog"),
]
if VENDOR_LLAMA.is_dir():
    datas.append((str(VENDOR_LLAMA), "llama"))
else:
    print("WARNING: packaging\\vendor\\llama not found; the build will rely on llama-server being on PATH or set in config.")

# webview is imported inside main(), so PyInstaller will not see it from the graph alone.
hidden = [
    "webview",
    "webview.platforms.edgechromium",
    "diaglog",
    "webview.platforms.winforms",
    "hardware",
    "select_model",
    "gpu_free",
    "psutil",
    "errors",
    "settings",
    "devices",
    "findings",
    "netident",
    "netinfo",
    "history",
    "report",
    "auditlog",
    "reminder",
    "single_instance",
    "winproc",
    "diaglog",
    "chips",
    "inventory",
    "llm",
    "backend",
    "catalog",
    "hoststate",
    "undo",
    "restore",
    "scoring",
    "baseline",
    "harden",
    "scope",
    "clr",
    "pythonnet",
    "clr_loader",
    "proxy_tools",
]
for pkg in ("webview", "clr_loader", "pythonnet"):
    try:
        hidden += collect_submodules(pkg)
    except Exception as exc:
        print(f"WARNING: could not collect submodules for {pkg}: {exc}")

binaries = []
for pkg in ("pythonnet", "clr_loader", "webview"):
    try:
        binaries += collect_dynamic_libs(pkg)
    except Exception as exc:
        print(f"WARNING: could not collect binaries for {pkg}: {exc}")

a = Analysis(
    [str(APP / "main.py")],
    pathex=[str(APP)],
    binaries=binaries,
    datas=datas,
    hiddenimports=sorted(set(hidden)),
    excludes=["tkinter", "unittest", "pydoc", "test", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="HomeCastle",
    console=False,          # no black console window; --selftest still returns an exit code
    uac_admin=False,        # the app runs as a normal user; only the optional scan step can ask for elevation
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="HomeCastle")
