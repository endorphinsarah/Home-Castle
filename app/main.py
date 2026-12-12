"""Home Castle PoC - entry point. Double-click (packaged) or: python main.py

Opens a native window (pywebview / Edge WebView2) on a local web UI served from 127.0.0.1 on a random port.
Closing the window stops llama-server and the local server.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import secrets
import sys
import threading
import webbrowser
from pathlib import Path

import backend as be
import llm as llmmod
import netinfo
from single_instance import InstanceLock

FROZEN = getattr(sys, "frozen", False)
APP_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
APP_NAME = "Home Castle"
APP_VERSION = "0.1.0-alpha"


def _ensure_stdio() -> None:
    """A windowed PyInstaller exe has no console, so stdout and stderr are None and print() would crash."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def selftest() -> int:
    """Import the app, load config and the model manifest, and exit. No window, no scan, no download."""
    problems: list[str] = []
    for name in ("auditlog", "backend", "chips", "devices", "errors", "findings", "gpu_free", "hardware", "history",
                 "inventory", "llm", "netident", "netinfo", "reminder", "report", "scope", "select_model", "settings",
                 "single_instance", "webview"):
        try:
            __import__(name)
        except Exception as e:
            problems.append(f"import {name}: {e}")
    try:
        cfg = load_config(APP_DIR)
        if "scan" not in cfg or "backend" not in cfg:
            problems.append("config is missing scan or backend")
    except Exception as e:
        problems.append(f"config: {e}")
    try:
        manifest = json.loads((APP_DIR / "models_manifest.json").read_text(encoding="utf-8"))
        if not manifest.get("models"):
            problems.append("models_manifest.json has no models")
        else:
            import hardware
            import select_model
            hw = hardware.detect(APP_DIR)
            sel = select_model.select(manifest, hw.get("best_gpu"), (hw.get("ram") or {}).get("total_mb"), hw.get("free_disk_bytes"))
            if "mode" not in sel:
                problems.append("model selection returned no mode")
    except Exception as e:
        problems.append(f"manifest: {e}")
    try:
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
    except Exception as e:
        problems.append(f"loopback bind: {e}")
    text = f"{APP_NAME} {APP_VERSION} selftest ok\n" if not problems else f"{APP_NAME} {APP_VERSION} selftest failed\n" + "\n".join(problems) + "\n"
    try:
        Path("selftest.log").write_text(text, encoding="utf-8")
    except OSError:
        pass
    print(text, end="")
    return 0 if not problems else 1


def data_dir() -> Path:
    if FROZEN and sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "HomeCastle"
    return Path(__file__).resolve().parent.parent  # dev: repo root  (runs/ models/ results/ logs/ live here, all git-ignored)


def deep_merge(a: dict, b: dict) -> dict:
    out = copy.deepcopy(a)
    for k, v in b.items():
        out[k] = deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(dd: Path) -> dict:
    cfg = json.loads((APP_DIR / "config" / "app.defaults.json").read_text(encoding="utf-8"))
    user = dd / "config.json"
    if user.is_file():
        cfg = deep_merge(cfg, json.loads(user.read_text(encoding="utf-8")))
    return cfg


def notify(text: str, title: str = "Home Castle") -> None:
    """Small native message box on Windows; plain print elsewhere."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, text, title, 0x40)
            return
        except Exception:
            pass
    print(f"{title}: {text}")


def remind() -> int:
    notify("It has been a while. Open Home Castle and run a quick re-check of your home network (it only looks; it changes nothing).")
    return 0


def main(argv=None) -> int:
    _ensure_stdio()
    ap = argparse.ArgumentParser(description="Home Castle (read-only Stage 1 inventory)")
    ap.add_argument("--version", action="store_true", help="print the version and exit")
    ap.add_argument("--selftest", action="store_true", help="import the app, load config and the model manifest, then exit")
    ap.add_argument("--browser", action="store_true", help="open in your default browser instead of the native window (dev)")
    ap.add_argument("--backend", choices=["llamacpp", "ollama", "stub"], help="override the model backend from config (stub = practice mode, no download)")
    ap.add_argument("--nmap", help="path to nmap(.exe)")
    ap.add_argument("--dev-subnet", help="non-Windows dev only: pretend adapter, e.g. 192.168.1.20/24")
    ap.add_argument("--remind", action="store_true", help="show the re-check reminder message and exit (used by the optional scheduled task; never scans)")
    ap.add_argument("--allow-multiple", action="store_true", help="dev only: skip the single-instance lock")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.version:
        print(f"{APP_NAME} {APP_VERSION}")
        return 0
    if args.remind:
        return remind()

    dd = data_dir()
    dd.mkdir(parents=True, exist_ok=True)
    lock = InstanceLock(dd / "app.lock")
    if not args.allow_multiple and not lock.acquire():
        notify("Home Castle is already open. Look for its window in the taskbar.")
        return 2
    cfg = load_config(dd)
    if args.backend:
        cfg["backend"] = args.backend
    if args.nmap:
        cfg["scan"]["nmap_path"] = args.nmap
    os.environ["DO_NOT_TRACK"] = "1"

    mgr = llmmod.LLMManager(cfg, APP_DIR, dd)
    subnets = None
    if args.dev_subnet and sys.platform != "win32":
        import ipaddress
        i = ipaddress.ip_interface(args.dev_subnet)
        subnets = [{"index": 0, "alias": "dev-fake", "ip": str(i.ip), "prefix": i.network.prefixlen, "gateway": None, "cidr": str(i.network)}]
    b = be.Backend(cfg, dd, mgr, APP_DIR, subnets=subnets)
    token = secrets.token_urlsafe(32)
    server = be.make_server(b, token, APP_DIR / "ui")
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=mgr.init, daemon=True).start()
    url = f"http://127.0.0.1:{port}/#t={token}"
    print(f"{APP_NAME} {APP_VERSION} running on 127.0.0.1:{port} (data folder: {dd})")

    def shutdown():
        try:
            mgr.stop()
        finally:
            lock.release()
            server.shutdown()

    try:
        if args.browser:
            webbrowser.open(url)
            print("Opened in your browser. Press Ctrl+C here to stop.")
            threading.Event().wait()
        else:
            try:
                import webview
                win = webview.create_window(APP_NAME, url, width=1100, height=820)
                win.events.closed += shutdown
                webview.start()
            except ImportError:
                notify("The window library is missing, so Home Castle will open in your browser. Install the app requirements and try again.")
                webbrowser.open(url)
                threading.Event().wait()
            except Exception as e:
                missing = netinfo.webview2_present() is False
                hint = ("Microsoft Edge WebView2 was not found or could not start. Install it from "
                        "https://developer.microsoft.com/microsoft-edge/webview2/ and start Home Castle again. ") if missing or "webview" in str(e).lower() else ""
                notify(hint + "The window could not open, so Home Castle will try your browser instead.\n\n" + str(e)[:400])
                try:
                    webbrowser.open(url)
                    threading.Event().wait()
                except Exception:
                    return 1
    except KeyboardInterrupt:
        pass
    finally:
        shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
