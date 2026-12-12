"""Home Hardening PoC - entry point. Double-click (packaged) or: python main.py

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


def data_dir() -> Path:
    if FROZEN and sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "HomeHardening"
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


def notify(text: str, title: str = "Home Hardening") -> None:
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
    notify("It has been a while. Open Home Hardening and run a quick re-check of your home network (it only looks; it changes nothing).")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Home Hardening PoC (read-only Stage 1 inventory)")
    ap.add_argument("--browser", action="store_true", help="open in your default browser instead of the native window (dev)")
    ap.add_argument("--backend", choices=["llamacpp", "ollama", "stub"], help="override the model backend from config")
    ap.add_argument("--nmap", help="path to nmap(.exe)")
    ap.add_argument("--dev-subnet", help="non-Windows dev only: pretend adapter, e.g. 192.168.1.20/24")
    ap.add_argument("--remind", action="store_true", help="show the re-check reminder message and exit (used by the optional scheduled task; never scans)")
    ap.add_argument("--allow-multiple", action="store_true", help="dev only: skip the single-instance lock")
    args = ap.parse_args(argv)
    if args.remind:
        return remind()

    dd = data_dir()
    dd.mkdir(parents=True, exist_ok=True)
    lock = InstanceLock(dd / "app.lock")
    if not args.allow_multiple and not lock.acquire():
        notify("Home Hardening is already open. Look for its window in the taskbar.")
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
    print(f"Home Hardening PoC running on 127.0.0.1:{port} (data folder: {dd})")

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
            except ImportError:
                print("pywebview is not installed (pip install -r requirements.txt). Falling back to your browser.")
                webbrowser.open(url)
                threading.Event().wait()
            else:
                win = webview.create_window("Home Hardening (read-only inventory PoC)", url, width=1100, height=820)
                win.events.closed += shutdown
                webview.start()
    except KeyboardInterrupt:
        pass
    finally:
        shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
