"""Home Castle PoC - entry point. Double-click (packaged) or: python main.py

Opens a native window (pywebview / Edge WebView2) on a local web UI served from 127.0.0.1 on a random port.
Closing the window stops llama-server and the local server.
"""
from __future__ import annotations

import argparse
import copy
import http.client
import json
import os
import platform
import secrets
import sys
import threading
import webbrowser
from pathlib import Path

import backend as be
import diaglog
import errors as errmod
import hardware
import llm as llmmod
import netinfo
from single_instance import InstanceLock

FROZEN = getattr(sys, "frozen", False)
APP_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
APP_NAME = "Home Castle"
APP_MUTEX_NAME = "HomeCastleAppMutex"
_APP_MUTEX = None
# Permanent releases are X.Y.Z with a single-digit patch (0..9) and no -alpha suffix.
# Each new release increments the patch by 1; after 0.1.9 the next version is 0.2.0.
APP_VERSION = "0.1.9"
errmod.set_app_version(APP_VERSION)
UI_ASSETS = ("index.html", "app.js", "boot.js", "style.css")


def hold_app_mutex() -> None:
    """Keep a named Windows mutex so the installer/uninstaller can see that Home Castle is running."""
    global _APP_MUTEX
    if sys.platform != "win32" or _APP_MUTEX is not None:
        return
    try:
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        handle = kernel32.CreateMutexW(None, False, APP_MUTEX_NAME)
        if handle:
            _APP_MUTEX = handle
            diaglog.log("INFO", "app_mutex_held", name=APP_MUTEX_NAME)
        else:
            diaglog.log("WARN", "app_mutex_failed", error=ctypes.get_last_error())
    except Exception as e:
        diaglog.exception("app_mutex_failed", e)


def _ensure_stdio() -> None:
    """A windowed PyInstaller exe has no console, so stdout and stderr are None and print() would crash."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def data_dir() -> Path:
    if FROZEN and sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "HomeCastle"
    return Path(__file__).resolve().parent.parent  # dev: repo root  (runs/ models/ results/ logs/ live here, all git-ignored)


def _asset_report() -> list[str]:
    missing = []
    ui = APP_DIR / "ui"
    for name in UI_ASSETS:
        p = ui / name
        if not p.is_file():
            missing.append(str(p))
            diaglog.log("ERROR", "missing_asset", file=str(p))
        else:
            diaglog.log("INFO", "asset_ok", file=str(p), bytes=p.stat().st_size)
    return missing


def _log_startup(dd: Path) -> None:
    diaglog.install_excepthooks()
    diaglog.log("INFO", "startup", version=APP_VERSION, frozen=FROZEN, python=sys.version.split()[0],
                os=f"{platform.system()} {platform.release()} {platform.version()}",
                meipass=str(getattr(sys, "_MEIPASS", "")), app_dir=str(APP_DIR), data_dir=str(dd),
                executable=sys.executable)
    w2 = netinfo.webview2_status()
    diaglog.log("INFO", "webview2_check", present=w2.get("present"), keys=json.dumps(w2.get("keys") or [])[:1500],
                error=w2.get("error"))
    for mod in ("pythonnet", "clr", "clr_loader"):
        try:
            __import__(mod)
            diaglog.log("INFO", "import_ok", module=mod)
        except Exception as e:
            diaglog.log("WARN" if sys.platform != "win32" else "ERROR", "import_failed", module=mod, error=str(e)[:300])
    try:
        free = hardware.free_disk_bytes(dd)
        diaglog.log("INFO", "disk_free", bytes=free)
        if free is not None and free < 2 * 2**30:
            diaglog.log("WARN", "low_disk_space", bytes=free)
    except Exception as e:
        diaglog.exception("disk_check_failed", e)
    _asset_report()


def _http_get(port: int, path: str, token: str | None = None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Host": f"127.0.0.1:{port}"}
    if token:
        headers["X-HH-Token"] = token
    c.request("GET", path, headers=headers)
    r = c.getresponse()
    body = r.read()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, body


def selftest() -> int:
    """Import the app, load config and the model manifest, serve UI+API once, and exit. No window, no scan, no download."""
    problems: list[str] = []
    dd = data_dir()
    try:
        dd.mkdir(parents=True, exist_ok=True)
        diaglog.init(dd)
        _log_startup(dd)
    except Exception as e:
        problems.append(f"log/data dir: {e}")
    for name in ("auditlog", "backend", "baseline", "catalog", "chips", "devices", "diaglog", "errors", "findings", "gpu_free", "harden",
                 "hardware", "history", "hoststate", "inventory", "llm", "netident", "netinfo", "reminder", "report", "restore",
                 "scanner", "scope", "scoring", "select_model", "settings", "single_instance", "undo", "webview", "winproc"):
        try:
            __import__(name)
        except Exception as e:
            problems.append(f"import {name}: {e}")
            diaglog.log("ERROR", "selftest_import", module=name, error=str(e)[:300])
    try:
        cfg = load_config(APP_DIR)
        if "scan" not in cfg or "backend" not in cfg:
            problems.append("config is missing scan or backend")
    except Exception as e:
        problems.append(f"config: {e}")
        cfg = {"scan": {}, "backend": "stub"}
    try:
        manifest = json.loads((APP_DIR / "models_manifest.json").read_text(encoding="utf-8"))
        if not manifest.get("models"):
            problems.append("models_manifest.json has no models")
        else:
            import select_model
            hw = hardware.detect(APP_DIR)
            sel = select_model.select(manifest, hw.get("best_gpu"), (hw.get("ram") or {}).get("total_mb"), hw.get("free_disk_bytes"))
            if "mode" not in sel:
                problems.append("model selection returned no mode")
    except Exception as e:
        problems.append(f"manifest: {e}")
    missing = [n for n in UI_ASSETS if not (APP_DIR / "ui" / n).is_file()]
    if missing:
        problems.append("missing UI assets: " + ", ".join(missing))
    html = (APP_DIR / "ui" / "index.html").read_text(encoding="utf-8") if (APP_DIR / "ui" / "index.html").is_file() else ""
    if "<\\/script>" in html or "</script>" not in html:
        problems.append("index.html script tags are not closed correctly")
    if FROZEN and sys.platform == "win32":
        roots = [APP_DIR, Path(sys.executable).resolve().parent, Path(sys.executable).resolve().parent / "_internal"]
        found = []
        for root in roots:
            if root.is_dir():
                found += [str(p) for p in root.rglob("*WebView2*")]
                found += [str(p) for p in root.rglob("WebView2Loader.dll")]
        diaglog.log("INFO", "webview2_bundle", files=";".join(sorted(set(found)))[:1500] or "NONE")
        if not any(Path(p).name.lower() == "webview2loader.dll" for p in found):
            problems.append("WebView2Loader.dll is not bundled")
        try:
            import webview.platforms.edgechromium  # noqa: F401
            diaglog.log("INFO", "edgechromium_import_ok")
        except Exception as e:
            problems.append(f"edgechromium import: {e}")
            diaglog.exception("edgechromium_import_failed", e)
    srv = None
    try:
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
        mgr = llmmod.LLMManager({**cfg, "backend": "stub"}, APP_DIR, dd)
        b = be.Backend(cfg, dd, mgr, APP_DIR, subnets=[])
        token = secrets.token_urlsafe(32)
        srv = be.make_server(b, token, APP_DIR / "ui")
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        checks = [("/", "text/html"), ("/app.js", "application/javascript"), ("/boot.js", "application/javascript"),
                  ("/style.css", "text/css")]
        for path, expect in checks:
            st, h, body = _http_get(port, path)
            ctype = h.get("content-type", "")
            if st != 200 or expect not in ctype or not body:
                problems.append(f"{path} -> {st} {ctype}")
        st, h, body = _http_get(port, "/api/state", token)
        if st != 200:
            problems.append(f"/api/state -> {st}")
        else:
            json.loads(body.decode("utf-8"))
        st, _, _ = _http_get(port, "/api/state")
        if st != 401:
            problems.append(f"/api/state without token -> {st}")
    except Exception as e:
        problems.append(f"http selftest: {e}")
        diaglog.exception("selftest_http_failed", e)
    finally:
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
    text = f"{APP_NAME} {APP_VERSION} selftest ok\n" if not problems else f"{APP_NAME} {APP_VERSION} selftest failed\n" + "\n".join(problems) + "\n"
    try:
        Path("selftest.log").write_text(text, encoding="utf-8")
    except OSError:
        pass
    diaglog.log("INFO" if not problems else "ERROR", "selftest_done", problems="; ".join(problems) or "none")
    print(text, end="")
    return 0 if not problems else 1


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


def _open_browser(url: str, reason: str) -> None:
    diaglog.log("WARN", "browser_fallback", reason=reason, url=url.split("#", 1)[0])
    opened = webbrowser.open(url)
    diaglog.log("INFO", "browser_open_result", opened=bool(opened))


def _start_window(url: str) -> None:
    """Require Edge WebView2 on Windows. Never fall back to MSHTML/IE11."""
    import webview
    gui = None
    if sys.platform == "win32":
        os.environ["PYWEBVIEW_GUI"] = "edgechromium"
        gui = "edgechromium"
        try:
            import clr  # noqa: F401
            import webview.platforms.edgechromium as edge
            diaglog.log("INFO", "edgechromium_ready", module=getattr(edge, "__file__", "webview.platforms.edgechromium"))
        except Exception as e:
            diaglog.exception("edgechromium_import_failed", e)
            diaglog.log("ERROR", "mshtml_fallback_blocked", reason="pythonnet/clr or edgechromium import failed")
            raise RuntimeError("Edge WebView2 could not start (pythonnet/edgechromium missing).") from e
    diaglog.log("INFO", "webview_backend_selected", gui=gui or "default")
    win = webview.create_window(APP_NAME, url, width=1100, height=820)
    if gui:
        webview.start(gui=gui)
    else:
        webview.start()
    diaglog.log("INFO", "webview_closed")
    return win


def main(argv=None) -> int:
    _ensure_stdio()
    ap = argparse.ArgumentParser(description="Home Castle (read-only Stage 1 inventory)")
    ap.add_argument("--version", action="store_true", help="print the version and exit")
    ap.add_argument("--selftest", action="store_true", help="import the app, load config and the model manifest, then exit")
    ap.add_argument("--browser", action="store_true", help="open in your default browser instead of the native window (dev)")
    ap.add_argument("--backend", choices=["llamacpp", "ollama", "stub"], help="override the model backend from config (stub = practice mode, no download)")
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

    try:
        dd = data_dir()
        dd.mkdir(parents=True, exist_ok=True)
        diaglog.init(dd)
        _log_startup(dd)
    except Exception as e:
        notify("Home Castle could not write to its data folder.\n\n" + str(e)[:400])
        return 1

    lock = InstanceLock(dd / "app.lock")
    skip_lock = bool(args.allow_multiple) and not FROZEN
    if args.allow_multiple and FROZEN:
        diaglog.log("WARN", "allow_multiple_ignored_in_frozen_build")
    if not skip_lock and not lock.acquire():
        holder = lock.holder_pid()
        alive = lock.holder_alive()
        diaglog.log("WARN", "single_instance_conflict", holder_pid=holder, holder_alive=alive,
                    stale=bool(holder) and not alive)
        notify("Home Castle is already open. Look for its window in the taskbar.")
        return 2
    diaglog.log("INFO", "single_instance_acquired", pid=os.getpid())
    hold_app_mutex()
    try:
        cfg = load_config(dd)
    except Exception as e:
        diaglog.exception("config_load_failed", e)
        notify("Home Castle could not load its settings.\n\n" + str(e)[:400])
        return 1
    if args.backend:
        cfg["backend"] = args.backend
    os.environ["DO_NOT_TRACK"] = "1"

    mgr = llmmod.LLMManager(cfg, APP_DIR, dd)
    subnets = None
    if args.dev_subnet and sys.platform != "win32":
        import ipaddress
        i = ipaddress.ip_interface(args.dev_subnet)
        subnets = [{"index": 0, "alias": "dev-fake", "ip": str(i.ip), "prefix": i.network.prefixlen, "gateway": None, "cidr": str(i.network)}]
    try:
        b = be.Backend(cfg, dd, mgr, APP_DIR, subnets=subnets)
        token = secrets.token_urlsafe(32)
        server = be.make_server(b, token, APP_DIR / "ui")
    except Exception as e:
        diaglog.exception("server_start_failed", e)
        notify("Home Castle could not start its local server.\n\n" + str(e)[:400])
        lock.release()
        return 1
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=mgr.init, daemon=True).start()
    url = f"http://127.0.0.1:{port}/#t={token}"
    diaglog.log("INFO", "server_ready", url=f"http://127.0.0.1:{port}/", port=port)
    print(f"{APP_NAME} {APP_VERSION} running on 127.0.0.1:{port} (data folder: {dd})")

    def shutdown():
        diaglog.log("INFO", "shutdown")
        try:
            mgr.stop()
        finally:
            lock.release()
            server.shutdown()

    try:
        if args.browser:
            _open_browser(url, "started with --browser")
            print("Opened in your browser. Press Ctrl+C here to stop.")
            threading.Event().wait()
        else:
            try:
                _start_window(url)
            except ImportError as e:
                diaglog.exception("webview_missing", e)
                notify("The window library is missing, so Home Castle will open in your browser. Install the app requirements and try again.")
                _open_browser(url, "webview import missing")
                threading.Event().wait()
            except Exception as e:
                missing = netinfo.webview2_present() is False
                diaglog.exception("webview_start_failed", e)
                diaglog.log("ERROR", "mshtml_fallback_blocked", reason=str(e)[:300], webview2_present=not missing)
                hint = ("Microsoft Edge WebView2 was not found or could not start. Install it from "
                        "https://developer.microsoft.com/microsoft-edge/webview2/ and start Home Castle again. ") if missing or "webview" in str(e).lower() else ""
                notify(hint + "The window could not open, so Home Castle will try your browser instead.\n\n" + str(e)[:400])
                try:
                    _open_browser(url, "webview start failed: " + str(e)[:200])
                    threading.Event().wait()
                except Exception as e2:
                    diaglog.exception("browser_fallback_failed", e2)
                    return 1
    except KeyboardInterrupt:
        pass
    finally:
        shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
