"""Friendly error recovery: known failures -> plain message + ONE next step + details to copy. Also the 'Is everything working?' self-check.

Pure functions, no I/O. The raw technical text is never hidden: it is returned as "details" for the Copy details button.
"""
from __future__ import annotations

import datetime as dt
import platform
import re


class PolicyError(Exception):
    """A request was refused by policy. The message is safe to show to the user."""


CATALOG: dict[str, dict] = {
    "model_oom": {"title": "The helper needs a bit more free memory",
                  "message": "The helper is too big for the free memory on this PC right now. A game or browser is often using some of it.",
                  "next_step": "Close heavy apps or games, or pick a smaller helper, then press Restart."},
    "port_busy": {"title": "The AI helper could not start",
                  "message": "Something else on this PC is already using the spot the AI helper wanted.",
                  "next_step": "Press Restart. If it keeps happening, close other copies of this app and try again."},
    "no_network": {"title": "No home network found",
                   "message": "I could not find an active home connection with a router.",
                   "next_step": "Connect this PC to your home Wi-Fi or cable, then open this app again."},
    "wrong_network": {"title": "This does not look like your saved home network",
                      "message": "Home Castle stays locked to your home network, so it only looks at the network you saved as home.",
                      "next_step": "If you are at home, check you are on your usual Wi-Fi. If you moved or changed routers, use This is my home network now."},
    "vpn_active": {"title": "Please pause your VPN",
                   "message": "Please pause your VPN while checking your home network. With a VPN on, home devices may be hidden.",
                   "next_step": "Pause the VPN, then confirm your home network again."},
    "out_of_scope": {"title": "This doesn't look like a private home network",
                     "message": "This doesn't look like a private home network. Home Castle only looks at your own home Wi-Fi or cable, never the internet or someone else's network.",
                     "next_step": "Connect to your home Wi-Fi or cable, then try again. No look-around was started."},
    "model_missing": {"title": "The AI helper is not downloaded yet",
                      "message": "The AI helper file has not been downloaded.",
                      "next_step": "Use the Helper setup card, then approve the download."},
    "model_hash": {"title": "The helper file failed its safety check",
                   "message": "The helper file did not look right, so the app will not use it.",
                   "next_step": "Delete the file in the helpers folder and approve the download again."},
    "disk_full": {"title": "A bit more storage space is needed",
                  "message": "Your computer needs a bit more free storage space to download the helper.",
                  "next_step": "Free up some storage space, or pick a smaller helper, then approve the download again."},
    "llama_missing": {"title": "The AI helper program is missing",
                      "message": "The app could not find the helper program next to it.",
                      "next_step": "Press Practice offline (no download) on the Helper setup card, or install the helper program and open the app again."},
    "no_webview2": {"title": "The window helper is missing",
                    "message": "Windows needs a Microsoft window helper to show this app. Windows 11 usually already has it.",
                    "next_step": "Install the Microsoft window helper from Microsoft, then start Home Castle again.",
                    "link": "https://developer.microsoft.com/microsoft-edge/webview2/"},
    "uac_declined": {"title": "Administrator permission was not given",
                     "message": "Windows asked for permission and it was not granted, so nothing ran.",
                     "next_step": "Try again without ticking Run as administrator, or approve the Windows prompt."},
    "scan_failed": {"title": "The look around did not finish",
                    "message": "Home Castle stopped before it finished looking at your home network.",
                    "next_step": "Press Next step and Approve again. If it repeats, press Copy details and include it in your feedback."},
    "model_not_ready": {"title": "The AI helper is not ready",
                        "message": "The AI helper is still loading, resting, or not set up.",
                        "next_step": "Wait a moment, or press Restart. The Next step button works without the helper."},
    "scan_cancelled": {"title": "Scan cancelled", "message": "You stopped the scan. Nothing on your devices was changed.",
                       "next_step": "Press Next step to start it again whenever you like."},
    "unknown": {"title": "Something went wrong", "message": "An unexpected problem happened. Nothing on your devices was changed.",
                "next_step": "Press Copy details and include it in your feedback."},
}

PATTERNS: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I), c) for p, c in [
    (r"out of memory|cudamalloc|cuda error|failed to allocate|bad_alloc|\boom\b", "model_oom"),
    (r"address already in use|winerror 10048|port \d+ .*in use|only one usage of each socket", "port_busy"),
    (r"no home network was found|no active network|no network adapter|network is unreachable", "no_network"),
    (r"saved home network|different network|not your home network|stays locked to your home network", "wrong_network"),
    (r"vpn", "vpn_active"),
    (r"doesn't look like a private home network|private rfc1918|not inside private|public addresses|is outside|not your confirmed home network|pick one of the home connections", "out_of_scope"),
    (r"not enough free disk|free storage space", "disk_full"),
    (r"sha-256|checksum|fingerprint|safety check", "model_hash"),
    (r"llama-server not found", "llama_missing"),
    (r"webview2", "no_webview2"),
    (r"administrator permission was not granted", "uac_declined"),
    (r"look around did not finish|scan did not finish|scanner stopped", "scan_failed"),
    (r"not downloaded|model file is missing|no model chosen", "model_missing"),
    (r"model is not ready|model not ready", "model_not_ready"),
    (r"cancel", "scan_cancelled"),
]]


def classify(text) -> str:
    t = str(text or "")
    for rx, code in PATTERNS:
        if rx.search(t):
            return code
    return "unknown"


_APP_VERSION = ""
_RUNTIME_INFO = ""


def set_app_version(version: str) -> None:
    global _APP_VERSION
    _APP_VERSION = str(version or "")


def set_runtime_info(text: str) -> None:
    """Pinned model id and sampling settings for copied error reports."""
    global _RUNTIME_INFO
    _RUNTIME_INFO = str(text or "")


def current_runtime_info() -> str:
    return _RUNTIME_INFO


def current_app_version() -> str:
    """Release version for copied error reports. Prefer the already-loaded entry module so a frozen exe is not imported twice."""
    if _APP_VERSION:
        return _APP_VERSION
    import sys
    for name in ("main", "__main__"):
        mod = sys.modules.get(name)
        ver = getattr(mod, "APP_VERSION", None) if mod is not None else None
        if ver:
            return str(ver)
    try:
        from pathlib import Path
        text = Path(__file__).with_name("main.py").read_text(encoding="utf-8")
        match = re.search(r'^APP_VERSION\s*=\s*"([^"]+)"', text, re.M)
        if match:
            return match.group(1)
    except OSError:
        pass
    return "unknown"


def details_text(code: str, raw: str, app_version: str | None = None) -> str:
    """What the Copy details button copies. No tokens, no scan data, no MAC addresses."""
    raw = re.sub(r"(?i)\b([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}\b", r"\1:xx:xx:xx", str(raw or ""))
    ver = app_version if app_version is not None else current_app_version()
    lines = [f"Home Castle {ver}", f"time: {dt.datetime.now().astimezone().isoformat(timespec='seconds')}",
             f"system: {platform.system()} {platform.release()}", f"code: {code}", f"message: {raw[:800]}"]
    if _RUNTIME_INFO:
        lines.append("helper: " + _RUNTIME_INFO[:400])
    return "\n".join(lines)


def friendly(err, code: str | None = None) -> dict:
    raw = str(err)
    code = code or classify(raw)
    c = CATALOG.get(code, CATALOG["unknown"])
    return {"code": code, "title": c["title"], "message": c["message"], "next_step": c["next_step"], "link": c.get("link"), "details": details_text(code, raw)}


# ---------- 'Is everything working?' ----------

def self_check(f: dict) -> dict:
    """f = facts gathered by the backend. Each row: ok | warn | bad, with a plain next step."""
    rows = []

    def add(id_, level, label, ok_text, code=None, detail=""):
        c = CATALOG.get(code, {}) if code else {}
        rows.append({"id": id_, "level": level, "label": label, "plain": ok_text if level == "ok" else c.get("message", ok_text),
                     "next_step": None if level == "ok" else c.get("next_step", ""), "link": c.get("link"), "detail": detail})

    add("scanner", "ok", "Home network finder", "Built in. Nothing extra to install.")
    st = f.get("model_state")
    lvl = "ok" if st == "ready" else ("warn" if st in ("starting", "unloaded", "needs_setup", "model_missing") else "bad")
    code = {"model_missing": "model_missing", "needs_setup": "model_missing"}.get(st) or classify(f.get("model_message")) if lvl != "ok" else None
    if code == "unknown":
        code = "model_not_ready"
    add("model", lvl, "AI helper", "Ready.", code, str(f.get("model_message") or ""))
    add("network", "ok" if f.get("subnets_found") else "bad", "Home network found", "Found.", "no_network")
    h = f.get("home_status")
    add("home", "bad" if h in ("mismatch", "unknown") else ("ok" if h in ("match", "unsaved", None) else "warn"), "Same network as your saved home", "Matches (or not saved yet).", "wrong_network")
    vpn = f.get("vpn")
    if vpn is None:
        add("vpn", "bad", "No VPN in the way", "No VPN detected.", "vpn_active", "VPN check failed")
    else:
        add("vpn", "bad" if vpn else "ok", "No VPN in the way", "No VPN detected.", "vpn_active", ", ".join(vpn or []))
    free = f.get("disk_free_gb")
    add("disk", "ok" if free is None or free >= 2 else "bad", "Free storage space", "Enough space.", "disk_full", f"{free} GB free" if free is not None else "")
    add("data", "ok" if f.get("data_writable", True) else "bad", "Can save results", "Results can be saved on this PC.", "unknown")
    add("local_only", "ok" if f.get("loopback_only", True) else "bad", "App only talks to this PC", "This app only talks to this computer.", "unknown")
    if f.get("webview2") is True:
        add("webview2", "ok", "Window helper", "Found.")
    elif f.get("webview2") is False:
        add("webview2", "bad", "Window helper", "Found.", "no_webview2")
    worst = "bad" if any(r["level"] == "bad" for r in rows) else ("warn" if any(r["level"] == "warn" for r in rows) else "ok")
    summary = {"ok": "Everything looks good.", "warn": "Works, with a few things you may want to fix.", "bad": "Something needs fixing before you can scan."}[worst]
    first = next((r for r in rows if r["level"] == "bad"), None) or next((r for r in rows if r["level"] == "warn"), None)
    return {"overall": worst, "summary": summary, "rows": rows, "first_fix": first["next_step"] if first else None}
