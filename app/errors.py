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
    "no_nmap": {"title": "The scanning tool (nmap) is missing",
                "message": "A full network sweep needs nmap, and it is not installed. You can still approve an address-cache look, which only lists devices this PC has already talked to.",
                "next_step": "Install nmap from the official page, then restart, for a full sweep. Or Approve the address-cache card for a limited list.", "link": "https://nmap.org/download.html"},
    "no_npcap": {"title": "Better scanning driver (Npcap) not installed",
                 "message": "Without Npcap the app can still look around, but it will find fewer devices.",
                 "next_step": "Optional: install Npcap from the official nmap installer, then restart this app.", "link": "https://nmap.org/download.html"},
    "model_oom": {"title": "The local model ran out of memory",
                  "message": "The model is too big for the free memory on this PC right now (often because a game or browser is using the graphics card).",
                  "next_step": "Use the Free up GPU card to close heavy apps, or pick a smaller model in Model setup, then press Restart model."},
    "port_busy": {"title": "The model could not start (port in use)",
                  "message": "Something else on this PC is using the local port the model wanted.",
                  "next_step": "Press Restart model. If it keeps happening, close other copies of this app or Ollama and try again."},
    "no_network": {"title": "No home network found",
                   "message": "I could not find an active network connection with a router.",
                   "next_step": "Connect this PC to your home Wi-Fi or cable, then restart this app."},
    "wrong_network": {"title": "This does not look like your saved home network",
                      "message": "To protect other people's networks, I only scan the network you saved as home.",
                      "next_step": "If you are at home, check you are on your usual Wi-Fi. If you moved or changed routers, use Save this as my home network."},
    "vpn_active": {"title": "A VPN looks active",
                   "message": "With a VPN on, your home devices may be unreachable and results can be incomplete.",
                   "next_step": "Turn the VPN off while you scan, then press Next step again."},
    "out_of_scope": {"title": "That address is not on your home network",
                     "message": "The app only ever looks at private home-network addresses (like 192.168.x.x) and refuses everything else, including the internet.",
                     "next_step": "Nothing to fix: no scan was started. Pick your home network adapter instead."},
    "model_missing": {"title": "The model is not downloaded yet",
                      "message": "The local model file has not been downloaded.",
                      "next_step": "Use the Model setup card, then approve the download."},
    "model_hash": {"title": "The model file failed its safety check",
                   "message": "The file's fingerprint (SHA-256) did not match, so the app refuses to use it.",
                   "next_step": "Delete the file in the models folder and approve the download again."},
    "disk_full": {"title": "Not enough free disk space",
                  "message": "There is not enough room to download the model.",
                  "next_step": "Free up some disk space (or pick a smaller model), then approve the download again."},
    "llama_missing": {"title": "The model engine (llama-server) is missing",
                      "message": "The app could not find llama-server next to it.",
                      "next_step": "Press Practice offline (no download) on the Model setup card, or install llama-server and restart."},
    "no_webview2": {"title": "The app window runtime (WebView2) is missing",
                    "message": "Windows needs Microsoft Edge WebView2 to show this window. Windows 11 usually already has it.",
                    "next_step": "Install the WebView2 Evergreen runtime from Microsoft, then start Home Castle again.",
                    "link": "https://developer.microsoft.com/microsoft-edge/webview2/"},
    "uac_declined": {"title": "Administrator permission was not given",
                     "message": "Windows asked for permission and it was not granted, so nothing ran.",
                     "next_step": "Try again without ticking Run as administrator, or approve the Windows prompt."},
    "nmap_failed": {"title": "The scan did not finish",
                    "message": "The scanning tool stopped before producing results.",
                    "next_step": "Try Next step again. If it repeats, press Copy details and include it in your feedback."},
    "model_not_ready": {"title": "The local model is not ready",
                        "message": "The model is still loading, asleep, or not set up.",
                        "next_step": "Wait a moment, or press Restart model. The Next step button works without the model."},
    "scan_cancelled": {"title": "Scan cancelled", "message": "You stopped the scan. Nothing on your devices was changed.",
                       "next_step": "Press Next step to start it again whenever you like."},
    "unknown": {"title": "Something went wrong", "message": "An unexpected problem happened. Nothing on your devices was changed.",
                "next_step": "Press Copy details and include it in your feedback."},
}

PATTERNS: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I), c) for p, c in [
    (r"nmap is not installed|nmap not found", "no_nmap"),
    (r"out of memory|cudamalloc|cuda error|failed to allocate|bad_alloc|\boom\b", "model_oom"),
    (r"address already in use|winerror 10048|port \d+ .*in use|only one usage of each socket", "port_busy"),
    (r"no active network adapter|no network adapter|network is unreachable", "no_network"),
    (r"saved home network|different network|not your home network", "wrong_network"),
    (r"vpn", "vpn_active"),
    (r"private rfc1918|not inside private|public addresses|is outside|not the confirmed subnet|pick one of the detected", "out_of_scope"),
    (r"not enough free disk", "disk_full"),
    (r"sha-256|checksum|fingerprint", "model_hash"),
    (r"llama-server not found", "llama_missing"),
    (r"webview2", "no_webview2"),
    (r"administrator permission was not granted", "uac_declined"),
    (r"nmap exited with code", "nmap_failed"),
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


def details_text(code: str, raw: str, app_version: str = "poc") -> str:
    """What the Copy details button copies. No tokens, no scan data, no MAC addresses."""
    raw = re.sub(r"(?i)\b([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}\b", r"\1:xx:xx:xx", str(raw or ""))
    return "\n".join([f"Home Castle {app_version}", f"time: {dt.datetime.now().astimezone().isoformat(timespec='seconds')}",
                      f"system: {platform.system()} {platform.release()}", f"code: {code}", f"message: {raw[:800]}"])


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

    add("nmap", "ok" if f.get("nmap") else "bad", "Scanning tool (nmap)", "Found.", "no_nmap", str(f.get("nmap") or ""))
    add("npcap", "ok" if f.get("npcap") else "warn", "Better discovery driver (Npcap)", "Found.", "no_npcap")
    st = f.get("model_state")
    lvl = "ok" if st == "ready" else ("warn" if st in ("starting", "unloaded", "needs_setup", "model_missing") else "bad")
    code = {"model_missing": "model_missing", "needs_setup": "model_missing"}.get(st) or classify(f.get("model_message")) if lvl != "ok" else None
    if code == "unknown":
        code = "model_not_ready"
    add("model", lvl, "Local model", "Ready.", code, str(f.get("model_message") or ""))
    add("network", "ok" if f.get("subnets_found") else "bad", "Home network found", "Found.", "no_network")
    h = f.get("home_status")
    add("home", "bad" if h == "mismatch" else ("ok" if h in ("match", "unsaved", None) else "warn"), "Same network as your saved home", "Matches (or not saved yet).", "wrong_network")
    add("vpn", "warn" if f.get("vpn") else "ok", "No VPN in the way", "No VPN detected.", "vpn_active", ", ".join(f.get("vpn") or []))
    free = f.get("disk_free_gb")
    add("disk", "ok" if free is None or free >= 2 else "bad", "Free disk space", "Enough space.", "disk_full", f"{free} GB free" if free is not None else "")
    add("data", "ok" if f.get("data_writable", True) else "bad", "Can save results", "Results folder is writable.", "unknown")
    add("local_only", "ok" if f.get("loopback_only", True) else "bad", "App only talks to this PC", "Local server is bound to 127.0.0.1 only.", "unknown")
    if f.get("webview2") is True:
        add("webview2", "ok", "App window runtime (WebView2)", "Found.")
    elif f.get("webview2") is False:
        add("webview2", "bad", "App window runtime (WebView2)", "Found.", "no_webview2")
    worst = "bad" if any(r["level"] == "bad" for r in rows) else ("warn" if any(r["level"] == "warn" for r in rows) else "ok")
    summary = {"ok": "Everything looks good.", "warn": "Works, with a few things you may want to fix.", "bad": "Something needs fixing before you can scan."}[worst]
    first = next((r for r in rows if r["level"] == "bad"), None) or next((r for r in rows if r["level"] == "warn"), None)
    return {"overall": worst, "summary": summary, "rows": rows, "first_fix": first["next_step"] if first else None}
