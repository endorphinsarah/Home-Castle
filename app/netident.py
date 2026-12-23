"""Which network am I on? Wi-Fi name (SSID), router (gateway) hardware address, VPN adapters, and the saved 'home network'.

Read-only. The Windows commands (netsh, PowerShell Get-NetAdapter) are untested here; the parsers are tested on sample text.
The saved home network is a safety lock: the app refuses to scan a network that does not match it.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

import winproc
from scope import ScopeError, parse_locked_network

IS_WIN = sys.platform == "win32"
VPN_WORDS = re.compile(r"vpn|wireguard|wintun|tap-windows|openvpn|nordlynx|tailscale|zerotier|proton|mullvad|expressvpn|anyconnect|globalprotect|fortinet|pulse secure|surfshark|windscribe", re.I)
WIFI_ALIAS = re.compile(r"wi-?fi|wireless|wlan", re.I)
WIRED_ALIAS = re.compile(r"ethernet|\blan\b|wired", re.I)
SAVED_UNREADABLE = "the saved home network could not be read"


def parse_netsh_ssid(text: str) -> str | None:
    """Parse 'netsh wlan show interfaces'. Only a CONNECTED interface counts. Missing or unreadable State fails closed. 'BSSID' lines are not the SSID."""
    ssid, state = None, None
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(SSID|State)\s*:\s*(.*)$", line)
        if not m:
            continue
        if m.group(1) == "State":
            state = m.group(2).strip().lower()
        elif m.group(1) == "SSID" and state == "connected":
            ssid = m.group(2).strip() or None
    return ssid if state == "connected" else None


def current_ssid(run=winproc.run) -> str | None:
    if not IS_WIN:
        return None
    try:
        out = run(["netsh", "wlan", "show", "interfaces"], capture_output=True, text=True, timeout=10, shell=False).stdout
        return parse_netsh_ssid(out)
    except Exception:
        return None


def vpn_names(adapter_lines: list[str]) -> list[str]:
    return [a.strip() for a in adapter_lines if a and VPN_WORDS.search(a)]


def vpn_active(run=winproc.run) -> list[str] | None:
    """VPN adapter names, [] if none, or None if the check itself failed (unknown)."""
    if not IS_WIN:
        return None
    try:
        ps = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.InterfaceDescription }"
        cp = run(winproc.powershell_argv(ps), capture_output=True, text=True, timeout=15, shell=False)
        if getattr(cp, "returncode", 0):
            raise RuntimeError(f"VPN check exited with code {cp.returncode}")
        return vpn_names((cp.stdout or "").splitlines())
    except Exception as e:
        try:
            import diaglog
            diaglog.exception("vpn_check_failed", e)
        except Exception:
            pass
        return None


def gateway_mac(gateway_ip: str | None, arp_text: str) -> str | None:
    if not gateway_ip:
        return None
    for line in (arp_text or "").splitlines():
        m = re.match(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+\w+", line)
        if m and m.group(1) == gateway_ip:
            return m.group(2).lower().replace("-", ":")
    return None


def is_wifi_alias(alias: str | None) -> bool:
    return bool(WIFI_ALIAS.search(alias or ""))


def is_wired_alias(alias: str | None) -> bool:
    """True only for a clearly wired adapter name. Unknown names are not treated as wired."""
    text = (alias or "").strip()
    if not text or is_wifi_alias(text):
        return False
    return bool(WIRED_ALIAS.search(text))


def plain_connection_label(cand: dict, ssid: str | None = None) -> str:
    """Warm label for the home-network card. Never includes addresses or CIDR."""
    alias = str(cand.get("alias") or "").strip()
    if is_wifi_alias(alias):
        name = (ssid or "").strip()
        return f"Wi-Fi: {name}" if name else "Wi-Fi"
    if not alias or re.search(r"ethernet|lan|wired", alias, re.I):
        extra = "" if (not alias or re.fullmatch(r"ethernet", alias, re.I)) else f" ({alias})"
        return "Wired connection (Ethernet)" if not extra else f"Wired connection{extra}"
    return f"Home connection ({alias})"


def identity(cand: dict, ssid: str | None, arp_text: str) -> dict:
    alias = cand.get("alias")
    # Keep the Wi-Fi name unless the adapter is clearly wired. An unrecognized
    # name must not drop a pinned SSID and skip the home-network check.
    wifi = is_wifi_alias(alias) or (bool(ssid) and not is_wired_alias(alias))
    return {"ssid": ssid if wifi else None, "gateway_ip": cand.get("gateway"), "gateway_mac": gateway_mac(cand.get("gateway"), arp_text), "cidr": cand["cidr"],
            "adapter": alias, "wifi": wifi}


def _saved_lock_ok(d: dict) -> bool:
    """A saved home network must be a private lock with at least one identity pin."""
    cidr = d.get("cidr")
    if not isinstance(cidr, str):
        return False
    try:
        parse_locked_network(cidr)
    except (ScopeError, TypeError, ValueError):
        return False
    return bool(d.get("ssid") or d.get("gateway_ip") or d.get("gateway_mac"))


class HomeNetwork:
    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> dict | None:
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return d if isinstance(d, dict) and _saved_lock_ok(d) else None

    def save(self, ident: dict) -> dict:
        d = {k: ident.get(k) for k in ("ssid", "gateway_ip", "gateway_mac", "cidr", "adapter")}
        d["saved_at"] = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)
        return d

    def check(self, cur: dict) -> dict:
        if not self.path.is_file():
            return {"status": "unsaved", "reasons": [], "saved": None, "current": cur}
        saved = self.load()
        if saved is None:
            return {"status": "unknown", "reasons": [SAVED_UNREADABLE], "saved": None, "current": cur}
        why = []
        unknown = []
        if saved["cidr"] != cur["cidr"]:
            why.append("this connection uses a different home address range than the one you saved")
        if saved.get("gateway_ip"):
            if not cur.get("gateway_ip"):
                unknown.append("the router could not be checked right now")
            elif saved["gateway_ip"] != cur["gateway_ip"]:
                why.append("the router address looks different from the one you saved")
        if saved.get("gateway_mac"):
            if not cur.get("gateway_mac"):
                unknown.append("the router could not be checked right now")
            elif saved["gateway_mac"] != cur["gateway_mac"]:
                why.append("the router looks different from the one you saved")
        if saved.get("ssid"):
            if cur.get("ssid"):
                if saved["ssid"] != cur["ssid"]:
                    why.append(f"you are on the Wi-Fi '{cur['ssid']}' instead of '{saved['ssid']}'")
            elif cur.get("wifi") or not is_wired_alias(cur.get("adapter")):
                unknown.append("the Wi-Fi name could not be checked right now")
        if why:
            return {"status": "mismatch", "reasons": why, "saved": saved, "current": cur}
        if unknown:
            return {"status": "unknown", "reasons": unknown, "saved": saved, "current": cur}
        return {"status": "match", "reasons": [], "saved": saved, "current": cur}


def explain_mismatch(res: dict) -> str:
    saved = res["saved"] or {}
    label = f"Wi-Fi '{saved['ssid']}'" if saved.get("ssid") else "your saved home network"
    if res.get("status") == "unknown":
        return ("Home Castle could not confirm this is " + label + ": " + "; ".join(res.get("reasons") or []) + ". "
                "It stays locked to your home network, so it will not look around until the check succeeds. "
                "Reconnect to your home Wi-Fi or cable, then open the app again.")
    return ("This does not look like " + label + ": " + "; ".join(res["reasons"]) + ". "
            "Home Castle stays locked to your home network, so it will not look around until you are back on it. "
            "If you moved or changed routers, press 'This is my home network now'.")
