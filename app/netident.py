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

IS_WIN = sys.platform == "win32"
VPN_WORDS = re.compile(r"vpn|wireguard|wintun|tap-windows|openvpn|nordlynx|tailscale|zerotier|proton|mullvad|expressvpn|anyconnect|globalprotect|fortinet|pulse secure|surfshark|windscribe", re.I)
WIFI_ALIAS = re.compile(r"wi-?fi|wireless|wlan", re.I)


def parse_netsh_ssid(text: str) -> str | None:
    """Parse 'netsh wlan show interfaces'. Only a CONNECTED interface counts. 'BSSID' lines are not the SSID."""
    ssid, state = None, None
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(SSID|State)\s*:\s*(.*)$", line)
        if not m:
            continue
        if m.group(1) == "State":
            state = m.group(2).strip().lower()
        elif m.group(1) == "SSID" and state in (None, "connected"):
            ssid = m.group(2).strip() or None
    return ssid if state in (None, "connected") else None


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
        return []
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
    wifi = is_wifi_alias(cand.get("alias"))
    return {"ssid": ssid if wifi else None, "gateway_ip": cand.get("gateway"), "gateway_mac": gateway_mac(cand.get("gateway"), arp_text), "cidr": cand["cidr"],
            "adapter": cand.get("alias"), "wifi": wifi}


class HomeNetwork:
    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> dict | None:
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) and d.get("cidr") else None
        except (OSError, ValueError):
            return None

    def save(self, ident: dict) -> dict:
        d = {k: ident.get(k) for k in ("ssid", "gateway_ip", "gateway_mac", "cidr", "adapter")}
        d["saved_at"] = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)
        return d

    def check(self, cur: dict) -> dict:
        saved = self.load()
        if saved is None:
            return {"status": "unsaved", "reasons": [], "saved": None, "current": cur}
        why = []
        unknown = []
        if saved["cidr"] != cur["cidr"]:
            why.append("this connection uses a different home address range than the one you saved")
        if saved.get("gateway_ip") and cur.get("gateway_ip") and saved["gateway_ip"] != cur["gateway_ip"]:
            why.append("the router address looks different from the one you saved")
        if saved.get("gateway_mac"):
            if not cur.get("gateway_mac"):
                unknown.append("the router could not be checked right now")
            elif saved["gateway_mac"] != cur["gateway_mac"]:
                why.append("the router looks different from the one you saved")
        if saved.get("ssid"):
            if cur.get("wifi") and not cur.get("ssid"):
                unknown.append("the Wi-Fi name could not be checked right now")
            elif cur.get("ssid") and saved["ssid"] != cur["ssid"]:
                why.append(f"you are on the Wi-Fi '{cur['ssid']}' instead of '{saved['ssid']}'")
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
