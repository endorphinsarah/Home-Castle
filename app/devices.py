"""Persistent device nicknames and type icons.

Key = MAC address when we have one; otherwise 'ip|vendor' (weaker: the IP can change). Stored in <data>/devices.json.
Phones often use a random (private) MAC per network, so they can look 'new' after reconnecting; we flag that.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import threading
from pathlib import Path

import inventory as inv

ICONS = {"router": "\U0001F310", "camera": "\U0001F4F7", "printer": "\U0001F5A8", "tv": "\U0001F4FA", "phone": "\U0001F4F1", "computer": "\U0001F4BB",
         "this_pc": "\U0001F5A5", "nas": "\U0001F5C4", "speaker": "\U0001F50A", "game_console": "\U0001F3AE", "iot": "\U0001F50C", "unknown": "\u2753"}
TYPES = tuple(ICONS)
TYPE_LABELS = {"router": "Router", "camera": "Camera", "printer": "Printer", "tv": "TV", "phone": "Phone", "computer": "Computer", "this_pc": "This PC",
               "nas": "Storage", "speaker": "Speaker", "game_console": "Game console", "iot": "Smart device", "unknown": "Unknown device"}
MAX_DEVICES = 2000

_VENDOR_HINTS = [(r"hikvision|dahua|reolink|axis comm|arlo|wyze|ring|amcrest|eufy|nest", "camera"),
                 (r"hewlett|hp inc|canon|epson|brother|xerox|lexmark|kyocera|ricoh", "printer"),
                 (r"samsung electronics|lg elec|sony|roku|vizio|tcl|hisense|amazon tech", "tv"),
                 (r"apple|google|oneplus|xiaomi|huawei|motorola", "phone"),
                 (r"synology|qnap|western digital|seagate|buffalo", "nas"),
                 (r"sonos|bose|harman|denon|yamaha", "speaker"),
                 (r"nintendo|microsoft.*xbox|valve", "game_console"),
                 (r"netgear|tp-link|asus|linksys|ubiquiti|d-link|arris|cisco|eero|zyxel|mikrotik|technicolor|sagemcom|actiontec|belkin", "router"),
                 (r"espressif|tuya|shelly|sonoff|philips lighting|signify|ecobee|honeywell|belkin wemo", "iot"),
                 (r"intel|dell|lenovo|acer|micro-star|gigabyte|realtek|asrock|giga-byte", "computer")]


def device_key(d: dict) -> str:
    if d.get("mac"):
        return "mac:" + str(d["mac"]).lower()
    return "ip:" + str(d.get("ip")) + "|" + (str(d.get("vendor") or "").lower())


def is_private_mac(mac) -> bool:
    try:
        return bool(int(str(mac).split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def guess_type(d: dict, gateway_ip: str | None = None) -> str:
    if d.get("is_this_pc"):
        return "this_pc"
    if gateway_ip and d.get("ip") == gateway_ip:
        return "router"
    ports = {p["port"] for p in d.get("open_ports", [])}
    if ports & {554, 8554}:
        return "camera"
    if ports & {9100, 515, 631}:
        return "printer"
    v = (d.get("vendor") or "").lower() + " " + (d.get("hostname") or "").lower()
    for rx, t in _VENDOR_HINTS:
        if re.search(rx, v):
            return t
    if ports & {445, 3389, 135}:
        return "computer"
    return "unknown"


class DeviceRegistry:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.RLock()
        self.data = {"version": 1, "devices": {}}
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(d.get("devices"), dict):
                self.data = {"version": 1, "devices": d["devices"]}
        except (OSError, ValueError):
            pass

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def get(self, key):
        return self.data["devices"].get(key)

    def update_from_inventory(self, inventory: dict, gateway_ip: str | None = None) -> set[str]:
        """Register every device seen. Returns the keys that were NEW (never seen on any earlier run)."""
        now = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        new = set()
        with self._lock:
            for d in inventory["devices"]:
                k = device_key(d)
                e = self.data["devices"].get(k)
                if e is None:
                    if len(self.data["devices"]) >= MAX_DEVICES:
                        continue
                    e = {"nickname": None, "type": None, "known": False, "first_seen": now, "last_run": inventory.get("run_id")}
                    self.data["devices"][k] = e
                    new.add(k)
                e.update({"last_seen": now, "last_ip": d["ip"], "vendor": d.get("vendor"), "last_run": inventory.get("run_id")})
                if e.get("type") is None:
                    e["guess"] = guess_type(d, gateway_ip)
            self._save()
        return new

    def set(self, key: str, nickname=None, type=None, known=None) -> dict:
        with self._lock:
            e = self.data["devices"].get(key)
            if e is None:
                raise ValueError("Unknown device.")
            if nickname is not None:
                nn = inv.clean(nickname, 40) if str(nickname).strip() else None
                e["nickname"] = nn
                if nn:
                    e["known"] = True
            if type is not None:
                if type not in TYPES:
                    raise ValueError("Unknown device type.")
                e["type"] = type
            if known is not None:
                if not isinstance(known, bool):
                    raise ValueError("known must be true or false.")
                e["known"] = known
            self._save()
            return dict(e)

    def annotate(self, inventory: dict | None, gateway_ip: str | None = None, new_keys: set[str] | None = None) -> dict | None:
        """Copy of the inventory with key / nickname / type / icon / known / new / private_mac added to every device."""
        if not inventory:
            return inventory
        out = json.loads(json.dumps(inventory))
        for d in out["devices"]:
            k = device_key(d)
            e = self.data["devices"].get(k, {})
            t = e.get("type") or guess_type(d, gateway_ip)
            d.update({"key": k, "nickname": e.get("nickname"), "type": t, "type_label": TYPE_LABELS[t], "icon": ICONS[t],
                      "known": bool(e.get("known")) or bool(d.get("is_this_pc")), "new": k in (new_keys or set()), "private_mac": is_private_mac(d.get("mac"))})
            d["display_name"] = e.get("nickname") or d.get("label") or d.get("hostname") or d.get("vendor") or TYPE_LABELS[t]
        return out

    @staticmethod
    def spotlight(annotated: dict | None) -> list[dict]:
        """Devices the user has not acknowledged yet (new ones first)."""
        if not annotated:
            return []
        rows = [d for d in annotated["devices"] if not d["known"]]
        rows.sort(key=lambda d: (not d["new"], d["ip"]))
        return [{"key": d["key"], "ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"], "icon": d["icon"], "type": d["type"], "type_label": d["type_label"],
                 "display_name": d["display_name"], "new": d["new"], "private_mac": d["private_mac"],
                 "ports": [p["port"] for p in d["open_ports"]][:8]} for d in rows]
