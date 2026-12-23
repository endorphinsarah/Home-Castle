"""Stage 6 baseline snapshot and home-LAN differential engine."""
from __future__ import annotations

import json
from pathlib import Path

DEFAULT_SLEEP_GRACE_S = 4 * 60 * 60


def _device_key(d: dict) -> str:
    mac = (d.get("mac") or "").strip().lower()
    if mac:
        return "mac:" + mac
    return "ip:" + str(d.get("ip") or "")


def snapshot(*, checks: list[dict], inventory: dict | None, machine: dict | None, app_version: str, now: str) -> dict:
    devices = []
    for d in (inventory or {}).get("devices") or []:
        devices.append({
            "key": _device_key(d),
            "ip": d.get("ip"),
            "mac": d.get("mac"),
            "vendor": d.get("vendor"),
            "hostname": d.get("hostname"),
            "status": d.get("status") or "up",
            "open_ports": list(d.get("open_ports") or []),
            "last_seen": d.get("last_seen") or now,
        })
    return {
        "schema_version": 1,
        "saved_at": now,
        "app_version": app_version,
        "machine": dict(machine or {}),
        "checks": [
            {"id": c.get("id"), "status": c.get("status"), "current": c.get("current"), "severity": c.get("severity")}
            for c in checks
        ],
        "devices": devices,
        "subnet": (inventory or {}).get("subnet"),
    }


def save_baseline(path: Path, snap: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    tmp.replace(path)


def load_baseline(path: Path) -> dict | None:
    path = Path(path)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _check_map(rows: list[dict]) -> dict:
    return {r["id"]: r for r in rows if r.get("id")}


def diff_checks(current: list[dict], baseline: list[dict]) -> dict:
    cur = _check_map(current)
    base = _check_map(baseline)
    new_failures, resolved, regressions, stable = [], [], [], []
    ids = sorted(set(cur) | set(base))
    for cid in ids:
        now = cur.get(cid) or {}
        was = base.get(cid) or {}
        now_fail = now.get("status") == "fail"
        was_fail = was.get("status") == "fail"
        now_pass = now.get("status") == "pass"
        was_pass = was.get("status") == "pass"
        row = {"id": cid, "was": was.get("status"), "now": now.get("status"), "severity": now.get("severity") or was.get("severity")}
        if now_fail and not was:
            new_failures.append(row)
        elif now_fail and was_pass:
            regressions.append(row)
        elif now_fail and was_fail:
            stable.append(row)
        elif now_pass and was_fail:
            resolved.append(row)
        elif now_pass and was_pass:
            stable.append(row)
        elif now_fail and not was_fail:
            new_failures.append(row)
        else:
            stable.append(row)
    return {
        "new_failures": new_failures,
        "resolved": resolved,
        "regressions": regressions,
        "stable": stable,
    }


def _parse_seen(value, fallback: float) -> float:
    if value is None:
        return fallback
    if isinstance(value, (int, float)):
        return float(value)
    try:
        import datetime as dt
        return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return fallback


def diff_devices(current: list[dict], baseline: list[dict], *, now: float, sleep_grace_s: float = DEFAULT_SLEEP_GRACE_S) -> dict:
    cur = {_device_key(d) if "key" not in d else d["key"]: d for d in current}
    base = {_device_key(d) if "key" not in d else d["key"]: d for d in baseline}
    events = []
    sleeping = []
    for key, d in cur.items():
        if key not in base:
            events.append({"kind": "new_device", "key": key, "ip": d.get("ip"), "mac": d.get("mac"),
                           "plain": "A new device showed up on your home network."})
            continue
        old = base[key]
        if old.get("ip") and d.get("ip") and old.get("ip") != d.get("ip"):
            events.append({"kind": "ip_changed", "key": key, "was": old.get("ip"), "now": d.get("ip"), "mac": d.get("mac"),
                           "plain": "A device got a new home address. This is often normal."})
    for key, d in base.items():
        if key in cur:
            continue
        last = _parse_seen(d.get("last_seen"), now)
        if (now - last) < float(sleep_grace_s):
            sleeping.append({"kind": "sleeping", "key": key, "ip": d.get("ip"), "mac": d.get("mac"),
                             "plain": "A device was not seen this time. It may just be asleep."})
            continue
        events.append({"kind": "device_down", "key": key, "ip": d.get("ip"), "mac": d.get("mac"),
                       "plain": "A device that used to be here was not seen."})
    return {"events": events, "sleeping": sleeping}


def compare(current_snap: dict, baseline: dict | None, *, now: float, sleep_grace_s: float = DEFAULT_SLEEP_GRACE_S) -> dict:
    if not baseline:
        return {
            "has_baseline": False,
            "plain": "No saved watch snapshot yet. Save one after you are happy with this check.",
            "checks": {"new_failures": [], "resolved": [], "regressions": [], "stable": []},
            "devices": {"events": [], "sleeping": []},
        }
    checks = diff_checks(current_snap.get("checks") or [], baseline.get("checks") or [])
    devices = diff_devices(current_snap.get("devices") or [], baseline.get("devices") or [], now=now, sleep_grace_s=sleep_grace_s)
    bits = []
    if checks["new_failures"]:
        bits.append(f"{len(checks['new_failures'])} new problem" + ("s" if len(checks["new_failures"]) != 1 else ""))
    if checks["regressions"]:
        bits.append(f"{len(checks['regressions'])} came back")
    if checks["resolved"]:
        bits.append(f"{len(checks['resolved'])} fixed")
    if devices["events"]:
        bits.append(f"{len(devices['events'])} home-network change" + ("s" if len(devices["events"]) != 1 else ""))
    plain = "Nothing important changed since the saved snapshot." if not bits else ("Since the saved snapshot: " + ", ".join(bits) + ".")
    return {"has_baseline": True, "plain": plain, "checks": checks, "devices": devices,
            "saved_at": baseline.get("saved_at")}
