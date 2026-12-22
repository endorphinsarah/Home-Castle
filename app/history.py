"""Scan history (index of runs/) and the plain-English 'what changed since last time' summary."""
from __future__ import annotations

import json
import re
from pathlib import Path

RUN_ID = re.compile(r"^\d{8}-\d{6}$")


def _read(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        try:
            import diaglog
            diaglog.log("WARN", "corrupt_json_recovered", path=str(p), error=str(e)[:200])
        except Exception:
            pass
        return None


def list_runs(runs_dir: Path, limit: int = 100) -> list[dict]:
    rows = []
    if not Path(runs_dir).is_dir():
        return rows
    for d in sorted((x for x in Path(runs_dir).iterdir() if x.is_dir() and RUN_ID.match(x.name)), reverse=True)[:limit]:
        invj = _read(d / "inventory.json")
        if not invj:
            continue
        diff = _read(d / "diff.json") or {}
        rows.append({"run_id": d.name, "time": invj.get("created_at"), "subnet": invj.get("subnet"), "device_count": invj.get("device_count", 0),
                     "ports_scanned": bool(invj.get("port_data_present")), "has_previous": bool(diff.get("has_previous")),
                     "new": len(diff.get("new", [])), "missing": len(diff.get("missing", [])), "port_changes": len(diff.get("port_changes", [])),
                     "has_summary": (d / "summary.md").is_file(), "has_report": (d / "report.html").is_file() or (d / "report-masked.html").is_file()})
    return rows


def open_run(runs_dir: Path, run_id: str) -> dict:
    if not isinstance(run_id, str) or not RUN_ID.match(run_id):
        raise ValueError("Not a valid run id.")
    d = Path(runs_dir) / run_id
    inv = _read(d / "inventory.json")
    if not inv:
        raise ValueError("That run has no saved results.")
    summ = (d / "summary.md")
    return {"run_id": run_id, "inventory": inv, "diff": _read(d / "diff.json") or {}, "verifications": _read(d / "verifications.json") or {},
            "summary": summ.read_text(encoding="utf-8")[:8000] if summ.is_file() else None, "folder": str(d)}


def describe_diff(diff: dict | None, name_of=None) -> dict:
    """Plain sentences. name_of(ip, mac, fallback) -> display name (nickname if the user gave one)."""
    name_of = name_of or (lambda ip, mac, fb: fb or ip)
    if not diff or not diff.get("has_previous"):
        return {"has_previous": False, "headline": "This is your first check, so there is nothing to compare yet. Run it again later to see what changed.",
                "lines": [], "counts": {"new": 0, "missing": 0, "port_changes": 0, "ip_changes": 0}}
    lines = []
    for d in diff["new"]:
        lines.append(f"New device: {name_of(d['ip'], d['mac'], d.get('vendor'))} at {d['ip']}. Is it yours?")
    for d in diff["missing"]:
        lines.append(f"Not seen this time: {name_of(d['ip'], d['mac'], d.get('vendor'))} (was at {d['ip']}). It may just be switched off.")
    for c in diff["port_changes"]:
        nm = name_of(c["ip"], c.get("mac"), None)
        if c["opened"]:
            lines.append(f"{nm} ({c['ip']}) now has new open ports: {', '.join(c['opened'])}. They were not open last time.")
        if c["closed"]:
            lines.append(f"{nm} ({c['ip']}) no longer has these ports open: {', '.join(c['closed'])}.")
    for c in diff["ip_changes"]:
        lines.append(f"A device moved from {c['was']} to {c['now']}. This is normal when a router hands out new addresses.")
    counts = {"new": len(diff["new"]), "missing": len(diff["missing"]), "port_changes": len(diff["port_changes"]), "ip_changes": len(diff["ip_changes"])}
    if not lines:
        head = "Nothing changed since last time."
    else:
        bits = []
        if counts["new"]:
            bits.append(f"{counts['new']} new device" + ("s" if counts["new"] != 1 else ""))
        if counts["missing"]:
            bits.append(f"{counts['missing']} not seen")
        if counts["port_changes"]:
            bits.append(f"{counts['port_changes']} with changed ports")
        if counts["ip_changes"] and not bits:
            bits.append("only address changes")
        head = "Since last time: " + ", ".join(bits) + "."
    return {"has_previous": True, "previous_run_id": diff.get("previous_run_id"), "headline": head, "lines": lines, "counts": counts}
