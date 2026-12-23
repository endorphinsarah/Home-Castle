"""Plain-English audit log, rendered from the approval ledger (ledger.jsonl in each run folder + pre-run-ledger.jsonl)."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path


def _when(iso: str) -> str:
    try:
        return dt.datetime.fromisoformat(iso).strftime("%b %d, %I:%M:%S %p").replace(" 0", " ")
    except (TypeError, ValueError):
        return str(iso)


def sentence(r: dict) -> tuple[str, str]:
    """Returns (kind, text). kind: you | app | model | refused | info"""
    e = r.get("event", "")
    g = lambda k, d="": r.get(k, d)
    if e == "subnet_confirmed":
        label = g("label") or (f"Wi-Fi '{g('ssid')}'" if g("ssid") else "your home network")
        return "you", f"You confirmed {label}."
    if e == "home_network_saved":
        return "you", ("Saved Wi-Fi '" + g("ssid") + "' as your home network." if g("ssid") else "Saved this connection as your home network.")
    if e == "home_network_refused":
        return "refused", f"Refused to scan: {g('reason')}"
    if e == "proposal_created":
        who = {"model": "the AI helper", "rules": "the app", "user_setup": "your setup choice", "user": "you"}.get(g("origin"), g("origin"))
        return "app", f"A step was suggested by {who}: {g('command')}. Nothing ran yet."
    if e == "proposal_approved":
        return "you", f"You approved: {g('command')}" + (" (as administrator)" if g("elevated") else "")
    if e == "proposal_declined":
        return "you", "You declined a suggested step."
    if e == "proposal_superseded":
        return "app", "A newer suggestion replaced an older waiting one."
    if e == "proposal_expired":
        return "app", "A waiting suggestion expired after 10 minutes without an answer."
    if e in ("scan_finished", "nmap_finished"):
        return "app", f"The look around finished in {g('seconds')} seconds" + ("" if g("exit_code", 0) == 0 else " (it reported a problem)") + "."
    if e == "arp_fallback_finished":
        return "app", f"The look around finished in {g('seconds')} seconds."
    if e == "scan_cancelled":
        return "you", "You cancelled a scan. Nothing was changed on any device."
    if e == "download_cancelled":
        return "you", "You stopped the AI helper download. You can start it again whenever you like."
    if e == "verify_result":
        return "app", f"Re-check of one item: {g('result').replace('_', ' ')} ({g('finding')})."
    if e == "model_summary":
        return "model", f"The AI helper wrote a summary ({g('seconds')} s). It could not run anything."
    if e == "model_action_refused":
        return "refused", f"The app refused a step the AI helper suggested: {g('reason')}"
    if e == "model_choice":
        return "you", "You chose an AI helper."
    if e == "model_ready":
        return "app", "The AI helper finished downloading and is ready."
    if e == "results_zipped":
        return "you", "You saved a results zip" + (" with hardware IDs masked" if g("redacted") else "") + "."
    if e == "report_written":
        return "you", "You exported a report" + (" with names and hardware IDs masked" if g("masked") else "") + "."
    if e == "job_error":
        return "info", f"A step had a problem: {g('error')}"
    if e == "gpu_close_requested":
        return "you", f"You asked {g('name', 'an app')} to close politely."
    if e == "gpu_close_refused":
        return "refused", f"Refused to close a protected or unknown process ({g('why')})."
    if e == "gpu_force_closed":
        return "you", f"You force-closed {g('name', 'an app')}."
    if e == "device_updated":
        return "you", "You updated a device's name or type."
    if e == "settings_changed":
        return "you", f"You changed settings: {g('keys')}."
    if e in ("reminder_enabled", "reminder_removed"):
        return "you", "A re-scan reminder was " + ("turned on" if e == "reminder_enabled" else "removed") + " (it only shows a message; it never scans)."
    return "info", e.replace("_", " ")


def render(runs_dir: Path, data_dir: Path, limit: int = 300) -> list[dict]:
    rows = []
    files = [Path(data_dir) / "pre-run-ledger.jsonl"] + sorted(Path(runs_dir).glob("*/ledger.jsonl")) if Path(runs_dir).is_dir() else [Path(data_dir) / "pre-run-ledger.jsonl"]
    for f in files:
        try:
            for line in f.read_text(encoding="utf-8").splitlines():
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict) and r.get("time"):
                    kind, text = sentence(r)
                    rows.append({"time": r["time"], "when": _when(r["time"]), "kind": kind, "text": text})
        except OSError:
            continue
    rows.sort(key=lambda x: x["time"], reverse=True)
    return rows[:limit]
