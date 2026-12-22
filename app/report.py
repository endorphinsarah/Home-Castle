"""One-click self-contained HTML report. No scripts, no external resources, print-to-PDF friendly.
Every dynamic value goes through html.escape. mask=True hides MAC tails, nicknames, hostnames, the Wi-Fi name and the model's free text."""
from __future__ import annotations

import datetime as dt
import html
import re

import history

_MAC = re.compile(r"(?i)\b([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}\b")
SEV_LABEL = {"high": "Fix soon", "medium": "Worth fixing", "low": "Good to know", "info": "For your information"}


def mask_mac(mac):
    return _MAC.sub(r"\1:xx:xx:xx", mac) if mac else mac


def _e(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


CSS = """body{font:14px/1.5 Segoe UI,Arial,sans-serif;margin:24px auto;max-width:900px;color:#111;padding:0 12px}h1{margin:0}h2{border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left;font-size:13px}.f{border-left:5px solid #999;padding:4px 12px;margin:10px 0;background:#f7f7f7;page-break-inside:avoid}
.f.high{border-color:#c0392b}.f.medium{border-color:#e0a526}.f.low{border-color:#4c9aff}.tag{font-size:11px;background:#eee;padding:1px 6px;border-radius:8px}.muted{color:#555}pre{white-space:pre-wrap;background:#f3f3f3;padding:8px}
@media print{body{margin:0}}"""


def build_report(annotated: dict, diff: dict | None, findings: list[dict], summary: str | None, home: dict | None, mask: bool = False,
                 generated: str | None = None, name_lookup=None) -> str:
    gen = generated or dt.datetime.now().astimezone().strftime("%b %d, %Y %I:%M %p %Z")
    counts: dict[str, int] = {}
    names: dict[str, str] = {}
    for d in annotated["devices"]:
        if mask:
            counts[d["type_label"]] = counts.get(d["type_label"], 0) + 1
            names[d["ip"]] = f"{d['type_label']} {counts[d['type_label']]}"
        else:
            names[d["ip"]] = d.get("display_name") or d["ip"]
    if mask:
        name_of = lambda ip, mac, fb: names.get(ip) or "A device"
    else:
        name_of = lambda ip, mac, fb: names.get(ip) or (name_lookup(ip, mac, fb) if name_lookup else (fb or ip))
    dd = history.describe_diff(diff, name_of)
    rows = []
    for d in annotated["devices"]:
        doors = str(len(d["open_ports"])) + " answered" if d["open_ports"] else ("none found" if annotated.get("port_data_present") else "not checked")
        mac = (mask_mac(d["mac"]) if mask else d["mac"]) or "unknown"
        addr = "hidden" if mask else _e(d["ip"])
        rows.append(f"<tr><td>{d['icon']} {_e(names[d['ip']])}</td><td>{addr}</td><td>{_e(d['vendor'] or '')}</td><td>{_e(mac)}</td><td>{_e(doors)}</td></tr>")
    f_html = []
    for f in findings:
        who = names.get(f["device_ip"], f["device_ip"])
        st = {"still_open": " (re-checked: still open)", "verified_closed": " (re-checked: no longer open)"}.get(f.get("status"), "")
        f_html.append(f"<div class='f {_e(f['severity'])}'><h3>{_e(f['title'])} <span class='tag'>{_e(SEV_LABEL.get(f['severity'], ''))}</span></h3>"
                      f"<p><b>{_e(who)}</b>{_e(st)}</p><p>{_e(f['what_it_means'])}</p><p><b>What you can do:</b> {_e(f['fix_hint'])}</p></div>")
    ch = "".join(f"<li>{_e(l)}</li>" for l in dd["lines"])
    ssid = None if (mask or not home) else home.get("ssid")
    net = "Your home network" + (f" &middot; Wi-Fi: {_e(ssid)}" if ssid else "")
    if summary and not mask:
        summ = f"<h2>Model summary</h2><pre>{_e(summary)}</pre>"
    elif summary:
        summ = "<h2>Model summary</h2><p class='muted'>Left out because this report hides names.</p>"
    else:
        summ = ""
    note = " &middot; hardware IDs, names and Wi-Fi name hidden" if mask else ""
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Home network report</title><style>{CSS}</style></head><body>'
            f'<h1>Home network check</h1><p class="muted">{_e(gen)} &middot; {net} &middot; {int(annotated["device_count"])} devices{note}</p>'
            f'<h2>What changed since last time</h2><p>{_e(dd["headline"])}</p><ul>{ch}</ul>'
            f'<h2>Things to look at</h2>{"".join(f_html) or "<p>Nothing needing attention was found in the checks that were run.</p>"}'
            f'<h2>Devices</h2><table><tr><th>Device</th><th>Home address</th><th>Maker</th><th>Hardware ID</th><th>Common doors</th></tr>{"".join(rows)}</table>'
            f'{summ}<h2>What this report did not check</h2><p class="muted">Only a look-only check of which devices are on your home network and which common doors answer. '
            f'It did not check passwords, router settings or firmware, and it changed nothing on any device.</p></body></html>')
