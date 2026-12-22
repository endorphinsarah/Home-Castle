"""Suggested next-action chips. Computed by code from app state, never taken from model text, so a chip can only do
what the UI already allows. kind: say (sends a chat message), next (asks the app for the next step), or a named UI action."""
from __future__ import annotations

STARTER = [
    {"label": "What does this app do?", "kind": "ui", "value": "about"},
    {"label": "Find the devices on my network", "kind": "next", "value": ""},
    {"label": "Is everything working?", "kind": "ui", "value": "selfcheck"},
    {"label": "What can you never do?", "kind": "ui", "value": "about"},
]


def suggest(f: dict) -> list[dict]:
    """f: has_subnet, done (list), has_inventory, findings (int), spotlight (int), summary (bool), llm_ready, pending (bool), has_previous (bool), error (bool)"""
    c: list[dict] = []
    if f.get("error"):
        c.append({"label": "Is everything working?", "kind": "ui", "value": "selfcheck"})
    if f.get("pending"):
        c.append({"label": "What will this do?", "kind": "say", "value": "Explain in plain words what the waiting step will do and what it will not do."})
        return c[:4]
    if not f.get("has_subnet"):
        c.append({"label": "Why confirm my home network?", "kind": "say", "value": "Why do I need to confirm I am on my home network before anything runs?"})
        return c[:4]
    done = set(f.get("done") or [])
    if "inventory_discovery" not in done:
        c.append({"label": "Find devices (next step)", "kind": "next", "value": ""})
    elif "inventory_ports" not in done:
        c.append({"label": "Check common doors (next step)", "kind": "next", "value": ""})
    if f.get("spotlight"):
        c.append({"label": f"Name my new devices ({f['spotlight']})", "kind": "ui", "value": "spotlight"})
    if f.get("findings"):
        c.append({"label": f"Show the {f['findings']} things to look at", "kind": "ui", "value": "findings"})
    if f.get("has_inventory"):
        if f.get("llm_ready") and not f.get("summary"):
            c.append({"label": "Write a summary", "kind": "ui", "value": "summarize"})
        if f.get("has_previous"):
            c.append({"label": "What changed since last time?", "kind": "ui", "value": "changes"})
        c.append({"label": "Export a report", "kind": "ui", "value": "report"})
        if f.get("llm_ready"):
            c.append({"label": "Which device looks riskiest?", "kind": "say", "value": "Which one device looks riskiest and why, in plain words?"})
    return c[:4]
