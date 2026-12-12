"""Findings: what Stage 1 data can honestly say, in plain words first.

Data model (see schemas/finding.schema.json). Every finding has:
  title            short plain title
  what_it_means    'what this means at home' - plain language, no jargon
  technical        the exact evidence (shown only when the user asks for technical details)
  fix_hint         plain advice. The app NEVER applies a fix; this is text only.
  simple           an even simpler fallback used by 'Explain more simply' when the model is unavailable
  verifiable       True if 'Verify this fix' can re-run exactly one check (one host, one port), still behind an approval card
Rules are code, not model output. The model only rephrases (prompts/finding-explain.md) and its text is shown, never executed.
"""
from __future__ import annotations

import dataclasses
import re

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

PORT_RULES: dict[int, dict] = {
    23: dict(check="telnet_open", severity="high", title="An old, unprotected remote-login door is open",
             what="This device accepts Telnet, a very old way to log in remotely. It does not scramble what is typed, so anyone on your Wi-Fi could watch or try to guess a password.",
             fix="Turn Telnet off in the device's settings. If you cannot, replace the device or keep it off your main network.",
             simple="An old unlocked door is open on this device. Close it in the settings, or stop using the device."),
    21: dict(check="ftp_open", severity="medium", title="An old file-transfer service is open",
             what="This device offers FTP, an old file-sharing method that sends passwords in plain sight on your network.",
             fix="Turn off FTP if you do not use it, or switch to a secure version (SFTP).",
             simple="This device shares files in an unsafe old way. Turn it off if you do not need it."),
    445: dict(check="smb_open", severity="medium", title="Windows file sharing is on",
              what="This device shares files on your network (SMB). That is normal for a PC or storage box, but it should need a password and should never be reachable from the internet.",
              fix="Check which folders are shared and that each needs a password. Turn off sharing you do not use.",
              simple="This device shares files with others at home. Make sure it asks for a password."),
    3389: dict(check="rdp_open", severity="high", title="Remote Desktop is on",
               what="Someone could try to take over this computer's screen from another device if they guess the password.",
               fix="Turn off Remote Desktop unless you use it. If you do, use a long password and never open it to the internet.",
               simple="This computer can be controlled remotely. Turn that off if you do not use it."),
    5900: dict(check="vnc_open", severity="high", title="Screen-sharing (VNC) is on",
               what="VNC lets another device see and control this one. Many VNC setups have weak or no passwords.",
               fix="Turn VNC off unless you need it, and make sure it has a strong password.",
               simple="This device lets others control its screen. Turn it off if you do not use it."),
    554: dict(check="rtsp_open", severity="low", title="A camera video stream is reachable",
              what="This looks like a camera or recorder sharing its live video on your network. Others at home may be able to watch it unless it needs a password.",
              fix="Open the camera's app or web page, set a strong password, and turn off features you do not use.",
              simple="This camera shares its video at home. Make sure it needs a password."),
    9100: dict(check="printer_raw_open", severity="info", title="A printer accepts print jobs from the network",
               what="This is normal for a network printer. Anyone on your Wi-Fi can send it print jobs.",
               fix="No action needed unless you have guests on the same Wi-Fi; then use a guest network.",
               simple="This is a printer. This is normal."),
    139: dict(check="netbios_open", severity="low", title="Old Windows networking is on",
              what="This device answers an old Windows networking service (NetBIOS) that is rarely needed today.",
              fix="Turn off NetBIOS over TCP/IP in the network adapter settings if nothing needs it.",
              simple="An old Windows feature is on. It can usually be turned off."),
    22: dict(check="ssh_open", severity="info", title="Secure remote login (SSH) is available",
             what="This device lets someone log in remotely in a protected way. That is fine if you set it up on purpose and use a strong password or key.",
             fix="If you did not set this up, turn SSH off. Otherwise make sure it uses a strong password or key.",
             simple="Remote login is available. Fine if you set it up yourself."),
    80: dict(check="http_open", severity="info", title="The device has a web page (not encrypted)",
             what="This device shows a settings page that is not encrypted. Passwords typed there could be seen by others on your network.",
             fix="If the page has a login, use a strong password and prefer the https version if the device offers one.",
             simple="This device has a settings web page without protection for your password."),
}
GENERIC_MANY_PORTS = dict(check="many_open_ports", severity="medium", title="This device has a lot of open doors",
                          what="More services are reachable on this device than most home devices need. Each one is one more thing that could have a weakness.",
                          fix="Open the device's settings and turn off services you do not use.",
                          simple="This device has many services running. Turn off the ones you do not use.")


@dataclasses.dataclass
class Finding:
    id: str
    check: str
    severity: str
    title: str
    what_it_means: str
    technical: str
    fix_hint: str
    simple: str
    device_ip: str
    device_mac: str | None
    port: int | None
    proto: str | None
    verifiable: bool
    status: str = "open"            # open | still_open | verified_closed | unverified
    verified_at: str | None = None

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


def _fid(check: str, ip: str, port) -> str:
    return re.sub(r"[^A-Za-z0-9_.:@-]", "", f"{check}@{ip}" + (f":{port}" if port else ""))


def derive_findings(inventory: dict | None, verifications: dict | None = None) -> list[dict]:
    if not inventory or not inventory.get("port_data_present"):
        return []
    out: list[Finding] = []
    for d in inventory["devices"]:
        ports = [p for p in d.get("open_ports", []) if p.get("proto") in (None, "tcp")]
        for p in ports:
            r = PORT_RULES.get(p["port"])
            if not r:
                continue
            out.append(Finding(_fid(r["check"], d["ip"], p["port"]), r["check"], r["severity"], r["title"], r["what"],
                               f"{d['ip']} {p['proto']}/{p['port']} open" + (f" ({p['service']})" if p.get("service") else "") + ". Found by nmap -sT (TCP connect) in the top-100 ports scan.",
                               r["fix"], r["simple"], d["ip"], d.get("mac"), p["port"], p.get("proto") or "tcp", True))
        if len(ports) > 8:
            r = GENERIC_MANY_PORTS
            out.append(Finding(_fid(r["check"], d["ip"], None), r["check"], r["severity"], r["title"], r["what"],
                               f"{d['ip']} has {len(ports)} open TCP ports in the top 100: " + ", ".join(str(p["port"]) for p in ports[:20]),
                               r["fix"], r["simple"], d["ip"], d.get("mac"), None, None, False))
    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.device_ip, f.port or 0))
    rows = [f.to_dict() for f in out]
    for r in rows:
        v = (verifications or {}).get(r["id"])
        if v:
            r["status"], r["verified_at"] = v["result"], v.get("at")
    return rows


_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_model_text(text, maxlen: int = 1200) -> str:
    """Model prose for display only: control characters removed, length capped. The UI renders it with textContent."""
    return _CTRL.sub("", str(text or "")).strip()[:maxlen]


def explain_prompt(template: str, finding: dict, device_name: str | None, level: str) -> str:
    import inventory as inv
    return (template.replace("{{LEVEL}}", "much simpler, for someone who has never used a network tool" if level == "simpler" else "plain and friendly")
            .replace("{{TITLE}}", inv.clean(finding["title"], 120) or "")
            .replace("{{WHAT_IT_MEANS}}", inv.clean(finding["what_it_means"], 600) or "")
            .replace("{{TECHNICAL}}", inv.clean(finding["technical"], 300) or "")
            .replace("{{DEVICE}}", inv.clean(device_name, 48) or "this device"))
