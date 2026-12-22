"""User-facing UI must stay free of technical jargon a home user should never see."""
from __future__ import annotations

import json
import re
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
UI = APP / "ui"
BANNED = (
    "subnet",
    "cidr",
    "/24",
    "rfc1918",
    "adapter",
    "needs_setup",
    "nmap",
    "npcap",
    "localhost",
    "gguf",
    "vram",
    "allowlist",
)
# Extra grandma-test tokens that must not appear in displayed copy.
ALSO_BANNED_IN_UI_STRINGS = (
    "rfc1918",
    "quant",
    "gguf",
    "vram",
    "allowlist",
    "needs_setup",
    "nmap",
    "npcap",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _banned_hits(text: str, words=BANNED) -> list[str]:
    low = text.lower()
    hits = []
    for word in words:
        if word == "/24":
            if "/24" in text:
                hits.append(word)
        elif word in low:
            hits.append(word)
    return hits


def _js_user_strings(src: str) -> str:
    """Collect quoted JS strings, skipping API paths and code-only tokens."""
    parts = []
    for m in re.finditer(r"""(['"`])((?:\\.|(?!\1).)*)\1""", src):
        s = m.group(2)
        if s.startswith("/api/") or s in {"application/json", "POST", "GET"}:
            continue
        parts.append(s)
    return "\n".join(parts)


def test_ui_files_have_no_banned_technical_tokens():
    html = _read(UI / "index.html")
    css = _read(UI / "style.css")
    js = _js_user_strings(_read(UI / "app.js") + "\n" + _read(UI / "boot.js"))
    blob = html + "\n" + css + "\n" + js
    hits = _banned_hits(blob)
    assert hits == [], f"user-facing UI still contains {hits}"


def test_backend_user_facing_copy_has_no_banned_tokens(make):
    b = make()
    state = b.state()
    status = b.status()
    user_bits = [
        json.dumps(b.setup_checks()),
        json.dumps(b.steps()),
        json.dumps([{"label": s["label"], "hint": s["hint"]} for s in b.stages()]),
        json.dumps(state["chips"]),
        json.dumps(state["starter_chips"]),
        json.dumps(state["llm"]),
        json.dumps({"label": status["network"].get("label"), "connections": status["network"].get("connections"),
                    "plain": status["network"]["home"].get("plain"), "offline": status["offline"]}),
        json.dumps(b.selfcheck()["rows"]),
        json.dumps(b.selfcheck()["summary"]),
    ]
    from errors import CATALOG
    for entry in CATALOG.values():
        user_bits.append(entry["title"] + " " + entry["message"] + " " + entry["next_step"])
    import chips
    user_bits.append(json.dumps(chips.STARTER))
    user_bits.append(json.dumps(chips.suggest({"has_subnet": False})))
    user_bits.append(json.dumps(chips.suggest({"has_subnet": True, "done": ["inventory_discovery"]})))
    blob = "\n".join(user_bits)
    hits = _banned_hits(blob)
    assert hits == [], f"backend user-facing copy still contains {hits}: {blob[:500]}"
    assert "needs_setup" not in str(state["llm"])
    labels = " ".join(c["label"] for c in b.home_connections())
    assert labels == "Wi-Fi: HomeWifi"
    assert _banned_hits(labels) == []


def test_one_click_confirm_pins_and_blocks_a_different_network(make):
    b = make()
    r = b.confirm_home()
    assert r["home_saved_now"] is True
    assert str(b.locked_net) == "192.168.1.0/24"
    saved = b.homenet.load()
    assert saved["cidr"] == "192.168.1.0/24" and saved["gateway_ip"] == "192.168.1.1"
    other = [{"index": 0, "alias": "Wi-Fi", "ip": "10.0.0.20", "prefix": 24, "gateway": "10.0.0.1", "cidr": "10.0.0.0/24"}]
    later = make(subnets=other)
    with pytest_raises_plain(later):
        later.confirm_home()
    assert later.locked_net is None
    # Same visit: after confirm, a later network change must refuse scans in plain English.
    p = b.propose_next()
    b._ssid_fn = lambda: "CoffeeShop"
    b._net_cache.clear()
    from errors import PolicyError
    try:
        b.approve(p["id"])
        raise AssertionError("scan should have been refused after leaving the home network")
    except PolicyError as e:
        msg = str(e).lower()
        assert "home network" in msg
        assert "subnet" not in msg and "/24" not in str(e)


def pytest_raises_plain(backend):
    from errors import PolicyError

    class _CM:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            assert exc_type is PolicyError
            msg = str(exc)
            assert "home network" in msg.lower()
            assert "subnet" not in msg.lower() and "/24" not in msg
            return True

    return _CM()


def test_vpn_and_public_networks_are_blocked_in_plain_english(make):
    from errors import PolicyError
    vpn = make(vpn_fn=lambda: ["WireGuard Tunnel"])
    try:
        vpn.confirm_home()
        raise AssertionError("VPN should block confirmation")
    except PolicyError as e:
        assert "Please pause your VPN while checking your home network" in str(e)
        assert _banned_hits(str(e)) == []
    pub = make(subnets=[{"index": 0, "alias": "Wi-Fi", "ip": "8.8.8.20", "prefix": 24, "gateway": "8.8.8.1", "cidr": "8.8.8.0/24"}])
    try:
        pub.confirm_home()
        raise AssertionError("public network should block confirmation")
    except PolicyError as e:
        assert "This doesn't look like a private home network" in str(e)
        assert _banned_hits(str(e)) == []
        assert pub.locked_net is None
