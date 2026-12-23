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
    "moe",
    "gib",
    "mib",
    "partial offload",
    "full-gpu",
    "system ram",
    "iq4_nl",
    "iq4_",
    "iq3_",
    "q4_",
    "q5_",
    "q6_",
    "q8_",
    "q4",
    "q5",
    "q6",
    "q8",
    "k_m",
    "k_xl",
    "ud-",
    "or override",
    "offload",
    "quant",
    "weights",
    "tokens/sec",
    "context window",
    "known_heavy",
    "gpu_compute",
    "pid ",
)
# Extra grandma-test tokens that must not appear in displayed copy.
ALSO_BANNED_IN_UI_STRINGS = BANNED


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


def _user_selection_copy(sel: dict) -> str:
    pick = sel.get("pick") or {}
    bits = [
        sel.get("reason") or "",
        sel.get("hint") or "",
        sel.get("download_label") or "",
        pick.get("label") or "",
        pick.get("download_label") or "",
        " ".join(sel.get("warnings") or []),
    ]
    for alt in sel.get("alternatives") or []:
        bits.append(alt.get("label") or "")
        bits.append(alt.get("download_label") or "")
    return "\n".join(bits)


def test_approval_card_copy_has_no_countdown_or_duplicate_explanation():
    js = _read(UI / "app.js")
    assert "expires in" not in js.lower()
    assert "This card expires" not in js
    assert "approvalBusy" in js
    assert "Running..." in js
    html = _read(UI / "index.html")
    assert "expires in" not in html.lower()


def test_ui_files_have_no_banned_technical_tokens():
    html = _read(UI / "index.html")
    css = _read(UI / "style.css")
    js = _js_user_strings(_read(UI / "app.js") + "\n" + _read(UI / "boot.js"))
    blob = html + "\n" + css + "\n" + js
    hits = _banned_hits(blob)
    assert hits == [], f"user-facing UI still contains {hits}"
    assert "Technical details" in _read(UI / "app.js")
    assert "Download the AI helper" in _read(UI / "app.js")
    assert "We picked the best AI helper for this computer" in _read(UI / "app.js")
    assert "Graphics card:" in _js_user_strings(_read(UI / "app.js"))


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
                    "plain": status["network"]["home"].get("plain"), "offline": status["offline"],
                    "model": {"label": status["model"].get("label")}}),
        json.dumps(b.selfcheck()["rows"]),
        json.dumps(b.selfcheck()["summary"]),
        json.dumps([p.get("plain") for p in state.get("pending") or []]),
    ]
    from errors import CATALOG
    for entry in CATALOG.values():
        user_bits.append(entry["title"] + " " + entry["message"] + " " + entry["next_step"])
    import chips
    user_bits.append(json.dumps(chips.STARTER))
    user_bits.append(json.dumps(chips.suggest({"has_subnet": False})))
    user_bits.append(json.dumps(chips.suggest({"has_subnet": True, "done": ["inventory_discovery"]})))
    import select_model as sm
    manifest = sm.load_manifest(APP / "models_manifest.json")
    samples = [
        sm.select(manifest, {"index": 0, "name": "NVIDIA GeForce RTX 3070 Ti", "vram_total_mb": 8192, "vram_free_mb": 1600}, 32768, 3749 * 10**9),
        sm.select(manifest, {"index": 0, "name": "Test GPU", "vram_total_mb": 24576, "vram_free_mb": 23000}, 32768, 500 * 10**9),
        sm.select(manifest, None, 65536, 500 * 10**9),
        sm.select(manifest, {"index": 0, "name": "Test GPU", "vram_total_mb": 6144, "vram_free_mb": 5500}, 8192, 500 * 10**9),
        sm.select(manifest, {"index": 0, "name": "Test GPU", "vram_total_mb": 8192, "vram_free_mb": 7311}, 32768, 5 * 10**9),
        sm.select(manifest, {"index": 0, "name": "Test GPU", "vram_total_mb": 8192, "vram_free_mb": 7311}, 16384, 500 * 10**9,
                  override_id="helper-high"),
    ]
    for sel in samples:
        user_bits.append(_user_selection_copy(sel))
        plain = sel.get("plain") or {}
        user_bits.append(" ".join(str(plain.get(k) or "") for k in ("headline", "speed", "hint", "size", "time", "button")))
        user_bits.append(" ".join(plain.get("warnings") or []))
        for m in manifest["models"]:
            view = sm._view(m)
            user_bits.append(view["label"] + " " + view["download_label"])
    user_bits.append("Closing a browser will close open tabs.")
    user_bits.append("Games can lose unsaved progress.")
    user_bits.append("Close other apps (optional)")
    user_bits.append("Closing other apps can help your helper run faster. Only apps you pick will close. Windows and security software are never touched.")
    user_bits.append("Brave")
    user_bits.append("Telegram")
    user_bits.append("Google Chrome")
    user_bits.append("Microsoft Edge")
    user_bits.append("Look for heavy apps again first.")
    user_bits.append("This app is protected and was left open.")
    user_bits.append("That app changed. Look for heavy apps again.")
    user_bits.append("asked to close")
    user_bits.append("did not close yet; you can force close after 10 seconds")
    blob = "\n".join(user_bits)
    hits = _banned_hits(blob)
    assert hits == [], f"backend user-facing copy still contains {hits}: {blob[:500]}"
    assert "needs_setup" not in str(state["llm"])
    labels = " ".join(c["label"] for c in b.home_connections())
    assert labels == "Wi-Fi: HomeWifi"
    assert _banned_hits(labels) == []
    slow = samples[0]
    assert slow["reason"] == sm.PLAIN_SLOWER
    assert slow["hint"] == sm.PLAIN_SLOWER_HINT
    assert slow["download_label"].endswith("GB download")
    assert (slow.get("plain") or {}).get("headline") == "We picked the best AI helper for this computer."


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
