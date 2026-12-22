"""User-facing UI must never mention nmap, Npcap, or raw needs_setup jargon."""
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
UI = APP / "ui"
BANNED = ("nmap", "npcap", "needs_setup")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_ui_files_have_no_nmap_npcap_or_needs_setup():
    for name in ("index.html", "app.js", "boot.js", "style.css"):
        text = _read(UI / name)
        low = text.lower()
        for word in BANNED:
            assert word not in low, f"{name} still contains {word}"


def test_backend_user_facing_setup_and_status_are_plain(make):
    b = make()
    setup = " ".join(f"{r.get('label', '')} {r.get('detail', '')}" for r in b.setup_checks()).lower()
    status = str(b.status()).lower()
    state = b.state()
    llm = f"{state['llm'].get('label', '')} {state['llm'].get('message', '')}".lower()
    blob = setup + " " + status + " " + llm
    for word in BANNED:
        assert word not in blob, word
    assert "needs_setup" not in str(state["llm"])
    steps = " ".join(s["label"] for s in b.steps()).lower()
    assert "nmap" not in steps and "npcap" not in steps
