"""Runs the node-based UI smoke test (fake DOM, no browser). Skipped if node is not installed."""
import shutil, subprocess
from pathlib import Path
import pytest

HERE = Path(__file__).resolve().parent


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_ui_smoke_runs_against_fake_dom():
    r = subprocess.run(["node", str(HERE / "ui_smoke.js"), str(HERE.parent / "ui" / "app.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "SMOKE OK" in r.stdout, r.stdout + r.stderr


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_ui_has_no_html_injection_apis():
    src = (HERE.parent / "ui" / "app.js").read_text()
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write"):
        assert banned not in src
