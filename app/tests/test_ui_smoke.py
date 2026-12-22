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
    for name in ("app.js", "boot.js"):
        src = (HERE.parent / "ui" / name).read_text()
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write"):
            assert banned not in src, name + " " + banned


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_frontend_js_parses():
    ui = HERE.parent / "ui"
    for name in ("app.js", "boot.js"):
        r = subprocess.run(["node", "--check", str(ui / name)], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, name + " " + r.stderr
