import json
import os
import sys
from pathlib import Path

import diaglog
from conftest import APP
from test_http import TOKEN, call
import backend as be
import threading


def test_logger_creates_app_log_and_masks_private_data(tmp_path, monkeypatch):
    local = tmp_path / "AppData" / "Local"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    data = local / "HomeCastle"
    path = diaglog.init(data)
    assert path == data / "logs" / "app.log"
    assert path.is_file()
    diaglog.log("INFO", "startup", version="0.1.0-alpha", frozen=True)
    diaglog.log("WARN", "probe", mac="aa:bb:cc:dd:ee:ff", ssid_json='{"ssid": "HomeWifi"}', token="token=supersecret")
    text = path.read_text(encoding="utf-8")
    assert "startup" in text and "0.1.0-alpha" in text
    assert "aa:bb:cc:dd:ee:ff" not in text
    assert "aa:bb:cc:xx:xx:xx" in text
    assert "HomeWifi" not in text
    assert "supersecret" not in text
    # Immediate flush: a second reader sees the line without closing the process.
    assert "probe" in path.read_text(encoding="utf-8")


def test_client_log_and_server_error_are_written(make, tmp_path):
    b = make()
    diaglog.init(b.data_dir)
    srv = be.make_server(b, TOKEN, APP / "ui")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        st, _, _ = call(srv, "POST", "/api/client-log", {"event": "js_error", "detail": "boom at app.js:1"}, {"X-HH-Token": TOKEN})
        assert st == 200
        st, _, _ = call(srv, "GET", "/api/state")  # 401
        assert st == 401
        st, _, _ = call(srv, "GET", "/no-such-asset")
        assert st == 404
        log = (b.data_dir / "logs" / "app.log").read_text(encoding="utf-8")
        assert "client_js_error" in log and "boom at app.js:1" in log
        assert "http_unauthorized" in log
        assert "http_404" in log
        assert TOKEN not in log
    finally:
        srv.shutdown()
        srv.server_close()


def test_windows_data_dir_uses_localappdata(monkeypatch, tmp_path):
    import main
    monkeypatch.setattr(main, "FROZEN", True)
    monkeypatch.setattr(main.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    assert main.data_dir() == tmp_path / "Local" / "HomeCastle"
