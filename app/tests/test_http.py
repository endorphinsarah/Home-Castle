import http.client
import json
import threading

import pytest

import backend as be
from conftest import APP

TOKEN = "t" * 40


@pytest.fixture
def server(make):
    b = make()
    srv = be.make_server(b, TOKEN, APP / "ui")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield b, srv
    srv.shutdown()
    srv.server_close()


def call(srv, method, path, body=None, headers=None, host=None):
    port = srv.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host or f"127.0.0.1:{port}"}
    h.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    out = r.read()
    return r.status, dict(r.getheaders()), out


def test_server_binds_loopback_only(server):
    _, srv = server
    assert srv.server_address[0] == "127.0.0.1"


def test_api_requires_token(server):
    _, srv = server
    assert call(srv, "GET", "/api/state")[0] == 401
    assert call(srv, "GET", "/api/state", headers={"X-HH-Token": "wrong"})[0] == 401
    assert call(srv, "POST", "/api/approve", {"id": "x"})[0] == 401
    assert call(srv, "GET", "/api/state", headers={"X-HH-Token": TOKEN})[0] == 200


def test_dns_rebinding_host_header_refused(server):
    _, srv = server
    assert call(srv, "GET", "/", host="evil.example.com")[0] == 403
    assert call(srv, "GET", "/api/state", headers={"X-HH-Token": TOKEN}, host="evil.example.com:80")[0] == 403


def test_cross_origin_post_refused(server):
    _, srv = server
    st, _, _ = call(srv, "POST", "/api/next", {}, headers={"X-HH-Token": TOKEN, "Origin": "https://evil.example.com"})
    assert st == 403


def test_post_must_be_json_and_small(server):
    _, srv = server
    port = srv.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", "/api/next", body=b"x=1", headers={"Host": f"127.0.0.1:{port}", "X-HH-Token": TOKEN, "Content-Type": "text/plain"})
    assert c.getresponse().status == 415
    st, _, _ = call(srv, "POST", "/api/chat", {"message": "x" * 70000}, headers={"X-HH-Token": TOKEN})
    assert st == 413


def test_negative_content_length_is_refused(server):
    _, srv = server
    port = srv.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", "/api/next", body=b"{}", headers={"Host": f"127.0.0.1:{port}", "X-HH-Token": TOKEN,
                                                        "Content-Type": "application/json", "Content-Length": "-1"})
    assert c.getresponse().status == 400


def test_static_page_has_csp_and_no_external_resources(server):
    _, srv = server
    st, h, body = call(srv, "GET", "/")
    assert st == 200 and b"Home Castle" in body and b"progressline" in body
    csp = {k.lower(): v for k, v in h.items()}["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp
    assert b"http://" not in body and b"https://" not in body.replace(b"developer.microsoft.com", b"")
    assert b"<\\/script>" not in body and b'<script src="/app.js"></script>' in body
    assert call(srv, "GET", "/etc/passwd")[0] == 404
    assert call(srv, "GET", "/../backend.py")[0] == 404
    assert call(srv, "GET", "/favicon.ico")[0] == 204


def test_static_assets_have_explicit_mime_types_even_if_registry_is_wrong(server, monkeypatch):
    import mimetypes
    monkeypatch.setattr(mimetypes, "guess_type", lambda *a, **k: ("text/plain", None))
    _, srv = server
    expect = {"/": "text/html", "/app.js": "application/javascript", "/boot.js": "application/javascript", "/style.css": "text/css"}
    for path, mime in expect.items():
        st, h, body = call(srv, "GET", path)
        ctype = {k.lower(): v for k, v in h.items()}["content-type"]
        assert st == 200 and body and ctype.startswith(mime), (path, st, ctype)


def test_client_log_and_state_bootstrap(server):
    b, srv = server
    diaglog = __import__("diaglog")
    diaglog.init(b.data_dir)
    st, _, out = call(srv, "GET", "/api/state", headers={"X-HH-Token": TOKEN})
    assert st == 200 and "stages" in json.loads(out)
    st, _, out = call(srv, "POST", "/api/client-log", {"event": "ui_booted", "detail": "cards_rendered"}, headers={"X-HH-Token": TOKEN})
    assert st == 200 and json.loads(out)["ok"] is True
    log = (b.data_dir / "logs" / "app.log").read_text(encoding="utf-8")
    assert "client_ui_booted" in log and "cards_rendered" in log
    assert "path=/api/state status=200" not in log


def test_full_flow_over_http_and_policy_errors_are_400(server):
    b, srv = server
    H = {"X-HH-Token": TOKEN}
    st, _, out = call(srv, "POST", "/api/next", {}, headers=H)
    assert st == 200 and json.loads(out)["proposal"] is None                         # home network not confirmed yet
    assert call(srv, "POST", "/api/home/confirm", {"index": 5}, headers=H)[0] == 400
    assert call(srv, "POST", "/api/home/confirm", {"index": 0}, headers=H)[0] == 200
    st, _, out = call(srv, "POST", "/api/next", {}, headers=H)
    pid = json.loads(out)["proposal"]["id"]
    assert b.ex.calls == []
    assert call(srv, "POST", "/api/approve", {"id": "nope"}, headers=H)[0] == 400
    assert call(srv, "POST", "/api/approve", {"id": pid}, headers=H)[0] == 200
    assert call(srv, "POST", "/api/approve", {"id": pid}, headers=H)[0] == 400       # no replay
    st, _, out = call(srv, "GET", "/api/state", headers=H)
    assert st == 200 and json.loads(out)["locked_subnet"] == "192.168.1.0/24"


def test_next_is_idempotent_while_a_card_is_pending(server):
    b, srv = server
    H = {"X-HH-Token": TOKEN}
    assert call(srv, "POST", "/api/home/confirm", {"index": 0}, headers=H)[0] == 200
    st, _, out = call(srv, "POST", "/api/next", {}, headers=H)
    first = json.loads(out)["proposal"]
    assert st == 200 and first and first["id"]
    st, _, out = call(srv, "POST", "/api/next", {}, headers=H)
    second = json.loads(out)["proposal"]
    assert st == 200 and second["id"] == first["id"]
    st, _, out = call(srv, "GET", "/api/state", headers=H)
    pending = json.loads(out)["pending"]
    assert [p["id"] for p in pending] == [first["id"]]
    assert b.ex.calls == []


def test_concurrent_approve_runs_the_scan_once(server):
    b, srv = server
    H = {"X-HH-Token": TOKEN}
    assert call(srv, "POST", "/api/home/confirm", {"index": 0}, headers=H)[0] == 200
    pid = json.loads(call(srv, "POST", "/api/next", {}, headers=H)[2])["proposal"]["id"]
    results = []

    def go():
        results.append(call(srv, "POST", "/api/approve", {"id": pid}, headers=H)[0])

    threads = [threading.Thread(target=go), threading.Thread(target=go)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert 200 in results
    from conftest import wait_job
    job = wait_job(b)
    assert job["status"] == "done", job
    assert len(b.ex.calls) == 1


def test_favicon_is_no_content_and_state_polls_are_not_logged(server):
    b, srv = server
    diaglog = __import__("diaglog")
    diaglog.init(b.data_dir)
    assert call(srv, "GET", "/favicon.ico")[0] == 204
    assert call(srv, "GET", "/api/state", headers={"X-HH-Token": TOKEN})[0] == 200
    assert call(srv, "GET", "/api/state", headers={"X-HH-Token": TOKEN})[0] == 200
    log = (b.data_dir / "logs" / "app.log").read_text(encoding="utf-8")
    assert "http_404" not in log
    assert "path=/favicon.ico" not in log
    assert "path=/api/state status=200" not in log
