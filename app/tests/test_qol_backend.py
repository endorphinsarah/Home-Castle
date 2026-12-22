import json
import os
import stat
import sys
import threading
import time

import pytest

import backend as be
import llm as llmmod
from conftest import APP, CAND, FakeMgr, run_inventory, wait_job
from errors import PolicyError
from test_http import TOKEN, call

H = {"X-HH-Token": TOKEN}


def serve(b):
    srv = be.make_server(b, TOKEN, APP / "ui")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def http(make):
    servers = []

    def _mk(**kw):
        b = make(**kw)
        s = serve(b)
        servers.append(s)
        return b, s
    yield _mk
    for s in servers:
        s.shutdown()
        s.server_close()


def ledger_events(b):
    return [json.loads(l)["event"] for l in (b.run_dir / "ledger.jsonl").read_text().splitlines()]


# ---------- home network lock, SSID, VPN ----------
def test_first_confirm_saves_home_network_then_same_network_ok(make, tmp_path):
    b = make()
    r = b.confirm_subnet(0, "192.168.1.0/24")
    assert r["home_saved_now"] is True and r["warning"] is None
    saved = json.loads((tmp_path / "home-network.json").read_text())
    assert saved["cidr"] == "192.168.1.0/24" and saved["ssid"] == "HomeWifi" and saved["gateway_mac"] == "aa:bb:cc:00:00:01"
    b2 = make()                                   # a later app start, same data folder
    assert b2.confirm_subnet(0, "192.168.1.0/24")["home_saved_now"] is False


def test_other_wifi_is_refused_with_plain_reason_and_logged(make, tmp_path):
    make().confirm_subnet(0, "192.168.1.0/24")
    b = make(ssid_fn=lambda: "CoffeeShop")
    with pytest.raises(PolicyError) as e:
        b.confirm_subnet(0, "192.168.1.0/24")
    msg = str(e.value)
    assert "CoffeeShop" in msg and "HomeWifi" in msg and "will not scan" in msg and b.locked_net is None
    assert "home_network_refused" in [json.loads(l)["event"] for l in (tmp_path / "pre-run-ledger.jsonl").read_text().splitlines()]


def test_different_subnet_refused_then_explicit_save_home_allows_it(make):
    make().confirm_subnet(0, "192.168.1.0/24")
    other = [{"index": 0, "alias": "Wi-Fi", "ip": "10.0.0.20", "prefix": 24, "gateway": "10.0.0.1", "cidr": "10.0.0.0/24"}]
    b = make(subnets=other)
    with pytest.raises(PolicyError, match="10.0.0.0/24"):
        b.confirm_subnet(0, "10.0.0.0/24")
    with pytest.raises(PolicyError, match="does not match"):
        b.save_home(0, "wrong")                               # replacing the home network also needs the typed subnet
    b.save_home(0, "10.0.0.0/24")
    assert b.confirm_subnet(0, "10.0.0.0/24")["cidr"] == "10.0.0.0/24"


def test_network_change_after_confirm_blocks_new_proposals_and_approvals(make):
    ssid = ["HomeWifi"]
    b = make(ssid_fn=lambda: ssid[0])
    b.confirm_subnet(0, "192.168.1.0/24")
    p = b.propose_next()
    ssid[0] = "CoffeeShop"
    with pytest.raises(PolicyError, match="different network"):
        b.approve(p["id"])
    with pytest.raises(PolicyError, match="different network"):
        b.propose_next()
    assert b.ex.calls == []


def test_vpn_warning_on_confirm_and_on_approval_card(make):
    b = make(vpn_fn=lambda: ["WireGuard Tunnel"])
    r = b.confirm_subnet(0, "192.168.1.0/24")
    assert "VPN" in r["warning"] and r["vpn"] == ["WireGuard Tunnel"]
    assert b.propose_next()["meta"]["vpn"] == ["WireGuard Tunnel"]
    assert b.status()["network"]["vpn"] == ["WireGuard Tunnel"]


def test_public_range_refusal_is_surfaced_as_friendly_message(http):
    pub = [{"index": 0, "alias": "Wi-Fi", "ip": "8.8.8.20", "prefix": 24, "gateway": "8.8.8.1", "cidr": "8.8.8.0/24"}]
    b, s = http(subnets=pub)
    st, _, out = call(s, "POST", "/api/subnet", {"index": 0, "typed": "8.8.8.0/24"}, H)
    j = json.loads(out)
    assert st == 400 and j["friendly"]["code"] == "out_of_scope" and "never" not in j["friendly"]["message"].lower().split()[0:1]
    assert "refuses everything else" in j["friendly"]["message"] and j["friendly"]["details"].startswith("Home Castle")
    assert b.locked_net is None and b.ex.calls == []


def test_model_proposing_public_target_is_refused_friendly(make):
    b = make(replies=['{"reply":"ok","action":{"name":"inventory_discovery","args":{"cidr":"8.8.8.0/24"}}}'])
    b.confirm_subnet(0, "192.168.1.0/24")
    r = b.chat("scan google")
    assert r["proposal"] is None and "refused" in r["notes"][0] and b.ex.calls == []
    from errors import classify
    assert classify(r["notes"][0]) == "out_of_scope"


# ---------- stage tracker ----------
def test_six_stage_tracker_done_current_locked(make):
    b = make()
    s = b.stages()
    assert [x["n"] for x in s] == [1, 2, 3, 4, 5, 6] and s[0]["status"] == "current" and all(x["status"] == "locked" for x in s[1:])
    run_inventory(b, ports=False)
    s = b.stages()
    assert s[0]["status"] == "done" and s[5]["status"] == "locked" and s[5]["hint"] == "Needs a second run to compare"
    assert {x["status"] for x in s} <= {"done", "current", "locked"}


# ---------- findings, verify (gated, single check), differential ----------
def test_findings_appear_after_ports_with_plain_text_and_register_devices(make, tmp_path):
    b = run_inventory(make())
    ids = [f["id"] for f in b.findings]
    assert "telnet_open@192.168.1.31:23" in ids
    f = next(x for x in b.findings if x["check"] == "telnet_open")
    assert f["what_it_means"] and f["technical"] and f["severity"] == "high"
    assert (b.run_dir / "findings.json").is_file()
    reg = json.loads((tmp_path / "devices.json").read_text())["devices"]
    assert "mac:aa:bb:cc:00:00:01" in reg and reg["mac:aa:bb:cc:00:00:01"]["known"] is False
    st = b.state()
    assert st["findings"] and st["inventory"]["devices"][0]["display_name"] and st["spotlight"]


def test_verify_is_gated_single_target_and_does_not_consume_the_stage(make):
    b = run_inventory(make())
    calls_before = len(b.ex.calls)
    prop = b.verify("telnet_open@192.168.1.31:23")
    assert prop["action"] == "verify_check" and prop["target_count"] == 1 and "Re-check just one door (port 23)" in prop["plain"]
    argv = prop["command"]
    assert "-p 23" in argv and argv.rstrip().endswith("192.168.1.31") and "-sT" in argv and "-iL" not in argv and "/" not in argv.split()[-1]
    assert len(b.ex.calls) == calls_before                    # nothing ran until Approve
    b.ex.verify_open = True
    b.approve(prop["id"])
    wait_job(b)
    assert len(b.ex.calls) == calls_before + 1
    f = next(x for x in b.findings if x["id"] == "telnet_open@192.168.1.31:23")
    assert f["status"] == "still_open" and "verify_check" not in b.done
    assert json.loads((b.run_dir / "verifications.json").read_text())[f["id"]]["result"] == "still_open"
    p2 = b.verify(f["id"])                                    # can be repeated
    b.ex.verify_open = False
    b.approve(p2["id"])
    wait_job(b)
    assert next(x for x in b.findings if x["id"] == f["id"])["status"] == "verified_closed"
    assert "verify_result" in ledger_events(b)


def test_verify_refusals(make):
    b = make()
    b.confirm_subnet(0, "192.168.1.0/24")
    with pytest.raises(PolicyError, match="needs inventory_ports"):
        b.verify("telnet_open@192.168.1.31:23")
    for _ in range(2):
        b.approve(b.propose_next()["id"])
        wait_job(b)
    with pytest.raises(PolicyError, match="cannot be re-checked"):
        b.verify("nope@1.2.3.4:23")
    b.findings.append({"id": "x@8.8.8.8:23", "verifiable": True, "device_ip": "8.8.8.8", "port": 23, "title": "t"})
    with pytest.raises(PolicyError, match="not found by the discovery"):
        b.verify("x@8.8.8.8:23")


def test_model_can_never_propose_verify_or_reminder(make):
    b = run_inventory(make())
    for name in ("verify_check", "schedule_reminder", "remove_reminder"):
        with pytest.raises(PolicyError, match="may not propose"):
            b._make_proposal(name, {}, "model")
    assert not {"verify_check", "schedule_reminder", "remove_reminder"} & set(b.allowed_now(False))


def test_check_argv_single_port_shape_is_strict(make, tmp_path):
    b = make()
    b.confirm_subnet(0, "192.168.1.0/24")
    net, rd, nm = b.locked_net, b.run_dir, "/usr/bin/nmap"
    ok = [nm, "-sT", "-Pn", "-p", "23", "--open", "-T3", "--max-retries", "1", "--max-rate", "100", "-n", "-oX", str(rd / "v.xml"), "-oN", str(rd / "v.txt"), "192.168.1.31"]
    be.check_argv(ok, net, rd, nm)
    bad = {"public host": ok[:-1] + ["8.8.8.8"], "cidr": ok[:-1] + ["192.168.1.0/24"], "two hosts": ok + ["192.168.1.9"], "port 0": ["0" if a == "23" else a for a in ok],
           "port range": ["1-1000" if a == "23" else a for a in ok], "port 70000": ["70000" if a == "23" else a for a in ok], "top-ports plus -p": ok + ["--top-ports", "10"],
           "script": ok[:1] + ["--script", "vuln"] + ok[1:], "-p with the subnet": [x for x in ok[:-1]] + [str(net)], "out dir": [str(tmp_path / "o.xml") if a == str(rd / "v.xml") else a for a in ok]}
    for name, argv in bad.items():
        with pytest.raises(PolicyError):
            be.check_argv(argv, net, rd, nm)


def test_differential_summary_uses_previous_run_and_nicknames(make, tmp_path):
    from test_qol_modules import dev, inv_of, make_run
    prev = inv_of([dev("192.168.1.1", "aa:bb:cc:00:00:01", "Netgear"), dev("192.168.1.40", "aa:bb:cc:00:00:40", "Old Co")], "20200101-000000", ports=True)
    make_run(tmp_path / "runs", "20200101-000000", prev["devices"])
    (tmp_path / "runs" / "20200101-000000" / "inventory.json").write_text(json.dumps(prev))
    b = run_inventory(make())
    ch = b.state()["changes"]
    assert ch["has_previous"] and ch["counts"]["new"] >= 1 and ch["counts"]["missing"] == 1
    assert "Since last time" in ch["headline"] and any("Not seen this time" in l and "Old Co" in l for l in ch["lines"])
    st = b.stages()
    assert st[5]["status"] == "done"


# ---------- devices / spotlight over HTTP ----------
def test_nickname_flow_over_http_persists_and_shrinks_spotlight(http, tmp_path):
    b, s = http()
    run_inventory(b)
    st = json.loads(call(s, "GET", "/api/state", None, H)[2])
    sp = st["spotlight"]
    assert len(sp) >= 3 and sp[0]["new"] is True
    key = next(x["key"] for x in sp if x["ip"] == "192.168.1.31")
    r = call(s, "POST", "/api/device", {"key": key, "nickname": "Garage cam <b>", "type": "camera", "known": True}, H)
    assert r[0] == 200 and "<" not in json.loads(r[2])["nickname"]
    st2 = json.loads(call(s, "GET", "/api/state", None, H)[2])
    assert len(st2["spotlight"]) == len(sp) - 1
    d = next(x for x in st2["inventory"]["devices"] if x["ip"] == "192.168.1.31")
    assert d["display_name"].startswith("Garage cam") and d["icon"] and d["type"] == "camera"
    assert call(s, "POST", "/api/device", {"key": "mac:00:00:00:00:00:00", "nickname": "x"}, H)[0] == 400
    assert call(s, "POST", "/api/device", {"key": key, "type": "ufo"}, H)[0] == 400
    assert "Garage cam" in (tmp_path / "devices.json").read_text()


# ---------- cancel ----------
@pytest.mark.skipif(sys.platform == "win32", reason="uses a POSIX shell script as a fake nmap")
def test_cancel_kills_the_nmap_child_cleanly(make, tmp_path):
    script = tmp_path / "fakenmap.sh"
    script.write_text("#!/bin/sh\nsleep 60\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    b = make(nmap=str(script), executor=None)
    assert b.executor == b._default_exec
    b.confirm_subnet(0, "192.168.1.0/24")
    b.approve(b.propose_next()["id"])
    t0 = time.time()
    while b._proc is None and time.time() - t0 < 5:
        time.sleep(0.02)
    proc = b._proc
    assert proc is not None and proc.poll() is None and b.state()["job"]["cancellable"] is True
    assert b.cancel() == {"cancelled": True}
    assert wait_job(b)["status"] == "cancelled"
    assert proc.poll() is not None                              # the child process is really gone
    assert "inventory_discovery" not in b.done and "scan_cancelled" in ledger_events(b)
    assert b.propose_next()["action"] == "inventory_discovery"  # can start again


def test_cancel_when_nothing_running_and_for_elevated_jobs(make):
    b = make()
    with pytest.raises(PolicyError, match="no scan to cancel"):
        b.cancel()
    b.job = {"status": "running", "cancellable": True, "elevated": True}
    r = b.cancel()
    assert r["cancelled"] is False and "administrator" in r["reason"] and not b._cancel.is_set()
    b.job = {"status": "running", "cancellable": False}
    with pytest.raises(PolicyError):
        b.cancel()


def test_scan_progress_has_time_estimate_and_uses_last_run_when_known(make, tmp_path):
    gate = threading.Event()
    b = make()
    orig = b.executor
    b.executor = lambda *a, **k: (gate.wait(5), orig(*a, **k))[1]
    b.confirm_subnet(0, "192.168.1.0/24")
    b.approve(b.propose_next()["id"])
    j = b.state()["job"]
    assert j["estimate"]["basis"] == "a rough guess" and j["estimate"]["seconds"] >= 20 and j["cancellable"] is True
    gate.set()
    wait_job(b)
    old = tmp_path / "runs" / "20200101-000000"
    old.mkdir(parents=True)
    (old / "ledger.jsonl").write_text(json.dumps({"event": "nmap_finished", "action": "inventory_discovery", "exit_code": 0, "seconds": 50.0}) + "\n")
    b2 = make()
    b2.confirm_subnet(0, "192.168.1.0/24")
    p = b2.propose_next()
    assert b2._estimate(b2.proposals[p["id"]]) == {"seconds": 60, "basis": "your last scan"}


# ---------- explain simply ----------
def test_explain_uses_model_text_but_cannot_trigger_actions(make):
    reply = '{"reply":"x","action":{"name":"inventory_ports","args":{}}} Plain: this camera shares video.'
    b = run_inventory(make())
    b.llm_mgr.client.replies = [reply]
    fid = "telnet_open@192.168.1.31:23"
    out = b.explain(fid, "simpler")
    assert out["source"] == "local model" and "camera" in out["text"]
    assert not [p for p in b.proposals.values() if p.status == "pending"]       # text only; nothing proposed or run


def test_explain_falls_back_to_builtin_text_without_model(make):
    b = run_inventory(make())
    b.llm_mgr.client = None
    out = b.explain("telnet_open@192.168.1.31:23")
    assert out["source"] == "built-in" and out["text"] == b.findings[0]["simple"]
    with pytest.raises(PolicyError):
        b.explain("unknown")


# ---------- history, report, audit over HTTP ----------
def test_history_report_audit_endpoints(http, tmp_path):
    b, s = http()
    run_inventory(b)
    runs = json.loads(call(s, "POST", "/api/history", {}, H)[2])["runs"]
    assert runs[0]["run_id"] == b.run_id and runs[0]["device_count"] == 4
    op = json.loads(call(s, "POST", "/api/history/open", {"run_id": b.run_id}, H)[2])
    assert op["findings"] and op["inventory"]["devices"][0]["icon"] and "headline" in op["changes"]
    assert call(s, "POST", "/api/history/open", {"run_id": "../../etc"}, H)[0] == 400
    rep = json.loads(call(s, "POST", "/api/report", {"mask": False}, H)[2])
    assert rep["path"].endswith("report.html") and "<table>" in open(rep["path"], encoding="utf-8").read()
    mrep = json.loads(call(s, "POST", "/api/report", {"mask": True}, H)[2])
    masked = open(mrep["path"], encoding="utf-8").read()
    assert mrep["path"].endswith("report-masked.html") and "aa:bb:cc:00:00:01" not in masked and "aa:bb:cc:xx:xx:xx" in masked
    assert call(s, "POST", "/api/report", {"run_id": "20990101-000000"}, H)[0] == 400
    assert json.loads(call(s, "POST", "/api/history", {}, H)[2])["runs"][0]["has_report"] is True
    entries = json.loads(call(s, "POST", "/api/audit", {}, H)[2])["entries"]
    text = " ".join(e["text"] for e in entries)
    assert "You confirmed your home network" in text and "You approved:" in text and "You exported a report" in text and "Saved 192.168.1.0/24" in text


def test_report_before_any_scan_is_friendly_error(http):
    b, s = http()
    st, _, out = call(s, "POST", "/api/report", {}, H)
    assert st == 400 and "No results" in json.loads(out)["error"]


# ---------- settings + selfcheck + status over HTTP ----------
def test_settings_endpoint_validates_and_logs(http):
    b, s = http()
    run_inventory(b, ports=False)
    r = call(s, "POST", "/api/settings", {"patch": {"theme": "light", "text_scale": 1.3, "plain_language": False}}, H)
    assert r[0] == 200 and json.loads(r[2])["theme"] == "light"
    for patch in ({"theme": "x"}, {"reminder": {"enabled": True}}, {"text_scale": 9}):
        assert call(s, "POST", "/api/settings", {"patch": patch}, H)[0] == 400
    assert json.loads(call(s, "GET", "/api/state", None, H)[2])["settings"]["text_scale"] == 1.3
    assert "settings_changed" in ledger_events(b)


def test_selfcheck_endpoint_reports_each_known_failure(http):
    b, s = http(nmap="")
    j = json.loads(call(s, "POST", "/api/selfcheck", {}, H)[2])
    rows = {r["id"]: r for r in j["rows"]}
    assert j["overall"] == "bad" and rows["nmap"]["level"] == "bad" and "Install nmap" in rows["nmap"]["next_step"] and rows["local_only"]["level"] == "ok"
    assert rows["npcap"]["level"] == "warn" and rows["network"]["level"] == "ok"


class StateMgr(FakeMgr):
    def __init__(self, state, message="m"):
        super().__init__(llmmod.StubClient([]) if state == "ready" else None)
        self.state, self.message = state, message

    def restart(self):
        self.state = "starting"


@pytest.mark.parametrize("state,msg,dot", [("ready", "m", "green"), ("ready", "x - smoke test FAILED: boom", "amber"), ("starting", "m", "amber"), ("unloaded", "m", "amber"),
                                           ("needs_setup", "m", "amber"), ("error", "CUDA error: out of memory", "red")])
def test_model_health_dot(make, state, msg, dot):
    b = make(mgr=StateMgr(state, msg))
    m = b.status()["model"]
    assert m["dot"] == dot and m["can_restart"] is True
    if state == "error":
        assert m["friendly"]["code"] == "model_oom" and "Free up GPU" in m["friendly"]["next_step"]
    assert b.model_restart()["state"] == "starting"


def test_restart_not_available_for_backends_without_it(make):
    with pytest.raises(PolicyError):
        make().model_restart()


def test_offline_indicator_flips_only_while_downloading(make):
    b = make()
    assert b.status()["offline"]["offline"] is True and "Offline" in b.status()["offline"]["label"]
    b.job = {"status": "running", "label": "Downloading model"}
    assert b.status()["offline"]["offline"] is False and "Online" in b.status()["offline"]["label"]
    b.job = {"status": "running", "label": "Host discovery"}
    assert b.status()["offline"]["offline"] is True


def test_repeated_state_polls_reuse_cached_network_probes(make):
    calls = {"ssid": 0, "vpn": 0}

    def ssid():
        calls["ssid"] += 1
        return "HomeWifi"

    def vpn():
        calls["vpn"] += 1
        return []

    b = make(ssid_fn=ssid, vpn_fn=vpn)
    b.state()
    b.state()
    b.state()
    assert calls == {"ssid": 1, "vpn": 1}


def test_status_block_shows_ssid_cidr_tools_and_home_state(make):
    b = make()
    s = b.status()
    assert s["network"]["ssid"] == "HomeWifi" and s["network"]["cidr"] == "192.168.1.0/24" and s["network"]["home"]["status"] == "unsaved"
    assert s["tools"]["nmap"] is True and s["tools"]["npcap"] is False and "basic" in s["tools"]["mode"]
    b.confirm_subnet(0, "192.168.1.0/24")
    b._net_cache.clear()
    assert b.status()["network"]["home"]["status"] == "match"


# ---------- chips in state and chat ----------
def test_chips_in_state_and_chat_reply_come_from_code(make):
    b = make(replies=['{"reply":"Try [chip: wipe the router] now"}'])
    st = b.state()
    assert [c["label"] for c in st["starter_chips"]][:2] == ["What does this app do?", "Find the devices on my network"]
    r = b.chat("hello")
    assert "wipe the router" not in json.dumps(r["chips"]) and all(c["kind"] in ("say", "next", "ui") for c in r["chips"])


# ---------- reminder: off by default, approval card, exact command ----------
def test_reminder_needs_approval_runs_exact_schtasks_and_turns_on(make, tmp_path):
    ran = []

    class CP:
        returncode, stdout, stderr = 0, "", ""
    b = make(setup_runner=lambda argv, **k: ran.append(argv) or CP())
    assert b.settings.view()["reminder"]["enabled"] is False
    prop = b.reminder_propose(14, "18:30")
    assert prop["command"].startswith("schtasks /Create /TN HomeCastle-Reminder /XML") and "every 14 days at 18:30" in prop["plain"] and "never scans" in prop["plain"]
    xml = tmp_path / "reminder" / "HomeCastle-Reminder.xml"
    raw = xml.read_bytes()
    assert raw[:2] in (b"\xff\xfe", b"\xfe\xff") and "--remind" in raw.decode("utf-16") and "nmap" not in raw.decode("utf-16").lower()
    assert ran == [] and b.settings.view()["reminder"]["enabled"] is False        # nothing yet
    b.approve(prop["id"])
    wait_job(b)
    assert ran == [["schtasks", "/Create", "/TN", "HomeCastle-Reminder", "/XML", str(xml), "/F"]]
    assert b.settings.view()["reminder"] == {"enabled": True, "every_days": 14, "time": "18:30"}
    rem = b.reminder_remove()
    assert rem["command"] == "schtasks /Delete /TN HomeCastle-Reminder /F"
    b.approve(rem["id"])
    wait_job(b)
    assert ran[-1] == ["schtasks", "/Delete", "/TN", "HomeCastle-Reminder", "/F"] and b.settings.view()["reminder"]["enabled"] is False


def test_declined_reminder_changes_nothing_and_bad_values_refused(make, tmp_path):
    ran = []
    b = make(setup_runner=lambda argv, **k: ran.append(argv))
    p = b.reminder_propose()
    b.decline(p["id"])
    assert ran == [] and b.settings.view()["reminder"]["enabled"] is False
    for days, tm in ((0, "19:00"), (30, "99:99"), (30, "19:00; calc")):
        with pytest.raises(PolicyError):
            b.reminder_propose(days, tm)
    with pytest.raises(PolicyError, match="unexpected argument"):
        b._make_proposal("schedule_reminder", {"cmd": "calc"}, "user")


@pytest.mark.skipif(sys.platform == "win32", reason="checks the non-Windows refusal")
def test_reminder_on_non_windows_fails_clearly_without_running(make):
    b = make()
    p = b.reminder_propose()
    b.approve(p["id"])
    j = wait_job(b)
    assert j["status"] == "error" and "only supported on Windows" in j["error"] and b.settings.view()["reminder"]["enabled"] is False


# ---------- idle unload / wake / restart ----------
class ProcClient:
    proc = object()
    name = "fake"

    def __init__(self):
        self.stopped = 0

    def stop(self):
        self.stopped += 1

    def chat(self, *a, **k):
        return "OK"


@pytest.fixture
def mgr(tmp_path, cfg):
    cfg = json.loads(json.dumps(cfg))
    m = llmmod.LLMManager(cfg, APP, tmp_path)
    t = [0.0]
    m._clock = lambda: t[0]
    m._last_used = 0.0
    m.client, m.state, m.message = ProcClient(), "ready", "m"
    m.t = t
    return m


def test_idle_unload_after_configured_minutes_and_touch_resets(mgr):
    mgr.idle_minutes = 10
    c = mgr.client
    mgr.t[0] = 599
    assert mgr.maybe_unload() is False and mgr.state == "ready"
    mgr.touch()
    mgr.t[0] = 1100
    assert mgr.maybe_unload() is False                       # 501 s since touch
    mgr.t[0] = 599 + 601
    assert mgr.maybe_unload() is True and mgr.state == "unloaded" and mgr.client is None and c.stopped == 1


def test_idle_unload_never_when_zero_busy_or_not_ours(mgr):
    mgr.t[0] = 10**6
    mgr.idle_minutes = 0
    assert mgr.maybe_unload() is False
    mgr.idle_minutes = 5
    assert mgr.maybe_unload(busy=True) is False
    mgr.client = llmmod.StubClient([])                       # stub / Ollama: no process we own
    assert mgr.maybe_unload() is False and mgr.state == "ready"


def test_wake_and_restart_start_init_in_background(mgr, monkeypatch):
    calls = []
    monkeypatch.setattr(mgr, "init", lambda: calls.append(1))
    mgr.state, mgr.client = "unloaded", None
    mgr.ensure_loaded()
    assert mgr.state == "starting"
    time.sleep(0.1)
    assert calls == [1]
    mgr.ensure_loaded()                                      # not unloaded any more: no second start
    time.sleep(0.05)
    assert calls == [1]
    c = mgr.client = ProcClient()
    mgr.restart()
    time.sleep(0.1)
    assert c.stopped == 1 and calls == [1, 1] and mgr.state == "starting"


def test_chat_while_unloaded_wakes_the_model(make):
    woke = []

    class M(StateMgr):
        def ensure_loaded(self):
            woke.append(1)
    b = make(mgr=M("unloaded"))
    r = b.chat("hi")
    assert woke == [1] and "asleep" in r["reply"]


def test_backend_pushes_idle_setting_to_manager(make):
    m = StateMgr("ready")
    m.idle_minutes = 99
    b = make(mgr=m)
    assert m.idle_minutes == 15
    b.set_settings({"idle_unload_minutes": 3})
    assert m.idle_minutes == 3
