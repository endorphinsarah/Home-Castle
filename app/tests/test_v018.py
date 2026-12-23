"""v0.1.8: automatic helper pick, grandma download copy, and confirmed review fixes."""
from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest

import backend as be
import gpu_free as gf
import hardware as hw
import llm as llmmod
import netident
import netinfo
import scanner as sc
import select_model as sm
from conftest import APP, CAND
from errors import PolicyError
from test_http import TOKEN, call

M = sm.load_manifest(APP / "models_manifest.json")
H = {"X-HH-Token": TOKEN}
QUANT_TOKENS = ("q4", "q5", "q6", "q8", "iq4", "iq3", "k_m", "k_xl", "ud-", "gguf", "gib", "vram", "moe", "quant", "offload")


def gpu(total, free=None, index=0, name="Test GPU"):
    return {"index": index, "name": name, "vram_total_mb": total, "vram_free_mb": total - 500 if free is None else free}


def pick_best(gpus, ram_gb, disk_gb=500):
    best = hw._best_gpu(gpus)
    return sm.select(M, best, ram_gb * 1024, disk_gb * 10**9), best


def plain_blob(sel):
    p = sel.get("plain") or sm.plain_setup(sel)
    return " ".join(str(p.get(k) or "") for k in ("headline", "speed", "hint", "size", "time", "button")).lower()


def assert_plain(sel):
    blob = plain_blob(sel)
    for tok in QUANT_TOKENS:
        assert tok not in blob, (tok, blob)
    assert sel["pick"] is not None
    assert (sel.get("plain") or {}).get("headline") == sm.PLAIN_PICKED or sel.get("mode") == "too_weak"


def test_auto_pick_multi_gpu_6gb_plus_8gb():
    gpus = [gpu(6144, 5900, 0, "Small GPU"), gpu(8192, 7311, 1, "Bigger GPU")]
    sel, best = pick_best(gpus, 32)
    assert best["vram_total_mb"] == 8192
    assert sel["pick"]["id"] == "helper-8gb"
    assert_plain(sel)


def test_auto_pick_single_8gb():
    sel, _ = pick_best([gpu(8192, 7311)], 32)
    assert sel["pick"]["id"] == "helper-8gb" and sel["mode"] == "partial_offload"
    assert_plain(sel)


def test_auto_pick_6gb():
    sel, _ = pick_best([gpu(6144, 5500)], 16)
    assert sel["pick"]["id"] in {m["id"] for m in M["models"]}
    assert_plain(sel)


def test_auto_pick_no_gpu():
    sel = sm.select(M, None, 64 * 1024, 500 * 10**9)
    assert sel["mode"] == "cpu_only" and sel["pick"]["id"] == "helper-8gb"
    assert_plain(sel)


def test_auto_pick_low_ram():
    sel, _ = pick_best([gpu(8192, 7311)], 8)
    assert sel["pick"] is not None
    assert_plain(sel)


def test_auto_pick_low_disk():
    sel, _ = pick_best([gpu(8192, 7311)], 32, disk_gb=15)
    assert sel["pick"]["id"] == "helper-low"
    assert_plain(sel)


def test_default_setup_copy_has_no_quant_tokens():
    samples = [
        pick_best([gpu(8192, 7311)], 32)[0],
        pick_best([gpu(6144, 5500)], 16)[0],
        sm.select(M, None, 64 * 1024, 500 * 10**9),
        pick_best([gpu(6144, 5500)], 8)[0],
        pick_best([gpu(8192, 7311)], 32, disk_gb=15)[0],
    ]
    for sel in samples:
        assert_plain(sel)
        assert "about " in (sel.get("plain") or {}).get("size", "")
        assert "Download the AI helper" == (sel.get("plain") or {}).get("button")


def test_existing_model_file_is_reused(tmp_path, cfg):
    cfg = json.loads(json.dumps(cfg))
    cfg["backend"] = "llamacpp"
    models = tmp_path / "models"
    models.mkdir()
    cfg["llama_cpp"]["model_dir"] = str(models)
    entry = next(m for m in M["models"] if m["id"] == "helper-8gb")
    with open(models / entry["file"], "wb") as f:
        f.truncate(entry["file_size_bytes"])
    hw8 = {"gpus": [gpu(8192, 7311)], "best_gpu": gpu(8192, 7311), "ram": {"total_mb": 32768, "available_mb": 20000},
           "free_disk_bytes": 500 * 10**9, "cpu": {"name": "Test CPU", "logical_count": 8}}
    mgr = llmmod.LLMManager(cfg, APP, tmp_path, hw=lambda d: hw8)
    planned = mgr.plan()
    assert planned["reuse"] is True
    assert planned["plain"]["button"] == sm.PLAIN_REUSE_BUTTON
    mgr.init()
    assert mgr.choice_id() == entry["id"]
    assert mgr.state in ("model_missing", "error", "starting", "ready")
    # Truncated zeros fail the hash check rather than triggering a new download.
    assert mgr.download_info() is None or mgr.state != "needs_setup"


def test_saved_gateway_mac_unreadable_is_not_a_match(tmp_path):
    hn = netident.HomeNetwork(tmp_path / "home.json")
    cand = {"alias": "Wi-Fi", "gateway": "192.168.1.1", "cidr": "192.168.1.0/24"}
    arp = "  192.168.1.1  aa-bb-cc-00-00-01  dynamic\n"
    hn.save(netident.identity(cand, "HomeWifi", arp))
    res = hn.check(netident.identity(cand, "HomeWifi", ""))
    assert res["status"] == "unknown"
    assert "router" in " ".join(res["reasons"])


def test_saved_ssid_unreadable_on_wifi_is_not_a_match(tmp_path):
    hn = netident.HomeNetwork(tmp_path / "home.json")
    cand = {"alias": "Wi-Fi", "gateway": "192.168.1.1", "cidr": "192.168.1.0/24"}
    arp = "  192.168.1.1  aa-bb-cc-00-00-01  dynamic\n"
    hn.save(netident.identity(cand, "HomeWifi", arp))
    res = hn.check(netident.identity(cand, None, arp))
    assert res["status"] == "unknown"


def test_scan_recheck_compares_gateway_mac(make):
    b = make()
    b.confirm_home(0)
    p = b.propose_next()
    b._arp_text = "  192.168.1.1   11-22-33-44-55-66   dynamic\n"
    b._net_cache.clear()
    with pytest.raises(PolicyError, match="home network"):
        b.approve(p["id"])
    assert b.ex.calls == []


def test_vpn_check_failure_is_unknown_and_blocks(make, monkeypatch):
    monkeypatch.setattr(netident, "IS_WIN", True)

    def boom(*a, **k):
        raise OSError("powershell failed")

    assert netident.vpn_active(run=boom) is None
    b = make(vpn_fn=lambda: None)
    with pytest.raises(PolicyError, match="could not tell whether a VPN is on"):
        b.confirm_home(0)
    assert b.locked_net is None
    assert b.status()["network"]["vpn_unknown"] is True


def test_vpn_cache_is_bypassed_at_confirm(make):
    state = {"vpn": []}
    b = make(vpn_fn=lambda: list(state["vpn"]))
    assert b._vpn() == []
    state["vpn"] = ["WireGuard Tunnel"]
    with pytest.raises(PolicyError, match="Please pause your VPN"):
        b.confirm_home(0)


def test_own_pids_fail_closed(monkeypatch):
    monkeypatch.setattr(gf, "own_pids", lambda: None)
    assert gf.is_denied(1234, "chrome.exe", None, None)[0] is True
    g = gf.GpuFree(gpu_procs=lambda: {}, procs=lambda: [{"pid": 104, "name": "chrome.exe", "exe": None, "username": "PC\\s"}],
                   own=lambda: None, closer=lambda p: 1, killer=lambda p: None, alive=lambda p: True, vram=lambda: 1)
    assert g.scan()["items"] == []


def test_pid_reuse_checks_create_time():
    procs = [{"pid": 108, "name": "blender.exe", "exe": r"C:\Program Files\Blender\blender.exe", "username": "PC\\s", "create_time": 10.0}]
    gpu_map = {108: {"name": "blender.exe", "exe": None, "vram_mb": 3000, "kind": "gpu_compute"}}
    closed = []
    g = gf.GpuFree(gpu_procs=lambda: dict(gpu_map), procs=lambda: list(procs), own=lambda: {1},
                   closer=lambda p: closed.append(p) or 1, killer=lambda p: None, alive=lambda p: True, vram=lambda: 1)
    g.scan()
    procs[0] = dict(procs[0], create_time=99.0)
    r = g.close_selected([108])[0]
    assert r["status"] == "refused" and closed == []


def test_force_close_requires_each_pid_grace_and_clears_requested():
    procs = [
        {"pid": 800, "name": "brave.exe", "exe": r"C:\Brave\brave.exe", "username": "PC\\s", "create_time": 1.0},
        {"pid": 801, "name": "brave.exe", "exe": r"C:\Brave\brave.exe", "username": "PC\\s", "create_time": 1.0},
    ]
    clock = {"t": 1000.0}
    killed = []
    g = gf.GpuFree(gpu_procs=lambda: {}, procs=lambda: list(procs), own=lambda: {1},
                   closer=lambda p: 1, killer=lambda p: killed.append(p), alive=lambda p: True,
                   vram=lambda: 1, clock=lambda: clock["t"])
    g.scan()
    g.close_selected([800])
    # Oldest group request is already past the grace period, but PID 801 was asked later.
    g._requested[800] = 1000.0
    g._requested[801] = 1008.0
    clock["t"] = 1011.0
    r = g.force_close(800, True)
    assert r["status"] == "refused" and killed == []
    clock["t"] = 1020.0
    r = g.force_close(800, True)
    assert r["status"] == "force_closed"
    assert 800 not in g._requested and 801 not in g._requested


def test_force_close_refused_without_psutil(monkeypatch):
    monkeypatch.setattr(gf, "psutil_available", lambda: False)
    g = gf.GpuFree(gpu_procs=lambda: {}, procs=lambda: [{"pid": 108, "name": "blender.exe", "exe": None, "username": "x", "create_time": 1}],
                   own=lambda: {1}, closer=lambda p: 1, killer=lambda p: (_ for _ in ()).throw(AssertionError("killed")),
                   alive=lambda p: True, vram=lambda: 1, clock=lambda: 100.0)
    g.scan()
    g._requested[108] = 0
    g._last[108] = {"name": "blender.exe", "create_time": 1}
    r = g.force_close(108, True)
    assert r["status"] == "refused"


def test_windows_pid_alive_does_not_use_os_kill():
    src = Path(gf.__file__).read_text(encoding="utf-8")
    assert "os.kill(pid, 0)" in src  # POSIX fallback remains
    assert "if IS_WIN:" in src
    assert "_win_pid_alive" in src
    win_fn = src.split("def pid_alive", 1)[1]
    # The Windows branch must call the safe helper, not os.kill.
    assert "_win_pid_alive" in win_fn.split("os.kill", 1)[0]


def test_elevated_timeout_kills_process_tree():
    src = Path(be.__file__).read_text(encoding="utf-8")
    assert "GetProcessId" in src
    assert "_taskkill_tree(pid, force=True)" in src
    assert "including any helper programs it started" in src


def test_replace_home_and_elevated_reject_string_false(make):
    assert be.json_flag("false") is False
    assert be.json_flag("true") is False
    assert be.json_flag(True) is True
    assert be.json_flag(False) is False
    b = make()
    srv = be.make_server(b, TOKEN, APP / "ui")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        st, _, out = call(srv, "POST", "/api/home/confirm", {"index": 0, "replace_home": "false"}, H)
        assert st == 200
        p = b.propose_next()
        st, _, out = call(srv, "POST", "/api/approve", {"id": p["id"], "elevated": "false"}, H)
        assert st == 200
        assert b.job.get("elevated") is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_allow_multiple_ignored_when_frozen(monkeypatch, tmp_path):
    import main
    monkeypatch.setattr(main, "FROZEN", True)
    monkeypatch.setattr(main, "data_dir", lambda: tmp_path)
    called = {"n": 0}

    class Lock:
        def acquire(self):
            called["n"] += 1
            return False

        def holder_pid(self):
            return 1

        def holder_alive(self):
            return True

        def release(self):
            pass

    monkeypatch.setattr(main, "InstanceLock", lambda path: Lock())
    monkeypatch.setattr(main, "notify", lambda *a, **k: None)
    monkeypatch.setattr(main.diaglog, "init", lambda dd: None)
    monkeypatch.setattr(main, "_log_startup", lambda dd: None)
    assert main.main(["--allow-multiple"]) == 2
    assert called["n"] == 1


def test_extra_host_in_llama_args_is_rejected():
    s = llmmod.LlamaServer("llama-server", "m.gguf", 1234, "KEY", {"extra_args": ["--host", "0.0.0.0"]})
    with pytest.raises(llmmod.LLMError, match="this computer only"):
        s.build_args()
    s2 = llmmod.LlamaServer("llama-server", "m.gguf", 1234, "KEY", {"extra_args": ["--host=0.0.0.0"]})
    with pytest.raises(llmmod.LLMError):
        s2.build_args()


def test_loopback_requests_do_not_follow_redirects():
    src = Path(llmmod.__file__).read_text(encoding="utf-8")
    assert "_NoRedirect" in src and "_urlopen_loopback" in src
    assert "urllib.request.urlopen" not in src.split("def ensure_model", 1)[0]


def test_detect_subnets_handles_json_null(monkeypatch):
    monkeypatch.setattr(netinfo, "IS_WIN", True)

    class CP:
        stdout = "null"
        returncode = 0

    assert netinfo.detect_subnets(run=lambda *a, **k: CP()) == []


def test_reverse_dns_does_not_change_process_timeout(monkeypatch):
    before = socket.getdefaulttimeout()
    socket.setdefaulttimeout(7.5)
    try:
        monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: (_ for _ in ()).throw(socket.herror("nope")))
        assert sc.reverse_dns("192.168.1.1", timeout=0.05) is None
        assert socket.getdefaulttimeout() == 7.5
    finally:
        socket.setdefaulttimeout(before)


def test_port_scan_cancel_is_responsive():
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(sc.ScanCancelled):
        sc.scan_ports(None, ["127.0.0.1"], ports=(9, 11, 13), cancel=cancel, allow_loopback=True)


def test_auto_pick_only_returns_curated_manifest_entries():
    ids = {m["id"] for m in M["models"]}
    samples = [
        pick_best([gpu(6144, 5900), gpu(8192, 7311, 1)], 32)[0],
        pick_best([gpu(8192, 7311)], 32)[0],
        pick_best([gpu(6144, 5500)], 16)[0],
        sm.select(M, None, 64 * 1024, 500 * 10**9),
        pick_best([gpu(8192, 7311)], 8)[0],
        pick_best([gpu(24576, 23000)], 32)[0],
        pick_best([gpu(32768, 31000)], 32)[0],
    ]
    for sel in samples:
        assert sel["pick"]["id"] in ids
        assert sel["pick"]["id"].startswith("helper-")


def test_every_curated_entry_has_sha256_url_and_inference():
    assert 3 <= len(M["models"]) <= 5
    for m in M["models"]:
        assert len(m["sha256"]) == 64 and int(m["sha256"], 16) >= 0
        assert m["url"].startswith("https://huggingface.co/") and m["url"].endswith(m["file"])
        inf = llmmod.pinned_inference(m, M)
        assert inf["temperature"] == 0.0 and inf["seed"] == 1 and inf["top_k"] == 1
        assert inf["reasoning"] == "off"


def test_requests_carry_pinned_sampling_settings(monkeypatch):
    seen = []

    def fake_post(url, body, headers, timeout):
        seen.append(dict(body))
        return {"choices": [{"message": {"content": "OK"}}]}

    monkeypatch.setattr(llmmod, "_post_json", fake_post)
    for entry in M["models"]:
        seen.clear()
        inf = entry["inference"]
        client = llmmod.OpenAICompatClient("http://127.0.0.1:9", inference=inf)
        client.chat([{"role": "user", "content": "hi"}])
        client.chat([{"role": "user", "content": "again"}], json_mode=True)
        assert len(seen) == 2
        for body in seen:
            assert body["temperature"] == inf["temperature"] == 0.0
            assert body["top_p"] == inf["top_p"] == 1.0
            assert body["top_k"] == inf["top_k"] == 1
            assert body["seed"] == inf["seed"] == 1
            assert body["n_ctx"] == inf["ctx"]
            assert body["reasoning_effort"] == "none"
            assert body["chat_template_kwargs"] == {"enable_thinking": False}
        args = llmmod.LlamaServer("llama-server", "m.gguf", 1, "k", {"inference": inf, "ctx": inf["ctx"]}).build_args("--cpu-moe --reasoning-budget")
        assert args[args.index("--temp") + 1] == "0.0"
        assert args[args.index("--seed") + 1] == "1"
        assert args[args.index("--top-k") + 1] == "1"
        assert args[args.index("--top-p") + 1] == "1.0"
        assert args[args.index("-c") + 1] == str(inf["ctx"])
        assert "--reasoning-budget" in args


def test_startup_logs_pinned_settings_for_each_curated_helper(tmp_path, cfg, monkeypatch):
    logs = []
    monkeypatch.setattr(llmmod, "start_llamacpp", lambda *a, **k: llmmod.StubClient(["OK"]))
    import diaglog
    monkeypatch.setattr(diaglog, "log", lambda level, event, **kw: logs.append((event, kw)))
    for entry in M["models"]:
        logs.clear()
        cfg_i = json.loads(json.dumps(cfg))
        cfg_i["backend"] = "llamacpp"
        models = tmp_path / entry["id"]
        models.mkdir()
        cfg_i["llama_cpp"]["model_dir"] = str(models)
        data = b"tiny-helper"
        patched = dict(entry, file_size_bytes=len(data), sha256=__import__("hashlib").sha256(data).hexdigest())
        (models / entry["file"]).write_bytes(data)
        hw8 = {"gpus": [gpu(8192, 7311)], "best_gpu": gpu(8192, 7311), "ram": {"total_mb": 32768, "available_mb": 20000},
               "free_disk_bytes": 500 * 10**9, "cpu": {"name": "Test CPU", "logical_count": 8}}
        mgr = llmmod.LLMManager(cfg_i, APP, tmp_path / ("data-" + entry["id"]), hw=lambda d: hw8)
        mgr.manifest["models"] = [dict(m, file_size_bytes=len(data), sha256=patched["sha256"]) if m["id"] == entry["id"] else m
                                  for m in mgr.manifest["models"]]
        mgr.cfg["smoke_test"] = False
        mgr.set_choice(patched["id"])
        runtime = [kw for event, kw in logs if event == "model_runtime"]
        assert runtime, entry["id"]
        settings = runtime[-1]["settings"]
        inf = entry["inference"]
        assert f"id={patched['id']}" in settings
        assert "temperature=0.0" in settings and "seed=1" in settings and "top_k=1" in settings
        assert f"ctx={inf['ctx']}" in settings and "reasoning=off" in settings
        assert runtime[-1].get("phase") == "startup"


def test_download_can_be_cancelled(tmp_path):
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(llmmod.DownloadCancelled):
        llmmod.ensure_model({"url": "https://huggingface.co/a/b/resolve/main/m.gguf", "file": "m.gguf",
                             "sha256": "a" * 64, "size_bytes": 10}, tmp_path, cancel=cancel, free_bytes=10**12,
                            opener=lambda *a, **k: (_ for _ in ()).throw(AssertionError("should not download")))


def test_error_report_includes_pinned_helper_settings():
    import errors as er
    er.set_runtime_info("id=helper-8gb temperature=0.0 seed=1")
    try:
        details = er.friendly("The look around did not finish")["details"]
        assert "helper-8gb" in details and "temperature=0.0" in details
        assert details.startswith("Home Castle ")
    finally:
        er.set_runtime_info("")


def test_workflow_least_privilege_and_main_only_release():
    yml = (APP.parent / ".github" / "workflows" / "windows-alpha.yml").read_text(encoding="utf-8")
    assert "contents: read" in yml
    assert "contents: write" in yml
    assert "workflow_dispatch" not in yml.split("Publish Windows release", 1)[-1] or "refs/heads/main" in yml
    assert "github.event_name == 'workflow_dispatch'" not in yml
    assert "actions/checkout@" in yml and "@v4" not in yml.split("actions/checkout@", 1)[1][:50]


def test_powershell_uses_system32_path():
    argv = __import__("winproc").powershell_argv("Get-Date")
    assert "System32" in argv[0] and argv[0].endswith("powershell.exe")
