import hashlib
import io
import json
import threading
import time

import pytest

import backend as be
import llm as llmmod
from conftest import APP, CAND, Exec, FakeMgr, wait_job
from test_http import TOKEN, call




class Resp(io.BytesIO):
    def __init__(self, data, status=200):
        super().__init__(data)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def make_opener(data, log):
    def opener(req, timeout=0):
        rng = req.headers.get("Range")
        log.append(rng)
        if rng:
            start = int(rng.split("=")[1].split("-")[0])
            return Resp(data[start:], 206)
        return Resp(data, 200)
    return opener


def cfgd(sha, size, tmp=None):
    return {"url": "https://huggingface.co/a/b/resolve/main/m.gguf", "file": "m.gguf", "sha256": sha, "size_bytes": size}


# ---------- download: resume, disk, checksum ----------
def test_download_resumes_with_range_and_verifies(tmp_path):
    data = bytes(range(256)) * 4000
    sha = hashlib.sha256(data).hexdigest()
    (tmp_path / "m.gguf.part").write_bytes(data[:300000])
    log = []
    p = llmmod.ensure_model(cfgd(sha, len(data)), tmp_path, opener=make_opener(data, log), free_bytes=10**12)
    assert log == ["bytes=300000-"] and p.read_bytes() == data and not (tmp_path / "m.gguf.part").exists()


def test_download_restarts_if_server_ignores_range(tmp_path):
    data = b"abc" * 100000
    sha = hashlib.sha256(data).hexdigest()
    (tmp_path / "m.gguf.part").write_bytes(b"garbage-prefix")
    opener = lambda req, timeout=0: Resp(data, 200)
    assert llmmod.ensure_model(cfgd(sha, len(data)), tmp_path, opener=opener, free_bytes=10**12).read_bytes() == data


def test_download_refuses_when_disk_too_small_before_any_request(tmp_path):
    log = []
    with pytest.raises(llmmod.LLMError, match="free storage space"):
        llmmod.ensure_model(cfgd("a" * 64, 5 * 10**9), tmp_path, opener=make_opener(b"x", log), free_bytes=6 * 10**9)
    assert log == []


def test_disk_check_counts_existing_part_file(tmp_path):
    data = b"z" * 100000
    sha = hashlib.sha256(data).hexdigest()
    (tmp_path / "m.gguf.part").write_bytes(data[:90000])
    # remaining 10 KB + 2 GiB headroom needed; free just above that must pass
    llmmod.ensure_model(cfgd(sha, len(data)), tmp_path, opener=make_opener(data, []), free_bytes=2 * 2**30 + 20000)


# ---------- manager: manifest-driven, choice persisted, smoke test ----------
HW8 = {"gpus": [{"index": 0, "name": "RTX 3070 Ti", "vram_total_mb": 8192, "vram_free_mb": 7311, "source": "nvidia-smi"}],
       "best_gpu": {"index": 0, "name": "RTX 3070 Ti", "vram_total_mb": 8192, "vram_free_mb": 7311, "source": "nvidia-smi"},
       "ram": {"total_mb": 32768, "available_mb": 20000}, "free_disk_bytes": 500 * 10**9}


@pytest.fixture
def mgr(tmp_path, cfg):
    cfg = json.loads(json.dumps(cfg))
    cfg["backend"] = "llamacpp"
    cfg["llama_cpp"]["model_dir"] = str(tmp_path / "models")
    return llmmod.LLMManager(cfg, APP, tmp_path, hw=lambda d: HW8)


def test_fresh_install_needs_setup_and_plan_recommends_for_8gb(mgr):
    mgr.init()
    assert mgr.state == "needs_setup" and mgr.download_info() is None
    p = mgr.plan()
    assert p["selection"]["pick"]["id"] == "helper-8gb" and p["selection"]["mode"] == "partial_offload"
    assert p["selection"]["reason"] == "Your computer can run your helper, though it will run a little slower than usual right now."
    assert p["selection"]["download_label"] == "17.6 GB download"
    assert "MoE" not in p["selection"]["reason"] and "GiB" not in p["selection"]["reason"]
    assert p["hardware"]["best_gpu"]["name"] == "RTX 3070 Ti" and len(p["all_models"]) == 4
    assert p["selection"]["debug"]["quant"] == "IQ4_NL"
    assert p["plain"]["headline"] == "We picked the best AI helper for this computer."
    assert p["plain"]["button"] == "Download the AI helper"
    blob = " ".join(str(p["plain"].get(k) or "") for k in ("headline", "speed", "hint", "size", "time", "button")).lower()
    for word in ("iq4", "q4_", "q8", "gguf", "vram", "moe", "gib", "quant"):
        assert word not in blob


def test_choice_persists_and_missing_file_offers_gated_download(mgr, tmp_path):
    mgr.set_choice("helper-low")
    assert mgr.state == "model_missing"
    info = mgr.download_info()
    assert info["file"].endswith(".gguf") and info["host"] == "huggingface.co" and len(info["sha256"]) == 64
    assert json.loads((tmp_path / "model-choice.json").read_text())["model_id"] == "helper-low"
    with pytest.raises(llmmod.LLMError):
        mgr.set_choice("not-a-model")


def test_smoke_test_reports_without_changing_state(mgr):
    mgr.client = llmmod.StubClient(["OK"])
    mgr.state, mgr.message = "ready", "m"
    assert mgr.smoke_test() is True and "smoke test passed" in mgr.message and mgr.state == "ready"

    class Boom:
        def chat(self, *a, **k):
            raise RuntimeError("server died")
    mgr.client, mgr.message = Boom(), "m"
    assert mgr.smoke_test() is False and "FAILED" in mgr.message and mgr.state == "ready"


def test_start_runs_smoke_hook_after_verified_load(mgr, tmp_path, monkeypatch):
    e = next(m for m in mgr.manifest["models"] if m["id"] == "helper-low")
    data = b"tiny"
    e = dict(e, file_size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    mgr.manifest["models"] = [e]
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / e["file"]).write_bytes(data)
    seen = {}
    monkeypatch.setattr(llmmod, "start_llamacpp", lambda cfg, *a, **k: seen.update(cfg=cfg) or llmmod.StubClient(["OK"]))
    mgr.set_choice(e["id"])
    assert mgr.state == "ready" and "smoke test passed" in mgr.message
    assert seen["cfg"]["cpu_moe"] is False  # a 4-byte "model" fits fully in VRAM -> no --cpu-moe and seen["cfg"]["model_path"].endswith(e["file"])


def test_start_refuses_tampered_model(mgr, tmp_path):
    e = mgr.manifest["models"][0]
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / e["file"]).write_bytes(b"not the model")
    mgr.set_choice(e["id"])
    assert mgr.state == "error" and "SHA-256" in mgr.message


# ---------- backend + HTTP: accept creates a GATED proposal, never downloads by itself ----------
@pytest.fixture
def srv(tmp_path, cfg):
    cfg = json.loads(json.dumps(cfg))
    cfg["backend"] = "llamacpp"
    cfg["llama_cpp"]["model_dir"] = str(tmp_path / "models")
    m = llmmod.LLMManager(cfg, APP, tmp_path, hw=lambda d: HW8)
    m.init()
    downloads = []
    m.download = lambda progress=None: downloads.append(1)
    b = be.Backend(cfg, tmp_path, m, APP, scanner=Exec(), subnets=CAND, arp_text="", local_ips=["192.168.1.20"])
    server = be.make_server(b, TOKEN, APP / "ui")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield b, server, downloads
    server.shutdown()
    server.server_close()


H = {"X-HH-Token": TOKEN}


def test_setup_plan_endpoint(srv):
    _, s, _ = srv
    st, _, out = call(s, "POST", "/api/setup/plan", {}, H)
    j = json.loads(out)
    assert st == 200 and j["selection"]["pick"]["id"] == "helper-8gb"
    assert j["selection"]["reason"].startswith("Your computer can run your helper")
    assert j["selection"]["download_label"] == "17.6 GB download"


def test_accept_creates_pending_download_card_and_downloads_nothing_until_approve(srv):
    b, s, downloads = srv
    st, _, out = call(s, "POST", "/api/setup/accept", {"model_id": "helper-8gb"}, H)
    j = json.loads(out)
    assert st == 200 and j["proposal"]["action"] == "download_model" and "17.6 GB" in j["proposal"]["plain"]
    assert "huggingface.co" not in j["proposal"]["plain"] and "fingerprint" not in j["proposal"]["plain"]
    time.sleep(0.2)
    assert downloads == []                                   # nothing happened without the click
    b.approve(j["proposal"]["id"])
    wait_job(b)
    assert downloads == [1]


def test_practice_mode_is_a_stub_and_downloads_nothing(srv):
    b, s, downloads = srv
    st, _, out = call(s, "POST", "/api/model/practice", {}, H)
    j = json.loads(out)
    assert st == 200 and j["state"] == "ready" and "practice mode" in j["message"]
    assert b.llm_mgr.client.name == "stub" and downloads == []
    r = b.llm_mgr.client.chat([{"role": "user", "content": "hello"}])
    assert "Practice mode" in r and '"action": null' in r


def test_accept_unknown_model_is_400_and_download_not_model_proposable(srv):
    b, s, _ = srv
    assert call(s, "POST", "/api/setup/accept", {"model_id": "evil"}, H)[0] == 400
    assert "download_model" not in b.allowed_now(for_model=True)


def test_gpu_endpoints_validate_input_and_use_denylist(srv):
    b, s, _ = srv
    assert call(s, "POST", "/api/gpu/close", {"pids": "1"}, H)[0] == 400
    assert call(s, "POST", "/api/gpu/close", {"pids": [True]}, H)[0] == 400
    assert call(s, "POST", "/api/gpu/force", {"pid": "1"}, H)[0] == 400
    st, _, out = call(s, "POST", "/api/gpu/close", {"pids": [1, 4, 99999999]}, H)
    assert st == 200 and all(r["status"] != "close_requested" for r in json.loads(out)["results"])
    st, _, out = call(s, "POST", "/api/gpu/force", {"pid": 99999999, "confirm_unsaved": "yes"}, H)
    assert json.loads(out)["status"] == "refused"           # must be literally true
    assert call(s, "POST", "/api/gpu/scan", {}, {})[0] == 401
    assert call(s, "POST", "/api/gpu/vram", {}, H)[0] == 200
