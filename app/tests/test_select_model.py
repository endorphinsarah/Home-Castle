import json

import pytest

import select_model as sm
from conftest import APP

M = sm.load_manifest(APP / "models_manifest.json")
GiB = 2**30


def gpu(total, free=None):
    return {"index": 0, "name": "Test GPU", "vram_total_mb": total, "vram_free_mb": total - 500 if free is None else free}


def pick(g, ram_gb, disk_gb=500, **kw):
    return sm.select(M, g, ram_gb * 1024 if ram_gb else None, disk_gb * 10**9, **kw)


def test_manifest_integrity():
    ids = [m["id"] for m in M["models"]]
    assert len(ids) == len(set(ids)) >= 8
    for m in M["models"]:
        assert len(m["sha256"]) == 64 and int(m["sha256"], 16) >= 0
        assert m["url"].startswith("https://huggingface.co/") and m["url"].endswith(m["file"])
        assert m["file_size_bytes"] > 10**9 and m["min_vram_mb"] >= m["file_size_bytes"] // 2**20
        assert m["status"] == "verified"
    assert set(M["partial_offload_preference"]) <= set(ids)


def test_8gb_gpu_needs_partial_offload_with_cpu_moe():
    r = pick(gpu(8192, 7311), 32)
    assert r["mode"] == "partial_offload" and r["pick"]["id"] == "inkling-cyber-iq4-nl"
    assert r["llama_server_extra_args"] == ["--cpu-moe"] and "regular memory" in r["reason"]


def test_12gb_gpu_still_not_a_full_fit_because_of_overhead():
    # smallest model is 11.46 GB; + 1.5 GiB overhead = 13.07 GB > 12.88 GB total on a 12 GB card
    r = pick(gpu(12288, 11800), 32)
    assert r["mode"] == "partial_offload" and r["pick"]["id"] == "inkling-cyber-iq4-nl"


def test_16gb_gpu_full_gpu_pick_is_largest_that_fits():
    r = pick(gpu(16384, 15500), 32)
    assert r["mode"] == "full_gpu" and r["pick"]["id"] == "inkling-cyber-ap-q3-k-xl" and r["llama_server_extra_args"] == []


def test_24gb_gpu_picks_iq4_nl_not_q6():
    r = pick(gpu(24576, 23000), 32)
    assert r["mode"] == "full_gpu" and r["pick"]["id"] == "inkling-cyber-iq4-nl"


def test_6gb_gpu_with_16gb_ram_falls_to_smaller_offload_model():
    r = pick(gpu(6144, 5500), 16)
    assert r["mode"] == "partial_offload" and r["pick"]["id"] == "inkling-cyber-gsq-rco-iq3-s"


def test_6gb_gpu_with_8gb_ram_nothing_fits():
    r = pick(gpu(6144, 5500), 8)
    assert r["mode"] == "none" and r["pick"] is None and "No listed AI helper fits" in r["reason"]


def test_no_gpu_big_ram_is_cpu_only_and_slow_warning_in_reason():
    r = pick(None, 64)
    assert r["mode"] == "cpu_only" and r["pick"]["id"] == "inkling-cyber-iq4-nl" and "slow" in r["reason"]


def test_no_gpu_small_ram_none():
    assert pick(None, 16)["mode"] == "none"


def test_registry_gpu_with_unknown_free_vram_uses_total():
    g = {"index": 0, "name": "x", "vram_total_mb": 24576, "vram_free_mb": None}
    assert pick(g, 32)["pick"]["id"] == "inkling-cyber-iq4-nl"


def test_low_disk_skips_big_candidates_with_warning():
    r = pick(gpu(8192, 7311), 32, disk_gb=15)
    assert r["pick"]["id"] == "inkling-cyber-gsq-rco-iq3-s" and any("not enough free disk" in w for w in r["warnings"])


def test_family_filter():
    r = pick(gpu(8192, 7311), 64, family="qwen4-cyber")
    assert r["pick"]["id"] == "qwen4-cyber-q3-k-m"


def test_override_valid_and_too_big_and_unknown():
    ok = pick(gpu(24576, 23000), 32, override_id="inkling-cyber-iq4-nl")
    assert ok["override"] and ok["mode"] == "full_gpu"
    big = pick(gpu(8192, 7311), 16, override_id="qwen4-cyber-q6-k")
    assert big["mode"] == "too_big" and any("does not fit" in w for w in big["warnings"])
    with pytest.raises(ValueError):
        pick(gpu(8192), 32, override_id="nope")


def test_nothing_is_ever_picked_that_exceeds_memory():
    for total in (4096, 6144, 8192, 10240, 12288, 16384, 24576, 49152):
        for ram in (8, 16, 32, 64, 128):
            r = pick(gpu(total, total - 600), ram)
            if r["pick"]:
                need = r["pick"]["size_bytes"] + 1.5 * GiB
                budget = (total - 600) * 2**20 + max(0, ram * GiB - 6 * GiB)
                assert need <= budget
