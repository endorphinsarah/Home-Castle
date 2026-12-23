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
    assert len(ids) == len(set(ids)) == 4
    assert set(ids) == {"helper-low", "helper-6gb", "helper-8gb", "helper-high"}
    for m in M["models"]:
        assert len(m["sha256"]) == 64 and int(m["sha256"], 16) >= 0
        assert m["url"].startswith("https://huggingface.co/") and m["url"].endswith(m["file"])
        assert m["file_size_bytes"] > 10**9 and m["min_vram_mb"] >= m["file_size_bytes"] // 2**20
        assert m["status"] == "verified"
        inf = m["inference"]
        assert inf["temperature"] == 0.0 and inf["top_k"] == 1 and inf["seed"] == 1
        assert inf["top_p"] == 1.0 and inf["ctx"] >= 4096 and inf["reasoning"] == "off"
        assert m["tier"]
    assert set(M["partial_offload_preference"]) <= set(ids)


def test_8gb_gpu_needs_partial_offload_with_cpu_moe():
    r = pick(gpu(8192, 7311), 32)
    assert r["mode"] == "partial_offload" and r["pick"]["id"] == "helper-8gb"
    assert r["llama_server_extra_args"] == ["--cpu-moe"]
    assert r["reason"] == sm.PLAIN_SLOWER and r["hint"] == sm.PLAIN_SLOWER_HINT
    assert r["download_label"] == "17.6 GB download" and r["speed"] == "slower"
    assert "MoE" not in r["reason"] and "GiB" not in r["reason"]


def test_12gb_gpu_still_not_a_full_fit_because_of_overhead():
    # smallest model is 11.46 GB; + 1.5 GiB overhead = 13.07 GB > 12.88 GB total on a 12 GB card
    r = pick(gpu(12288, 11800), 32)
    assert r["mode"] == "partial_offload" and r["pick"]["id"] == "helper-8gb"


def test_16gb_gpu_full_gpu_pick_is_largest_that_fits():
    r = pick(gpu(16384, 15500), 32)
    assert r["mode"] == "full_gpu" and r["pick"]["id"] == "helper-6gb" and r["llama_server_extra_args"] == []
    assert r["reason"] == sm.PLAIN_FAST and r["hint"] == "" and r["speed"] == "fast"


def test_24gb_gpu_picks_best_that_fits():
    r = pick(gpu(24576, 23000), 32)
    assert r["mode"] == "full_gpu" and r["pick"]["id"] == "helper-8gb"


def test_32gb_gpu_picks_high_tier_helper():
    r = pick(gpu(32768, 31000), 32)
    assert r["mode"] == "full_gpu" and r["pick"]["id"] == "helper-high"


def test_6gb_gpu_with_16gb_ram_falls_to_smaller_offload_model():
    r = pick(gpu(6144, 5500), 16)
    assert r["mode"] == "partial_offload" and r["pick"]["id"] == "helper-6gb"


def test_6gb_gpu_with_8gb_ram_still_picks_and_says_slower():
    r = pick(gpu(6144, 5500), 8)
    assert r["pick"] is not None and r["mode"] == "too_weak" and r["reason"] == sm.PLAIN_WEAK
    assert "vram" not in r["reason"].lower() and "quant" not in r["reason"].lower()


def test_no_gpu_big_ram_is_cpu_only_and_slow_warning_in_reason():
    r = pick(None, 64)
    assert r["mode"] == "cpu_only" and r["pick"]["id"] == "helper-8gb" and r["reason"] == sm.PLAIN_CPU


def test_no_gpu_small_ram_still_picks_slow_option():
    r = pick(None, 16)
    assert r["pick"] is not None and r["mode"] == "too_weak" and "slower" in r["reason"].lower()


def test_registry_gpu_with_unknown_free_vram_uses_total():
    g = {"index": 0, "name": "x", "vram_total_mb": 24576, "vram_free_mb": None}
    assert pick(g, 32)["pick"]["id"] == "helper-8gb"


def test_low_disk_skips_big_candidates_with_warning():
    r = pick(gpu(8192, 7311), 32, disk_gb=15)
    assert r["pick"]["id"] == "helper-low"
    assert "helper-8gb" in (r.get("debug") or {}).get("skipped_disk", [])


def test_too_little_disk_for_every_fitting_helper_asks_for_storage():
    r = pick(gpu(8192, 7311), 32, disk_gb=5)
    assert r["pick"] is not None
    assert r["reason"] in (sm.PLAIN_DISK, sm.PLAIN_WEAK, sm.PLAIN_SLOWER, sm.PLAIN_CPU) or sm.PLAIN_DISK in (r.get("warnings") or [])


def test_family_filter():
    r = pick(gpu(8192, 7311), 64, family="inkling-cyber")
    assert r["pick"]["id"] == "helper-8gb"
    assert r["pick"]["id"] in {m["id"] for m in M["models"]}


def test_override_valid_and_too_big_and_unknown():
    ok = pick(gpu(24576, 23000), 32, override_id="helper-8gb")
    assert ok["override"] and ok["mode"] == "full_gpu"
    big = pick(gpu(8192, 7311), 16, override_id="helper-high")
    assert big["mode"] == "too_big" and any(w == sm.PLAIN_TOO_BIG for w in big["warnings"])
    with pytest.raises(ValueError):
        pick(gpu(8192), 32, override_id="nope")


def test_user_facing_recommendation_copy_stays_plain():
    banned = ("moe", "gib", "mib", "offload", "full-gpu", "system ram", "iq4_", "vram", "quant", "override")
    samples = [
        pick(gpu(8192, 1600), 32),
        pick(gpu(24576, 23000), 32),
        pick(None, 64),
        pick(gpu(6144, 5500), 8),
        pick(gpu(8192, 7311), 32, disk_gb=5),
        pick(gpu(8192, 7311), 16, override_id="helper-high"),
    ]
    for r in samples:
        blob = " ".join([r.get("reason") or "", r.get("hint") or "", r.get("download_label") or "", " ".join(r.get("warnings") or [])]).lower()
        for word in banned:
            assert word not in blob, (word, blob)
        dbg = r.get("debug") or {}
        assert "technical_reason" in dbg


def test_nothing_is_ever_picked_that_exceeds_memory():
    for total in (4096, 6144, 8192, 10240, 12288, 16384, 24576, 49152):
        for ram in (8, 16, 32, 64, 128):
            r = pick(gpu(total, total - 600), ram)
            if r["pick"] and r["mode"] != "too_weak":
                need = r["pick"]["size_bytes"] + 1.5 * GiB
                budget = (total - 600) * 2**20 + max(0, ram * GiB - 6 * GiB)
                assert need <= budget
