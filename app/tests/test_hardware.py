import hardware as hw

NOHDR = "0, NVIDIA GeForce RTX 3070 Ti, 8192, 7311\n"
HDR = "index, name, memory.total [MiB], memory.free [MiB]\n0, NVIDIA GeForce RTX 3070 Ti, 8192 MiB, 7311 MiB\n1, NVIDIA GeForce GTX 1660 Ti, 6144 MiB, 5900 MiB\n"


def test_parse_noheader_nounits():
    assert hw.parse_nvidia_smi_csv(NOHDR) == [{"index": 0, "name": "NVIDIA GeForce RTX 3070 Ti", "vram_total_mb": 8192, "vram_free_mb": 7311, "source": "nvidia-smi"}]


def test_parse_header_and_mib_units_two_gpus():
    g = hw.parse_nvidia_smi_csv(HDR)
    assert [x["name"] for x in g] == ["NVIDIA GeForce RTX 3070 Ti", "NVIDIA GeForce GTX 1660 Ti"]
    assert g[1]["vram_total_mb"] == 6144 and g[1]["vram_free_mb"] == 5900


def test_parse_nvidia_smi_handles_na_values():
    rows = hw.parse_nvidia_smi_csv("0, NVIDIA GeForce RTX 3070 Ti, 8192, [N/A]\n1, Broken GPU, [N/A], [N/A]\n")
    assert len(rows) == 1
    assert rows[0]["vram_total_mb"] == 8192 and rows[0]["vram_free_mb"] == 8192


def test_parse_garbage_and_empty():
    assert hw.parse_nvidia_smi_csv("") == []
    assert hw.parse_nvidia_smi_csv("NVIDIA-SMI has failed because it couldn't communicate with the driver.") == []
    assert hw.parse_nvidia_smi_csv(None) == []


def test_registry_fallback_uses_64bit_qwMemorySize_not_adapterram():
    rows = [("NVIDIA GeForce RTX 3070 Ti", 8 * 2**30), ("Microsoft Basic Display", 0)]
    g = hw.gpus_from_registry(reader=lambda: rows)
    assert len(g) == 1 and g[0]["vram_total_mb"] == 8192 and g[0]["vram_free_mb"] is None
    assert g[0]["source"].startswith("registry")
    assert g[0]["vram_total_mb"] > 4096              # a 4 GB cap (AdapterRAM bug) would fail this


def test_registry_failure_is_empty_not_a_crash():
    def boom():
        raise OSError("no registry")
    assert hw.gpus_from_registry(reader=boom) == []


def test_detect_uses_registry_when_nvidia_smi_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(hw, "find_nvidia_smi", lambda: None)
    monkeypatch.setattr(hw, "IS_WIN", True)
    d = hw.detect(tmp_path, registry=lambda: [("Some GPU", 12 * 2**30)])
    assert d["best_gpu"]["vram_total_mb"] == 12288 and d["free_disk_bytes"] > 0
    assert "cpu" in d and "logical_count" in d["cpu"]


def test_detect_prefers_gpu_with_most_free_vram(monkeypatch, tmp_path):
    class CP:
        stdout = HDR
    monkeypatch.setattr(hw, "find_nvidia_smi", lambda: "nvidia-smi")
    d = hw.detect(tmp_path, run=lambda *a, **k: CP())
    assert d["best_gpu"]["index"] == 0 and len(d["gpus"]) == 2


TWO_GPUS_SMALL_FIRST = (
    "0, NVIDIA GeForce GTX 1660 Ti, 6144, 5900\n"
    "1, NVIDIA GeForce RTX 3070 Ti, 8192, 4000\n"
)


def test_detect_picks_gpu_with_highest_total_vram_not_first_index(monkeypatch, tmp_path):
    class CP:
        stdout = TWO_GPUS_SMALL_FIRST
    monkeypatch.setattr(hw, "find_nvidia_smi", lambda: "nvidia-smi")
    d = hw.detect(tmp_path, run=lambda *a, **k: CP())
    assert len(d["gpus"]) == 2
    assert d["gpus"][0]["vram_total_mb"] == 6144
    assert d["best_gpu"]["index"] == 1
    assert d["best_gpu"]["name"] == "NVIDIA GeForce RTX 3070 Ti"
    assert d["best_gpu"]["vram_total_mb"] == 8192


def test_ram_and_disk_are_plausible(tmp_path):
    r = hw.ram_mb()
    assert r["total_mb"] and r["total_mb"] >= r["available_mb"] > 0
    assert hw.free_disk_bytes(tmp_path / "does" / "not" / "exist") > 0


def test_adapterram_not_used_in_code():
    code = open(hw.__file__, encoding="utf-8").read().split('"""', 2)[2]
    assert "AdapterRAM" not in code and "Win32_VideoController" not in code
