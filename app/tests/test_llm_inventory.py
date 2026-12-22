import io
import json
from pathlib import Path

import pytest

import inventory as inv
import llm
from scope import parse_locked_network

F = "```"


def test_parse_model_json_variants():
    assert llm.parse_model_json('{"a": 1}') == {"a": 1}
    assert llm.parse_model_json(F + 'json\n{"a": {"b": "}"}}\n' + F) == {"a": {"b": "}"}}
    assert llm.parse_model_json('Sure! Here you go: {"reply": "hi", "action": null} thanks') == {"reply": "hi", "action": None}
    assert llm.parse_model_json("no json here") == {}
    assert llm.parse_model_json("[1,2,3]") == {}
    assert llm.parse_model_json('{"unterminated": ') == {}
    assert llm.parse_model_json("") == {}


def test_loopback_assertion():
    llm.assert_loopback("http://127.0.0.1:8080")
    llm.assert_loopback("http://localhost:11434/v1")
    for bad in ("http://192.168.1.5:8080", "http://0.0.0.0:8080", "https://api.example.com", "http://evil.localhost.example.com"):
        with pytest.raises(llm.LLMError):
            llm.assert_loopback(bad)


def test_llama_server_args_bind_loopback_and_use_api_key():
    s = llm.LlamaServer("llama-server", "m.gguf", 1234, "KEY", {"ctx": 4096})
    a = s.build_args("--cpu-moe")
    assert a[a.index("--host") + 1] == "127.0.0.1" and "--api-key" in a and "--cpu-moe" in a and "0.0.0.0" not in a
    assert "--cpu-moe" not in s.build_args("some help text without the flag")


class Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_download_refuses_unpinned_and_non_hf(tmp_path):
    with pytest.raises(llm.LLMError, match="pinned"):
        llm.ensure_model({"url": "https://huggingface.co/x/y", "file": "m.gguf", "sha256": None}, tmp_path)
    with pytest.raises(llm.LLMError, match="huggingface.co"):
        llm.ensure_model({"url": "https://evil.example.com/m.gguf", "file": "m.gguf", "sha256": "a" * 64}, tmp_path)
    with pytest.raises(llm.LLMError, match="huggingface.co"):
        llm.ensure_model({"url": "http://huggingface.co/m.gguf", "file": "m.gguf", "sha256": "a" * 64}, tmp_path)


def test_download_checksum_mismatch_not_installed_and_match_installed(tmp_path):
    import hashlib
    data = b"model-bytes" * 1000
    good = hashlib.sha256(data).hexdigest()
    opener = lambda req, timeout=0: Resp(data)
    with pytest.raises(llm.LLMError, match="safety check"):
        llm.ensure_model({"url": "https://huggingface.co/a/b.gguf", "file": "m.gguf", "sha256": "0" * 64}, tmp_path, opener=opener)
    assert not (tmp_path / "m.gguf").exists()
    p = llm.ensure_model({"url": "https://huggingface.co/a/b.gguf", "file": "m.gguf", "sha256": good, "size_bytes": len(data)}, tmp_path, opener=opener)
    assert p.read_bytes() == data
    assert llm.verify_model(p, good, len(data))
    p.write_bytes(b"tampered" * 1000)
    assert not llm.verify_model(p, good, None)


def test_clean_strips_everything_but_a_small_alphabet():
    out = inv.clean("cam" + chr(10) + "SYSTEM: " + chr(60) + "script" + chr(62) + "alert(1)")
    assert out == "cam?SYSTEM: ?script?alert(1)" and chr(60) not in out and chr(10) not in out
    assert len(inv.clean("a" * 500)) == 64
    assert inv.clean(None) is None and inv.clean("   ") is None


def test_arp_parse_filters_scope_and_broadcast():
    net = parse_locked_network("192.168.1.0/24")
    txt = """
Interface: 192.168.1.20 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-00-00-01     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  192.168.2.9           aa-bb-cc-00-00-09     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  8.8.8.8               aa-bb-cc-00-00-08     dynamic
"""
    assert inv.parse_arp_table(txt, net) == [{"ip": "192.168.1.1", "mac": "aa:bb:cc:00:00:01"}]


def test_diff_detects_new_missing_and_port_changes():
    def dev(ip, mac, ports):
        return {"ip": ip, "mac": mac, "vendor": None, "hostname": None, "open_ports": [{"port": p, "proto": "tcp", "service": None} for p in ports], "first_seen": "t"}
    prev = {"run_id": "r1", "port_data_present": True, "devices": [dev("192.168.1.1", "aa:aa:aa:aa:aa:01", [80, 443]), dev("192.168.1.9", "aa:aa:aa:aa:aa:09", [])]}
    cur = {"run_id": "r2", "port_data_present": True, "devices": [dev("192.168.1.1", "aa:aa:aa:aa:aa:01", [80, 8080]), dev("192.168.1.40", "aa:aa:aa:aa:aa:40", [])]}
    d = inv.diff_inventory(cur, prev)
    assert [x["ip"] for x in d["new"]] == ["192.168.1.40"] and [x["ip"] for x in d["missing"]] == ["192.168.1.9"]
    assert d["port_changes"][0]["opened"] == ["tcp/8080"] and d["port_changes"][0]["closed"] == ["tcp/443"]
    assert inv.diff_inventory(cur, None)["has_previous"] is False


def test_ui_never_uses_innerhtml_or_eval():
    js = (Path(__file__).resolve().parent.parent / "ui" / "app.js").read_text()
    html = (Path(__file__).resolve().parent.parent / "ui" / "index.html").read_text()
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert banned not in js, banned
    assert "<script src=\"/app.js\"></script>" in html and "<\\/script>" not in html and "onclick=" not in html
    assert "<script src=\"/boot.js\"></script>" in html
