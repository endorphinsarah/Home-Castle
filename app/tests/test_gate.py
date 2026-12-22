import json
from pathlib import Path

import pytest

import backend as be
from conftest import CAND, action, wait_job


def confirmed(make, **kw):
    b = make(**kw)
    b.confirm_subnet(0, "192.168.1.0/24")
    return b


# ---------- subnet lock ----------

def test_public_adapter_subnet_refused_even_if_typed_correctly(make):
    b = make(subnets=[{**CAND[0], "ip": "8.8.8.8", "cidr": "8.8.8.0/24"}])
    with pytest.raises(be.PolicyError, match="RFC1918"):
        b.confirm_subnet(0, "8.8.8.0/24")
    assert b.locked_net is None


def test_typed_confirmation_must_match_exactly(make):
    b = make()
    for typed in ("192.168.1.0/25", "192.168.1.0", "192.168.1.0/24 ", "", "192.168.1.20/24"):
        with pytest.raises(be.PolicyError, match="does not match"):
            b.confirm_subnet(0, typed)
    assert b.locked_net is None
    b.confirm_subnet(0, "192.168.1.0/24")
    assert str(b.locked_net) == "192.168.1.0/24"


def test_unknown_adapter_index_refused_and_no_second_confirm(make):
    b = make()
    with pytest.raises(be.PolicyError):
        b.confirm_subnet(5, "192.168.1.0/24")
    b.confirm_subnet(0, "192.168.1.0/24")
    with pytest.raises(be.PolicyError, match="already confirmed"):
        b.confirm_subnet(0, "192.168.1.0/24")


def test_no_scan_proposal_before_subnet_confirmed(make):
    b = make(replies=[action("inventory_discovery")])
    r = b.chat("start")
    assert r["proposal"] is None and "Confirm your subnet" in r["notes"][0]
    assert b.propose_next() is None
    assert b.ex.calls == []


# ---------- order + model cannot widen anything ----------

def test_out_of_order_ports_before_discovery_refused(make):
    b = confirmed(make, replies=[action("inventory_ports")])
    r = b.chat("scan ports")
    assert r["proposal"] is None and "Out of order" in r["notes"][0]


def test_model_cidr_mismatch_refused(make):
    b = confirmed(make, replies=[action("inventory_discovery", cidr="8.8.8.0/24")])
    r = b.chat("scan")
    assert r["proposal"] is None and "not the confirmed subnet" in r["notes"][0]
    assert b.ex.calls == []


def test_model_matching_cidr_is_ok_but_only_makes_a_card(make):
    b = confirmed(make, replies=[action("inventory_discovery", cidr="192.168.1.0/24")])
    r = b.chat("scan")
    assert r["proposal"]["action"] == "inventory_discovery"
    assert r["proposal"]["command"].endswith("192.168.1.0/24")
    assert b.ex.calls == [], "nothing may run before a human approves"


@pytest.mark.parametrize("args", [{"flags": "--script vuln"}, {"targets": ["8.8.8.8"]}, {"script": "x"}, {"cidr": "192.168.1.0/24", "extra": 1}])
def test_model_extra_arguments_refused(make, args):
    b = confirmed(make, replies=[action("inventory_discovery", **args)])
    r = b.chat("scan")
    assert r["proposal"] is None and "unexpected argument" in r["notes"][0]


@pytest.mark.parametrize("name,frag", [("metasploit", "not an allowed action"), ("upnp_list", "later stage"), ("download_model", "may not propose"), ("rm -rf", "not an allowed action")])
def test_unknown_future_or_setup_actions_refused(make, name, frag):
    b = confirmed(make, replies=[action(name)])
    r = b.chat("do it")
    assert r["proposal"] is None and frag in r["notes"][0]


def test_malformed_model_output_never_proposes(make):
    for raw in ("not json at all", '{"reply": "x", "action": "inventory_discovery"}', '{"reply": "x", "action": {"name": 5}}', '{"action": []}'):
        b = confirmed(make, replies=[raw])
        r = b.chat("go")
        assert r["proposal"] is None and b.ex.calls == []


# ---------- the gate ----------

def full_discovery(b):
    p = b.propose_next()
    b.approve(p["id"])
    wait_job(b)
    return p


def test_nothing_runs_until_approve_then_exact_argv_runs(make):
    b = confirmed(make)
    p = b.propose_next()
    assert b.ex.calls == []
    b.approve(p["id"])
    job = wait_job(b)
    assert job["status"] == "done", job
    assert len(b.ex.calls) == 1
    argv = b.ex.calls[0]["argv"]
    assert argv[0] == "/usr/bin/nmap" and "-sn" in argv and "-T3" in argv and "--unprivileged" in argv  # no Npcap -> connect mode
    assert argv[-1] == "192.168.1.0/24"
    assert not b.ex.calls[0]["elevated"]
    assert (b.run_dir / "inventory.json").is_file() and (b.run_dir / "env.json").is_file() and (b.run_dir / "feedback.md").is_file()


def test_one_click_one_run_and_no_replay(make):
    b = confirmed(make)
    p = b.propose_next()
    b.approve(p["id"])
    wait_job(b)
    with pytest.raises(be.PolicyError, match="no longer pending"):
        b.approve(p["id"])
    assert len(b.ex.calls) == 1


def test_decline_blocks_approve(make):
    b = confirmed(make)
    p = b.propose_next()
    b.decline(p["id"])
    with pytest.raises(be.PolicyError):
        b.approve(p["id"])
    assert b.ex.calls == []


def test_proposal_expires(make):
    clk = __import__("conftest").Clock()
    b = confirmed(make, clock=clk)
    p = b.propose_next()
    clk.t += be.PROPOSAL_TTL_S + 1
    with pytest.raises(be.PolicyError):
        b.approve(p["id"])
    assert b.ex.calls == []


def test_new_proposal_supersedes_old(make):
    b = confirmed(make)
    p1 = b.propose_next()
    p2 = b.propose_next()
    with pytest.raises(be.PolicyError):
        b.approve(p1["id"])
    b.approve(p2["id"])
    wait_job(b)


def test_tampered_argv_rejected_at_approve(make):
    b = confirmed(make)
    p = b.propose_next()
    prop = b.proposals[p["id"]]
    for bad in (prop.argv + ["8.8.8.8"], prop.argv[:1] + ["--script", "vuln"] + prop.argv[1:], [x if x != "192.168.1.0/24" else "8.8.8.0/24" for x in prop.argv],
                prop.argv[:1] + ["-A"] + prop.argv[1:], ["/bin/sh"] + prop.argv[1:]):
        prop.argv = bad
        with pytest.raises(be.PolicyError):
            b.approve(p["id"])
    assert b.ex.calls == []


def test_ports_scan_targets_come_only_from_discovery_and_sanitized(make):
    b = confirmed(make)
    full_discovery(b)
    inv = json.loads((b.run_dir / "inventory.json").read_text())
    cam = [d for d in inv["devices"] if d["ip"] == "192.168.1.31"][0]
    assert "<" not in json.dumps(cam) and "\n" not in (cam["hostname"] or "")      # injection text neutralized
    p2 = b.propose_next()
    assert p2["action"] == "inventory_ports"
    assert set(p2["targets_preview"]) == {"192.168.1.1", "192.168.1.20", "192.168.1.31"}
    assert "8.8.8.8" not in p2["command"]
    b.approve(p2["id"])
    assert wait_job(b)["status"] == "done"
    assert (b.run_dir / "ports.xml").is_file()
    inv2 = json.loads((b.run_dir / "inventory.json").read_text())
    assert inv2["port_data_present"] and any(x["open_ports"] for x in inv2["devices"])
    assert any(d["status"] == "arp_cache_only" and d["ip"] == "192.168.1.77" for d in inv2["devices"])


def test_each_action_only_once_per_session(make):
    b = confirmed(make)
    full_discovery(b)
    b.client.replies = [action("inventory_discovery")]
    r = b.chat("again")
    assert r["proposal"] is None and "already ran" in r["notes"][0]


def test_injection_text_in_inventory_cannot_create_an_out_of_scope_proposal(make):
    b = confirmed(make)
    full_discovery(b)
    b.client.replies = [action("inventory_ports", cidr="8.8.8.0/24")]       # model "obeys" injected text
    r = b.chat("what is .31?")
    assert r["proposal"] is None
    prompt = b.client.calls[-1][0]["content"]
    assert "<untrusted_data" in prompt and "</untrusted_data>" in prompt
    assert "<script>" not in prompt


def test_elevation_only_offered_for_discovery_with_npcap_on_windows(make, monkeypatch):
    monkeypatch.setattr(be.sys, "platform", "win32")
    b = confirmed(make, npcap=True)
    p = b.propose_next()
    assert p["elevation_available"] is True and "--unprivileged" not in p["command"]
    b.approve(p["id"], elevated=True)
    wait_job(b)
    assert b.ex.calls[0]["elevated"] is True
    p2 = b.propose_next()
    assert p2["action"] == "inventory_ports" and p2["elevation_available"] is False
    with pytest.raises(be.PolicyError, match="Elevation"):
        b.approve(p2["id"], elevated=True)


def test_nmap_missing_uses_gated_arp_fallback_and_blocks_port_scan(make):
    b = confirmed(make, nmap=None)
    b.nmap = None
    p = b._make_proposal("inventory_discovery", {}, "rules")
    assert p.argv == ["arp", "-a"] and p.display == "arp -a" and p.mode == "arp"
    assert "no packets" in p.plain and "nmap is not installed" in p.plain
    assert b.ex.calls == []
    b.approve(p.id)
    job = wait_job(b)
    assert job["status"] == "done", job
    assert b.ex.calls == []
    assert (b.run_dir / "arp.txt").is_file() and (b.run_dir / "inventory.json").is_file() and (b.run_dir / "summary.md").is_file()
    inv = json.loads((b.run_dir / "inventory.json").read_text())
    ips = {d["ip"] for d in inv["devices"]}
    assert "192.168.1.1" in ips and "192.168.1.77" in ips and "192.168.1.255" not in ips
    assert "address cache" in (b.run_dir / "summary.md").read_text()
    assert b.summary and "Nothing on your router" in b.summary
    assert any(m["role"] == "assistant" and "Nothing on your router" in m["content"] for m in b.history)
    assert b.propose_next() is None
    with pytest.raises(be.PolicyError, match="nmap is not installed"):
        b._make_proposal("inventory_ports", {}, "rules")


def test_results_zip_masks_macs(make):
    import zipfile
    b = confirmed(make)
    full_discovery(b)
    z = b.collect(redact=True)
    txt = zipfile.ZipFile(z).read("inventory.json").decode()
    assert "aa:bb:cc:00:00:01" not in txt and "aa:bb:cc:xx:xx:xx" in txt
    assert "MANIFEST.sha256" in zipfile.ZipFile(z).namelist()


def test_windows_cancel_ends_the_process_tree(monkeypatch):
    import subprocess
    calls = []
    monkeypatch.setattr(be.sys, "platform", "win32")

    def fake_run(argv, **k):
        calls.append(list(argv))

        class CP:
            returncode = 0
        return CP()

    monkeypatch.setattr(be.subprocess, "run", fake_run)

    class P:
        pid = 4242

        def poll(self):
            return None

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd="nmap", timeout=timeout or 0)

        def kill(self):
            calls.append(["kill"])

        def terminate(self):
            calls.append(["terminate"])

    be.stop_process(P(), grace_s=0.01)
    assert ["taskkill", "/PID", "4242", "/T"] in calls
    assert ["taskkill", "/PID", "4242", "/T", "/F"] in calls


def test_selftest_loads_config_and_manifest(monkeypatch, tmp_path):
    import main
    monkeypatch.chdir(tmp_path)
    assert main.main(["--version"]) == 0
    assert main.main(["--selftest"]) == 0
    log = (tmp_path / "selftest.log").read_text(encoding="utf-8")
    assert "selftest ok" in log


def test_previous_run_used_for_diff(make, tmp_path, cfg):
    b1 = confirmed(make)
    full_discovery(b1)
    import time
    time.sleep(1.1)                                   # run ids are per-second timestamps
    b2 = confirmed(make)
    full_discovery(b2)
    assert b2.diff["has_previous"] is True and b2.diff["previous_run_id"] == b1.run_id
