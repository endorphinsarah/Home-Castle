import os

import pytest

import gpu_free as gf

OWN = {os.getpid(), 4242, 4243}


def denied(name, exe=None, pid=9000, user=None):
    return gf.is_denied(pid, name, exe, OWN, user)[0]


@pytest.mark.parametrize("name", ["System", "Registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
                                  "dwm.exe", "explorer.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "SearchHost.exe", "RuntimeBroker.exe",
                                  "audiodg.exe", "spoolsv.exe", "WUDFHost.exe", "conhost.exe"])
def test_system_processes_denied(name):
    assert denied(name)


@pytest.mark.parametrize("name", ["MsMpEng.exe", "NisSrv.exe", "SecurityHealthService.exe", "MpDefenderCoreService.exe", "SmartScreen.exe", "mbamservice.exe",
                                  "avastui.exe", "AVGSvc.exe", "avira.exe", "bdservicehost.exe", "McAfeeAgent.exe", "NortonSecurity.exe", "avp.exe", "SophosUI.exe",
                                  "ekrn.exe", "CSFalconService.exe", "SentinelAgent.exe", "CylanceSvc.exe", "wrsa.exe", "CarbonBlack.exe", "kasperskyfoo.exe"])
def test_antivirus_denied(name):
    assert denied(name)


@pytest.mark.parametrize("name", ["nvcontainer.exe", "NVDisplay.Container.exe", "nvidia-smi.exe", "NVIDIA Share.exe", "nvspcaps64.exe", "NVIDIA Web Helper.exe",
                                  "atieclxx.exe", "AMDRSServ.exe", "RadeonSoftware.exe", "igfxEM.exe"])
def test_driver_and_gpu_services_denied(name):
    assert denied(name)


@pytest.mark.parametrize("name", ["HomeCastle.exe", "homehardening.exe", "llama-server.exe", "llama-server", "ollama.exe", "ollama app.exe", "msedgewebview2.exe"])
def test_app_and_its_model_server_denied_by_name(name):
    assert denied(name)


def test_own_pid_parent_and_children_denied_even_with_innocent_name():
    assert denied("python.exe", pid=os.getpid())
    assert denied("totally-innocent.exe", pid=4242)
    assert denied("anything.exe", pid=4)
    assert denied("anything.exe", pid=0)


def test_paths_and_users_denied():
    assert denied("foo.exe", r"C:\Windows\System32\foo.exe")
    assert denied("foo.exe", r"C:\Windows\SysWOW64\foo.exe")
    assert denied("foo.exe", r"C:\Program Files\Windows Defender\foo.exe")
    assert denied("foo.exe", r"C:\Program Files\NVIDIA Corporation\foo.exe")
    assert denied("foo.exe", None, user="NT AUTHORITY\\SYSTEM")
    assert denied("foo.exe", None, user="NT AUTHORITY\\LOCAL SERVICE")
    assert denied("foo.exe", None, user="Window Manager\\DWM-1")


def test_unknown_or_empty_name_denied():
    assert denied("") and denied(None)


def test_ordinary_apps_not_denied():
    assert not denied("obs64.exe", r"C:\Program Files\obs-studio\bin\64bit\obs64.exe", user="PC\\sarah")
    assert not denied("Cyberpunk2077.exe", r"C:\Program Files (x86)\Steam\steamapps\common\Cyberpunk 2077\bin\x64\Cyberpunk2077.exe")
    assert not denied("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe")


# ---------- listing ----------
PROCS = [
    {"pid": 100, "name": "svchost.exe", "exe": r"C:\Windows\System32\svchost.exe", "username": "NT AUTHORITY\\SYSTEM"},
    {"pid": 101, "name": "MsMpEng.exe", "exe": None, "username": None},
    {"pid": 102, "name": "obs64.exe", "exe": r"C:\Program Files\obs-studio\bin\64bit\obs64.exe", "username": "PC\\s"},
    {"pid": 103, "name": "Discord.exe", "exe": r"C:\Users\s\AppData\Local\Discord\Discord.exe", "username": "PC\\s"},
    {"pid": 104, "name": "chrome.exe", "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe", "username": "PC\\s"},
    {"pid": 105, "name": "Game.exe", "exe": r"D:\SteamLibrary\steamapps\common\Game\Game.exe", "username": "PC\\s"},
    {"pid": 106, "name": "notepad.exe", "exe": r"C:\Program Files\Notepad\notepad.exe", "username": "PC\\s"},
    {"pid": 107, "name": "llama-server.exe", "exe": r"C:\HH\llama\llama-server.exe", "username": "PC\\s"},
    {"pid": 108, "name": "blender.exe", "exe": r"C:\Program Files\Blender\blender.exe", "username": "PC\\s"},   # on the GPU
    {"pid": 109, "name": "nvcontainer.exe", "exe": None, "username": None},                                      # on the GPU, but a driver service
    {"pid": 4242, "name": "python.exe", "exe": None, "username": "PC\\s"},                                          # this app
]
GPU = {108: {"name": "blender.exe", "exe": None, "vram_mb": 3000, "kind": "gpu_compute"},
       109: {"name": "nvcontainer.exe", "exe": None, "vram_mb": 10, "kind": "gpu_graphics"},
       100: {"name": "svchost.exe", "exe": None, "vram_mb": 5, "kind": "gpu_graphics"},
       4242: {"name": "python.exe", "exe": None, "vram_mb": 900, "kind": "gpu_compute"},
       107: {"name": "llama-server.exe", "exe": None, "vram_mb": 6000, "kind": "gpu_compute"}}


class Env:
    def __init__(self):
        self.t = 1000.0
        self.closed, self.killed, self.log = [], [], []
        self.alive = {p["pid"] for p in PROCS}
        self.windows = 1
        self.procs = list(PROCS)
        self.vram = 1000

    def gf(self):
        def closer(pid):
            self.closed.append(pid)
            return self.windows

        def killer(pid):
            self.killed.append(pid)
            self.alive.discard(pid)
        return gf.GpuFree(gpu_procs=lambda: dict(GPU), procs=lambda: list(self.procs), own=lambda: OWN, closer=closer, killer=killer,
                          alive=lambda p: p in self.alive, vram=lambda: self.vram, clock=lambda: self.t, ledger=lambda *a, **k: self.log.append((a, k)))


def test_scan_lists_only_non_protected_gpu_or_heavy_apps():
    e = Env()
    out = e.gf().scan()
    pids = {i["pid"] for i in out["items"]}
    assert pids == {102, 103, 104, 105, 108}
    assert not pids & {100, 101, 106, 107, 109, 4242}
    labels = {i["pid"]: i["label"] for i in out["items"]}
    assert labels[102] == "OBS Studio" and labels[104] == "Google Chrome" and labels[108] == "Blender"
    assert all(".exe" not in i["label"].lower() and "pid" not in i["label"].lower() for i in out["items"])
    assert all("kinds" not in i for i in out["items"])
    assert out["items"][0]["pid"] == 108                                   # biggest VRAM first
    chrome = next(i for i in out["items"] if i["pid"] == 104)
    assert chrome["notes"] == ["Closing a browser will close open tabs."]


def test_close_refuses_denied_and_unscanned_pids_even_if_client_asks():
    e = Env()
    g = e.gf()
    g.scan()
    res = {r["pid"]: r for r in g.close_selected([100, 101, 107, 4242, 109, 99999, 106])}
    assert all(r["status"] == "refused" for r in res.values())
    assert e.closed == []


def test_denylist_rechecked_at_action_time():
    e = Env()
    g = e.gf()
    g.scan()
    e.procs = [dict(p, name="MsMpEng.exe") if p["pid"] == 108 else p for p in PROCS]    # pid reused/changed after the scan
    r = g.close_selected([108])[0]
    assert r["status"] == "refused" and e.closed == []


def test_graceful_close_then_force_gating():
    e = Env()
    g = e.gf()
    g.scan()
    assert g.close_selected([108])[0]["status"] == "close_requested" and e.closed == [108]
    assert g.force_close(108, confirm_unsaved=False)["status"] == "refused"            # needs explicit warning confirmation
    r = g.force_close(108, confirm_unsaved=True)
    assert r["status"] == "refused" and "Wait" in r["detail"] and e.killed == []       # 10 s not elapsed
    e.t += 9.9
    assert g.force_close(108, True)["status"] == "refused"
    e.t += 0.2
    assert g.force_close(108, True)["status"] == "force_closed" and e.killed == [108]


def test_force_never_without_prior_graceful_request_and_never_for_denied():
    e = Env()
    g = e.gf()
    g.scan()
    assert g.force_close(108, True)["status"] == "refused" and "normally first" in g.force_close(108, True)["detail"]
    for pid in (100, 101, 107, 4242):
        g._requested[pid] = 0.0                                    # even if somehow marked as requested
        g._last[pid] = {"name": "x"}
        e.t += 100
        assert g.force_close(pid, True)["status"] == "refused"
    assert e.killed == []


def test_force_skips_if_already_gone_and_no_window_case():
    e = Env()
    e.windows = 0
    g = e.gf()
    g.scan()
    assert g.close_selected([108])[0]["status"] == "no_window"
    e.t += 11
    e.alive.discard(108)
    assert g.force_close(108, True)["status"] == "gone" and e.killed == []


def test_vram_before_after():
    e = Env()
    g = e.gf()
    g.scan()
    e.vram = 4200
    assert g.vram_now() == {"before_mb": 1000, "after_mb": 4200}


def test_actions_are_logged():
    e = Env()
    g = e.gf()
    g.scan()
    g.close_selected([108, 100])
    names = [a[0] for a, k in e.log]
    assert "gpu_close_requested" in names and "gpu_close_refused" in names


def test_parsers():
    assert gf.parse_compute_apps("1234, C:\\Games\\foo.exe, 2048\n") == {1234: {"name": "foo.exe", "exe": "C:\\Games\\foo.exe", "vram_mb": 2048, "kind": "gpu_compute"}}
    pm = gf.parse_pmon("# gpu pid type sm mem enc dec command\n# Idx # C/G % % % % name\n    0   5120   C+G    10     3     0     0   chrome.exe\n")
    assert pm[5120]["name"] == "chrome.exe" and pm[5120]["kind"] == "gpu_graphics"


def test_real_own_pids_includes_this_process():
    assert os.getpid() in gf.own_pids()


def test_twenty_brave_processes_collapse_to_one_row_and_close_together():
    brave = [{"pid": 800 + i, "name": "brave.exe", "exe": r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
              "username": "PC\\s"} for i in range(20)]
    telegram = {"pid": 19916, "name": "Telegram.exe", "exe": r"C:\Users\s\AppData\Roaming\Telegram Desktop\Telegram.exe", "username": "PC\\s"}
    procs = brave + [telegram]
    gpu = {19916: {"name": "Telegram.exe", "exe": telegram["exe"], "vram_mb": 80, "kind": "gpu_compute"}}
    closed = []

    def closer(pid):
        closed.append(pid)
        return 1

    g = gf.GpuFree(gpu_procs=lambda: dict(gpu), procs=lambda: list(procs), own=lambda: OWN, closer=closer,
                   killer=lambda pid: None, alive=lambda p: True, vram=lambda: 1000, clock=lambda: 1000.0)
    out = g.scan()
    labels = [i["label"] for i in out["items"]]
    assert labels.count("Brave") == 1 and labels.count("Telegram") == 1
    assert len(out["items"]) == 2
    brave_row = next(i for i in out["items"] if i["label"] == "Brave")
    assert len(brave_row["pids"]) == 20
    assert brave_row["notes"] == ["Closing a browser will close open tabs."]
    blob = " ".join(i["label"] + " " + " ".join(i["notes"]) for i in out["items"]).lower()
    assert "pid" not in blob and "known_heavy" not in blob and "gpu_compute" not in blob and ".exe" not in blob
    res = g.close_selected([brave_row["pid"]])
    assert len(res) == 1 and res[0]["label"] == "Brave" and res[0]["status"] == "close_requested"
    assert sorted(closed) == sorted(brave_row["pids"])
