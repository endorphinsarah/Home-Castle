"""Choose a model from models_manifest.json for this hardware. Pure function: reads nothing, downloads nothing.

Rules
  1. Best GPU = the one with the most TOTAL VRAM (chosen by hardware.detect). Fit checks then use that GPU's free VRAM (total if free is unknown).
  2. Full-GPU pick: the LARGEST file where file_size + overhead (1.5 GiB) <= free VRAM.
  3. Otherwise partial offload (MoE experts / layers in system RAM): first entry in the manifest's
     partial_offload_preference whose file_size + overhead fits in (free VRAM + usable RAM), where
     usable RAM = total RAM - 6 GiB reserved for Windows and the app.
  4. No usable GPU: same as 3 with VRAM = 0 (CPU only, slow).
  5. Every candidate must also fit on disk (file_size + 2 GiB headroom) or it is skipped with a warning.

User-facing reason/hint/warning strings stay in plain English. Technical fit details belong in the
debug block, which callers write to app.log.
"""
from __future__ import annotations

import json
from pathlib import Path

GiB, MiB = 2**30, 2**20
RAM_RESERVE = 6 * GiB
DISK_HEADROOM = 2 * GiB

PLAIN_PICKED = "We picked the best AI helper for this computer."
PLAIN_FAST = "Your computer is ready to run your helper smoothly."
PLAIN_SLOWER = "Your computer can run your helper, though it will run a little slower than usual right now."
PLAIN_SLOWER_HINT = "Closing heavy apps or games can speed it up."
PLAIN_CPU = "Your computer can run your helper, though replies will be slower."
PLAIN_WEAK = "This computer is a bit light for the AI helper, so replies will be slower. We still picked the best option that can run here."
PLAIN_DISK = "Your computer needs a bit more free storage space to download the helper."
PLAIN_MEMORY = "This computer needs a bit more free memory to run a helper. You can still use Practice offline."
PLAIN_TOO_BIG = "This helper is too large for this computer. Use Practice offline, or open Technical details to pick a smaller one."
PLAIN_CHOSE = "You chose this helper."
PLAIN_REUSE = "The AI helper is already on this computer, so nothing needs to be downloaded."
PLAIN_BUTTON = "Download the AI helper"
PLAIN_REUSE_BUTTON = "Use the AI helper already on this computer"
# Conservative home-connection guess used only for a rough wait time.
DOWNLOAD_BYTES_PER_SEC = 5_000_000


def load_manifest(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _view(m: dict) -> dict:
    size_gb = round(m["file_size_bytes"] / 1e9, 1)
    return {"id": m["id"], "file": m["file"], "quant": m["quant"], "family": m["family"], "size_bytes": m["file_size_bytes"],
            "size_gb": size_gb, "min_vram_mb": m["min_vram_mb"], "label": f"{size_gb} GB helper",
            "download_label": f"{size_gb} GB download"}


def _plain_for(mode: str | None) -> tuple[str, str]:
    if mode == "full_gpu":
        return PLAIN_FAST, ""
    if mode == "partial_offload":
        return PLAIN_SLOWER, PLAIN_SLOWER_HINT
    if mode == "cpu_only":
        return PLAIN_CPU, ""
    if mode == "too_weak":
        return PLAIN_WEAK, ""
    if mode == "too_big":
        return PLAIN_TOO_BIG, ""
    return PLAIN_MEMORY, ""


def _speed_for(mode: str | None) -> str:
    if mode == "full_gpu":
        return "fast"
    if mode == "partial_offload":
        return "slower"
    if mode in ("cpu_only", "too_weak"):
        return "slow"
    return "blocked"


def about_size(size_bytes: int | None) -> str:
    gb = (size_bytes or 0) / 1e9
    if gb >= 10:
        return f"about {gb:.0f} GB"
    return f"about {gb:.1f} GB"


def download_time_plain(size_bytes: int | None) -> str:
    seconds = max(60, int((size_bytes or 0) / DOWNLOAD_BYTES_PER_SEC))
    minutes = max(1, int(round(seconds / 60.0)))
    if minutes < 10:
        return f"About {minutes} minutes on a typical home connection."
    rounded = max(10, int(round(minutes / 5.0) * 5))
    if rounded >= 90:
        hours = rounded / 60.0
        if abs(hours - round(hours)) < 0.2:
            n = int(round(hours))
            return f"About {n} hour{'s' if n != 1 else ''} on a typical home connection."
        return f"About {hours:.1f} hours on a typical home connection."
    return f"About {rounded} minutes on a typical home connection."


def plain_setup(sel: dict, reuse: bool = False) -> dict:
    """Default download-card copy. Never includes quant names or hardware jargon."""
    pick = sel.get("pick") or {}
    size_bytes = pick.get("size_bytes")
    speed_line = sel.get("reason") or PLAIN_PICKED
    if sel.get("mode") == "full_gpu":
        speed_line = PLAIN_PICKED
    elif sel.get("mode") in ("partial_offload", "cpu_only"):
        speed_line = PLAIN_PICKED + " " + (sel.get("reason") or "")
    elif sel.get("mode") == "too_weak":
        speed_line = PLAIN_WEAK
    hint = sel.get("hint") or ""
    warnings = list(sel.get("warnings") or [])
    return {
        "headline": PLAIN_REUSE if reuse else PLAIN_PICKED,
        "speed": speed_line if not reuse else PLAIN_REUSE,
        "hint": "" if reuse else hint,
        "size": about_size(size_bytes) if size_bytes else "",
        "time": "" if reuse or not size_bytes else download_time_plain(size_bytes),
        "button": PLAIN_REUSE_BUTTON if reuse else PLAIN_BUTTON,
        "warnings": warnings,
        "reuse": bool(reuse),
        "model_id": pick.get("id"),
    }


def select(manifest: dict, best_gpu: dict | None, ram_total_mb: int | None, free_disk_bytes: int | None,
           family: str | None = None, override_id: str | None = None) -> dict:
    overhead = int(manifest.get("default_overhead_bytes", 1.5 * GiB))
    models = [m for m in manifest["models"] if (not family or m["family"] == family) and m.get("status") == "verified"]
    by_id = {m["id"]: m for m in models}
    warnings: list[str] = []
    skipped_disk: list[str] = []
    vram = 0
    if best_gpu:
        free_mb = best_gpu.get("vram_free_mb")
        vram = (free_mb if free_mb is not None else best_gpu["vram_total_mb"]) * MiB
    ram_usable = max(0, (ram_total_mb or 0) * MiB - RAM_RESERVE)

    def disk_ok(m):
        return free_disk_bytes is None or free_disk_bytes >= m["file_size_bytes"] + DISK_HEADROOM

    def classify(m):
        need = m["file_size_bytes"] + overhead
        if best_gpu and need <= vram:
            return "full_gpu"
        if need <= vram + ram_usable:
            return "partial_offload" if best_gpu else "cpu_only"
        return None

    cands = []
    memory_fits = []
    for m in models:
        mode = classify(m)
        if mode:
            memory_fits.append(m)
        if not disk_ok(m):
            skipped_disk.append(m["id"])
            continue
        if mode:
            cands.append((m, mode))

    def debug_block(pick, mode, technical_reason):
        pick = pick or {}
        gpu = best_gpu or {}
        return {
            "gpu": gpu.get("name"),
            "vram_total_mb": gpu.get("vram_total_mb"),
            "vram_free_mb": gpu.get("vram_free_mb"),
            "vram_budget_bytes": vram,
            "ram_total_mb": ram_total_mb,
            "ram_usable_bytes": ram_usable,
            "free_disk_bytes": free_disk_bytes,
            "pick_id": pick.get("id"),
            "quant": pick.get("quant"),
            "size_bytes": pick.get("size_bytes"),
            "mode": mode,
            "skipped_disk": skipped_disk,
            "technical_reason": technical_reason,
        }

    if override_id:
        m = by_id.get(override_id)
        if m is None:
            raise ValueError(f"Unknown model id '{override_id}'.")
        mode = classify(m)
        if mode is None:
            warnings.append(PLAIN_TOO_BIG)
        if not disk_ok(m):
            warnings.append(PLAIN_DISK)
        view = _view(m)
        reason, hint = _plain_for(mode or "too_big")
        if mode is None:
            reason = PLAIN_TOO_BIG
        technical = (f"override id={m['id']} quant={m['quant']} mode={mode or 'too_big'} "
                     f"vram_budget={vram} ram_usable={ram_usable} disk={free_disk_bytes}")
        result = {"pick": view, "mode": mode or "too_big", "reason": reason, "hint": hint, "warnings": warnings,
                "download_label": view["download_label"], "speed": _speed_for(mode),
                "alternatives": [_view(c[0]) for c in cands if c[0]["id"] != m["id"]][:5], "override": True,
                "debug": debug_block(view, mode or "too_big", technical)}
        result["plain"] = plain_setup(result)
        return result

    full = [c for c in cands if c[1] == "full_gpu"]
    if full:
        m, mode = max(full, key=lambda c: c[0]["file_size_bytes"])
        technical = (f"full_gpu pick={m['id']} quant={m['quant']} size={m['file_size_bytes']} "
                     f"need={m['file_size_bytes'] + overhead} vram_budget={vram}")
    else:
        pref = manifest.get("partial_offload_preference", [])
        order = {mid: i for i, mid in enumerate(pref)}
        offl = [c for c in cands if c[1] in ("partial_offload", "cpu_only") and c[0]["id"] in order]
        if not offl:
            disk_blocked = bool(memory_fits) and all(not disk_ok(m) for m in memory_fits)
            pool = [m for m in models if disk_ok(m)] or list(models)
            if not pool:
                reason = PLAIN_DISK if disk_blocked else PLAIN_MEMORY
                technical = (f"no pick; memory_fits={[m['id'] for m in memory_fits]} skipped_disk={skipped_disk} "
                             f"vram_budget={vram} ram_usable={ram_usable} disk={free_disk_bytes}")
                return {"pick": None, "mode": "none", "reason": reason, "hint": "", "warnings": warnings,
                        "download_label": "", "speed": "blocked", "alternatives": [], "override": False,
                        "plain": plain_setup({"pick": None, "mode": "none", "reason": reason, "hint": "", "warnings": warnings}),
                        "debug": debug_block(None, "none", technical)}
            m = min(pool, key=lambda x: x["file_size_bytes"])
            mode = "too_weak"
            if disk_blocked or not disk_ok(m):
                warnings.append(PLAIN_DISK)
            technical = (f"too_weak fallback pick={m['id']} quant={m['quant']} size={m['file_size_bytes']} "
                         f"memory_fits={[x['id'] for x in memory_fits]} skipped_disk={skipped_disk} "
                         f"vram_budget={vram} ram_usable={ram_usable} disk={free_disk_bytes}")
            view = _view(m)
            reason, hint = _plain_for(mode)
            result = {"pick": view, "mode": mode, "reason": reason, "hint": hint, "warnings": warnings,
                      "download_label": view["download_label"], "speed": _speed_for(mode), "alternatives": [], "override": False,
                      "llama_server_extra_args": ["--cpu-moe"], "gpu": (best_gpu or {}).get("name"),
                      "debug": debug_block(view, mode, technical)}
            result["plain"] = plain_setup(result)
            return result
        m, mode = min(offl, key=lambda c: order[c[0]["id"]])
        technical = (f"{mode} pick={m['id']} quant={m['quant']} size={m['file_size_bytes']} "
                     f"need={m['file_size_bytes'] + overhead} vram_budget={vram} ram_usable={ram_usable}")
    view = _view(m)
    reason, hint = _plain_for(mode)
    alts = [_view(c[0]) for c in cands if c[0]["id"] != m["id"]]
    alts.sort(key=lambda a: a["size_bytes"])
    result = {"pick": view, "mode": mode, "reason": reason, "hint": hint, "warnings": warnings,
            "download_label": view["download_label"], "speed": _speed_for(mode), "alternatives": alts[:6], "override": False,
            "llama_server_extra_args": ["--cpu-moe"] if mode in ("partial_offload", "cpu_only") else [],
            "gpu": (best_gpu or {}).get("name"),
            "debug": debug_block(view, mode, technical)}
    result["plain"] = plain_setup(result)
    return result


if __name__ == "__main__":
    import hardware
    here = Path(__file__).resolve().parent
    hw = hardware.detect(here)
    print(json.dumps(select(load_manifest(here / "models_manifest.json"), hw["best_gpu"], hw["ram"]["total_mb"], hw["free_disk_bytes"]), indent=2))
