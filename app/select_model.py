"""Choose a model from models_manifest.json for this hardware. Pure function: reads nothing, downloads nothing.

Rules
  1. Best GPU = the one with the most TOTAL VRAM (chosen by hardware.detect). Fit checks then use that GPU's free VRAM (total if free is unknown).
  2. Full-GPU pick: the LARGEST file where file_size + overhead (1.5 GiB) <= free VRAM.
  3. Otherwise partial offload (MoE experts / layers in system RAM): first entry in the manifest's
     partial_offload_preference whose file_size + overhead fits in (free VRAM + usable RAM), where
     usable RAM = total RAM - 6 GiB reserved for Windows and the app.
  4. No usable GPU: same as 3 with VRAM = 0 (CPU only, slow).
  5. Every candidate must also fit on disk (file_size + 2 GiB headroom) or it is skipped with a warning.
"""
from __future__ import annotations

import json
from pathlib import Path

GiB, MiB = 2**30, 2**20
RAM_RESERVE = 6 * GiB
DISK_HEADROOM = 2 * GiB


def load_manifest(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _view(m: dict) -> dict:
    return {"id": m["id"], "file": m["file"], "quant": m["quant"], "family": m["family"], "size_bytes": m["file_size_bytes"],
            "size_gb": round(m["file_size_bytes"] / 1e9, 1), "min_vram_mb": m["min_vram_mb"]}


def select(manifest: dict, best_gpu: dict | None, ram_total_mb: int | None, free_disk_bytes: int | None,
           family: str | None = None, override_id: str | None = None) -> dict:
    overhead = int(manifest.get("default_overhead_bytes", 1.5 * GiB))
    models = [m for m in manifest["models"] if not family or m["family"] == family]
    by_id = {m["id"]: m for m in manifest["models"]}
    warnings: list[str] = []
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
    for m in models:
        if not disk_ok(m):
            warnings.append(f"{m['id']} skipped: not enough free disk ({m['file_size_bytes'] / 1e9:.1f} GB + 2 GiB needed).")
            continue
        mode = classify(m)
        if mode:
            cands.append((m, mode))

    if override_id:
        m = by_id.get(override_id)
        if m is None:
            raise ValueError(f"Unknown model id '{override_id}'.")
        mode = classify(m)
        if mode is None:
            warnings.append("Override does not fit this hardware's VRAM plus usable RAM; it will likely fail or thrash.")
        if not disk_ok(m):
            warnings.append("Override does not fit on disk.")
        return {"pick": _view(m), "mode": mode or "too_big", "reason": "You chose this model.", "warnings": warnings,
                "alternatives": [_view(c[0]) for c in cands if c[0]["id"] != m["id"]][:5], "override": True}

    full = [c for c in cands if c[1] == "full_gpu"]
    if full:
        m, mode = max(full, key=lambda c: c[0]["file_size_bytes"])
        reason = f"Largest file that fits entirely in your free GPU memory ({vram / GiB:.1f} GiB free; needs {(m['file_size_bytes'] + overhead) / GiB:.1f} GiB including overhead)."
    else:
        pref = manifest.get("partial_offload_preference", [])
        order = {mid: i for i, mid in enumerate(pref)}
        offl = [c for c in cands if c[1] in ("partial_offload", "cpu_only") and c[0]["id"] in order]
        if not offl:
            return {"pick": None, "mode": "none", "reason": "No listed model fits this PC's memory (GPU + RAM) and disk. Use the stub model for the UI, or add a smaller model to the manifest.",
                    "warnings": warnings, "alternatives": [], "override": False}
        m, mode = min(offl, key=lambda c: order[c[0]["id"]])
        if mode == "partial_offload":
            reason = (f"No listed model fits fully in {vram / GiB:.1f} GiB of free GPU memory. This one is the preferred model that fits when part of it "
                      f"(the MoE experts) sits in system RAM. Slower than a full-GPU fit.")
        else:
            reason = "No usable GPU found. This runs on the CPU from system RAM: expect it to be slow."
    alts = [_view(c[0]) for c in cands if c[0]["id"] != m["id"]]
    alts.sort(key=lambda a: a["size_bytes"])
    return {"pick": _view(m), "mode": mode, "reason": reason, "warnings": warnings, "alternatives": alts[:6], "override": False,
            "llama_server_extra_args": ["--cpu-moe"] if mode in ("partial_offload", "cpu_only") else [],
            "gpu": (best_gpu or {}).get("name")}


if __name__ == "__main__":
    import hardware
    here = Path(__file__).resolve().parent
    hw = hardware.detect(here)
    print(json.dumps(select(load_manifest(here / "models_manifest.json"), hw["best_gpu"], hw["ram"]["total_mb"], hw["free_disk_bytes"]), indent=2))
