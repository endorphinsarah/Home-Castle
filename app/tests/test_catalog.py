import json
import shutil
from pathlib import Path

import pytest

import catalog as catmod
from catalog import CatalogError

APP = Path(__file__).resolve().parents[1]
CATALOG = APP / "catalog"


def test_shipped_catalog_is_pure_data_and_manifest_matches():
    cat = catmod.load_catalog(CATALOG, verify=True, for_write=True)
    assert cat["checks"]
    ids = [c["id"] for c in cat["checks"]]
    assert len(ids) == len(set(ids))
    for row in cat["checks"]:
        for field in ("id", "title", "stage", "editions", "min_build", "severity", "reversible",
                      "restart_required", "impact", "breakage_risk", "source_url", "requires"):
            assert field in row
        assert "script" not in row and "command" not in row
        blob = json.dumps(row).lower()
        assert "invoke-" not in blob and "powershell" not in blob


def test_missing_manifest_fails_closed(tmp_path):
    shutil.copytree(CATALOG, tmp_path / "catalog")
    (tmp_path / "catalog" / "manifest.json").unlink()
    with pytest.raises(CatalogError, match="missing"):
        catmod.verify_manifest(tmp_path / "catalog", for_write=True)
    with pytest.raises(CatalogError):
        catmod.load_catalog(tmp_path / "catalog", verify=True, for_write=True)


def test_tampered_rules_fail_closed(tmp_path):
    shutil.copytree(CATALOG, tmp_path / "catalog")
    rules = tmp_path / "catalog" / "rules.json"
    data = json.loads(rules.read_text(encoding="utf-8"))
    data["checks"][0]["title"] = "tampered"
    rules.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CatalogError, match="shipped copy"):
        catmod.verify_manifest(tmp_path / "catalog", for_write=True)


def test_write_mode_refuses_unverified_catalog(tmp_path):
    shutil.copytree(CATALOG, tmp_path / "catalog")
    with pytest.raises(CatalogError, match="always checks"):
        catmod.load_catalog(tmp_path / "catalog", verify=False, for_write=True)


def test_crlf_checkout_still_matches_manifest(tmp_path):
    shutil.copytree(CATALOG, tmp_path / "catalog")
    for name in ("rules.json", "windows-defaults.json"):
        path = tmp_path / "catalog" / name
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    catmod.verify_manifest(tmp_path / "catalog", for_write=True)
    cat = catmod.load_catalog(tmp_path / "catalog", verify=True, for_write=True)
    assert cat["checks"]


def test_catalog_rejects_executable_fields():
    row = json.loads((CATALOG / "rules.json").read_text(encoding="utf-8"))["checks"][0]
    row = dict(row)
    row["script"] = "Write-Host hi"
    with pytest.raises(CatalogError, match="data-only"):
        catmod.validate_check(row)
