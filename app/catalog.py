"""Pure-data check catalog with SHA-256 manifest verification.

The catalog files contain only JSON data. No executable code lives in the catalog.
Write/apply modes fail closed if the manifest is missing or any hash does not match.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,80}$")
HTTPS_RE = re.compile(r"^https://")
REQUIRED = (
    "id", "title", "stage", "editions", "min_build", "severity", "reversible",
    "restart_required", "impact", "breakage_risk", "source_url", "requires",
    "kind", "read_only", "operator", "expected", "default",
)
SEVERITIES = {"high", "medium", "low", "info"}
KINDS = {"registry", "lan_port"}
OPERATORS = {"eq", "gte", "lte", "closed"}
RISKS = {"low", "medium", "high"}
HIVES = {"HKLM", "HKCU"}


class CatalogError(Exception):
    """The check list did not match the shipped copy. Write modes must refuse to run."""


def canonical_catalog_bytes(path: Path) -> bytes:
    """Hash catalog JSON independently of Windows CRLF checkout.

    Git may rewrite LF to CRLF on Windows. The shipped hashes are computed
    from LF-normalized bytes so a normal checkout still verifies, while any
    content change still fails closed.
    """
    data = Path(path).read_bytes()
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(canonical_catalog_bytes(path)).hexdigest()


def catalog_dir(app_dir: Path) -> Path:
    return Path(app_dir) / "catalog"


def verify_manifest(root: Path, *, for_write: bool = False) -> dict:
    """Verify every catalog file against the SHA-256 manifest.

    Read-only audit may continue with a warning when for_write is False, but
    write/apply always fails closed.
    """
    root = Path(root)
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise CatalogError("The check list hash record is missing, so Home Castle will not change anything.")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise CatalogError("The check list hash record could not be read, so Home Castle will not change anything.") from e
    if not isinstance(manifest, dict) or manifest.get("algorithm") != "sha256":
        raise CatalogError("The check list hash record is not valid, so Home Castle will not change anything.")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise CatalogError("The check list hash record is empty, so Home Castle will not change anything.")
    problems = []
    for name, expected in files.items():
        if not isinstance(name, str) or "/" in name or "\\" in name or name.startswith("."):
            problems.append(name)
            continue
        path = root / name
        if not path.is_file():
            problems.append(name)
            continue
        actual = sha256_file(path)
        if not isinstance(expected, str) or actual.lower() != expected.lower():
            problems.append(name)
    if problems:
        raise CatalogError("The check list does not match the shipped copy, so Home Castle will not change anything.")
    return {"ok": True, "files": sorted(files), "for_write": bool(for_write)}


def _require_plain(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CatalogError(f"A check is missing {field}.")
    return value.strip()


def validate_check(row: dict) -> dict:
    if not isinstance(row, dict):
        raise CatalogError("A check is not a data object.")
    extra_code = [k for k in row if k.lower() in {"script", "command", "powershell", "code", "exec"}]
    if extra_code:
        raise CatalogError("The check list must stay data-only.")
    for field in REQUIRED:
        if field not in row:
            raise CatalogError(f"A check is missing {field}.")
    cid = _require_plain(row["id"], "id")
    if not ID_RE.match(cid):
        raise CatalogError(f"Invalid check id: {cid}")
    title = _require_plain(row["title"], "title")
    if int(row["stage"]) not in (1, 2, 3, 4, 5, 6):
        raise CatalogError(f"{cid} has an invalid stage.")
    editions = row["editions"]
    if not isinstance(editions, list) or not editions or any(e not in ("Home", "Pro") for e in editions):
        raise CatalogError(f"{cid} has invalid editions.")
    if row["severity"] not in SEVERITIES:
        raise CatalogError(f"{cid} has an invalid severity.")
    if row["breakage_risk"] not in RISKS:
        raise CatalogError(f"{cid} has an invalid breakage risk.")
    if not HTTPS_RE.match(str(row["source_url"])):
        raise CatalogError(f"{cid} needs an https source.")
    if not isinstance(row["requires"], list):
        raise CatalogError(f"{cid} requires must be a list.")
    if row["kind"] not in KINDS:
        raise CatalogError(f"{cid} has an unsupported kind.")
    if row["operator"] not in OPERATORS:
        raise CatalogError(f"{cid} has an unsupported operator.")
    if row["kind"] == "registry":
        if row.get("hive") not in HIVES:
            raise CatalogError(f"{cid} has an invalid registry hive.")
        path = str(row.get("path") or "")
        name = str(row.get("name") or "")
        if not path or ".." in path or path.startswith("\\") or not name:
            raise CatalogError(f"{cid} has an invalid registry target.")
        if row.get("value_type") not in ("dword", "string"):
            raise CatalogError(f"{cid} has an invalid value type.")
    if row["kind"] == "lan_port":
        port = int(row.get("port") or 0)
        if not (1 <= port <= 65535):
            raise CatalogError(f"{cid} has an invalid door number.")
        if not row.get("read_only"):
            raise CatalogError(f"{cid} is a look-only network check and cannot change a device.")
    out = dict(row)
    out["id"] = cid
    out["title"] = title
    out["stage"] = int(row["stage"])
    out["min_build"] = int(row["min_build"])
    out["reversible"] = bool(row["reversible"])
    out["restart_required"] = bool(row["restart_required"])
    out["read_only"] = bool(row["read_only"])
    return out


def load_catalog(root: Path, *, verify: bool = True, for_write: bool = False) -> dict:
    root = Path(root)
    integrity = None
    if verify:
        integrity = verify_manifest(root, for_write=for_write)
    elif for_write:
        raise CatalogError("Write mode always checks the check list first.")
    rules_path = root / "rules.json"
    try:
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise CatalogError("The check list could not be read.") from e
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise CatalogError("Unsupported check list version.")
    checks = raw.get("checks")
    if not isinstance(checks, list) or not checks:
        raise CatalogError("The check list is empty.")
    seen = set()
    clean = []
    for row in checks:
        item = validate_check(row)
        if item["id"] in seen:
            raise CatalogError(f"Duplicate check id: {item['id']}")
        seen.add(item["id"])
        clean.append(item)
    defaults = {}
    defaults_path = root / "windows-defaults.json"
    if defaults_path.is_file():
        try:
            blob = json.loads(defaults_path.read_text(encoding="utf-8"))
            defaults = dict(blob.get("values") or {})
        except (OSError, ValueError):
            defaults = {}
    return {
        "schema_version": 1,
        "catalog_version": raw.get("catalog_version"),
        "reviewed": raw.get("reviewed"),
        "checks": clean,
        "by_id": {c["id"]: c for c in clean},
        "defaults": defaults,
        "integrity": integrity,
    }


def applicable(check: dict, machine: dict | None) -> bool:
    machine = machine or {}
    edition = machine.get("edition") or "Home"
    build = int(machine.get("build") or 0)
    if edition not in check["editions"]:
        return False
    if check["min_build"] and build and build < check["min_build"]:
        return False
    if check["kind"] == "registry" and machine.get("os") not in (None, "Windows", "windows"):
        return False
    return True


def target_key(check: dict) -> str:
    if check["kind"] == "registry":
        return f"{check['hive']}\\{check['path']}\\{check['name']}"
    if check["kind"] == "lan_port":
        return f"lan_port:{check['port']}"
    return check["id"]


def catalog_targets(catalog: dict) -> set[str]:
    return {target_key(c) for c in catalog["checks"]}
