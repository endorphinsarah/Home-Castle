import re
from pathlib import Path

import main

ROOT = Path(__file__).resolve().parents[2]
VERSION_RE = re.compile(r"^\d+\.\d+\.[0-9]$")


def test_app_version_is_simple_xyz_with_single_digit_patch():
    # Permanent releases stay X.Y.Z with patch 0..9 and no -alpha suffix.
    # After 0.1.9 the next version rolls over to 0.2.0.
    assert VERSION_RE.fullmatch(main.APP_VERSION)


def test_installer_fallback_version_matches_app_version():
    iss = (ROOT / "packaging" / "installer.iss").read_text(encoding="utf-8")
    match = re.search(r'#define MyAppVersion "([^"]+)"', iss)
    assert match, "installer.iss is missing the MyAppVersion fallback"
    assert match.group(1) == main.APP_VERSION
    assert VERSION_RE.fullmatch(match.group(1))
