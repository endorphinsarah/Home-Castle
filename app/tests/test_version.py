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


def test_installer_uninstall_from_windows_settings_is_quiet():
    iss = (ROOT / "packaging" / "installer.iss").read_text(encoding="utf-8")
    assert "CloseApplications=force" in iss
    assert "AppMutex=" not in iss
    assert "InitializeUninstall" in iss
    assert "taskkill.exe" in iss
    assert "Home Castle is still running" in iss
    assert "CurStepChanged" in iss
    assert "ssPostInstall" in iss
    assert "ssDone" in iss
    assert "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" in iss
    assert "UninstallString" in iss
    assert "QuietUninstallString" in iss
    assert "HKCU" in iss
    assert 'ExpandConstant(\'Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{#SetupSetting("AppId")}_is1\')' in iss
    assert "RaiseException" not in iss
    # Pascal comments end at the first closing brace, so comments must not mention GUID braces.
    for line in iss.splitlines():
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            assert "{" not in stripped[1:-1]
    assert main.APP_MUTEX_NAME == "HomeCastleAppMutex"


def test_installer_double_click_skips_wizard_pages():
    iss = (ROOT / "packaging" / "installer.iss").read_text(encoding="utf-8")
    for directive in (
        "DisableWelcomePage=yes",
        "DisableDirPage=yes",
        "DisableProgramGroupPage=yes",
        "DisableReadyPage=yes",
        "DisableReadyMemo=yes",
        "DisableFinishedPage=yes",
    ):
        assert directive in iss
    assert "Flags: nowait postinstall skipifsilent" in iss
    assert 'Type: filesandordirs; Name: "{app}"' in iss
