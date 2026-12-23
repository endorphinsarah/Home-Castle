import ast
import os
from pathlib import Path

import winproc

APP = Path(__file__).resolve().parents[1]
BANNED_SUBPROCESS = {"run", "Popen", "check_output", "call", "check_call"}


def test_hidden_kwargs_always_hide_windows_on_nt(monkeypatch):
    monkeypatch.setattr(winproc.os, "name", "nt")
    kw = winproc.hidden_subprocess_kwargs()
    assert kw["creationflags"] & winproc.CREATE_NO_WINDOW
    assert kw["startupinfo"].dwFlags & winproc.STARTF_USESHOWWINDOW
    assert kw["startupinfo"].wShowWindow == winproc.SW_HIDE


def test_hidden_kwargs_or_caller_creationflags(monkeypatch):
    monkeypatch.setattr(winproc.os, "name", "nt")
    kw = winproc.hidden_subprocess_kwargs(creationflags=winproc.CREATE_NEW_PROCESS_GROUP)
    assert kw["creationflags"] & winproc.CREATE_NO_WINDOW
    assert kw["creationflags"] & winproc.CREATE_NEW_PROCESS_GROUP


def test_hidden_kwargs_are_noop_off_windows(monkeypatch):
    monkeypatch.setattr(winproc.os, "name", "posix")
    assert winproc.hidden_subprocess_kwargs() == {}
    assert winproc.hidden_subprocess_kwargs(creationflags=8) == {"creationflags": 8}


def test_powershell_argv_is_hidden_noprofile_noninteractive():
    argv = winproc.powershell_argv("Get-Date")
    assert argv[0].lower().endswith("powershell.exe")
    assert "system32" in argv[0].lower()
    assert argv[0] != "powershell.exe"
    assert "-WindowStyle" in argv and argv[argv.index("-WindowStyle") + 1] == "Hidden"
    assert "-NoProfile" in argv and "-NonInteractive" in argv
    assert argv[-2:] == ["-Command", "Get-Date"]


def _imported_subprocess_names(tree: ast.AST) -> dict[str, str]:
    """Map local names to subprocess attributes imported via 'from subprocess import ...'."""
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                names[alias.asname or alias.name] = alias.name
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    names[alias.asname or "subprocess"] = "subprocess"
    return names


def test_every_app_subprocess_goes_through_hidden_helper():
    """Fail if any .py under app/ starts a child without the Windows hidden-window helper."""
    offenders = []
    for path in sorted(APP.rglob("*.py")):
        if path.name == "winproc.py":
            continue
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        imported = _imported_subprocess_names(tree)
        rel = path.relative_to(APP)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                owner = imported.get(func.value.id, func.value.id)
                if owner == "subprocess" and func.attr in BANNED_SUBPROCESS:
                    offenders.append(f"{rel}:{node.lineno} subprocess.{func.attr}")
                if func.value.id == "os" and func.attr == "system":
                    offenders.append(f"{rel}:{node.lineno} os.system")
            elif isinstance(func, ast.Name):
                origin = imported.get(func.id)
                if origin in BANNED_SUBPROCESS:
                    offenders.append(f"{rel}:{node.lineno} {origin}()")
                if func.id == "system" and imported.get("system") is None:
                    # os.system imported as system
                    pass
        # from os import system; system(...)
        os_system_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "os":
                for alias in node.names:
                    if alias.name == "system":
                        os_system_names.add(alias.asname or alias.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in os_system_names:
                offenders.append(f"{rel}:{node.lineno} os.system")
    assert not offenders, "subprocess/os.system calls must go through winproc helpers:\n" + "\n".join(offenders)


def test_powershell_call_sites_use_hidden_argv():
    for name in ("netident.py", "netinfo.py"):
        src = (APP / name).read_text(encoding="utf-8")
        assert "powershell_argv" in src
        assert '"powershell.exe"' not in src and "'powershell.exe'" not in src
    win = (APP / "winproc.py").read_text(encoding="utf-8")
    assert "System32" in win and "WindowsPowerShell" in win


def test_helper_module_is_the_only_direct_subprocess_launcher():
    src = (APP / "winproc.py").read_text(encoding="utf-8")
    assert "def hidden_subprocess_kwargs" in src
    assert "CREATE_NO_WINDOW" in src
    assert os.path.isfile(APP / "winproc.py")
