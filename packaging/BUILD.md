# Building the Windows exe (not needed for the first dev test)

Untested on Windows from this box (no Windows here): the spec and .iss were only syntax-checked. Expect to fix small things on the first build.

1. Python 3.12 x64, then in app\:  py -m venv .venv ; .venv\Scripts\activate ; pip install -r requirements-dev.txt
2. Put llama.cpp's official Windows release in packaging\vendor\llama\  (llama-server.exe plus its DLLs; for NVIDIA also the matching cudart DLL zip).
   Download from https://github.com/ggml-org/llama.cpp/releases and check the SHA-256 shown on the release page. Record the tag and hash in packaging\vendor\PINS.txt.
3. cd packaging ; pyinstaller homecastle.spec --noconfirm        -> packaging\dist\HomeCastle\HomeCastle.exe
4. Smoke test without a window: packaging\dist\HomeCastle\HomeCastle.exe --selftest  (exit code 0). Then double-click it. Compile the installer with ISCC.exe installer.iss (Inno Setup 6: https://jrsoftware.org/isinfo.php). The installer is per-user under %LOCALAPPDATA%\Programs\HomeCastle.
5. Code signing is not set up. Unsigned exes trigger SmartScreen; fine for your own PC, a real problem for sharing.

Things the installer deliberately does NOT do: install a model, open firewall ports, run anything as administrator, or touch network settings. If Home Castle is open, Setup and Uninstall close it first.
