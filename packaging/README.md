# Packaging (Windows exe)

Placeholder for the one-click Windows build. **No exe or installer has been built or released yet.**

| File | What it is |
|---|---|
| `homehardening.spec` | PyInstaller onedir spec (folder build, fewer antivirus false positives than onefile) |
| `installer.iss` | Inno Setup 6 per-user installer skeleton (no admin needed) |
| `BUILD.md` | Build steps and what the installer deliberately does not do |

Not bundled on purpose: Nmap and Npcap (the user installs them from the official sites; Npcap's free license forbids silent bundling) and the model file (downloaded on first run after approval, SHA-256 checked). llama-server (llama.cpp) is bundled only if its official Windows release files are placed in `packaging/vendor/llama/` before building.

The exe name (`HomeHardening.exe`) and data folder (`%LOCALAPPDATA%\HomeHardening`) still use the working name and will be renamed to Home Castle.

Both files were syntax-checked on Linux only and have not been built on Windows.
