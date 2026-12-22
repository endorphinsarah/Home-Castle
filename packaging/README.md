# Packaging (Windows exe)

Placeholder for the one-click Windows build. **No exe or installer has been built or released yet.**

| File | What it is |
|---|---|
| `homecastle.spec` | PyInstaller onedir spec (folder build, fewer antivirus false positives than onefile) |
| `installer.iss` | Inno Setup 6 per-user installer skeleton (no admin needed) |
| `BUILD.md` | Build steps and what the installer deliberately does not do |

Not bundled on purpose: Nmap and Npcap (the user installs them from the official sites; Npcap's free license forbids silent bundling) and the model file (downloaded on first run after approval, SHA-256 checked). llama-server (llama.cpp) is bundled only if its official Windows release files are placed in `packaging/vendor/llama/` before building.

The exe is `HomeCastle.exe`. A packaged app stores runs, models and logs in `%LOCALAPPDATA%\HomeCastle`.

The Windows build is `packaging/homecastle.spec` plus `installer.iss`. GitHub Actions on `windows-latest` runs the tests, builds the folder app, and uploads `HomeCastle-<VERSION>-win64.zip`.
