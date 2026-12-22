# Home Castle alpha review

Reviewed for a first Windows test: the Python app, the chat UI, the stage skills, packaging, and the safety rules in README and DESIGN.md sections 11 and 12. This is a bug review, not a restyle. Stages 2 to 5, the chibi progress character, the network map, and the security score were left as they were.

The suite on Linux is 276 tests after the fixes below. Nothing here was run on a real Windows 11 PC or on an RTX 3070 Ti. The Windows workflow is the first time the exe is built.

## Bugs fixed

1. **First launch on Windows could say the app was already open.** The single-instance lock uses `msvcrt.locking` of 1 byte. On an empty lock file that call fails, and the failure was treated as "another copy is running", so Home Castle would quit before showing a window. The file is given one byte before the lock, and the lock is not truncated away afterwards. The test that skipped this on Windows now runs there too.

2. **Cancel did not stop child processes on Windows.** POSIX cancel signals the process group. Windows only called `terminate()` on the one nmap process. A scan is now placed in a job object (kill the whole tree, and kill it if the app dies). If the job cannot be created, Cancel uses `taskkill /T` and then `taskkill /T /F`. The same job-object calls now check their return values and pass handles as pointer-sized `HANDLE`s. A truncated 32-bit handle was able to make the llama-server "kill on close" backstop fail without an error.

3. **An elevated scan that failed or timed out could look successful.** `ShellExecuteExW`, `WaitForSingleObject`, and `GetExitCodeProcess` had no argument types and their results were ignored. A missing process handle or a wait that timed out could return exit code 0 (`STILL_ACTIVE` is 259, and an untouched code is 0). The wait is checked, a timeout stops the elevated process, and a missing handle is reported as a refusal. Cancel still cannot stop a scan that Windows started through the UAC prompt. The card already says that. A timeout can stop it.

4. **A negative `Content-Length` was passed to `rfile.read`.** `read(-1)` reads until the connection closes. Lengths below 0 are refused and the connection is closed.

5. **llama-server.log stayed empty while the model was starting.** The log file was block-buffered. It is unbuffered now, and the app closes its own copy of the handle after the process inherits it.

6. **Npcap and WebView2 detection were narrower than the installers.** Npcap was only `System32\Npcap\wpcap.dll`. The check now also looks at `System32\wpcap.dll`, `Program Files\Npcap\wpcap.dll`, and the `npcap` service / `SOFTWARE\Npcap` registry keys. WebView2 was only the 32-bit `WOW6432Node` key plus the current-user key. The native 64-bit `EdgeUpdate` key is checked too, and the version value must be non-empty. The installer script checks that 64-bit key as well.

7. **A missing nmap blocked Stage 1.** Proposing discovery raised "nmap is not installed" and never got as far as an Approve card. With nmap missing, discovery is an Approve card whose command is exactly `arp -a`. That reads this PC's address cache, sends no packets, keeps the subnet and home-network checks, writes `arp.txt`, `inventory.json`, and a plain summary into the chat. A port scan still requires nmap and is not offered. Npcap is still not bundled.

8. **Practice mode was only a command-line flag.** Double-clicking the exe always tried the real llama.cpp backend, so the flow could not be tried without a multi-gigabyte download and `llama-server`. The Model setup card has **Practice offline (no download)**. It switches to the built-in stub for this session. Approve cards and the allowlist stay in force. `--backend stub` still works.

9. **There was no readable summary when the model was the stub or was down.** Stage 1 now writes a plain summary (device list, whether the list is only the address cache, what changed) into the chat and `summary.md`. A real model still overwrites that when it answers. If that call fails, the plain summary remains.

10. **The subnet step did not show as the current step when nmap was missing**, because setup was treated as a hard gate. The checklist now lets you confirm the subnet either way, and it does not mark the port step as "now" when nmap is absent.

11. **Several Windows command and data quirks.** VPN detection called `powershell`, which on some PCs is the Store stub that opens a prompt, instead of `powershell.exe`. A gateway returned as a list or object (more than one default route) was stored raw and could break the home-network identity. It is reduced to one address string. `llama-server` is no longer started with `creationflags` on non-Windows (that argument is Windows-only; `0` happened to be accepted).

12. **The per-user installer could aim at Program Files.** `DefaultDirName` used `{autopf}` with `PrivilegesRequired=lowest`. Depending on the Inno Setup version, that is Program Files and the install asks for an administrator. It is now `{localappdata}\Programs\HomeCastle`.

13. **The windowed exe would crash on `--selftest` or `--version`.** PyInstaller `console=False` sets `stdout` and `stderr` to `None`, and `print` then fails. Those streams are pointed at the null device first. `--selftest` imports the app modules (including the window library), loads `config/app.defaults.json` and `models_manifest.json`, runs model selection against the detected hardware, checks that it can bind `127.0.0.1`, writes `selftest.log`, and exits. It does not open a window, scan, or download.

14. **PyInstaller could omit the window library.** `webview` is imported inside `main()`, so a build that only followed the import graph could ship an exe that opens no window. The spec collects `webview`, `pythonnet`, and `clr_loader` submodules and binaries. Nmap, Npcap, and the model file are still not packaged.

15. **Names.** The window title, `HomeCastle.exe`, `%LOCALAPPDATA%\HomeCastle`, the installer name, and the reminder task are Home Castle. The GPU close denylist includes `homecastle.exe` and still includes `homehardening.exe`.

## Security against the rules

| Rule | Where it stands |
|---|---|
| Defensive only. No router or device changes. | Unchanged. The allowlist is still discovery, an optional top-100 connect scan, one-port re-check, model download, and the reminder task. |
| The model only names an allowlist action. | Unchanged. Flags, targets, and the command are built in code. `check_argv` runs again at Approve time for nmap. The ARP fallback accepts only the exact list `["arp", "-a"]`. |
| Approve / Decline before a scan or other state change. | Unchanged, including the ARP fallback and the model download. Practice mode does not skip the card. |
| Stage order in code. | Unchanged. Ports still require discovery. Stages 2 to 5 cannot run (`FUTURE_ACTIONS`). |
| Scans stay on the RFC1918 subnet of the detected adapter, typed back, plus the saved home network. | Unchanged. Public ranges are refused. A different Wi-Fi name or a missing adapter at Approve time refuses the scan. |
| nmap NSE: safe category only. | Alpha never passes `--script`, `-A`, or `-O`. `check_argv` rejects any flag that is not on its list, so a script cannot be slipped in. There is no NSE category filter yet, because no scripted scan exists. Stage 2 must add `safe` and not `external` or `broadcast` before any script is allowed. |
| Bind to localhost only. | The app server is `127.0.0.1` on a random port, with a per-session token, Host check, and Origin check. llama-server is started with `--host 127.0.0.1` and an API key. Ollama URLs that are not loopback are refused. Downloads are https://huggingface.co only, with a pinned SHA-256. |
| GPU close is graceful first, with a hard denylist. | Unchanged. Force close still needs a prior graceful request, 10 seconds, and an explicit unsaved-work confirmation. System, security, driver, and this app's own process names cannot be listed or closed. |
| Do not bundle Npcap. | The spec, the installer, and the build notes still omit it. Missing Npcap uses unprivileged nmap (`--unprivileged` on the ping sweep). Missing nmap uses the ARP cache. |

A negative content length and the elevated-scan exit code were the two issues in this pass that could have been abused or that could have hidden a failed scan. The model still has no shell.

## Windows risks still open

These are not fixed by a Linux test run:

- **WebView2 actually painting the window.** Detection reads the registry. pywebview can still fail if the runtime is broken, if pythonnet did not land in the exe, or if a policy blocks the WebView2 process. The app then shows a message and tries the browser.
- **UAC structure layout.** `SHELLEXECUTEINFOW` is filled with ctypes and has not been executed on Windows. A wrong size would make "Run as administrator" fail closed (the new code treats a missing process handle as a refusal). It should not scan without a prompt. Confirm that on the PC.
- **Job objects inside another job.** If Windows already put Home Castle in a job that forbids nesting, `AssignProcessToJobObject` fails and Cancel uses `taskkill /T` instead. That path is what the unit test covers. The job-object path itself is not.
- **nvidia-smi and the registry on an 8 GB 3070 Ti.** Selection prefers free VRAM from `nvidia-smi`. The registry fallback uses `HardwareInformation.qwMemorySize` and does not use `Win32_VideoController.AdapterRAM` (that field caps near 4 GB). Which number the 3070 Ti reports, and whether an IQ4 model actually runs with part of it in system RAM, is unmeasured.
- **Npcap versus "basic mode".** A stale `wpcap.dll` or a leftover service key can look like Npcap is installed when raw scans still fail. The safe result is a failed scan with a message, not a scan of the wrong network. The opposite miss (Npcap installed, reported missing) stays on unprivileged scans, which find fewer devices.
- **Wi-Fi name and VPN.** `netsh wlan show interfaces` and `Get-NetAdapter` are parsed and tested on sample text only. A VPN whose adapter description does not match the word list will not be warned about.
- **SmartScreen and antivirus.** The exe is unsigned. Windows will warn. Do not add a Defender exclusion as a workaround. Note what it says.
- **PyInstaller contents.** Hidden imports were added for the window stack. A missing DLL still shows up as a window that never opens, or as `--selftest` exiting non-zero. The workflow runs that flag headless. It does not prove the window paints.
- **Inno Setup.** The script is compiled in CI when `ISCC.exe` is available. It is not installed and launched on a PC in CI. It does not install nmap, Npcap, WebView2, or a model, and it does not ask for an administrator.

## Out of scope for this alpha

Left locked or unbuilt, on purpose:

- Stages 2 to 5 (exposures, segmentation, config hardening, a full verification stage). One-port "Verify this fix" from Stage 1 findings still exists and still needs its own Approve card.
- The chibi castle-building animation. Progress is text and a CSS bar.
- Network map, home security score, router-specific guides, undo guides, background new-device alerts, power-plan changes, read-aloud, model update checks.
- Bundling llama-server, the GGUF, nmap, or Npcap. The zip is the app. Practice mode needs none of those. A real model needs `llama-server` on the PC and an approved download.
- Code signing, auto-update, and sharing the exe beyond this PC.
- ARTEX, NetWarden, Zeek, Suricata, Nuclei, and any other tool in the design that is not the Stage 1 allowlist.

## What only the Windows PC can confirm

- The window opens under WebView2, including a second launch saying Home Castle is already open.
- Practice mode, the hardware line (GPU name, VRAM, RAM), confirming the home subnet, and an Approve card.
- With nmap installed: the ping sweep stays inside the home subnet and Cancel stops it. Without nmap: the card shows `arp -a` and the device list is only the cache.
- With Npcap not installed: discovery stays unprivileged. With the optional "Run as administrator" box: Windows shows a UAC prompt, and declining it runs nothing.
- A real llama-server, if it is installed, reaches "Model ready". On an 8 GB card the recommended file will not fit entirely on the GPU. Whether it loads at all depends on system RAM (still an open question) and has not been timed.
- Where Windows Defender or SmartScreen stops the unsigned exe.
- The Wi-Fi name and the VPN warning match what Windows shows.
