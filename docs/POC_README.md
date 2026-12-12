# Home Castle PoC: double-click app, Stage 1 inventory only

What it is: a small Windows app. A window opens with a chat on the left and cards on the right. A local model (on this PC, never online) explains what it sees. **The model cannot run anything.** It can only suggest a step by name. The app shows you the exact command, and **only your click on Approve runs it.**

Version 1 also includes a quality-of-life set (full phase table in [DESIGN.md](DESIGN.md) section 11): plain-English findings, device nicknames, a stage tracker, scan progress and Cancel, a home-network lock, an exportable report, "what changed", friendly error recovery, a first-run card, "Explain more simply", "Verify this fix", suggestion chips, a status bar, scan history, an audit log, dark/light mode, an optional re-scan reminder, and idle unload of the model.

Scope of this PoC: Stage 1 inventory. Find devices on your own home network (ping/ARP sweep), optionally check the top-100 common TCP ports on those devices, write the results to a folder, and have the model summarize them. It changes nothing on any device. No logins, no passwords, no router changes.

## The flow (diagram)

![flow](diagrams/flow-poc.png)

```mermaid
flowchart TD
  classDef gate fill:#fff3cd,stroke:#b8860b,stroke-width:2px,color:#000
  classDef step fill:#e3f2fd,stroke:#1565c0,color:#000
  classDef model fill:#ede7f6,stroke:#4527a0,color:#000
  classDef stop fill:#fde2e2,stroke:#b71c1c,color:#000

  L0(["Double-click HomeCastle.exe<br/>or: python main.py"]):::step
  L1["App starts local server on 127.0.0.1<br/>random port + secret token"]:::step
  L2["Start llama-server on 127.0.0.1<br/>random port + API key<br/>(or use Ollama)"]:::model
  M{{"Model file present<br/>and SHA-256 OK?"}}
  D0{{"GATE: approve model download<br/>shows host, size, pinned SHA-256"}}:::gate
  S1["Setup checks<br/>nmap, Npcap, WebView2, model"]:::step
  N1["Detect adapter subnet"]:::step
  N2{{"GATE: type the subnet back<br/>must be private RFC1918"}}:::gate
  CH["Chat window<br/>model replies with text plus an action NAME only"]:::model
  V["Code validates the action<br/>allowlist, stage order, subnet lock,<br/>builds the command itself"]:::step
  REF["Refused: note shown, nothing runs"]:::stop
  A1{{"GATE 1: approval card<br/>exact nmap -sn command, Approve or Decline"}}:::gate
  R1["Run discovery<br/>optional UAC only if you tick the box"]:::step
  A2{{"GATE 2 (optional): approval card<br/>top-100 TCP connect scan, targets listed"}}:::gate
  R2["Run port scan"]:::step
  INV["Write runs/timestamp/<br/>XML, inventory.json, diff vs previous run"]:::step
  SUM["Local model writes summary.md"]:::model
  FB["You fill feedback.md and zip the run"]:::step
  X(["Close window: llama-server stopped"]):::stop

  L0 --> L1 --> L2 --> M
  M -- yes --> S1
  M -- no --> D0
  D0 -- approved --> S1
  D0 -- declined --> S1
  S1 --> N1 --> N2
  N2 -- matches --> CH
  N2 -- mismatch --> N2
  CH --> V
  V -- refused --> REF --> CH
  V -- ok --> A1
  A1 -- Decline --> CH
  A1 -- Approve --> R1 --> INV --> SUM --> CH
  CH --> A2
  A2 -- Approve --> R2 --> INV
  A2 -- Decline --> CH
  SUM --> FB --> X
```

## Safety rules (enforced in code, not by the model)

| Rule | Where it is enforced | Test |
|---|---|---|
| Model only returns text. It can name an action from a fixed list. It never supplies flags, targets or paths. | `app/backend.py` (`ALLOWED_ACTIONS`, `build_argv`) | `test_gate.py` |
| Nothing runs before you click Approve. One click runs one command, once. | `Backend.approve` | `test_nothing_runs_until_approve...`, `test_one_click_one_run...` |
| Subnet is detected from your active adapter, must be private (10/8, 172.16/12, 192.168/16), and you type it back exactly. | `scope.py`, `Backend.confirm_subnet` | `test_scope.py` (public IPs refused) |
| Stage order is enforced. Ports scan needs discovery first. Each step runs once per session. Later stages are refused. | `Backend._make_proposal` | `test_out_of_order...`, `test_unknown_future...` |
| The exact command is re-checked against a flag whitelist at approve time. | `check_argv` | `test_tampered_argv...` |
| Text from devices (names, vendors) is cleaned and fenced as untrusted data before the model sees it. | `inventory.clean`, prompts | `test_injection_text...` |
| Model server and app server listen on 127.0.0.1 only, random port, secret token, Host/Origin checks, strict CSP. | `backend.make_server`, `llm.py` | `test_http.py` |
| Model download only from huggingface.co and only if the SHA-256 matches the pinned value. | `llm.ensure_model` | `test_llm_inventory.py` |
| No telemetry. | `DO_NOT_TRACK=1`, no analytics code | n/a |

## Why this install path

I compared three. Chosen for the first test: **native Python app + host nmap + llama.cpp (Ollama optional)**.

| Option | Verdict |
|---|---|
| Docker Desktop + ARTEX fork | Not for the first test. Needs Docker Desktop, PostgreSQL and a Docker socket proxy. Docker Desktop on Windows runs containers inside a VM behind NAT, so nmap in a container cannot ARP-scan your real LAN properly. ARTEX is an offensive agent framework, which is more power than a read-only inventory needs. Keep it as a later, optional runtime. |
| Ollama + PowerShell scripts (first PoC, now in `legacy-ps/`) | Works and is tested offline, but needs a terminal and gives no approval cards. Kept as reference. |
| **Native Python app (this folder)** | One window, one approval card per command, host-native nmap sees the real LAN, runs as a normal user, no containers. Same code can be packaged to an exe. |

Runtime default is **llama.cpp's llama-server**: it binds to 127.0.0.1 with an API key, is stopped when the window closes, lets us pass `--cpu-moe` so the big MoE model fits an 8 GB GPU, and can be bundled. **Ollama** is supported with `--backend ollama` if you already use it.

## Before you start (one time)

You need Windows 11, an NVIDIA driver, and about 20 GB free disk.

1. **Python 3.12 (64-bit)**: https://www.python.org/downloads/windows/  (or `winget install -e --id Python.Python.3.12`). Tick "Add python.exe to PATH".
2. **nmap**: official installer from https://nmap.org/download.html. Its installer also offers **Npcap**.
   - Npcap is optional. With it, host discovery uses ARP and finds more devices. Without it the app falls back to connect-based scans and finds fewer. Npcap's free licence does not allow us to bundle it silently, so we only link to it: https://npcap.com/
3. **llama-server**: https://github.com/ggml-org/llama.cpp/releases - the Windows x64 CUDA zip (and its matching cudart zip). Check the SHA-256 on the release page. Extract into `poc\app\llama\` so `llama-server.exe` is at `poc\app\llama\llama-server.exe`. (No NVIDIA driver recent enough? Use the Vulkan zip instead.)
   - Skip this and use Ollama instead: install https://ollama.com/download, then `ollama pull hf.co/sergiogmn/Inkling-2-Mini-Cyber-GGUF:IQ4_NL` and start the app with `--backend ollama`. (Tag not verified on Ollama; if it fails, see the repo page.)
4. The model downloads itself on first run (about 17.6 GB, from huggingface.co, SHA-256 checked) after you approve a card.

## First run

```powershell
cd poc\app
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Useful flags: `--backend stub` (UI test with a fake model, no download), `--backend ollama`, `--browser` (open in your normal browser instead of the app window), `--nmap C:\path\nmap.exe`.

In the window:
1. **Setup checks** (right side): all lines should be green. Red lines have an official link.
2. **Model setup card** (first run): the app reads your GPU memory, RAM and free disk, and shows its pick, the file size and why. Press **Accept and continue**, or choose another model from the dropdown. This only saves your choice and puts the usual **download approval card** on the right; nothing downloads until you press Approve. The download resumes if interrupted, checks free disk first, and verifies SHA-256 before use. After the model loads, the app asks it one tiny question (smoke test) and reports the result in the setup checks.
   **Free up GPU card** (optional, skippable): press **Scan for GPU apps**, tick what you want closed, press **Close selected** (a polite close, like clicking X). If an app does not close, **Force close** unlocks after 10 s and needs a second click that warns about unsaved work. System, security, driver and this app's own processes are never listed or closable. The card shows free GPU memory before and after.
3. **Confirm subnet**: the app shows your adapter and subnet (for example 192.168.1.0/24). Type it exactly and press Confirm.
4. Press **Next step** (or type "start"). An approval card shows the exact nmap command. Read it, press **Approve and run**. If discovery finds almost nothing, tick "Run as administrator" on the next try (Windows shows its own prompt).
5. Optional: **Next step** again for the top-100 port scan card. Approve or Decline.
6. The model writes a summary. Ask it questions in the chat (for example "which device is probably the camera?").
7. Press **Zip results** (or **Zip (mask MACs)**), open the run folder, fill in `feedback.md`.

## Quality-of-life features (v1) in the window

- **Top bar:** model health dot (with Restart), nmap and Npcap, Wi-Fi name and subnet with a "home" check, a VPN warning, and offline/online. Buttons: About, History, Audit log, Is everything working?, Settings.
- **Stage tracker:** six stages. Only stage 1 is built; 2-5 show a lock; 6 shows a tick once there is a previous run to compare.
- **Home-network lock:** the first network you confirm is saved (Wi-Fi name + router MAC + subnet). A different network is refused in plain words; replacing it needs the subnet typed again. Public ranges are always refused. A VPN gives a warning.
- **Do you recognise these devices?** Give devices a nickname and type; they are remembered by MAC address (a phone with a private MAC can look new each time; the card says so).
- **Things to look at:** findings come from fixed code rules (for example Telnet or Remote Desktop open). Each shows what it means at home and what you can do; technical details are folded (open them, or turn plain language off in Settings). **Explain more simply** asks the local model to rewrite the text (text only, with a built-in fallback). **Verify this fix** proposes a re-check of one host and one port; it has its own approval card.
- **Progress and Cancel:** estimate from your last run (or a rough guess), a bar, and Cancel scan. A scan started with the Windows UAC prompt cannot be cancelled by the app, and the card says so.
- **Results:** "What changed since last time" in plain words, an HTML report (Export report, or a masked copy that hides MAC tails, nicknames and Wi-Fi name), and the zip.
- **Errors:** 17 known problems (no nmap, no Npcap, model out of memory, port busy, wrong network, disk full, and so on) show a plain title and one next step, with Copy details. **Is everything working?** checks the setup in one list.
- **Settings:** theme, text size, plain or technical wording, idle unload minutes, and the re-scan reminder. The reminder is a Windows scheduled task that only shows a popup. Creating or removing it is a gated action with the exact command shown. Settings are stored in settings.json in the data folder (not browser storage).
- **Single instance:** a second launch says the app is already open (--allow-multiple to override).

Nothing else is needed. Close the window to stop everything.

## Where results go

Dev run: `poc\runs\<timestamp>\`. Packaged exe: `%LOCALAPPDATA%\HomeCastle\runs\<timestamp>\`.

```
runs/20261212-031500/
  discovery.xml  ports.xml         raw nmap XML (kept exactly as nmap wrote it)
  discovery.txt  ports.txt         nmap normal output
  inventory.json                   normalized, sanitized device list (schema_version 1)
  diff.json                        new / missing / changed vs the previous run
  env.json                         hardware, nmap, Npcap, scan mode, model backend
  summary.md  labels.json          model output (labels.json only if it parsed)
  model-prompt.txt  model-meta.json
  ledger.jsonl                     every proposal, approval, decline, refusal, exit code
  feedback.md                      fill this in
  findings.json  verifications.json  report.html  report-masked.html   (when produced)
results/results-<timestamp>.zip    from the Zip button, with a SHA-256 MANIFEST
```

Saved in the data folder (next to runs/): `settings.json`, `devices.json` (nicknames), `home-network.json`, `pre-run-ledger.jsonl`. Nothing is uploaded. Finding data model: `app/schemas/finding.schema.json`.

The previous run's `inventory.json` is used for the diff automatically. To label devices, copy names into `known-devices.json` (see `app/config/known-devices.example.json`) in the data folder.

## Files

```
poc/
  README.md  flow-poc.mmd  flow-poc.png  .gitignore
  app/
    main.py                  window + startup + shutdown (stops llama-server)
    backend.py               allowlist, stage order, approval gate, runner, local HTTP API
    llm.py                   llama-server / Ollama / stub clients, resumable download + SHA-256 + disk check, smoke test, model choice
    hardware.py              GPU (nvidia-smi, registry qwMemorySize fallback), RAM (GlobalMemoryStatusEx), free disk
    models_manifest.json     10 verified GGUF files (id, family, quant, bytes, sha256, url, min_vram_mb)
    select_model.py          picks the largest file that fits free VRAM + 1.5 GiB, else partial offload
    gpu_free.py              'Free up GPU' list/close with a hard denylist
    scope.py                 RFC1918 + subnet + target rules
    inventory.py             nmap XML / ARP parsing, sanitizing, diff
    errors.py                17 friendly error codes, classify(), self_check()
    settings.py              validated settings.json (theme, text size, plain language, idle unload, reminder)
    devices.py               nicknames, types, icons, "new" detection (devices.json)
    findings.py              code-defined finding rules, plain/technical text, explain prompt
    netident.py              Wi-Fi name, VPN adapters, router MAC, home-network lock
    history.py  report.py  auditlog.py   scan history, HTML report (masked option), plain-English audit log
    reminder.py              schtasks XML + exact-argv check for the optional reminder
    single_instance.py  chips.py   one-window lock, code-built suggestion chips
    schemas/finding.schema.json
    netinfo.py               adapter subnet, ARP cache, hardware, nmap/Npcap/WebView2 checks
    ui/index.html  ui/app.js chat + approval cards (no external resources, no innerHTML)
    config/app.defaults.json defaults (model pin, scan limits)
    prompts/                 chat_system.md  stage1-summarize.md  feedback-template.md  finding-explain.md
    tests/                   pytest suite (+ ui_smoke.js, run by test_ui_smoke.py, needs node)
    requirements.txt  requirements-dev.txt
  build/
    homecastle.spec       PyInstaller onedir
    installer.iss            Inno Setup skeleton (per-user, no admin)
    BUILD.md
  legacy-ps/                 first PowerShell PoC (works, tested offline; superseded)
```

## Run the tests (any OS)

```
cd poc/app
pip install pytest jsonschema psutil
python -m pytest -q tests          # 271 tests on Linux; the UI smoke test is skipped if node is missing
```

## Troubleshooting

- **Blank window**: install the Edge WebView2 runtime (link in Setup checks), or run with `--browser`.
- **Found 0 or 1 devices**: install Npcap (via the nmap installer), restart the app, and on the approval card tick "Run as administrator".
- **Model is slow or the app is sluggish**: the model is mostly in system RAM (MoE experts on CPU, `--cpu-moe`). Close other big apps. You can set `"llama_cpp": {"cpu_moe": false}` in `config.json` in the data folder to try more on the GPU, or pick a smaller model there.
- **SHA-256 mismatch**: the file is NOT used. Delete it and retry; if it repeats, the upstream file changed and the pin in `app/config/app.defaults.json` needs a deliberate update.
- **Windows Security warns about nmap or the app**: do not disable it. Report what it says in feedback.md.

## What is NOT tested

Developed and tested on Linux with fakes: the Windows-only parts (UAC elevation via ShellExecute, adapter detection via PowerShell, job object that kills llama-server, pywebview window, PyInstaller/Inno builds) were only syntax-checked. The pure logic (scope, gate, order, argv check, parsing, diff, HTTP security, download verification) has 271 passing tests (185 earlier + 86 for the quality-of-life set: errors, settings, devices, findings, network lock, history, report, audit, reminder, chips, single-instance, backend flows, cancel of a real child process, and a Node fake-DOM UI smoke test).

Quality-of-life parts NOT run on Windows: Wi-Fi name via netsh, VPN detection via Get-NetAdapter, the scheduled-task reminder (schtasks), cancelling a normal scan with a Windows process, the msvcrt single-instance lock, CREATE_NO_WINDOW, real model idle unload and restart, and the whole UI in a real WebView2 window (it ran only against a fake DOM in Node). The cancel was tested on Linux with a fake nmap script.

Also NOT run on a real PC: the nvidia-smi and registry readings (parsers tested on sample text only), a real 11 to 28 GB model download, WM_CLOSE / taskkill actions (tested with fakes), llama-server --cpu-moe speed on 8 GB VRAM, and the setup/GPU cards in a real WebView2 window (the UI script was only run against a stub DOM in Node).

## Model selection rule (as built)

- Best GPU = most free VRAM. Full-GPU pick = largest file where size + 1.5 GiB overhead fits free VRAM.
- Otherwise partial offload (MoE experts in RAM): first in the manifest's preference list that fits free VRAM + (RAM minus 6 GiB). No GPU: same on CPU only, flagged slow. Nothing fits: no pick.
- Needs disk = file size + 2 GiB. Candidates that do not fit on disk are skipped with a warning.
- Worked examples (tests): 8 GB card with 32 GB RAM gives Inkling Cyber IQ4_NL with --cpu-moe. A 12 GB card is STILL partial offload (smallest file is 11.5 GB, plus overhead exceeds 12 GB). 16 GB gives Inkling AP-Q3_K_XL fully on GPU. 24 GB gives IQ4_NL fully on GPU. 6 GB with 16 GB RAM gives GSQ-RCO IQ3_S. 6 GB with 8 GB RAM, or no GPU with 16 GB RAM: nothing fits.
- Not in the manifest: Qwen4 Q8_0 and the GSQ-RCO builds that are split into several files; no small fallback model has been chosen.

## Decisions for Sarah

See the end of the chat report; short list also in `../OPEN_QUESTIONS.md`.
