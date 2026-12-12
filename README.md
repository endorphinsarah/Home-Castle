# Home Castle

**Your home is your castle. Let's build the walls.**

Home Castle is a friendly Windows app that helps you check and lock down your home network, one step at a time, with a local AI helper that runs on your own PC.

![Cute chibi builder girl building a castle: concept art for the Home Castle progress character](assets/concept/chibi-builder-concept.jpg)

*Concept art for the planned castle-building progress character (not in the app yet).*

## What is Home Castle?

- **A program you double-click.** It opens a simple chat window. You talk to it like a chat, and it walks you through your network.
- **A local AI model.** The AI runs on your own computer. Your network details, device list and chats stay on your PC. The only internet download is the model file itself, on first run, and only after you approve it.
- **A guided path in six stages:**
  1. **Find your devices.** See everything connected to your home network.
  2. **Fix the biggest risks.** Spot things like open remote-login services and learn what they mean.
  3. **Separate risky devices.** Keep smart gadgets and cameras apart from your computers.
  4. **Tighten settings.** Check router and device settings that should be locked down.
  5. **Check the fixes held.** Re-check that a fix really worked.
  6. **See what changed.** Compare with your last check-up: new devices, closed doors, fixes that stuck.
- **You are always in charge.** The AI never runs anything by itself. It can only suggest a step, and the app shows you an **Approve** card with the exact command. Nothing runs unless you click Approve.
- **Only your own home network.** The app refuses public internet addresses, asks you to type back your subnet to confirm it, and remembers your saved home network (Wi-Fi name, router and subnet). On a different network, such as hotel or work Wi-Fi, it refuses to scan and tells you why.
- **A hardware-aware setup.** On first run the app checks your graphics card memory (VRAM), RAM and free disk space, then suggests the model size that fits your PC. You see the pick, its size and the reason, and you can accept it or choose another.
- **A "Free up GPU" step.** Before a session, the app lists games and other heavy programs using your graphics card. You tick which ones to close. It asks them to close normally first, so they can save, and never touches system, security or driver programs. You can skip this step.
- **A cute castle-building progress character (planned).** A chibi builder girl hauls blocks and builds a tower while the app works, then celebrates when a task is done. She is designed but not built into the app yet.

### Friendly extras already in the app

Plain-English findings ("what this means at home"), saved device nicknames, a six-stage progress tracker, scan progress with a Cancel button, an exportable HTML report (with a masked copy that hides device details), a "what changed since last time" summary, scan history, friendly error messages with one next step, an "Is everything working?" self-check, a first-run "what this app does" card, "Explain more simply" and "Verify this fix" buttons, suggested next-step buttons, a status bar, a plain-English activity log, dark and light mode, text size, an optional re-scan reminder popup, and unloading the model when idle so your GPU is free for games.

## How a session flows

![Home Castle proof-of-concept flow](docs/diagrams/flow-poc.png)

```mermaid
flowchart TD
  classDef gate fill:#fff3cd,stroke:#b8860b,stroke-width:2px,color:#000
  classDef step fill:#e3f2fd,stroke:#1565c0,color:#000
  classDef model fill:#ede7f6,stroke:#4527a0,color:#000
  classDef stop fill:#fde2e2,stroke:#b71c1c,color:#000

  L0(["Double-click HomeCastle.exe<br/>or: python main.py"]):::step
  L1["App starts local server on 127.0.0.1<br/>random port + secret token"]:::step
  L2["Start llama-server on 127.0.0.1<br/>random port + API key<br/>(or use Ollama)"]:::model
  M{{"Chosen model file present<br/>and SHA-256 OK?"}}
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

  HW["Detect hardware<br/>GPU VRAM (nvidia-smi, else registry),<br/>RAM, free disk"]:::step
  SEL["Pick from models_manifest.json<br/>largest file that fits free VRAM + 1.5 GiB,<br/>else partial offload with --cpu-moe"]:::step
  SC{{"GATE: Model setup card<br/>shows pick, size, reason<br/>Accept or override"}}:::gate
  G0{{"OPTIONAL: Free up GPU card<br/>you tick apps, graceful close first,<br/>Force only after 10 s plus warning"}}:::gate
  DL["Resumable download<br/>disk check, SHA-256 verify"]:::step
  SMK["Smoke test: model answers OK"]:::model
  L0 --> L1 --> HW --> SEL --> SC
  SC --> G0 --> M
  M -- yes --> L2
  M -- no --> D0
  D0 -- approved --> DL --> L2
  D0 -- declined --> S1
  L2 --> SMK --> S1
  S1 --> N1 --> N2
  N2 -- mismatch --> N2
  N2 -- matches --> HN{{"Home-network lock<br/>Wi-Fi name + router MAC + subnet<br/>VPN gives a warning"}}
  HN -- "different network" --> HNR["Refused with a plain explanation<br/>replace needs the subnet typed again"]:::stop
  HNR --> N2
  HN -- "first time or same" --> CH
  CH --> V
  V -- refused --> REF --> CH
  V -- ok --> A1
  A1 -- Decline --> CH
  A1 -- Approve --> R1 --> INV --> SUM --> CH
  R1 -. "Cancel scan (not for UAC-elevated)" .-> CAN["Process stopped, nothing changed"]:::stop --> CH
  INV --> FND["Findings from code rules<br/>plain meaning + technical fold<br/>nicknames, what changed"]:::step
  FND --> EXS["Explain more simply<br/>(model rewrites text only)"]:::model
  FND --> VF{{"GATE: Verify this fix<br/>approval card, one host, one port"}}:::gate
  VF -- Approve --> VR["Re-check that single port"]:::step --> FND
  CH --> A2
  A2 -- Approve --> R2 --> INV
  A2 -- Decline --> CH
  SUM --> FB --> X
```

Yellow boxes are approval steps where the app waits for you.

## Status

**Early proof of concept.** Right now only **stage 1 (find your devices)** is built, plus a basic "what changed" comparison for stage 6. Stages 2 to 5 are designed but not built, and the stage tracker shows them locked.

- GitHub Actions builds `HomeCastle-alpha-win64.zip` on Windows (see `.github/workflows/windows-alpha.yml`). That build has not been tried on a home PC yet. You can also run from Python (see below).
- Click-by-click test steps: [docs/ALPHA-TESTING.md](docs/ALPHA-TESTING.md). What was reviewed and fixed for this alpha: [docs/REVIEW-alpha.md](docs/REVIEW-alpha.md).
- The app was developed and tested on Linux with simulated data. **The Windows-only parts have not been tested on a real Windows PC yet**: the app window, the admin prompt for scans, Wi-Fi name and VPN detection, closing programs, GPU detection, the reminder task, and building the exe.
- The window title, exe (`HomeCastle.exe`) and data folder (`%LOCALAPPDATA%\HomeCastle`) use the name Home Castle.
- Planned, not built yet: the castle-building progress character, the network map view, a home security score, router-specific fix guides, and the separate hardware-aware installer program (hardware detection and model choice currently happen inside the app on first run).

## Defensive use only

Home Castle is for **protecting your own home network**. It only reads and reports; it never changes settings on your router or devices, and it has no attack tools.

**Only scan networks you own or have permission to scan.** Scanning someone else's network without permission may be illegal.

## For developers

### Repository layout

```
app/             Python app: backend, local model client, chat UI (ui/), tests (tests/)
packaging/       PyInstaller spec, Inno Setup installer script, build notes (no exe built yet)
skills/stages/   01-inventory ... 06-differential: the six guided stages as SKILL.md files
assets/          Art and icons; concept/ holds the chibi builder concept image
docs/            DESIGN.md, OPEN_QUESTIONS.md, POC_README.md (detailed PoC guide), diagrams/
```

### Run from source (Windows, Python 3.12)

```powershell
cd app
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py --backend stub    # UI test with a fake model, no download
python main.py                   # real local model via llama-server
```

Before a real run you need [Nmap](https://nmap.org/download.html) and, for the local model, llama.cpp's `llama-server` (or Ollama with `--backend ollama`). See [docs/POC_README.md](docs/POC_README.md) for the full setup, safety rules and known limits.

In a source checkout, run data (`runs/`, `models/`, `results/`, `logs/`) is written to the repository root. A packaged exe uses `%LOCALAPPDATA%\HomeCastle\`.

### Tests

```
cd app
pip install -r requirements-dev.txt jsonschema
python -m pytest -q
```

The UI smoke test needs Node.js and is skipped if `node` is missing.

### Safety rules (enforced in code, not by the model)

The model can only name an action from a fixed list; the app builds the command itself. Nothing runs before Approve, and one click runs one command once. Targets must be private addresses inside the confirmed subnet, and the home-network lock blocks other networks. Stage order is enforced. The local servers listen on 127.0.0.1 only. Model downloads come only from huggingface.co and are refused if the SHA-256 does not match the pinned value. No telemetry.

### Build the exe (untested on Windows)

See [packaging/BUILD.md](packaging/BUILD.md) and [packaging/README.md](packaging/README.md).

## Credits and third-party software

- [Nmap](https://nmap.org/) does the device discovery and port checks. Nmap's installer can also install [Npcap](https://npcap.com/), which improves discovery. Npcap's free license does not allow bundling it into another installer silently, so Home Castle does not ship it; you install it yourself from the official site.
- [llama.cpp](https://github.com/ggml-org/llama.cpp) (MIT) runs the local model through `llama-server`. [Ollama](https://ollama.com/) is supported as an option.
- [pywebview](https://pywebview.flowrl.com/) shows the chat window, and [psutil](https://github.com/giampaolo/psutil) helps list programs. Both are installed from PyPI.
- Models listed in [app/models_manifest.json](app/models_manifest.json), downloaded from Hugging Face after you approve:
  - [Qwen4-35B-A3B-Cyber GGUF](https://huggingface.co/sergiogmn/Qwen4-35B-A3B-Cyber-GGUF)
  - [Inkling-2-Mini-Cyber GGUF](https://huggingface.co/sergiogmn/Inkling-2-Mini-Cyber-GGUF)

  These are community builds with intentionally reduced refusals, so the safety rules are enforced by the app's code, not by the model.
- Packaging tools (not shipped): [PyInstaller](https://pyinstaller.org/) and [Inno Setup](https://jrsoftware.org/isinfo.php).

## License

[MIT](LICENSE) © 2026 Sarah Caito
