# Home Castle: technical notes

This page is for people working on the app. The GitHub home page stays in plain language. The diagrams below are the same flows that used to sit on the README.

Design background, stage rules, and open questions:

- [DESIGN.md](DESIGN.md) — full design, including the guided-path diagram and the quality-of-life layout
- [POC_README.md](POC_README.md) — Stage 1 proof of concept, safety rules, and known limits
- [OPEN_QUESTIONS.md](OPEN_QUESTIONS.md)
- [REVIEW-alpha.md](REVIEW-alpha.md) — alpha review and what only a real Windows PC can confirm
- [ALPHA-TESTING.md](ALPHA-TESTING.md) — the click-by-click test for the Windows build

Rendered pictures (the Mermaid sources sit beside them in `docs/diagrams/`):

- [Session flow picture](diagrams/flow-poc.png) and [flow-poc.mmd](diagrams/flow-poc.mmd)
- [Full guided path](diagrams/flow.png) and [flow.mmd](diagrams/flow.mmd)
- [Window layout](diagrams/qol-ui-layout.png) and [qol-ui-layout.mmd](diagrams/qol-ui-layout.mmd)

## How a session flows

![Home Castle proof-of-concept flow](diagrams/flow-poc.png)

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

Yellow boxes are approval steps where the app waits for a person.

## Status

Early proof of concept. Stage 1 (inventory) is built, plus a basic comparison for stage 6. Stages 2 to 5 are designed and shown as locked.

- GitHub Actions on `windows-latest` builds `HomeCastle-<VERSION>-win64.zip` (see `.github/workflows/windows-alpha.yml`). That build has not been tried on a home PC yet.
- The window title, exe (`HomeCastle.exe`) and data folder (`%LOCALAPPDATA%\HomeCastle`) use the name Home Castle.
- Planned, not built yet: the castle-building progress character, the network map, a home security score, router-specific fix guides, and a separate hardware-aware installer. Hardware detection and model choice happen inside the app on first run.

## Repository layout

```
app/             Python app: backend, local model client, chat UI (ui/), tests (tests/)
packaging/       PyInstaller spec, Inno Setup installer script, build notes
skills/stages/   01-inventory ... 06-differential: the six guided stages as SKILL.md files
assets/          Art and icons; celebration.png is the README hero; concept/ holds the builder sheet
docs/            Design, this file, the alpha test script, diagrams/
```

## Run from source (Windows, Python 3.12)

```powershell
cd app
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py --backend stub    # UI test with a fake model, no download
python main.py                   # real local model via llama-server
```

Before a real run you need [Nmap](https://nmap.org/download.html) and, for the local model, llama.cpp's `llama-server` (or Ollama with `--backend ollama`). See [POC_README.md](POC_README.md) for the full setup, safety rules and known limits.

In a source checkout, run data (`runs/`, `models/`, `results/`, `logs/`) is written to the repository root. A packaged exe uses `%LOCALAPPDATA%\HomeCastle\`.

## Tests

```
cd app
pip install -r requirements-dev.txt jsonschema
python -m pytest -q
```

The UI smoke test needs Node.js and is skipped if `node` is missing.

## Safety rules (enforced in code, not by the model)

The model can only name an action from a fixed list; the app builds the command itself. Nothing runs before Approve, and one click runs one command once. Targets must be private addresses inside the confirmed subnet, and the home-network lock blocks other networks. Stage order is enforced. The local servers listen on 127.0.0.1 only. Model downloads come only from huggingface.co and are refused if the SHA-256 does not match the pinned value. No telemetry.

Scans do not pass NSE scripts. The command check rejects flags that are not on the allowlist.

## Build the exe

See [packaging/BUILD.md](../packaging/BUILD.md) and [packaging/README.md](../packaging/README.md).

## Credits and third-party software

- [Nmap](https://nmap.org/) does the device discovery and port checks. Nmap's installer can also install [Npcap](https://npcap.com/), which improves discovery. Npcap's free license does not allow bundling it into another installer silently, so Home Castle does not ship it; you install it yourself from the official site.
- [llama.cpp](https://github.com/ggml-org/llama.cpp) (MIT) runs the local model through `llama-server`. [Ollama](https://ollama.com/) is supported as an option.
- [pywebview](https://pywebview.flowrl.com/) shows the chat window, and [psutil](https://github.com/giampaolo/psutil) helps list programs. Both are installed from PyPI.
- Models listed in [app/models_manifest.json](../app/models_manifest.json), downloaded from Hugging Face after you approve:
  - [Qwen4-35B-A3B-Cyber GGUF](https://huggingface.co/sergiogmn/Qwen4-35B-A3B-Cyber-GGUF)
  - [Inkling-2-Mini-Cyber GGUF](https://huggingface.co/sergiogmn/Inkling-2-Mini-Cyber-GGUF)

  These are community builds with intentionally reduced refusals, so the safety rules are enforced by the app's code, not by the model.
- Packaging tools (not shipped): [PyInstaller](https://pyinstaller.org/) and [Inno Setup](https://jrsoftware.org/isinfo.php).
