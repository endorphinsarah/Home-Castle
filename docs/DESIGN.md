# Home Castle: design v0 (updated for the double-click app PoC)

> **Repository layout note (Home-Castle repo):** paths in this document refer to the original working folder. In this repository: `poc/app` is `app/`, `poc/build` is `packaging/`, `skills/home-hardening/` is `skills/stages/`, flow diagrams are in `docs/diagrams/`, and the PoC guide `poc/README.md` is `docs/POC_README.md`. `poc/legacy-ps`, `install/`, `compose/`, `config/` and `baselines/` were not copied into this repository.

Owner: Sarah. Defensive scope only: her own home network. Every state change needs an explicit human gate. Nothing in this design was run against any network; the PoC was tested only with fakes.

Status key: BUILT = exists and tested here. DESIGN = specified, not built.

## 1. What is built vs designed

| Piece | Status |
|---|---|
| Double-click-style app (pywebview window + local chat UI), gated Stage 1 inventory, run folders, diff vs previous run | BUILT in `poc/app` (271 tests pass on Linux with fakes; Windows-only bits not run). Includes the v1 quality-of-life set (section 11), installer-first hardware detection, manifest-based model selection with a setup card, resumable SHA-256-checked download, smoke test, and the Free up GPU card |
| First PowerShell PoC | BUILT, superseded, in `poc/legacy-ps` (parse-checked, offline tests pass) |
| Tool allowlist, defaults, baseline schema + example | BUILT in `config/`, `baselines/` (JSON/schema validated) |
| Six stage skills (SKILL.md) | Skeletons in `skills/home-hardening/`; Stage 1 matches the PoC; Stages 2-6 DESIGN |
| PyInstaller spec, Inno Setup script | Written, syntax-checked only (`poc/build`) |
| `install/` detect-hardware.ps1/.sh (read-only JSON), models.json + select-model.py (read-only recommendation) | BUILT; .sh and select-model tested on Linux, .ps1 parse-checked only (returns nothing useful on Linux) |
| `compose/docker-compose.yml` Zeek + Suricata (offline pcap default, live profile Linux/VM only) | Skeleton; YAML parses, NOT validated by docker (no Docker here) |
| install.ps1/install.sh wrapper, ARTEX/NetWarden adapters, Stage 2-5 runners | DESIGN, not written |

## 2. Findings (sources)

### ARTEX (confirmed, with a caveat)
- An open-source multi-agent AI penetration-testing framework (Go backend, Next.js console, PostgreSQL). First published 2026-07-26 by "Autumn-27"; that repo was deleted 2026-10-08. Source: https://www.artex.sh/ (independent tracker), https://www.artex.sh/how-it-works
- It is an OFFENSIVE autonomous tool. CrowdStrike, Microsoft and others report attackers using it: https://www.crowdstrike.com/en-us/blog/rise-of-artex-how-security-leaders-must-respond/ , https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/ , https://ysecurity.io/blog/artex-ai-hacking-tool/ (includes an incident where an ARTEX test agent reached outside its test environment). Treat it as powerful and dual-use.
- The two forks Sarah named:

| | RuoJi6/ARTEX | BaaRai/ARTEX |
|---|---|---|
| Link | https://github.com/RuoJi6/ARTEX | https://github.com/BaaRai/ARTEX |
| What | Fork that says it is run by the original developer, maintained with ChainReactors (the repo's own claim, not confirmed elsewhere) | "Community continuation of Autumn-27/ARTEX" |
| Latest seen | v0.3.39 (2026-12-08) | v0.7.1 (2026-12-01) |
| License | AGPL-3.0, plus a commercial license offer | AGPL-3.0 |
| Install | `install.sh`, docker compose (postgres + docker-socket-proxy + artex + gateway + sandbox); release zips with SHA256SUMS incl. Windows amd64 (needs PostgreSQL) | `install.sh`, docker compose or `docker-compose.ghcr.yml` (GHCR images); Docker Desktop overlay file for Windows |
| Isolation | Per-task non-root Docker sandbox, transparent gateway (from v0.3.33) | Per-task disposable sandbox with read-only root, per-task egress proxy, operator-owned egress allowlist, optional target approval gate (default off, API only) |
| Local models | Anthropic/OpenAI/Gemini; custom base URL | Also a keyless Ollama provider; panel binds 127.0.0.1 |

- Recommendation for a LATER phase: BaaRai v0.7.1, pinned by release tag and image digest, run inside a VM or WSL2 distro with Docker, egress allowlist set to the confirmed subnet only, ARTEX's own approval gate on for every tool call, ARTEX MCP server off. Reason: stronger per-task sandbox and egress control, native Ollama. Not for the first test: Docker Desktop on Windows sits behind NAT so containerized nmap cannot see the real LAN, and it is far more capability than read-only inventory needs.
- Runtime is pluggable: the PoC has no ARTEX dependency.

### NetWarden (best match, not certain)
- Best match for "home network hardening": https://github.com/danielshaji1/home-network-mcp ("NetWarden: Multi-Brand Home Network MCP Agent & Terraform Orchestrator", Python 3.10+, MIT). 16 MCP tools; adapters for UniFi, MikroTik, OPNsense/pfSense, OpenWrt, Cisco switches, Pi-hole; lockout guard, pre-apply snapshots, rollback; has a simulation mode. Listing: https://glama.ai/mcp/servers/danielshaji1/home-network-mcp . The repo has 0 stars per the GitHub mirror: treat as young, unreviewed code.
- Different projects with the same name: https://github.com/amdzy/NetWarden (netcut-style desktop app, topics include ARP spoofing: do not use) and https://github.com/jiarong0907/NetWarden (USENIX Security 2020 covert-channel research).
- Design use: read-only tools allowed in the agent loop; its state-changing tools (approve/quarantine/block, segmentation, remediate, apply, rollback) are blocked in the loop and only reachable through a human gate. Never run its SSE transport with `--host 0.0.0.0` (the README example does).

### Models
- "Qwen4 Cyber": https://huggingface.co/sergiogmn/Qwen4-35B-A3B-Cyber-GGUF (also mirrors by other users). It is a community edit of Alibaba's Qwen4-35B-A3B (35B total, 3B active MoE): refusals are intentionally reduced, per the model card. Not an official Alibaba release even though one news site's headline says so (AlphaSignal body says community release). Sizes: Q3_K_M 26.6 GB, IQ4_XS 29.7, Q4_K_M 30.6, Q5_K_M 36.8, Q6_K 40.7, Q8_0 55.2, 12 GB-card builds need about 12-14 GB on GPU.
- "Inkling 2 Mini Cyber": https://huggingface.co/sergiogmn/Inkling-2-Mini-Cyber-GGUF , a community edit of https://huggingface.co/thinkingmachines/Inkling-2-Mini (Thinking Machines Lab, Apache-2.0, 26.4B total / 3.4B active looped MoE). Files: GSQ-RCO-IQ3_S 11.46 GB, AP-Q3_K_XL 13.64, IQ4_NL 17.63, Q6_K 24.70, Q8_0 27.82. The card says it runs in llama.cpp, Ollama and LM Studio.
- Pinned in the PoC: `Inkling-2-Mini-Cyber-IQ4_NL.gguf`, size 17,627,940,768 bytes, SHA-256 `cecf2592...b8d9` (read on 2026-12-12 from both the uploader's .sha256 file and the Hugging Face LFS record; they agree).
- Safety consequence: these models refuse less. So safety lives in code (allowlist, gates, scope lock), never in the model. The model has no tools and only talks to 127.0.0.1.
- Not verified: real token speed on an RTX 3070 Ti 8 GB, and whether the Ollama tag names pull cleanly.

## 3. Hardware and model selection (target: RTX 3070 Ti 8 GB)

| RAM (system) | Default model file | Notes |
|---|---|---|
| 32 GB or more | Inkling-2-Mini-Cyber IQ4_NL (17.6 GB) | Benchmarked build per its card; MoE experts in RAM via `--cpu-moe`, attention on the GPU |
| 16-31 GB | Inkling-2-Mini-Cyber GSQ-RCO-IQ3_S (11.5 GB) | Experimental per its card |
| 48 GB or more, wants Qwen | Qwen4-35B-A3B-Cyber Q4_K_M (30.6 GB) | Mostly in RAM on an 8 GB GPU; slower per token than Inkling; unmeasured |
| under 16 GB | no local 35B model | Use `--backend stub` for the UI or a small model (not chosen yet) |

Detection: Windows via `GlobalMemoryStatusEx` and `nvidia-smi` (WMI VRAM is capped at 4 GB, so it is not trusted); Linux via `/proc/meminfo` and `nvidia-smi`. The PoC records hardware in `env.json`; automatic selection is in the legacy script (`Install-PoC.ps1`) and is DESIGN for the app. Selection never downloads anything without an approval card.

Runtime: default llama.cpp `llama-server` (loopback only, random port, API key, killed when the window closes, can be bundled). Optional Ollama (`--backend ollama`).

## 4. Defensive defaults
- Model server and app server bind 127.0.0.1 only; random ports; per-session token; Host/Origin checks; strict CSP; UI uses `textContent` only.
- No telemetry (`DO_NOT_TRACK=1`; no analytics code). Logs and runs stay on disk locally.
- Agent permission default is read-only. Allowed actions are a short code allowlist (`ALLOWED_ACTIONS`); the model supplies only a name.
- CIDR locked to the detected RFC1918 adapter subnet and typed back by the human; nmap targets re-checked against it before every run; timing T3 or slower, max 100 packets/s, 1 retry; no `-A`, `-O`, `--script` in the PoC.
- Active tools need a per-run gate listing targets; state changes need a per-change gate. No standing approvals; proposals expire in 10 minutes and run once.
- Downloads: only from huggingface.co (model) and official pages (links), SHA-256 pinned.
- Excluded tools, never runnable: Metasploit, Hydra, aircrack-ng/deauth, Responder (`config/tool-allowlist.json`).

## 5. Isolation guidance
- Run the app as a normal Windows user (the PoC needs no admin; only an optional scan step can show a UAC prompt).
- Better: a separate Windows standard user or a VM (Hyper-V/VirtualBox with bridged networking) so the model, its downloads and its logs are away from daily files.
- If ARTEX is added later: inside a VM or a dedicated WSL2 distro with Docker (the Docker socket is powerful), never on the daily-driver Docker Desktop; egress allowlist = confirmed subnet; ARTEX approval gate on.
- Packet capture (Zeek/Suricata) runs outside the agent loop in a container/VM; the agent only reads their logs. Capture needs a mirror port or the capture host being the router/bridge to see other devices' traffic.
- Keep Windows Security on. If nmap or the app is flagged, record it in feedback.md; do not add exclusions.

## 6. Toolchain (tier and privilege)

| Tool | Tier | Privilege | Stages | Rule |
|---|---|---|---|---|
| llama.cpp llama-server | core | user | all | loopback + API key |
| Ollama | optional runtime | user | all | loopback only; check OLLAMA_HOST |
| Qwen4 Cyber / Inkling 2 Mini Cyber GGUF | core (one of) | none (data) | all | SHA-256 pinned |
| Python 3.12 + venv, Git | core | user | all | pinned deps |
| nmap + ndiff | core | user; admin only if the human ticks the box | 1,2,5,6 | `-sn`/`-sT` only in the PoC; later: NSE `safe and not external and not broadcast` only; per-run gate |
| Npcap | core, optional | admin driver, installed by the human | 1 | cannot be bundled silently (licence); app links to it and falls back to connect scans |
| Wireshark/tshark | core | admin only while capturing | 1,2,5 | gate shows interface, duration, filter |
| HardeningKitty (Windows) / Lynis (Linux) | core | user/admin for some checks | 4 | audit mode only, no upload |
| upnpc | high value | user | 2 | list only |
| NetWarden MCP + OpenTofu | high value | user; router read-only creds | 3,4,5 | read tools only in the loop; `tofu plan` only |
| Nuclei | high value | user | 2,5 | pinned reviewed templates, own IPs, no default-login/fuzz/DoS |
| Zeek, Suricata | outside the loop | container/VM | 1,2,5,6 | agent reads logs only |
| arp-scan, Shodan own-IP, Greenbone, Trivy, Pi-hole/AdGuard, OpenWrt, jq | optional | varies | varies | gated; Pi-hole/OpenWrt are state changes (guidance only) |
| Metasploit, Hydra, aircrack-ng, Responder | EXCLUDED | n/a | none | never |

## 7. Stages (one-page view; details in each SKILL.md)

| # | Stage | Read-only checks | Model explains | Human gate | Checkable done |
|---|---|---|---|---|---|
| 1 | Inventory (BUILT) | nmap -sn, top-100 -sT, ARP cache, optional tshark | device types, new/missing, questions | typed subnet; approval card per scan | inventory.json + ledger complete, no out-of-scope target |
| 2 | High-priority exposures | upnpc -l, safe NSE on gateway, WAN check by consent, manual default-cred/WPS/firmware checks | why it matters, fix options | per-run target gate; no fixes here | all six classes have a status with evidence |
| 3 | Segmentation | NetWarden read tools, tofu plan | segment plan, rules, rollback | human performs/approves each change | every device assigned; rollback per change |
| 4 | Config hardening | HardeningKitty/Lynis audit, router settings read | each failed check, exact change, risk | one change at a time, typed phrase | before/after + rollback per change |
| 5 | Verification | re-run Stage 1/2 checks, ndiff, tofu plan, Zeek/Suricata logs | fixed / not fixed / regressed | re-scan gate; accept or roll back | result recorded per change |
| 6 | Differential | baseline diff, ndiff | what changed, ranked | save-as-baseline approval | diff.json present; baseline saved only on approval |

## 8. Flow (full guided path)

```mermaid
flowchart TD
  classDef gate fill:#fff3cd,stroke:#b8860b,stroke-width:2px,color:#000
  classDef stage fill:#e3f2fd,stroke:#1565c0,color:#000
  classDef setup fill:#e8f5e9,stroke:#2e7d32,color:#000
  classDef stop fill:#fde2e2,stroke:#b71c1c,color:#000

  subgraph INSTALL["INSTALL (one click, local only)"]
    A1["Run installer script<br/>PowerShell on Windows 11, shell on Linux"]:::setup
    A2["Download pinned llama.cpp and model<br/>verify SHA-256 and signatures"]:::setup
    A3["Detect hardware<br/>CPU, RAM, GPU, VRAM, disk"]:::setup
    A4{"Model fits?"}
    A5["Select model and quant<br/>write models.json"]:::setup
    A6["Start llama-server<br/>127.0.0.1 only, no telemetry"]:::setup
    A7["Install agent runtime<br/>ARTEX or fallback runner<br/>read-only tools, local logs"]:::setup
    G0{{"GATE 0: approve install plan<br/>and isolation choice"}}:::gate
  end

  A1 --> G0
  G0 -- approved --> A2
  G0 -- declined --> X0(["Stop, nothing installed"]):::stop
  A2 --> A3 --> A4
  A4 -- yes --> A5
  A4 -- "no, too small" --> A4b["Pick smaller model<br/>or CPU-only small model"]:::setup
  A4b --> A5
  A5 --> A6 --> A7

  subgraph PATH["GUIDED HARDENING PATH"]
    S1["Stage 1: Inventory<br/>read-only"]:::stage
    G1{{"GATE 1: confirm scope<br/>and device list"}}:::gate
    S2["Stage 2: High-priority exposures<br/>UPnP, WAN ports, default creds,<br/>WPS, remote admin, firmware"]:::stage
    G2{{"GATE 2: approve each fix<br/>one change at a time"}}:::gate
    S3["Stage 3: Segmentation plan<br/>IoT or guest VLAN or SSID"]:::stage
    G3{{"GATE 3: approve network change<br/>with rollback plan"}}:::gate
    S4["Stage 4: Config hardening<br/>DNS, Wi-Fi, admin, logging"]:::stage
    G4{{"GATE 4: approve each setting"}}:::gate
    S5["Stage 5: Verification<br/>re-run read-only checks"]:::stage
    G5{{"GATE 5: accept results<br/>or roll back"}}:::gate
    S6["Stage 6: Differential<br/>compare with previous baseline"]:::stage
    G6{{"GATE 6: save as new baseline?"}}:::gate
  end

  A7 --> S1
  S1 --> G1
  G1 -- approved --> S2
  G1 -- "scope wrong" --> S1
  S2 --> G2
  G2 -- "approved or skipped" --> S3
  S3 --> G3
  G3 -- "approved or skipped" --> S4
  S4 --> G4
  G4 -- "approved or skipped" --> S5
  S5 --> G5
  G5 -- "failed, roll back" --> S2
  G5 -- accepted --> S6
  S6 --> G6
  G6 -- "saved, schedule next run" --> S1
  G6 -- "not saved" --> DONE(["Done for now"]):::stop
```

Rendered: [diagrams/flow.png](diagrams/flow.png) (mermaid-cli 11 via Chrome, rendered OK). The PoC app's own flow is [diagrams/flow-poc.mmd](diagrams/flow-poc.mmd) / [diagrams/flow-poc.png](diagrams/flow-poc.png) (also rendered OK).

## 9. Baseline and differential
Schema: `baselines/baseline.schema.json` (validated with jsonschema against `baselines/example.baseline.json`; a bad MAC is rejected). Stage 1 runs already write `inventory.json` and `diff.json`; converting a run into a full baseline (exposures, segmentation, approvals, artifact hashes) is DESIGN.

## 10. Packaging
PyInstaller onedir (`poc/build/homecastle.spec`) plus Inno Setup per-user installer (`installer.iss`). Bundles the app, UI, config, prompts and optionally llama-server. Does not bundle nmap, Npcap or the model. First run downloads the model after an approval card and verifies SHA-256. Closing the window stops llama-server (with a Windows job object as a backstop). Untested on Windows.

## 11. Quality-of-life features (v1 starter / v2 / later)

Sarah approved the full set ("All of them sound great") and asked to start with the highest-impact ones. Rule for every feature: it must fit the chat-box EXE, stay on 127.0.0.1, change nothing on any device, and keep the approval gate. Anything that would change a setting (Windows power plan, router) stays a human step.

### 11.1 Phase table

| # | Feature | Phase | Why (one line) |
|---|---|---|---|
| 1 | Plain-English findings with a "Show technical details" fold | v1 starter | A technical home user should read what an open port means at home before reading nmap output |
| 2 | Persistent device nicknames, types and icons, "Do you recognise these?" card | v1 starter | A name like "Living room TV" makes strangers obvious and survives across runs |
| 3 | Six-stage tracker plus scan progress with a time estimate | v1 starter | Shows where you are in the path and that a long scan has not hung |
| 4 | Cancel a running scan | v1 starter | A user must be able to stop something they approved (UAC-elevated scans cannot be stopped by the app, and it says so) |
| 5 | One-click report export (HTML, optional masked copy) | v1 starter | Sarah can share or print results without exposing MAC tails, names or Wi-Fi name |
| 6 | Plain-words "what changed since last time" with nicknames | v1 starter | The differential is the main value of running again |
| 7 | Friendly error recovery (17 known problems), Copy details, "Is everything working?" self-check | v1 starter | Turns "nmap not found" or "model out of memory" into one clear next step |
| 8 | First-run card: what the app does and never does | v1 starter | Trust and consent before the first scan |
| 9 | "Explain more simply" on a finding | v1 starter | The local model rewrites text only; a built-in plain version is the fallback when the model is unavailable |
| 10 | "Verify this fix" (re-check one host, one port) | v1 starter | Closes the loop after a manual fix; it has its own approval card and can never become a wider scan |
| 11 | Suggested next-action chips | v1 starter | Fewer typed commands; chips come from code, so the model cannot add actions |
| 12 | Status bar: model health, nmap/Npcap, network, VPN, offline | v1 starter | Problems show up before they cause an error |
| 13 | Scan history browser | v1 starter | Open an earlier run and compare, with path-traversal protection |
| 14 | Home-network lock (Wi-Fi name + router MAC + subnet), VPN warning, public ranges refused | v1 starter | Prevents scanning a café, a neighbour or a work network by mistake |
| 15 | Dark/light theme, text size, plain or technical wording | v1 starter | Accessibility and comfort for long sessions (saved on this PC only) |
| 16 | Audit log viewer (every proposal, approval, decline, refusal in plain English) | v1 starter | Proof of what the app did and did not do |
| 17 | Optional re-scan reminder (Windows Task Scheduler, reminder popup only) | v1 starter | Habit support; it never runs a scan by itself, and creating the task is a gated step |
| 18 | Idle model unload, one-click Restart model, single-instance lock | v1 starter | Frees GPU memory for games; prevents two copies fighting over one port |
| 19 | Network map view (router, devices, nicknames, simple diagram) | v2 | Needs a settled device data model first; reuses nicknames and types |
| 20 | Home security score with trend | v2 | Meaningful only after stages 2-5 produce findings to score |
| 21 | Router-specific fix guides | v2 | Needs Sarah's router make and model (OPEN_QUESTIONS 6) |
| 22 | Undo guidance for each fix (how to put it back) | v2 | Every guide should state how to revert; goes with the fix guides |
| 23 | Keyboard shortcuts and a screen-reader label audit | v2 | v1 has aria labels on key controls; a full audit needs a real WebView2 run |
| 24 | Model disk manager (list, size, delete with approval) | v2 | Models are 11-28 GB; users need to reclaim space safely |
| 25 | New-device background alerts | later | Needs a background service or scheduled scan, which is a new standing permission and stronger gating |
| 26 | Quiet hours for reminders and alerts | later | Only useful after background alerts exist |
| 27 | Fragile-device protection (skip or slow-scan cameras, printers, medical or IoT devices) | later | Needs a trusted device-type list and per-device scan profiles |
| 28 | Game-mode button (unload the model and pause scans) | later | Idle unload covers most of it in v1; a one-click version needs a safe "restore" |
| 29 | GPU temperature readout | later | Nice to have; needs nvidia-smi polling and a clear warning threshold |
| 30 | Power-plan switching | later | Changes a Windows setting, so it must be a gated, reversible action |
| 31 | Read-aloud of summaries | later | Needs a bundled or system voice; check privacy first |
| 32 | Model update check | later | An online check conflicts with the offline default; opt-in with an approval card |

### 11.2 v1 UI layout

![v1 layout](diagrams/qol-ui-layout.png)

```mermaid
flowchart TB
  classDef bar fill:#e8f5e9,stroke:#2e7d32,color:#000
  classDef chat fill:#e3f2fd,stroke:#1565c0,color:#000
  classDef card fill:#fff8e1,stroke:#b8860b,color:#000
  classDef gate fill:#fff3cd,stroke:#b8860b,stroke-width:3px,color:#000
  classDef over fill:#f3e5f5,stroke:#6a1b9a,color:#000

  subgraph WIN["Home Castle window (v1 layout)"]
    direction TB
    SB["STATUS BAR<br/>model dot + Restart | nmap + Npcap or basic mode |<br/>Wi-Fi name, subnet, home check | VPN warning | Offline mode"]:::bar
    NAV["Buttons: About | History | Audit log | Is everything working? | Settings"]:::bar
    ST["STAGE TRACKER<br/>1 Inventory (current) -> 2 Exposures, 3 Segmentation,<br/>4 Config, 5 Verification (locked) -> 6 Differential"]:::bar
    subgraph BODY["Chat on the left, cards on the right (a card hides when it has nothing to show)"]
      direction LR
      subgraph LEFT["LEFT: chat"]
        direction TB
        CHAT["Conversation<br/>(model text shown as plain text only)"]:::chat
        CHIPS["Suggestion chips<br/>starter chips when empty, else next-step chips<br/>built by code, never by the model"]:::chat
        COMP["Message box + Send + Next step"]:::chat
        CHAT --> CHIPS --> COMP
      end
      subgraph RIGHT["Cards: setup, approvals, progress"]
        direction TB
        C1["First-run card: what it does and never does"]:::card
        C2["Error card: plain title, next step, Copy details"]:::card
        C3["APPROVAL cards: plain sentence + exact command<br/>Approve / Decline (the only way anything runs)"]:::gate
        C4["Progress card: estimate, bar, Cancel scan"]:::card
        C5["Your network: subnet typed back, Save home network"]:::card
        C1 --> C2 --> C3 --> C4 --> C5
      end
      subgraph RIGHT2["Cards: devices, findings, results"]
        direction TB
        C6["Do you recognise these devices? nickname + type"]:::card
        C7["Things to look at: plain meaning, Explain more simply,<br/>Verify this fix (own approval card)"]:::card
        C8["What changed since last time"]:::card
        C9["Results: export report, masked report, zip"]:::card
        C6 --> C7 --> C8 --> C9
      end
    end
    OV["Overlays: About | Scan history | Audit log | Self-check | Settings<br/>(theme, text size, plain or technical, idle unload, re-scan reminder)"]:::over
    SB --> NAV --> ST --> BODY
    BODY -.-> OV
  end
```

### 11.3 How v1 keeps the rules
- **Plain vs technical:** every approval card always shows the exact command. Technical details are folded in plain-language mode and open when Settings turns plain language off.
- **Home-network lock:** the first confirmed network is saved. A different Wi-Fi name, router MAC or subnet is refused with a plain explanation. Replacing it needs the subnet typed again. The check runs when a step is proposed and again when it is approved.
- **Verify this fix:** one host and one port, TCP connect only, never proposed by the model, still needs an Approve click. The argv check rejects ranges, CIDR, two hosts, scripts and top-ports combos.
- **Cancel:** stops the scan process and its children. A scan started with the UAC prompt runs outside the app, so the app cannot stop it and says that.
- **Reminder:** the scheduled task only shows a popup (it runs the app with --remind). Creating or removing the task is a gated action with its exact command shown. Settings cannot switch the reminder on; only the app can, after the task exists.
- **Data model:** `poc/app/schemas/finding.schema.json` (finding id, severity, plain meaning, technical text, fix hint, verifiable flag, verification status). Nicknames: `devices.json`; settings: `settings.json`; home network: `home-network.json`; all in the data folder, never uploaded.
- **Model text:** shown as text only. Suggested chips, severities and fix hints come from code tables, not from the model.

Not tested here: everything Windows-specific (netsh Wi-Fi name, VPN adapter detection, schtasks, the cancel of an elevated scan, the msvcrt single-instance lock, the pywebview and WebView2 window). The UI was exercised only against a fake DOM in Node.

## 12. Open questions
See `OPEN_QUESTIONS.md`.
