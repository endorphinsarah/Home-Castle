# Try Home Castle (alpha)

This is the first Windows build. It has not been opened on your PC yet. The goal is a chat window, a hardware check, and Stage 1 (find devices) with you clicking Approve before anything runs.

You do not need to install Python. You do not need to download the AI model to try the whole path. Use **Practice offline** for that. A real model is optional and large.

```mermaid
flowchart TD
  classDef gate fill:#fff3cd,stroke:#b8860b,stroke-width:2px,color:#000
  classDef step fill:#e3f2fd,stroke:#1565c0,color:#000
  classDef stop fill:#fde2e2,stroke:#b71c1c,color:#000

  A["1. Download the GitHub artifact<br/>and unzip until you see HomeCastle.exe"]:::step
  B["2. Double-click HomeCastle.exe<br/>If Windows warns, More info, then Run anyway"]:::step
  C{"Window opens?"}
  D["Message tells you what is missing<br/>WebView2, or the window library"]:::stop
  E["3. Read the welcome card and click Got it"]:::step
  F["4. Model setup shows your GPU, VRAM, RAM,<br/>and a recommended model"]:::step
  G{"Which mode?"}
  H["Practice offline<br/>no download, built-in replies"]:::step
  I["Accept the recommendation<br/>then Approve the download card<br/>only if llama-server is installed"]:::gate
  J["5. Type your home subnet exactly<br/>and click Confirm subnet"]:::gate
  K{"nmap installed?"}
  L["Approve card shows the nmap ping command<br/>It only looks. It changes nothing."]:::gate
  M["Approve card shows arp -a<br/>Address cache only. No packets sent."]:::gate
  N["6. Devices, a plain summary in the chat,<br/>and a progress line for the six stages"]:::step
  O["7. Export report<br/>Optional: masked report and zip"]:::step
  P["8. Close the window<br/>Send back what you saw if something failed"]:::step

  A --> B --> C
  C -- no --> D
  C -- yes --> E --> F --> G
  G -- "Practice offline" --> H --> J
  G -- "Real model" --> I --> J
  J --> K
  K -- yes --> L --> N
  K -- no --> M --> N
  N --> O --> P
```

Yellow boxes are the moments the app waits for you. Nothing is scanned, downloaded, or scheduled before that click.

## Before you start

- Use the Windows 11 PC with the RTX 3070 Ti.
- Be on your home Wi-Fi, not a phone hotspot, work network, or hotel.
- If a VPN is on, turn it off for this test. The app will warn you, and a VPN hides home devices.
- nmap is optional for this first pass. Without it you still get a short device list from the PC's address cache. For a real sweep, install nmap from [https://nmap.org/download.html](https://nmap.org/download.html) first. Say no if that installer offers to add Npcap and you do not want it yet. Home Castle does not install Npcap for you.
- The zip does **not** contain the AI model or llama-server. Practice mode does not need them.

## 1. Download the build

1. Open the GitHub Actions run for this branch (the link is in the pull request).
2. Open the **Windows alpha** workflow. Wait until it is green.
3. Download the artifact named **HomeCastle-alpha-win64**.
4. Unzip it. GitHub wraps artifacts, so you may unzip twice. Stop when you see a folder named `HomeCastle` and, inside it, `HomeCastle.exe`.
5. Leave that folder where it is. Do not pull `HomeCastle.exe` out on its own. It needs the files next to it.

There may also be a `HomeCastle-Setup-0.1.0-alpha.exe`. Skip the installer for this test. Run the unzipped exe so a failed install does not get in the way.

## 2. Start the app

1. Double-click `HomeCastle.exe`.
2. If Windows SmartScreen says it is unrecognized, click **More info**, then **Run anyway**. The build is not code-signed. That warning is expected. Do not turn off antivirus and do not add an exclusion. Write down the exact warning if you stop here.
3. You should get a dark chat window titled **Home Castle**. On the left is the chat. On the right are cards. Across the top is a status line and six stages: **1 Inventory (now)**, then Exposures, Segmentation, Config hardening, and Verification marked locked. Differential stays locked until you have run Stage 1 twice.
4. Under the stages, a line of text says how many stages are done, and a thin bar sits under that. There is no animated character in this build.
5. A welcome card says what the app does and never does. Click **Got it**.

If no window appears:

- A small message should say whether **WebView2** is missing. Windows 11 normally has it. The installer page is [https://developer.microsoft.com/microsoft-edge/webview2/](https://developer.microsoft.com/microsoft-edge/webview2/). Install the Evergreen runtime, then start Home Castle again.
- The app may open your browser instead. That is still a useful test. The page address must start with `http://127.0.0.1:` and must not be a site on the internet.
- Starting it a second time should say Home Castle is already open, instead of a second window.

## 3. Read the hardware check

On the **Model setup** card, before you click anything else, check:

- GPU name. You want the RTX 3070 Ti, and a VRAM number around 8 GB.
- RAM, in GB. Write this number down. It decides which model file is sensible (32 GB or more points at a larger file; 16 to 31 GB points at a smaller one; under 16 GB means the big models will not fit).
- Free disk space.
- A recommended model, its size, and a one-sentence reason. Nothing downloads when this card appears.

If the GPU line says none, or the VRAM looks like 4 GB, note that. Detection is wrong or it fell back to a weak source. You can still use practice mode.

## 4. Practice mode, then the real model if you want

**Do this first.**

1. On Model setup, click **Practice offline (no download)**.
2. The status dot should go green and the text should say practice mode.
3. The chat can answer, but the answers are built in. They do not use your graphics card and they do not download anything.
4. Practice mode lasts until you close the app. The next launch starts on the real-model card again.

**Real model, only if you want to try it after practice mode works.**

The zip does not include llama-server. If it is not already installed, the model will not start, and the card should say so in plain words. That is a successful error check, not a failed test.

If llama-server is installed:

1. Restart Home Castle.
2. Click **Accept and continue** on the recommendation (or pick another file in the list). That only saves the choice.
3. An Approve card appears with the file name, the size, huggingface.co, and the start of the SHA-256. Click **Decline** if you do not want a multi-gigabyte download right now. Click **Approve** only if you have the disk space and the time.
4. A mismatching file is refused. The app will not use it.
5. On an 8 GB card the recommended file will not fit entirely in GPU memory. Part of it is meant to sit in system RAM, and it may be slow or fail to load. Write down the exact model line if it errors. You can return to practice mode without deleting anything.

## 5. Confirm your home network

1. On **Your network**, the detected adapter should be your home Wi-Fi or Ethernet, with a private subnet such as `192.168.1.0/24`.
2. Type that subnet **exactly** as shown, including the slash and the number after it.
3. Click **Confirm subnet**.
4. The first time, the app saves this as your home network (Wi-Fi name when it can see it, router, and subnet). A later run on a different network should refuse to scan and tell you why.
5. If you are at home and it says this is not your saved home network, do not force it unless you have changed router or Wi-Fi name. The button **Save this as my home network** is only for that case, and it still makes you type the subnet.

If it says no network was found, you are not on Wi-Fi or Ethernet with a router. Connect, then start the app again.

## 6. Run Stage 1

1. Click **Next step** (or type `start` and Send).
2. An approval card appears. Read the plain sentence and the exact command.
3. With nmap installed, the command is an nmap ping sweep of the subnet you confirmed, not a port scan of the internet. Leave **Run as administrator** unticked the first time.
4. Without nmap, the command is `arp -a`. The card says no packets are sent and the list will be short. A red note on the right also says nmap is missing and links to the official download.
5. Click **Decline** once, to prove nothing happens. The card goes away and no results folder is filled in.
6. Click **Next step** again, then **Approve and run**.
7. The progress card should move, and **Cancel scan** should be there for an nmap sweep. Cancel once if you want to see it stop. Then run it again to the end. An elevated scan (the administrator box) cannot be cancelled from the app. Skip that box for this test.
8. When it finishes, the chat gets a short summary: how many devices, which addresses, and that nothing was changed. The Results card lists them. Stage 1 on the top bar should say **done**. Stages 2 to 5 stay locked.

The address-cache list only shows devices this PC has talked to recently. Phones that were asleep may be missing. That is expected without nmap.

## 7. Save a report

1. On **Results**, click **Export report**. The chat names an HTML file. Open it in your browser.
2. Click **Export (hide names and IDs)** if you want a copy that hides MAC addresses, nicknames, and the Wi-Fi name. Use this copy if you send a report back.
3. Optional: **Zip results**. The zip path is shown in the chat.

## 8. Where files are

For this unzipped exe, data is under:

`%LOCALAPPDATA%\HomeCastle`

Paste that into File Explorer's address bar.

| What | Where |
|---|---|
| This run's devices, summary, and feedback notes | `%LOCALAPPDATA%\HomeCastle\runs\` then the newest time-stamped folder |
| HTML report | inside that same run folder (`report.html` or `report-masked.html`) |
| Zipped results | `%LOCALAPPDATA%\HomeCastle\results\` |
| Model download, if you approved one | `%LOCALAPPDATA%\HomeCastle\models\` |
| llama-server log, only if a real model was started | `%LOCALAPPDATA%\HomeCastle\logs\llama-server.log` |
| Headless self-check log | `selftest.log` in the folder you ran the exe from |

`feedback.md` in the run folder is the place to jot what Windows or the scan did.

A source checkout (running `python main.py` yourself) stores those folders in the repository instead. The exe does not.

## 9. What to send back if something breaks

Send:

1. What you clicked, in order, and the exact sentence on screen. A photo is enough.
2. The model line (practice mode, or the error under Model setup).
3. The GPU and RAM line from the Model setup card.
4. Whether nmap was installed, and whether the command on the card was nmap or `arp -a`.
5. The masked report, not the full one, if a scan finished.
6. `feedback.md` from the run folder.
7. If the window never opened, run this in PowerShell from the `HomeCastle` folder and send `selftest.log` plus any message box text:

```powershell
.\HomeCastle.exe --selftest
.\HomeCastle.exe --version
```

`--selftest` should print nothing visible (there is no console window) and should create `selftest.log` containing `selftest ok`. If that file says `selftest failed`, send it as-is.

Do not send the unmasked report, raw MAC addresses, or your Wi-Fi name, unless you are happy for those to be in the note.
