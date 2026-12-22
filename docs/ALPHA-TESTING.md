# Try Home Castle

**Your home is your castle. Let's build the walls.**

This is an early test on your own Windows PC. You double-click the app, a chat opens, and you walk through the first castle step: counting what is on your home Wi-Fi. Nothing looks around until you press **Approve**.

You do not need to install extra programs to try the path. Use **Practice offline**. That is a built-in stand-in for the helper, so you can click through the whole visit without downloading a large AI file.

## Your try-out, in order

1. 📦 [Download and install Home Castle](https://github.com/endorphinsarah/Home-Castle/releases/download/v0.1.3/HomeCastle-Setup-0.1.3.exe)
2. 🖱️ Double-click Home Castle
3. 📖 Read the welcome card and click **Got it**
4. 💻 Glance at the computer check (graphics card and memory)
5. 🎭 Turn on practice mode, so nothing large is downloaded
6. 🏡 Confirm this is your home Wi-Fi
7. ✅ Press **Approve** to look for devices
8. 📝 Save a report
9. 💌 Tell us what you saw

## Before you start

- Use your Windows 11 home PC.
- Be on your home Wi-Fi, not a phone hotspot, work network, or hotel.
- If a VPN is on, turn it off for this test. A VPN hides home devices, and the app will say so.
- A free looking-around tool called nmap is optional. Without it you still get a short list of devices this PC already knows. Home Castle does not install nmap for you. If you want a fuller look later, install it from the official page: [nmap.org/download](https://nmap.org/download.html). If that installer offers an extra driver, you can say no for this test.

## 1. Download and install Home Castle

1. Download [HomeCastle-Setup-0.1.3.exe](https://github.com/endorphinsarah/Home-Castle/releases/download/v0.1.3/HomeCastle-Setup-0.1.3.exe).
2. Double-click the file to install Home Castle. Setup installs with no extra wizard clicks and then opens Home Castle.
3. If Windows shows a blue warning, click **More info**, then **Run anyway**. This early test build is not signed yet.

If you would rather not install, download the portable zip [HomeCastle-0.1.3-win64.zip](https://github.com/endorphinsarah/Home-Castle/releases/download/v0.1.3/HomeCastle-0.1.3-win64.zip), unzip it, and stop when you see a folder named `HomeCastle` with `HomeCastle.exe` inside. Leave that folder as it is. The program needs the files beside it.

You can also open the [releases page](https://github.com/endorphinsarah/Home-Castle/releases) and pick the same files there.

## 2. Open the window

1. Open Home Castle from the Start menu, or double-click `HomeCastle.exe` if you used the portable zip.
2. Windows may say it does not recognize the app, because this test build is not signed. Click **More info**, then **Run anyway**. Leave your antivirus on. Write down the exact warning if you stop here.
3. You should see a chat window titled **Home Castle**. Chat on the left, cards on the right. Across the top, six castle steps: step 1 is the one you can do today. The others say they are locked.
4. Under that, a short progress line and a thin bar. There is no animated character in this build.
5. A welcome card says what the app does and never does. Click **Got it**.
6. If the window looks empty or nothing clicks, open **Is everything working?** or send `%LOCALAPPDATA%\HomeCastle\logs\app.log`.

If no window appears:

- A message should say the piece of Windows that draws the window is missing. Windows 11 usually already has it. If you need it, install it from [Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/) and start Home Castle again.
- The app may open your browser instead. That is still a useful test. The address should start with `127.0.0.1`, which means "this computer only."
- Opening it a second time should say Home Castle is already open.

## 3. Read the computer check

On the **Model setup** card, before you click anything else, look for:

- Your graphics card name, and about how much graphics memory it has. On the test PC we hope to see the RTX 3070 Ti and about 8 GB.
- How much regular memory (RAM) the PC has. Write that number down. It is what the app uses to suggest a helper that fits.
- Free disk space.
- A recommended helper, how big it is, and a one-sentence reason. Nothing downloads just because this card is showing.

If it says no graphics card was found, or the memory looks like only 4 GB, write that down. You can still use practice mode.

## 4. Practice mode first

1. On Model setup, click **Practice offline (no download)**.
2. The status dot should turn green and say practice mode.
3. The chat can answer, with built-in replies. It does not use your graphics card, and it does not download anything.
4. Practice mode lasts until you close the app.

A real helper is optional, and it is a large download. Home Castle does not include the program that runs that helper. If it is not already on the PC, the card should say so in plain words. That is a useful result, not a failed test. You can stay in practice mode.

If you already have that program and you want to try a real helper after practice mode works:

1. Close Home Castle and open it again.
2. Click **Accept and continue** on the recommendation. That only saves the choice.
3. An Approve card appears with the file name and size. Press **Decline** if you do not want a large download today. Press **Approve** only if you have the time and the disk space.
4. On an 8 GB graphics card the suggested file will not fit entirely in graphics memory. Part of it uses regular memory, and it may be slow or may not start. Write down the exact message. You can come back to practice mode without deleting anything.

## 5. Confirm your home network

1. On **Your network**, you should see your home Wi-Fi or cable, and an address like `192.168.1.0/24`.
2. Type that address exactly as shown, including the slash and the number after it. That is how you tell the app, "yes, this is my home."
3. Click **Confirm subnet**.
4. The first time, the app saves this as home. Later, on a different Wi-Fi, it should refuse to look around and tell you why.
5. If you are at home and it says this is not the saved home network, do not force it unless you changed router or Wi-Fi name. **Save this as my home network** is only for that case, and you still type the address.

If it says no network was found, connect to home Wi-Fi or cable and start the app again.

## 6. Count your bricks (step 1)

1. Click **Next step**, or type `start` and press Send.
2. An approval card appears. Read the plain sentence and the exact command.
3. If the looking-around tool is installed, the command is a gentle "who is here?" check of the home address you confirmed. Leave **Run as administrator** unticked the first time.
4. If that tool is missing, the command is `arp -a`. That only reads the list of devices this PC already knows. It does not send anything out onto the network. The list will be short. A note on the right explains that, and links to the official download if you want the fuller look later.
5. Click **Decline** once. The card goes away and nothing is looked up.
6. Click **Next step** again, then **Approve and run**.
7. A progress card should move. **Cancel** should be there for the fuller look. You can cancel once to see it stop, then run it again to the end. A look you started with the administrator box cannot be cancelled from the app. Skip that box for this test.
8. When it finishes, the chat gets a short summary: how many devices, and that nothing was changed. The Results card lists them. Step 1 on the top bar should say **done**. The later steps stay locked.

Phones that were asleep may be missing from the short list. That is expected when the looking-around tool is not installed.

## 7. Save a report

1. On **Results**, click **Export report**. The chat names a web page. Open it in your browser.
2. Click **Export (hide names and IDs)** for a copy that hides device details and your Wi-Fi name. Use this copy if you send a report back.
3. Optional: **Zip results**. The chat shows where the zip was saved.

## 8. Where your notes live

Results stay on this PC, in a folder you can open by pasting this into File Explorer:

`%LOCALAPPDATA%\HomeCastle`

| What | Where |
|---|---|
| This visit's devices, summary, and notes | `runs`, then the newest folder named with the date and time |
| The report | inside that same folder (`report.html`, or `report-masked.html` for the hidden copy) |
| A zip of the results | `results` |
| A helper download, only if you approved one | `models` |
| A log, only if a real helper was started | `logs` |
| A self-check note, only if you run the check below | `selftest.log` next to the program |

`feedback.md` in the visit folder is a good place to jot what you saw.

## 9. What to send back

Send:

1. What you clicked, in order, and the exact sentence on screen. A photo is enough.
2. Whether you used practice mode, or the words under Model setup if something went wrong.
3. The graphics card and memory line from the Model setup card.
4. Whether the Approve card showed a looking-around command or `arp -a`.
5. The hidden report, if a look finished.
6. `feedback.md` from the visit folder.
7. If the window never opened, open PowerShell in the Home Castle folder (`%LOCALAPPDATA%\Programs\HomeCastle` after install, or the unzipped `HomeCastle` folder), run the two lines below, and send `selftest.log` plus any message text:

```powershell
.\HomeCastle.exe --selftest
.\HomeCastle.exe --version
```

The self-check writes `selftest.log`. A good file says `selftest ok`. If it says `selftest failed`, send it as it is.

Please leave out the full report, device hardware addresses, and your Wi-Fi name, unless you are happy for those to be in the note.
