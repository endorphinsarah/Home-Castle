# Feedback for run {{RUN_ID}}

Fill this in after reading summary.md. Plain words are fine. Delete lines that do not apply.

## 1. Did the scan see the right devices?
- Devices that are on my network but are MISSING from inventory.json:
- Devices listed that I do not recognise (IP / MAC):
- Things that looked wrong (duplicates, wrong subnet, my own PC missing):

## 2. Device names to label
(IP or MAC -> name. These go into known-devices.json in the data folder (see app/config/known-devices.example.json).)
- aa:bb:cc:dd:ee:ff -> 

## 3. Model summary quality
- Wrong guesses / false positives (device type or concern that was not right):
- Concerns it missed that you know about:
- Anything it invented that was not in the data (this is the most important one):
- Too long / too short / hard to read? What would help?

## 4. The run itself
- Did the gate show the exact command before each scan?  yes / no
- Any prompt that was confusing?
- Time the scan took (rough):  
- Time the model took (rough):  
- Any antivirus / Windows Security / firewall pop-up?  what did it say?
- Router or other device that reacted badly (reboot, slowdown, alert)?

## 5. Decisions for next time
- Turn on the port scan by default?  yes / no
- Add --script safe (NSE)?  yes / no
- Which Stage 2 check do you want first (UPnP, open WAN ports, default creds, WPS, remote admin, firmware)?
