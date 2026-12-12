# Open questions only Sarah can answer

1. **Which machine and how much RAM?** The RTX 3070 Ti 8 GB PC: how much system RAM? (32 GB or more picks Inkling IQ4_NL; 16-31 GB picks the smaller experimental build; under 16 GB means no 35B-class model.) Also: is the 3070 Ti in the same PC as the Windows 11 install you will test on?
2. **Which model first?** Inkling-2-Mini-Cyber IQ4_NL (default, 17.6 GB, benchmarked on its card) or Qwen4-35B-A3B-Cyber (needs about 48 GB RAM for Q4_K_M)? Both are community edits with reduced refusals; are you comfortable with that, given the app (not the model) enforces the rules?
3. **Runtime:** llama.cpp bundled (default) or Ollama? Do you already have Ollama installed?
4. **Npcap:** OK to install nmap's bundled Npcap yourself (better discovery), or start with the unprivileged fallback?
5. **ARTEX:** do you want it in a later phase at all, given it is an offensive agent framework attackers are using? If yes: BaaRai v0.7.1 inside a VM/WSL2, or skip? (Not needed for Stage 1.)
6. **NetWarden:** is it https://github.com/danielshaji1/home-network-mcp? And which router/AP make and model do you have (decides which adapter, VLAN or guest-SSID options exist)?
7. **Router access for later stages:** can you create a read-only account on the router, and are you willing to do state changes by hand with the app writing the runbook?
8. **Sharing results:** are you OK with MAC addresses and device names in the results zip, or should the masked-MAC zip be the default?
9. **Distribution:** only for your own PCs, or to share with others later? (Sharing needs code signing and a licence review for nmap/Npcap redistribution.)
10. **Antivirus:** what does Windows Security say about nmap or the packaged app? Please record it in feedback.md.

## Added with the quality-of-life round

11. **Router make and model** (same as 6, now blocks "router-specific fix guides" and "undo guidance", both v2).
12. **Home-network lock:** the first network you confirm is saved as "home" (Wi-Fi name + router MAC + subnet). Is that the right rule, or do you want an explicit "this is my home network" button first? If you have a second home (parents, cabin), should the app hold more than one saved network?
13. **Re-scan reminder:** default every 30 days at 19:00, as a popup only. Is that right, or should it default to off with no suggestion?
14. **Idle unload:** the model unloads after 15 idle minutes to free the GPU for games. OK, or longer (or never)?
15. **"Explain more simply":** the local model rewrites the text (text only, fenced as untrusted data). If it is unavailable the built-in plain text is shown. OK to keep the model in this role?
16. **Masked report as default:** the HTML report has a masked copy (hides MAC tails, nicknames, Wi-Fi name). Should masked be the default when you share it?
17. **Background alerts (later):** a new-device alert needs something that runs when the app is closed. Do you want that at all, given it is a standing permission? If yes, only as a reminder popup, or as an actual background scan?
18. **Please test on Windows 11 and note:** does the Wi-Fi name and VPN warning show correctly, does Cancel scan stop a normal scan, does the reminder popup appear, and does a second launch say it is already open?

