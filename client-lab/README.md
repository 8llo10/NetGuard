# NetGuard - LIVE LAN client lab
This companion must run on a **Windows laptop or desktop on the customer's authorized Wi-Fi/Ethernet LAN**. It is **not** a browser-only LAN scanner.
1. Install Python 3.11+ from https://www.python.org/downloads/ if missing.
2. Install Npcap from https://npcap.com/ (subject to the vendor license).
3. Put `agent.py`, `start-agent.bat` and `requirements-agent.txt` in the same folder.
4. Run `start-agent.bat` on that machine. The script installs its own Python environment and opens `http://127.0.0.1:17888/`.
5. Select a real adapter and agree that you have permission to scan. Press **Start Real Scan**.
6. Review IP, MAC, optionally available names, unknown/trusted, alerts and scan history.
7. All SQLite results stay in `local-data/client-lab.sqlite3` on the same machine; stop by closing the terminal.
8. A missing ARP reply is not proof a device is offline. Wi-Fi client isolation and router model may limit discovery; this is not a router API.

## Threat model
Localhost only; host and origin restricted; POST requires per-run token; scan restricted to the machine's active private IPv4 interface(s) and at most /24. No credential collection. This is a **proof-of-concept client lab**, not hardened for commercial production.

The *web preview* at https://netguard-client-preview.vercel.app/ remains a simulated UI until a local component is running. Its server cannot directly reach a customer's private LAN.
