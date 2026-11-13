# NetGuard — MVP web application

## What is actually implemented

- Flask web app with **seven requested pages**: Login, Dashboard, Connected Devices / inventory, Unknown Devices, Trusted Devices, Alerts, Scan History.
- An embedded **Network Settings** page for authorized router/network profiles and per-network database isolation.
- SQLite for device inventory, observations, scans, trust decisions, and first-seen alerts.
- Python + Scapy active ARP discovery, three passes, best-effort hostname and offline vendor.
- Securely hashed admin passwords and local sign-in; server-side authorization, CSRF, and basic login throttling.
- Manual scan endpoint, automatic monitoring while the local Flask process runs, live scan-status refresh.
- No fabricated online presence or device names; "Seen in latest scan" is not the same as "Connected".

## Important limits before sale

**The product is a functioning local MVP, not yet a hardened enterprise release.**
- **All devices currently connected** requires coverage of all APs / VLANs, and a compatible, admin-authorized client-list API on those routers or controllers. ARP replies alone cannot prove completeness.
- Router Settings currently stores vendor/model/gateway/CIDR and supports **ARP** plus **a manually imported recent online-client snapshot**. It does *not* authenticate to arbitrary router APIs.
- A Windows Mobile Hotspot is a real Wi-Fi AP on supported PCs, but the OS/API-specific live client-list integration is not implemented here. It is a possible *lab network* for Scapy.
- MAC private-address randomization can create a new identifier for an existing physical phone. "New unknown" means a previously unseen MAC, not proof of an intruder.
- Flask's built-in server is **for local development and tests only**, not a commercial Internet-facing deployment. Add an HTTPS reverse proxy, production WSGI, installation packaging, backup/restore and user/tenant policies before sale.
- Review Scapy's GPLv2 terms and Npcap's applicable redistribution terms before distributing commercial binaries.

## Windows setup (project root)

Install Python 3.11+, Npcap (locally, according to its license), and Git. Open VS Code / PowerShell with sufficient privileges for packet capture.

\`\`\`powershell
git pull origin main
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
\`\`\`

Create or reset a local admin (prompts for password; at least 12 chars):

\`\`\`powershell
.\.venv\Scripts\python.exe -m netguard.web create-admin --username admin
\`\`\`

Start the app on this computer only:

\`\`\`powershell
.\.venv\Scripts\python.exe -m netguard.web run
\`\`\`

Open **http://127.0.0.1:8765** and sign in.

In **Network settings**, create a profile with *your real, authorized local* gateway and CIDR (example from earlier Wi-Fi: 192.168.68.1 / 192.168.68.0/24). Tick the authorization checkbox. Do NOT blindly reuse the home-network subnet for Windows Hotspot: determine the actual hotspot subnet from \`ipconfig\`.

Click **Run scan** in the top bar. Results appear in Dashboard, Devices, Unknown, Alerts, and History. Approve a verified device to put it in Trusted. Use Settings to create other profiles and switch; each maintains its own SQLite inventory.

By default, while \`netguard.web run\` is running, the monitor checks the active profile approximately every **10 seconds**. Use \`--interval 60\` to adjust (minimum 30), or \`--no-monitor\` for manual-only tests. The browser does not need to remain open, but **the local Python process must run**.

To reset or back up: stop the app, then copy the protected \`results/\` directory (contains hashed credentials, profile metadata, SQLite, a local session secret). Never upload \`results/\` to GitHub.

## Project structure

\`\`\`text
NetGuard/
├─ scanner/arp_scan.py                # Actual Scapy ARP discovery
├─ netguard/
│  ├─ inventory.py                    # SQLite inventory, trust, alerts
│  ├─ profiles.py                     # Saved router/network profiles
│  ├─ router_snapshot.py              # Explicit manual source (not live API)
│  ├─ cli.py                          # Existing command-line tool
│  └─ web/
│     ├─ __init__.py                  # Flask app factory
│     ├─ __main__.py                  # Web start / create-admin
│     ├─ auth.py                      # Password hashing, sessions, CSRF
│     ├─ routes.py                    # Seven pages and API
│     ├─ services.py                  # Background discovery/persistence
│     ├─ templates/                   # Jinja HTML pages
│     └─ static/{css,js,img}/         # Offline assets
├─ tests/                             # Unit and integration tests
├─ docs/                              # Guides and architecture decisions
└─ results/                           # Local private data (gitignored)
\`\`\`

## Functional demonstration

1. Sign in to NetGuard (no default admin password is shipped).
2. Configure an authorized network and start the local scan.
3. Observe *actually responding* devices with IP, MAC, best-effort hostname; review source/last-seen.
4. Choose a known device, set a verified friendly name/owner, approve Trusted.
5. Connect another authorized test phone to the lab Wi-Fi, rescan and verify a first-seen Unknown event **if it is discoverable and its MAC is new**.
6. Confirm the alert and scan timestamp in Alerts / Scan History; disconnecting a device does not delete its historical record.
7. Switch to another configured network; the previous inventory is not mixed with the second one.

If a lab phone does not respond to ARP, do not fake a result. Check hotspot coverage, laptop interface selection, Wi-Fi client isolation, and packet-capture permissions. Source limits are documented in the architecture ADR.

## Security/quality checks

- Admin password is **hashed via Werkzeug scrypt**, never stored in plaintext.
- Session signing key is generated locally (or supply a sufficiently long \`NETGUARD_SECRET_KEY\`).
- POST operations require a session CSRF token and device actions require admin login.
- Cookie HttpOnly / SameSite=Lax; set \`NETGUARD_COOKIE_SECURE=1\` for HTTPS-based deployments.
- Login attempt throttling is local-process MVP only, not distributed rate-limiting.
- No public network scanning, no unauthorized device access, no attack detection or blocking.
- Run tests with \`python -m unittest discover -s tests -v\`; CI runs the same test suite.

## Windows Hotspot adapter selection

When testing with mobile hotspot, open `ipconfig` after enabling the hotspot; note the **actual subnet and adapter name**. In Network Settings use that subnet, gateway, and optionally the adapter name (e.g. `Local Area Connection* 13`). If packets still go to the wrong interface, validate the adapter using the Scapy interface listing below and use its Scapy-recognized name:

```powershell
.\\.venv\\Scripts\\python.exe -c "from scapy.all import show_interfaces; show_interfaces()"
```

The hotspot's Wi-Fi is real, but the current NetGuard connector still uses ARP; this does not guarantee detection of all tethering clients. Microsoft-specific WinRT enumeration is a separate integration, not claimed here.

## Device page modes (2026-11-13 update)

The default Devices page is **Seen last scan**: only IP/MAC observations from the most recently completed ARP scan appear there. Use the **Saved inventory** tab to see all historical device records, even after a phone is disconnected or simply missed by ARP. These are observations, **not** authoritative Wi-Fi association/disassociation events. When a previously unseen MAC triggers a new alert during background scanning, an in-app notification links to Alerts. Neither the one-second browser polling nor the ten-second ARP sweep provides proof of the physical instant a device joins or leaves the access point.
