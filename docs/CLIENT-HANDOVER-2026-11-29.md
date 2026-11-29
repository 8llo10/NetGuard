# NetGuard — Client delivery and same-day acceptance

**Prepared:** 29 November 2026  
**Application:** local Windows Flask + Scapy/ARP + SQLite system  
**Scope agreed:** code and documentation only. **No PowerPoint deliverable.**

## What is implemented

- Local sign-in and authenticated web UI at `http://127.0.0.1:8765`.
- Dashboard with real scan phase and actual saved scan counts.
- Device discovery from responding hosts on the authorized IPv4 LAN; MAC/IP and best-effort hostnames.
- Unknown / Trusted verification workflow with persistent MAC-based inventory, trust approval and revocation.
- First-seen alerts and scan history with CSV exports.
- Per-network stored profiles; automatic local scan loop while the Windows server runs.
- Arabic/English interface; familiar technical terms stay in English.
- Read-only adapter readiness and explicit in-app physical acceptance checklist.
- Optional OpenWrt router-side station evidence via authorized, preconfigured SSH. **Not validated on client's router**.

**Verified development evidence:** the 29 Nov 2026 GitHub Actions workflow passed **156/156 tests on Windows** and **156/156 on Linux**, including a Windows clean-delivery ZIP smoke test ([view CI run](https://github.com/8llo10/NetGuard/actions/runs/46262631531)). **Field tests on the actual customer's Router or Hotspot have not been completed or claimed.**

## What the client needs before trying it

1. A Windows 10/11 computer, actual local Wi-Fi/Ethernet connection and the customer's permission to scan that LAN.
2. Python 3.11+, Npcap and the NetGuard source folder with its scripts.
3. Router vs Hotspot choice:
   - Router: exact brand/model, actual Windows Wi-Fi gateway and subnet, connected client count.
   - Hotspot: iPhone, Android or Windows; tethering host and connected device count.
4. Two consenting physical test clients if possible.
5. The person's actual Windows network/adapter must match NetGuard's saved profile; never reuse an old `192.168.x.x/24` range after switching networks.

## One-click clean source export for customer delivery

On the developer's Windows computer, open the latest `main` source folder and **double-click `scripts/package-netguard.bat`**. It creates `NetGuard-Client-Delivery.zip` **beside** the NetGuard project folder. This ZIP includes code, scripts, tests, requirements and Markdown documentation, but intentionally excludes `results/`, `.venv/`, `.git/`, SQLite files, credentials and local secrets. The build is checked by the Windows GitHub Actions workflow. The consolidated PDF documentation is sent **separately**.

Do not send a full ZIP of your original working folder, which might include real phone MAC/IP data. Do not delete or reset your working `results/` as part of delivery.

## On the Windows computer - GUI-based instructions

1. Obtain an authorized copy of the repository from the developer. If access is via private GitHub, the owner must invite the customer's GitHub account explicitly; never share passwords.
2. In GitHub Desktop, select the NetGuard `main` branch, then Fetch/Pull.
3. Run `scripts/setup-netguard.bat` once. It creates `.venv`, installs dependencies, runs local tests and prompts for the administrator password.
4. Run `scripts/start-netguard.bat`; **keep the window open**.
5. Open `http://127.0.0.1:8765` on the same computer, sign in.
6. Open **Networks**, select/add the actual authorized network. Verify the Adapter, CIDR and actual gateway. Click **Check again**.
7. On the **Dashboard**, click **Scan now**. If a network mismatch/Npcap error appears, stop and correct it. Never invent results.
8. Open Devices > Unknown, compare the test phone's exact Wi-Fi IP/MAC, verify and move it to Trusted; inspect Alerts and Scan history.
9. Open Real network lab and record the eight LAB checks only after physically observing each one; attach redacted screenshots privately.

The server is local-only. The customer cannot open the page from a different phone/computer using the address `127.0.0.1`. Closing the Windows server stops scanning.

## Physical testing - 8 outcomes to record

| ID | Physical proof | Initial status |
|---|---|---|
| LAB-01 | Actual Router/Hotspot, adapter, gateway, CIDR match | NOT RUN |
| LAB-02 | Two authorized physical clients joined same Wi-Fi | NOT RUN |
| LAB-03 | At least one phone's IP/MAC matches an actual scan row | NOT RUN |
| LAB-04 | Unknown first-seen MAC alert is stored | NOT RUN |
| LAB-05 | Manually verified MAC becomes Trusted | NOT RUN |
| LAB-06 | Trust and history persist across server restart | NOT RUN |
| LAB-07 | Disappearing ARP reply is not falsely shown as confirmed Offline | NOT RUN |
| LAB-08 | Genuine redacted screenshots captured | NOT RUN |

**Visibility caveat:** mobile hotspots and routers can isolate wireless clients, preventing peer ARP detection even when the hotspot works normally. Generic ARP does not provide exact AP join/leave times; a supported authorized AP integration is required for that.

## Client video review - capture on the real Windows app

Record **one short demonstration video** on the local computer, with sensitive MAC/IP/SSID/owner and password hidden:

1. Login and the English/Arabic toggle.
2. Dashboard with actual selected network, real scan phase and saved result (or truthful readiness error).
3. Devices - Unknown / Trusted and one genuine test MAC that matches its phone settings.
4. Alerts and Scan history with real saved timestamps.
5. Networks - a quick look at the active profile and readiness status (no need to open advanced/erase controls).
6. Real network lab and test status (mark unperformed tests NOT RUN).

Send the video to the client for specific feedback. Record each requested change as a separate item, with priority, and avoid claiming the demo is final acceptance unless the physical acceptance checks were completed.

## Documentation-only delivery

- Main deliverable: **NetGuard Final Documentation PDF**, including software requirements, the five drawn diagrams (topology, architecture, flow, use case and ER), local setup, operations and customer acceptance.
- Editable Mermaid source diagrams: [PROJECT-DIAGRAMS.md](PROJECT-DIAGRAMS.md).
- Physical test procedure: [REAL-NETWORK-LAB-ACCEPTANCE.md](REAL-NETWORK-LAB-ACCEPTANCE.md).
- Fillable manual evidence record: [REAL-NETWORK-TEST-RECORD.md](REAL-NETWORK-TEST-RECORD.md).
- **No PowerPoint** is included or required for the developer's agreed scope.

## Final sign-off

Completion requires the real hardware tests, client confirmation about Router/Hotspot, video review and any agreed corrections, plus sharing a clean authorized source copy/documentation. The client can accept with documented limitations if their hotspot blocks peer discovery. Never change SQLite evidence or mark field tests PASS without evidence.

Client name: ____________________   Network: ____________________  
Test date: _____________________    Result: [ ] PASS [ ] PARTIAL [ ] BLOCKED  
Customer approval: _____________________
