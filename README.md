# NetGuard — Rogue Device Detection System

**LOCAL ONLY · Flask + Scapy/ARP + SQLite · Windows 10/11**

NetGuard is a real local web application for detecting devices that respond on an authorized LAN, reviewing unknown MAC addresses, approving trusted devices, and keeping an auditable scan history. The public Vercel project is **paused**; the branch contains **no cloud web app, cloud agent, remote data storage, or public API**.

## Run locally on Windows

Install Python 3.11+ (with the py launcher), Git, and [Npcap](https://npcap.com/). Npcap permits packet capture on Windows and has its own licensing terms.

From the NetGuard repository root in VS Code / PowerShell:

    git pull origin main
    .\scripts\setup-netguard.bat
    .\scripts\start-netguard.bat

The setup script creates .venv, installs requirements, executes automated tests, and asks you to create or reset your local admin password (12+ characters).

Open http://127.0.0.1:8765 on the **same computer**, then sign in with username admin and the password you chose.

## Connect the actual home/test router

1. Make sure the laptop is on a Wi-Fi/Ethernet network you **own or have permission to monitor**.
2. Run ipconfig. Find IPv4 Address, Subnet Mask and **IPv4 Default Gateway** for the active adapter.
3. Example only: IPv4 192.168.68.116 / Subnet Mask 255.255.255.0 implies the bounded network **192.168.68.0/24**. If Default Gateway is 192.168.68.1, use it as router gateway. Check the values on YOUR PC before setting them.
4. Sign in → Network Settings → enter a friendly name (any name), brand/model optional, actual gateway and CIDR. Choose ARP and Automatic adapter initially. Confirm authorized scanning.
5. NetGuard **lists active local IPv4 adapters** and refuses to probe an unconnected or mismatched CIDR. It never infers your network from a public server.
6. Click Run scan. Scapy performs multiple real ARP sweeps, tries device names/vendors where available, and stores replies in local SQLite.
7. Review Unknown Devices and Alerts, approve a verified MAC into Trusted Devices, and check Scan History.
8. Automatic rapid ARP rescans run while Flask is running (10s default, one limited pass). The dashboard queries local SQLite status every 1 second; a fresh ARP reply is needed for new presence evidence. Manual-only mode: python -m netguard.web run --no-monitor.

No simulated MAC/IP values are inserted in production. Network data stays in results/ on this computer and is ignored by Git. When a device does not respond to ARP, the app DOES NOT claim it is offline.

## Seven required pages

Login · Dashboard · Connected Devices · Unknown Devices · Trusted Devices · Alerts · Scan History.

Network Settings is an additional page; it includes separately stored inventories for multiple authorized networks. Existing network profiles can be **renamed without deleting their device history**. A CIDR typo may be corrected **before the first scan**. After history exists, create a new profile for a different subnet so observations stay separate.

## Project layout

    scanner/arp_scan.py               ARP probing / best-effort enrichment
    netguard/network.py               Active local adapter checks
    netguard/inventory.py             SQLite devices, trust, alerts and scans
    netguard/profiles.py              Local profile storage and validation
    netguard/router_snapshot.py       Optional manually imported router JSON
    netguard/cli.py                   Headless diagnostic commands
    netguard/web/                     Flask, auth, server templates, CSS and JS
    tests/                            Unit and Flask integration tests
    scripts/                          Windows setup, run and preflight
    docs/                             Local setup, tests and architecture diagrams
    results/                          Private local data and secrets (gitignored)

## Verify code

    .\.venv\Scripts\python.exe -m unittest discover -s tests -v

GitHub Actions tests the local program on Windows Python 3.14 and Linux Python 3.11 without sending any actual network probes. CI does **not** replace a real phone/router test.

- [Local setup and troubleshooting](docs/LOCAL-QUICKSTART.md)
- [Five required architecture diagrams](docs/PROJECT-DIAGRAMS.md)
- [Client handover, 29 Nov 2026, Windows test, router/hotspot requirements and video checklist](docs/CLIENT-HANDOVER-2026-11-29.md)
- [Real Wi-Fi/phone acceptance criteria](docs/REAL-NETWORK-LAB-ACCEPTANCE.md)
- [Physical test session: ready-to-run checklist for Windows and two phones](docs/PHYSICAL-TEST-SESSION.md)
- [NetGuard unified visual identity and interface rules](docs/DESIGN-SYSTEM.md)
- [Arabic/English UI glossary, RTL behavior and security-state SVG illustrations](docs/LOCALIZATION-AND-ALERT-ICONOGRAPHY.md)
- [Detailed local web requirements and behavior](docs/WEB-MVP-SETUP.md)

## Scope and limitations

- Only RFC1918 IPv4 networks no wider than /24, with real local adapter validation.
- ARP shows only **responding** devices. Wi-Fi client isolation, VLANs, sleeping phones, randomized MACs and Npcap restrictions can cause incomplete inventory. **Devices** includes latest-scan and saved-inventory views; neither guarantees that all devices are online.
- Trusted = administrator approved that MAC, not cryptographic device identity.
- Entering a router vendor/model is descriptive metadata, **not a live authenticated router API**. Optional manually captured JSON snapshots are labeled as such. No device blocking or intrusion prevention.
- Built-in Flask server binds only to localhost and is not a public commercial web server. Commercial production requires a security audit, installer, router-specific support and license review.

All user credentials, MAC lists, private scan results and the app secret remain local in the gitignored results/ directory. Never upload that folder to GitHub.

## Verified approvals / Private MAC

The local MVP now includes a per-network **MAC stability policy**: Off only (default) or Off/Fixed. Before a device is labeled Trusted, the admin must confirm the device's current Wi-Fi MAC, rejoin/check the network after changing privacy mode, and select the verified mode. Review metadata persists in SQLite. Old approved entries lacking this verification are displayed as requiring re-review.

A locally administered MAC may be an iPhone/Android private address, virtual adapter or managed system; NetGuard labels it *possibly private*, never definitively randomized. Rotating addresses cannot be permanently recognized by a single-MAC inventory. **No phone settings are changed remotely**, and the app can't prove Wi-Fi disconnection down to the second using ARP alone. Use a compatible router/controller association feed for that capability.

## Device trust and network-operator workflow

- **Devices → Latest scan** shows actual scan observations. **All saved** is the union of the two mutually exclusive trust categories, not a second copy of a MAC. **Trusted** and **Unknown** each show only their respective identities within the selected network profile.
- Device identity is the normalized MAC; a renewed scan or changing IP updates one existing record. Admin approval, verification mode, friendly name and owner remain stored across scans and restarts unless explicitly revoked/reset. Use **Details → Save device details** to edit name/owner without changing trust or creating an alert.
- **Connection evidence** on each row is deliberately graded: a fresh OpenWrt association is router-confirmed; a router-reported departure is stated only when recent; an ARP-only device is **Seen in latest scan** or **Not seen in latest scan**, never automatically "Connected" or "Offline". The AP-connected filter appears only for an enabled compatible router integration.
- Search by MAC with or without separators, last-known IP, friendly name, vendor and owner. The All saved tab remains inclusive; unknown and trusted counts are distinct.
- From **Unknown → Review**, administrators can share device-specific iPhone/Android MAC privacy instructions using the browser's native share sheet, or copy them for sending through a channel they choose. Browsers cannot silently send messages to previously unknown phones, open another device's system settings, or enforce MAC privacy remotely. Approval requires manual verification of the actual phone address.
- Visual summaries reflect SQLite evidence only. UI updates use small motion with reduced-motion support; the radar motif is decorative, not a simulated network scanner.
- Dashboard device and alert previews refresh when saved evidence changes. The Dashboard's seven-day scan-activity chart uses actual saved scan counts; Scan History owns the detailed audit list. A device review/details panel pauses that list's replacement until closed so form inputs are never discarded. Browser counters and last-seen ages continue updating.
- On the Alerts page the administrator may **opt in** to native desktop notifications for newly recorded UNKNOWN MAC identifiers. This is a browser-session option that requires explicit OS/browser permission, a running NetGuard server and an open tab (background timers may be throttled). It does not send push notifications to unknown devices or prove the phone just connected; desktop notification text intentionally excludes MAC/IP values.

- On generic TP-Link Deco or other routers without a compatible supported connector, use ARP inventory and the physical-device MAC comparison. The Live Wi-Fi AP association page remains unavailable without authorized router-side integration.

## Real physical acceptance workflow

After launching locally, use **Real network lab** at `/lab` to record up to eight manual real-network checks and link each scan-dependent pass to a valid persisted scan in the active network's SQLite database. No PASS is generated automatically, and stored results are explicitly operator-attested, not a machine verification that a physical phone joined or left Wi-Fi. Export a safe acceptance CSV without device identifiers; keep real screenshots private and separately reviewed.

## Continuous scanning and local data management

**Live means repeated real ARP discovery, not fabricated network events.** When launched with `scripts/start-netguard.bat`, the local server automatically monitors the **selected configured private LAN** approximately every 10 seconds. You do not need to keep the browser tab open or keep pressing Scan now. The top status badge is green only after a recent **successful** real scan, and surfaces scan/adapter/Npcap failures instead of pretending to be live. Closing the local Python server, turning off Windows or sleeping the laptop stops scans.

For an *optional*, explicit Windows sign-in autostart (no remote hosting), run PowerShell after setup:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\manage-autostart.ps1
```
Type `ENABLE` in the script to opt in. It registers a per-user scheduled task that starts the local server the **next time you sign in**. To uninstall the task:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\manage-autostart.ps1 -Remove
```
Type `REMOVE`. Task creation is subject to local Windows policy and permissions. Do not launch `start-netguard.bat` while the scheduled instance is already using port 8765. The monitor scans only the **active** network profile (not all saved profiles simultaneously). No Wi-Fi association/disassociation API is implied.

Under **Networks → Data management**, an authenticated administrator can:
- **Clear selected network records:** deletes that network's saved devices, trusted status/verification, scan history, unknown alerts and lab records. Its network configuration stays, so the next automatic sweep may immediately rediscover devices.
- **Delete all network data:** deletes every saved network profile and clears all local router inventory data, alerts, scan evidence and lab records. Monitoring remains scheduled but has no active network to scan until a new authorized profile is created.

Both actions require an exact typed confirmation and the current administrator password, and are protected by CSRF and a scanner maintenance lock. Neither action erases the administrator login or application secret; separately imported JSON files are not deleted. SQLite schema-only empty database files may remain, but all rows of network evidence are cleared. No data is actually deleted until the administrator invokes and confirms the action.

## Real router-originated Wi-Fi (opt-in OpenWrt connector)

NetGuard now has an **OpenWrt hostapd over SSH** connector, separate from its generic ARP mode. It connects only to an explicitly saved, authorized gateway in the configured private IPv4 subnet. On a compatible OpenWrt AP:

A verified AP association with no IP/neighbor mapping is still saved in **Devices → Unknown** with a null IP and a first-seen alert. Administrators can approve it only after the existing device-side MAC verification steps. Later ARP/DHCP enrichment updates its stored last-known IP without a second first-seen alert. Existing local SQLite databases upgrade in place while retaining scan, alert and approval history; back up `results/` privately before updating.

- `ubus list 'hostapd.*'` discovers the router's actual AP objects.
- `ubus call hostapd.<interface> get_clients` reads **currently associated Wi-Fi MACs directly from the AP**, even without DHCP or an ARP reply.
- `ip -4 neigh show` supplies an IP only when the router actually has an in-subnet neighbor mapping. A station without an IP is displayed with **IP not reported**, not a fake value.
- A separate, read-only `logread -f -l 0` SSH stream processes actual `AP-STA-CONNECTED` and `AP-STA-DISCONNECTED` events. Event timestamps are when **NetGuard received** the AP log, not a fabricated exact router time.
- If the event stream is unavailable, successful complete hostapd snapshots are compared periodically. Such join/leave rows are labelled **change inferred between successful AP snapshots**, never precise real-time events.
- Failed SSH reads never mark stations disconnected. After an error, Live Wi-Fi visibly marks last known records as stale.
- Each network keeps separate `wifi_stations` and `wifi_events` SQLite data, and **Data management** clears these alongside existing scan records.

Access: **Networks → Edit connection → Discovery source → OpenWrt hostapd live Wi-Fi (SSH key)**. Fill its SSH username/port (normally root/22). Then open **Live Wi-Fi** in the sidebar, or `http://127.0.0.1:8765/wifi`.

**Security:** The Windows OpenSSH client must already authenticate with a public/private SSH key. The router's SSH host key must already be verified in the user's trusted `known_hosts`. NetGuard enforces `BatchMode=yes`, `PasswordAuthentication=no`, and `StrictHostKeyChecking=yes`; it neither stores router passwords nor auto-accepts host keys. No remote commands for disconnecting/banning clients or configuring the AP are executed.

**Compatibility:** This does NOT implement a universal router API. Generic ISP routers, UniFi, Omada, Deco, MikroTik and others need an authorized connector matching their model/controller. OpenWrt hostapd only covers stations associated to APs **on the accessed router**, not unrelated mesh APs or all wired clients. For exact AP-side timestamps, analyze documented router audit logs with their actual clock. SSH/network delay and system clock differences remain possible. A real approved router must still be tested before reporting this integration as field-verified.
