# NetGuard — Local Windows Quickstart & Real-Network Test

## Prerequisites

Windows 10/11 PC, Python 3.11+, Git, Npcap (https://npcap.com/), Wi-Fi / Ethernet and **authorization from the network owner**. The app does not need Internet access to scan.

## One-time setup

From the NetGuard project root in VS Code PowerShell:

    git pull origin main
    .\scripts\setup-netguard.bat

The setup creates .venv, installs Flask/Scapy/psutil, runs all tests, and asks for an admin password. It may reset the admin password if it already exists; existing devices are not deleted.

## Run

    .\scripts\start-netguard.bat

Open http://127.0.0.1:8765 on the same Windows laptop, username admin. Close the terminal to stop NetGuard.

For a manually triggered scan only:

    .\.venv\Scripts\python.exe -m netguard.web run --no-monitor

To use automatic periodic scanning:

    .\.venv\Scripts\python.exe -m netguard.web run --interval 10

## Configure a real router / hotspot

1. Connect to the authorized Wi-Fi (avoid isolated guest Wi-Fi).
2. Run ipconfig. Look under the *active* Wireless LAN adapter Wi-Fi for IPv4, Subnet Mask, Default Gateway.
3. Illustrative values: PC 192.168.68.116, mask 255.255.255.0, gateway 192.168.68.1 imply network 192.168.68.0/24. Replace with the current PC values if different.
4. Settings lists the available local adapters. Create a network profile using any friendly display name, the actual Gateway IP, correct Network CIDR, source ARP, and Automatic adapter (or the specific Wi-Fi adapter).
5. Tick the authorization confirmation and save.
6. On Dashboard click Run scan. Wait for actual Scapy/ARP replies. A new MAC becomes Unknown, creates one alert and appears in History.
7. Approve a verified test phone to move it into Trusted. Rescan and confirm trust persists.
8. You can rename profiles without losing their inventories. You can correct a CIDR typo before the first recorded scan; after history exists, create a new profile for another physical subnet to avoid mixing observations.

## If scanning fails

- Is the terminal running? Is Npcap installed and allowed to capture packets? Windows may require elevated permissions.
- Are the target CIDR and the currently connected adapter actually the same LAN? The application rejects mismatched local targets.
- Run the *read-only* network diagnostic:

      powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\lab-preflight.ps1

- Inspect Scapy's capture adapter names:

      .\.venv\Scripts\python.exe -c "from scapy.all import show_interfaces; show_interfaces()"

- A phone that is hidden by Wi-Fi client isolation, sleeping, or nonresponding to ARP may not be detected. Never fill invented results or classify it "Offline" based on absence.

## Evidence for graduation / customer review

- A real phone physically joins the authorized LAN.
- NetGuard detects at least one actual device whose MAC/IP matches its own Wi-Fi details (redact those identifiers before sharing).
- Newly detected unapproved MAC → Unknown + first-seen Alert.
- Verified device approved → Trusted.
- Repeated scans produce timestamped Scan History and preserved device inventory.
- Five diagrams: docs/PROJECT-DIAGRAMS.md.

## Data privacy and backup

All data live under results/ as local SQLite files, a session-signing secret and hashed admin credentials. Stop the application before copying a backup. Results are gitignored; never commit network data or credentials. Deleting results/ erases local records, so back it up securely if important.

GitHub Actions tests code with mocked network responses only. It cannot certify live router visibility; that requires this on-device procedure.

## Fast local monitoring (not a claim of instant Wi-Fi association detection)

Use `python -m netguard.web run --port 8765 --interval 10` if port 5000 is occupied. The webpage checks Flask status every **1 second**, while one **bounded ARP sweep** runs about every **10 seconds**. The scan still requires multiple seconds to complete and may miss devices behind client isolation. A nonresponse never proves that a phone disconnected. A manual Run scan uses the full three-pass scan for confirmation. To turn off automatic monitoring entirely, add `--no-monitor` (then device lists only change when you explicitly press Run scan).

## NetGuard UI v2 — focused workflow

The latest local interface groups the seven required pages into four prominent sidebar links: Overview, Devices, Alerts and Scan History. The **Devices** page provides four tabs: **Latest scan**, **All saved**, **Unknown** and **Trusted**. The /unknown and /trusted pages continue to exist and work normally. Network configuration remains under Networks.

- **Latest scan** shows only replies to the most recently completed ARP scan; **All saved** retains past records even if the phone stops replying.
- Device rows show MAC, IP, last response, trust status, and expandable metadata. Review and approve a verified device directly within its row.
- Alerts can be filtered by first-seen devices or revoked trust, and recent alerts appear on Overview.
- The UI fetches status every 1 second without replacing an expanded device review form. Automatic ARP runs approximately every 10 seconds **while the local process is open**. Scan successes and errors are scoped to the selected network profile; a stale disconnected-hotspot error must not appear as if it belonged to another active Wi-Fi profile.
- **Scan now** starts a manual scan without redirecting away from the user's current view (with a native form fallback if JavaScript is off).
- Network setup lists detected local adapters; selecting one fills adapter and CIDR but does not guess gateway IP.
- Keyboard navigation has visible focus states and a skip link. Mobile device tables become stacked cards. No third-party CDN or simulated production data is required.

**Limit:** these interface upgrades do not turn ARP observations into exact Wi-Fi connection/disconnection events.

## Stable device identification and approval (per network)

**A new MAC is a new observed identifier, not proof that a new physical device joined.**
Android, Apple and Windows can use private/randomized MAC addresses. One MAC might remain fixed for a particular SSID, rotate periodically or change after changing the network's privacy setting. The locally-administered MAC bit is a **hint only**, not proof that a device is spoofing or randomizing.

Device trust is now intentionally a **manual verified decision**. Each unknown device's Review form requires:
1. Open that device's actual Wi-Fi details on the **currently selected authorized network**.
2. Follow the selected network's policy: **Off** (default) or **Off/Fixed** (privacy-preserving alternative) for Private/Random MAC. **Rotating is not approved.**
3. Reconnect the device if needed; changing its MAC mode can change the address observed by ARP. Run a new scan and review the **new MAC**, not a stale old address.
4. Verify the device screen's Wi-Fi MAC is exactly the one in NetGuard and tick both review confirmations.
5. Select the verified mode and approve. Approval writes reviewer name, verification mode and UTC review time into the local SQLite inventory. Prior approvals without evidence are shown as **Unknown / re-verification needed**, not automatically accepted.

Per network, Networks > Edit connection lets the administrator pick the stricter **OFF_ONLY** or **OFF_OR_FIXED** policy. Fixed private MAC is typically stable per SSID, so it can meet inventory needs without revealing the device's hardware MAC; privacy trade-offs must be decided by the network owner. **These are admin declarations, not remotely confirmed OS settings**. Device identity may still be spoofed. Strong enterprise NAC requires managed endpoints / 802.1X, not MAC allowlists alone.

The Review dialog links to official Apple, Android and Microsoft instructions and has **Copy device instructions**. This creates text the administrator can share; NetGuard cannot directly message an unknown, unenrolled device, send a push notification to its OS, or toggle its privacy settings. No unauthorized remote control is attempted.

## Network connection fields

Each stored authorized profile has **Name**, optional **SSID** label, **Gateway/router IP**, **Network CIDR** (e.g., 192.168.68.0/24), **Subnet Mask** (derived from CIDR), **current PC IPv4** (read from the active Windows adapter, not manually invented), selected **network adapter**, source mode and trust policy. Example: PC 192.168.68.124, gateway 192.168.68.1, mask 255.255.255.0 and network 192.168.68.0/24. On Windows Mobile Hotspot the gateway can be the laptop itself. Choose a live adapter to fill the actual network range/PC IP/mask, and use `ipconfig` for the router's real gateway. If the OS adapter is disconnected, the UI says so. A display-only IP/SSID is not a live router API login.

**Speed:** the page checks locally every 1 second, and ARP scans approximately every 10 seconds while the service is running. No ARP scan reliably proves the instant a client associated/disassociated with Wi-Fi. For that, use supported AP/controller association event APIs under administrator authorization.

Official OS references: https://support.apple.com/en-us/102509 ; https://support.google.com/android/answer/9654714?hl=en ; https://support.microsoft.com/en-us/windows/experience/connectivity-networking/connect-to-a-wi-fi-network-in-windows

## 2026-11-13: Real-network readiness and evidence export

The **Networks** page includes a read-only **Network readiness** check for the active profile. It validates the configured CIDR, gateway-in-subnet, attached Windows IPv4 adapter and, where Windows exposes an unambiguous default gateway, whether that real gateway matches the saved address. Click **Check again** after switching Wi-Fi networks or adapters. Preflight does not send ARP, verify gateway reachability, test Npcap, or assert that devices are connected.

Selecting a detected Windows adapter now fills **Host IPv4**, **Network CIDR**, **Subnet Mask**, and the **actual Windows default gateway** when Windows provides exactly one valid next hop for that adapter. If the gateway is missing (as on some Windows Hotspot host adapters) or ambiguous, the field stays blank and must be entered from `ipconfig`; never invent a router IP. This feature uses read-only `Get-NetIPConfiguration -All` and does not modify Windows network settings.

**Scan history > Export real scans (CSV)** downloads up to the latest 1,000 completed scans from the local SQLite database. Columns: scan ID, UTC time, subnet, sweeps, ARP responses, imported snapshot records, observed identifiers, first-seen unknown alerts. The CSV deliberately excludes individual MACs, IP addresses and owners. The download is login-protected and remains on the user's machine; it does not upload anything to a server. For screenshots involving physical-device identifiers, redact data before external sharing.

### Physical acceptance order

1. With a physical router, verify its real Wi-Fi SSID, IPv4 gateway, Windows host IP and subnet using `ipconfig` on the authorized laptop.
2. In Networks, select the adapter and confirm the auto-filled gateway when available. If the readiness panel reports a mismatch, fix the profile or connection before trying a scan.
3. Connect two consenting physical devices to the same unisolated LAN and verify their IP and **per-network** Wi-Fi MAC on their own settings screens.
4. Run the first scan, then record a new Unknown identifier plus new alert in the authenticated web UI.
5. Apply the configured MAC privacy policy, reconnect if necessary, compare the new observed MAC and approve. Log your real results in `docs/REAL-NETWORK-TEST-RECORD.md`.
6. Disconnect one phone and repeat the scan. The app should show `Not observed` after a missed reply, **not** assume a physical disconnection; the saved inventory retains its history.
7. Export real scan history CSV and collect actual screenshots for final submission.

**Optional connector:** an OpenWrt hostapd/SSH AP association feed is implemented for supported, authorized OpenWrt routers, but still requires genuine on-device validation. Generic TP-Link Deco and other unsupported router models remain ARP-only; exact Wi-Fi join/leave timestamps cannot be claimed from ARP. Do not select OpenWrt mode for an incompatible router.

## Physical acceptance page (Real network lab)

Open **Real network lab** from the left navigation after signing into the local app. Its **Test-session launchpad** shows local adapter readiness and shortcuts to the real inventory/review pages, and updates the read-only preflight on demand. This is an operator-attested acceptance register; no remote live router association API is implied. Follow the [physical test session runbook](PHYSICAL-TEST-SESSION.md).

- First create/select the real authorized network under Networks and confirm Network readiness. The lab loads data solely from this active network's SQLite file.
- Four numeric tiles are calculated from actual local data: saved scans, recorded MAC identifiers, first-seen MAC alerts and saved MAC verification records. These counters **do not** imply that every connected phone was detected.
- For every `LAB-01` through `LAB-08`, open **Record result**, choose NOT RUN / PASS / FAIL / BLOCKED, write a note based on the physical test, and save. A PASS needs at least 8 characters of evidence notes. Device/scan-dependent passes (`LAB-03` to `LAB-07`) also require a valid saved scan **from that network**.
- A saved scan ID alone cannot prove a real phone matched. The human reviewer must inspect the phone IP/MAC and keep screenshots separately. All records are explicitly marked **operator-recorded**, not automatically passed.
- Export the CSV from this page to document test ID, test name, operator status, linked scan ID, and recorded UTC time. **Free-form notes and private device identifiers are intentionally omitted from this export.**
- The lab record is stored per network in its own existing local SQLite inventory file. Switching networks never merges or marks another network's results as passed.
- Capture genuine screens of the local lab, devices, Alerts and Networks after testing; review the evidence with the client/supervisor. Exporting a CSV or manually marking all eight PASS does not constitute independent verification.

Path: `http://127.0.0.1:8765/lab`. First run the actual local server, not a cloud preview.

## Continuous live scanner, honest status and safe erasure

Use `scripts/start-netguard.bat`: the local Python server starts the background monitor automatically, even if the browser is closed. A configured active profile is scanned approximately every 10 seconds while Windows is awake and the server process continues running. Adding or switching a network during monitoring triggers an immediate rapid scan. Scans hold a lock around the entire ARP-to-SQLite transaction; editing network settings or deleting evidence waits for a scan to finish and temporarily blocks new scans. The status badge reports actual last successful scan time, scanning errors or awaiting first success (not merely the existence of a timer).

To start automatically at **Windows user login**, the optional `scripts/manage-autostart.ps1` registers an interactive per-user Scheduled Task *only after typing ENABLE*. It starts the local `pythonw.exe` on localhost port 8765 at **next sign-in**. Task removal requires `-Remove` plus explicit REMOVE confirmation. It does not run while Windows is asleep, shut down, or user logged out, and does not scan all saved network profiles simultaneously. Note that enterprise Wi-Fi associations and disconnections are not guaranteed by ARP.

In Settings > **Data management**, you can clear selected-network evidence while retaining settings (the monitor will rediscover devices), or delete **all network profiles and evidence** (which leaves the monitor without a scan target). Both require an exact phrase and the administrator's current password; the account stays available for setup after a reset. SQL tables for devices, scans, alerts, observations, verified MACs and operator lab records are cleared under the scanner maintenance lock. Empty SQLite schema files may remain. Separate imported JSON snapshots and the admin identity database are intentionally left untouched.

## OpenWrt direct Wi-Fi association connector: physical test

**Prerequisites:** An OpenWrt router/AP you are authorized to administer, working `ubus`, `hostapd`, `logread`, SSH access and a trusted key-based SSH login from the Windows machine. This feature is incompatible with routers that do not run the supported OpenWrt hostapd services.

1. Check your exact router model and whether it actually runs OpenWrt. On the router or its management panel, determine the gateway IP, SSH username, SSH port, and whether `ubus list 'hostapd.*'` shows AP interfaces. If not, stay with ARP mode until a suitable vendor connector exists.
2. Configure your own SSH public key on the authorized OpenWrt router, following its documented key administration instructions. Verify the router's SSH host-key fingerprint using a trusted, independent source before accepting it into the Windows user's `known_hosts`; do not disable host-key checking.
3. From PowerShell on the same authorized LAN, confirm key-only access (substitute actual values):
   `ssh -T -o BatchMode=yes -o PasswordAuthentication=no -o StrictHostKeyChecking=yes -p 22 root@192.168.68.1 "ubus list 'hostapd.*'"`
   Then with a real interface returned by the router:
   `ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes root@192.168.68.1 "ubus call hostapd.wlan0 get_clients"`
   Use the router's actual gateway and actual AP object name; do not blindly assume `wlan0`.
4. In NetGuard → **Networks**, edit the existing profile and select **Live OpenWrt hostapd (SSH key)**; save the authorized gateway, correct adapter, username and port. NetGuard will continue the default ARP sweep and also read hostapd station associations.
5. Open **Live Wi-Fi**. A successfully refreshed list is sourced from the AP. Connect one consenting test phone and verify its per-SSID MAC matches the hostapd list. Verify a phone without an IP is represented without an invented address.
6. Disconnect and reconnect. If the live `logread` SSH stream works and hostapd outputs supported `AP-STA-*` messages, the timeline should identify **Router hostapd event**. Otherwise compare two successful AP snapshots and expect the timeline to show **inferred change**, not exact event time.
7. Deliberately disconnect the SSH session with permission (or pause AP access) and verify NetGuard shows an error/stale evidence rather than falsely claiming an AP disconnect. Reconnect to resume.
8. Under **Networks → Data management**, verify reset clears Wi-Fi station/event records as well as ARP data.

**Important:** Successful CI tests use mocked hostapd payloads; they cannot guarantee that your physical router model supports this connector or the hostapd logging format. Do not claim exact to-the-millisecond wireless events. Other vendors require their own AP/controller event integrations.
