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
- The UI fetches status every 1 second without replacing an expanded device review form. Automatic ARP runs approximately every 10 seconds **while the local process is open**.
- **Scan now** starts a manual scan without redirecting away from the user's current view (with a native form fallback if JavaScript is off).
- Network setup lists detected local adapters; selecting one fills adapter and CIDR but does not guess gateway IP.
- Keyboard navigation has visible focus states and a skip link. Mobile device tables become stacked cards. No third-party CDN or simulated production data is required.

**Limit:** these interface upgrades do not turn ARP observations into exact Wi-Fi connection/disconnection events.
