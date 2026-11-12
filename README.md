# NetGuard — Rogue Device Detection System

Graduation project for a Computer Networks / IT diploma. The intended final product is a web application that discovers devices on an authorized LAN, compares them to a trusted inventory, alerts on unknown devices, and saves scan history.

## Approved client requirements

- Python + Flask, HTML/CSS/JavaScript, SQLite
- Scapy/ARP discovery on a permitted, real local network
- Seven screens: Login, Dashboard, Connected Devices, Unknown Devices, Trusted Devices, Alerts, Scan History
- Five diagrams: Network Topology, System Architecture, Flowchart, Use Case, ERD
- Final source code, database, setup guide, PDF report, PowerPoint presentation and actual test evidence

## Current status: Functional local Flask MVP — seven pages, real discovery, SQLite

Implemented: Scapy ARP scanner with CIDR validation, best-effort reverse hostname lookup, offline manufacturer lookup, conservative device-type guesses, and optional private manual labels for a device's name/type/owner. A Flask web app with seven required pages, login, device approval, alerts, scan history, network settings and background monitoring is now implemented. Only ARP and manually captured router snapshots are supported, not universal live router APIs. This is not a commercial security product.

### Run on Windows

1. Install Python 3.11+, Git, and [Npcap](https://npcap.com/) on a Windows laptop.
2. Clone this repository and open the folder in VS Code.
3. Run PowerShell **as Administrator**, then:

```powershell
cd NetGuard
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
ipconfig
```

Identify the actual active Wi-Fi/Ethernet IPv4 network. For example, if IPv4 = 192.168.1.25 and subnet mask = 255.255.255.0, your network is 192.168.1.0/24. **Replace this example with your own authorized subnet.**

```powershell
.\.venv\Scripts\python.exe scanner\arp_scan.py --network 192.168.1.0/24 --authorized
```

The scanner prints real ARP-responding device IP/MAC pairs, if the network and permissions allow it. It does not determine trust, detect malware, or block devices. Hostnames are attempted but not guaranteed, and device types are only tentative guesses.

### Limits and privacy

- Only scan a network you own or are explicitly authorized to test.
- This first experiment accepts RFC1918 IPv4 networks no larger than /24.
- Wi-Fi isolation, VLANs, multiple adapters, and Npcap permissions can affect visibility.
- Never commit real IP/MAC lists, personal device names, credentials or raw network logs.
- Test screenshots intended for sharing should redact identifying addresses.

Read [Step 01: Network Discovery](docs/STEP-01-NETWORK-DISCOVERY.md) and [Step 02: Device Details](docs/STEP-02-DEVICE-ENRICHMENT.md) for beginner-friendly instructions.

### Identifying devices by name

Phase 1 attempts local hostname, reverse DNS and Windows NetBIOS lookup; if unavailable, the name stays Unknown. A MAC vendor is not necessarily a device type. See [Step 03: Name Lookup](docs/STEP-03-NAME-LOOKUP.md).

### Variable scan counts

The scanner merges replies from three ARP sweeps (adjust with `--passes 1..5`). Missing one scan never proves an endpoint disconnected. See [Step 04: Stabilize Scan Results](docs/STEP-04-STABLE-DISCOVERY.md). The web inventory and history will be implemented next.

## Persistent inventory + first-seen alerts (new)

Use `python -m netguard.cli scan --network <authorized-lan-cidr> --authorized` to save devices in local SQLite across runs, list them with `python -m netguard.cli devices`, and show new-device alerts with `python -m netguard.cli alerts`. Names are best-effort unless confirmed by the administrator or a router-reported client list. **ARP is not an exhaustive source of all currently connected clients**; see [Step 05](docs/STEP-05-PERSISTENT-INVENTORY.md) for the source hierarchy and optional imported router snapshot.

## Multiple customer router profiles

Run `python -m netguard.cli router --help`. Profiles hold vendor, model, gateway, network, and source mode; select the active profile with `router use`, then `scan --authorized`. Each profile uses a separate local SQLite inventory. **This is a configurable router profile system, not a universal live router API.** See [Step 06](docs/STEP-06-MULTI-ROUTER.md).

## Launch the web MVP (Windows)

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m netguard.web create-admin --username admin
.\.venv\Scripts\python.exe -m netguard.web run
```

Open **http://127.0.0.1:5000**. Set up the *authorized* network in Settings and click **Run scan**. The dashboard reports real ARP responses and never claims to show every connected client without authoritative router/AP coverage. Full instructions: [Web MVP Setup](docs/WEB-MVP-SETUP.md).

## Windows quick-start scripts

From the repository root, run `scripts\\setup-netguard.bat` once to create the Python environment, install dependencies, run tests, and set an admin password. Then run `scripts\\start-netguard.bat` to open the local app. Npcap is installed separately and must be correctly licensed. Scripts are convenience tools, **not** enterprise installers/services. See [all five project diagrams](docs/PROJECT-DIAGRAMS.md).

## Real phone + router acceptance lab

For an isolated test using real cellular data and phones (no home router setting changes), follow [Real Network Lab Acceptance](docs/REAL-NETWORK-LAB-ACCEPTANCE.md). The read-only preflight tool `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\lab-preflight.ps1` prints active IPv4 networks and Windows adapter names so the Scapy scanner uses the correct authorized subnet. The final demo must be backed by actual device evidence, not simulated clients.

## Customer-facing real network test

The published [NetGuard real LAN evaluation portal](https://netguard-client-preview.vercel.app/) includes a downloadable Windows localhost companion for authorized ARP discovery. Its web URL **does not remotely scan** customer networks by itself: the customer runs the companion on a PC inside their LAN. [Public evaluation instructions](docs/CLIENT-LIVE-LAUNCH.md). The full Flask project remains a separate, private local application.

## Cloud operational pilot

The [public NetGuard application](https://netguard-client-preview.vercel.app/) is now backed by a dedicated PostgreSQL database and real authorized local network agent. The public web cannot directly probe private LANs. Follow [Cloud pilot setup](docs/CLOUD-PILOT.md) for instructions, agent key handling, tests and hosting/licensing limits.
