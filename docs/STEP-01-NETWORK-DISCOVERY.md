# Step 01 — Real ARP Network Discovery (0–4 hours)

## Tools: what and why

- **Git:** downloads and tracks project source code from GitHub.
- **Python:** programming language that runs the scanner.
- **VS Code:** editor for viewing and modifying project files.
- **Scapy:** Python library used to create and read network discovery packets.
- **ARP:** local-network protocol that asks which device owns an IP address and obtains its MAC when it replies.
- **Npcap:** Windows packet driver used by Scapy for sending/receiving Ethernet/ARP packets.
- **PowerShell:** Windows terminal to enter commands.

## Step A — Set up

1. Create/clone the private GitHub repository.
2. Install Python 3.11+ and Npcap.
3. Use your own Wi-Fi network or another explicitly approved test LAN.
4. Open PowerShell as Administrator; move to the cloned NetGuard folder.
5. Run:

```powershell
py --version
git --version
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
ipconfig
```

### What the commands mean

- `py --version` checks Python installation.
- `git --version` checks Git installation.
- `py -m venv .venv` creates an isolated Python environment for this project.
- `pip install -r requirements.txt` installs Scapy for this project.
- `unittest discover` checks scanner network-range validation without scanning real devices.
- `ipconfig` shows your laptop's active network IPv4 address and subnet mask.

## Step B — Scan the permitted subnet

If the active Wi-Fi IPv4 is `192.168.1.25` and the mask is `255.255.255.0`, then the subnet is `192.168.1.0/24`. This is an **example only**, not a value to copy without checking.

```powershell
.\.venv\Scripts\python.exe scanner\arp_scan.py --network 192.168.1.0/24 --authorized
```

The `--authorized` flag confirms you have permission to scan that network. Expected output is a real list of IP and MAC pairs responding to ARP requests.

## Step C — Test a new physical device

1. Record privately the IPs found by the first scan.
2. Connect a phone to the same permitted Wi-Fi (not isolated guest Wi-Fi).
3. Scan again with the same command.
4. Compare results and confirm the phone, when visible, is newly present.

If the phone is not visible, check Wi-Fi isolation, active network subnet, interface selection, and packet-capture permissions. Do not invent or label missing devices as discovered.

## Step D — Evidence for the diploma project

Record: Windows version, active network interface, Python/Npcap availability, prefix/subnet size, device count before/after adding the phone, whether discovery succeeded, and limitations. Redact real IP/MAC before sharing screenshots or uploading anything.

### Evidence template

```text
Test: NET-ARP-01
Authorized LAN: Yes/No
Adapter: Wi-Fi/Ethernet
Python version:
Npcap installed: Yes/No
First scan responders:
After test phone joined:
Phone actually identified: Yes/No/Not confirmed
Result: PASS/PARTIAL/FAIL
Notes:
```

## Troubleshooting

- No module named scapy: use the virtual-environment Python and install requirements.
- Npcap/permission error: install Npcap, reopen PowerShell as administrator.
- Zero devices: confirm active Wi-Fi adapter, subnet, isolation settings and Npcap.
- Wrong interface: optional `--interface "Wi-Fi"` may help if several adapters exist.
- No hostname: Phase 1 only discovers IP/MAC; device names are planned later.
