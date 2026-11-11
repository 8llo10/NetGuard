# Step 03 — Finding device names on Windows

We discovered that ARP works on the authorized LAN, but names may not be available. This is expected: ARP reports IP/MAC, not device names.

The scanner now tries in order:
1. **Local machine hostname** — for the laptop running NetGuard, if the OS identifies its current IP.
2. **Reverse DNS** — asks your local configured resolver for a device name. Many home routers do not provide it.
3. **Windows NetBIOS** — runs `nbtstat -A IP` with a short timeout to ask a compatible device for its computer name.
4. **Offline MAC manufacturer lookup** — may show the maker of a network component, not necessarily the device brand.
5. **Manual labels** — a user-confirmed name/type/owner in a local JSON file. Recommended when discovery cannot verify identity.

None of these methods guarantees a real device's name, type, or human owner. Phones often use randomized MAC addresses, and manufacturer alone must not be equated with exact device type.

## Test on your own approved Wi-Fi (Windows PowerShell)

```powershell
git pull origin main
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe scanner\arp_scan.py --network 192.168.68.0/24 --authorized
```

Only use `192.168.68.0/24` if it is still your approved local subnet; check `ipconfig` again if the connection changed.

Try a single Windows name lookup:

```powershell
hostname
nbtstat -A 192.168.68.119
```

The first command shows your PC's own name. The second requests a NetBIOS name table from that IP, if supported. Some Windows setups disable NetBIOS.

## Reliable alternative for the graduation project

Look at your own router's **Connected Devices / DHCP Clients** screen. It may list user-friendly names and types where active probing cannot. Confirm a name by matching its current IP/MAC when available, then record a manual label in your local `device_labels.json` (based on `device_labels.example.json`).

**Never commit** private device labels, raw addresses, or network screenshots to GitHub. A device remaining Unknown is an accurate result, not necessarily a malfunction.

The Flask app, SQLite and Trusted/Unknown workflow belong to the next development phase.
