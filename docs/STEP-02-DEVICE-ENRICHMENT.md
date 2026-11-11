# Step 02 — Detect name, manufacturer and estimated device type

NetGuard still uses **real ARP discovery**. This step adds descriptive fields but does not claim that an endpoint is malicious or authorized.

- **Hostname**: Windows/Python tries a reverse name lookup via the configured name resolver. Some phones and routers do not publish their names, so this may be Unknown.
- **Manufacturer**: Scapy's **offline** MAC OUI dictionary. Locally administered/randomized MAC addresses often have no reliable vendor; these are shown as Unknown.
- **Device Type**: a small, conservative **guess from a discovered hostname** (like `office-printer`), not a verified device type.
- **Owner / Custom Name**: only available if an administrator manually provides a local labels file. The scanner never claims to know who owns a phone automatically.

## Try the enhanced scanner on your permitted LAN

From your NetGuard folder (Windows PowerShell):

```powershell
git pull origin main
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe scanner\arp_scan.py --network 192.168.68.0/24 --authorized
```

**192.168.68.0/24** was your previously confirmed local Wi-Fi subnet. Confirm it is still your authorized network before scanning. The script tries to find names for at most 4 seconds after the ARP scan, so it may display Unknown.

## Optional: manual device owner and friendly names

1. Copy `device_labels.example.json` to `device_labels.json` locally.
2. Edit the example MAC to your **own test device's MAC** and enter confirmed labels.
3. Run:

```powershell
.\.venv\Scripts\python.exe scanner\arp_scan.py --network 192.168.68.0/24 --authorized --labels device_labels.json
```

The private `device_labels.json` is ignored by Git and must never be committed. Device MAC randomization can cause a manually assigned identity to stop matching.

This phase **does not** implement the final trusted-device list, SQLite database or web dashboard. Those are separate steps after live scanner validation.
