# Step 06 — Multi-router configurations (customer profiles)

## Goal
One NetGuard program, many router models and customer LANs. An administrator can **register a router profile**, select it, and run the existing ARP scanner on that profile's approved private subnet. Each router gets a separate SQLite inventory so Client A's devices cannot mix with Client B's device list.

This does not create a physical router and does **not** connect automatically to arbitrary routers.

## What works now
- Multiple named profiles saved locally in `results/router_profiles.sqlite3`
- Vendor, model, gateway, CIDR, data source mode.
- Select active router without modifying source code.
- Separate device database for each profile (`results/router_<id>.sqlite3`).
- Mode `arp`: use real Scapy ARP discovery and persist observations.
- Mode `snapshot`: additionally import an **authorized, current router online-client JSON export** from a local file. Not a live API.
- Passwords and tokens are never stored in router profiles.

## Run (Windows)

```powershell
git pull origin main
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m netguard.cli router add --name "Home" --vendor "Unknown" --model "" --gateway 192.168.68.1 --network 192.168.68.0/24
.\.venv\Scripts\python.exe -m netguard.cli router show
.\.venv\Scripts\python.exe -m netguard.cli scan --authorized
.\.venv\Scripts\python.exe -m netguard.cli devices
```

The IP and network above were previously verified for your Wi-Fi. Use only authorized LANs and update if your network changes.

## Another customer

```powershell
.\.venv\Scripts\python.exe -m netguard.cli router add --name "Client B" --vendor "MikroTik" --model "RouterOS" --gateway 10.20.30.1 --network 10.20.30.0/24
.\.venv\Scripts\python.exe -m netguard.cli router list
.\.venv\Scripts\python.exe -m netguard.cli router use "Client B"
.\.venv\Scripts\python.exe -m netguard.cli router show
```

**Example only:** Client B will not be scanned unless you are physically on its authorized LAN (or have an approved reachable scanning interface), with permission.

## Change vendor/model without code changes

```powershell
.\.venv\Scripts\python.exe -m netguard.cli router edit "Home" --vendor "TP-Link" --model "Deco"
```

To replace a router with a **different subnet or separate customer**, create a new profile instead of reusing an old inventory. Gateway changes on the same subnet are supported through `router edit --gateway`.

## How live router connectors will work

We intentionally separate router metadata from the data collection connector. Each vendor's model must expose a supported **read-only authenticated interface** to fetch currently connected clients. Some MikroTik RouterOS models/versions expose a REST API (requires enabled, secured HTTPS). TP-Link Deco client lists are documented in its app, but a universal publicly supported API must **not** be assumed. OpenWrt uses different administration interfaces depending on configuration.

Do not capture passwords or scrape login forms. A proper connector requires a specific model, validated official API, secure per-customer credentials, and source-specific tests. Until a live connector is implemented, the available source types are ARP and an explicit manual router snapshot. Neither alone guarantees that all active clients were identified.
