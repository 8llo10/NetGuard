# NetGuard — Evidence-based device inventory (phase 2 foundation)

## What is dependable and what isn't

1. **Connected clients / all current devices**: authoritative "online clients" list needs a compatible, admin-authorized **router integration**. ARP can't guarantee all devices will reply. An imported router snapshot only proves what was reported **at capture time** and is not an automatic live integration. DHCP leases are not enough to prove a device is online.
2. **New / Unknown**: SQLite records MACs across scans. A first-seen MAC triggers a NEW_UNKNOWN_DEVICE event. Admin approval changes it to TRUSTED. A new private/randomized MAC may appear to be a new device.
3. **IP**: last **observed** IPv4, which may change.
4. **MAC**: from observed ARP reply or an explicitly connected router client entry.
5. **Device name**: verified administrator label > router-reported name > best-effort DNS/NetBIOS > Unknown. A guessed device type is not verified identity.

**Presence**: OBSERVED_LATEST_SCAN means the device replied in the latest ARP attempt, or appeared in the router snapshot provided for that scan. NOT_OBSERVED_LATEST_SCAN is not equivalent to offline. No device is deleted after a missed scan.

## New code structure

- \`scanner/arp_scan.py\`: ARP sweeps, offline vendor, hostname attempts.
- \`netguard/inventory.py\`: SQLite devices, scans, observations, first-seen alerts, admin trust list.
- \`netguard/router_snapshot.py\`: optional **recent manual JSON snapshot**, clearly labeled as imported (not live router API).
- \`netguard/cli.py\`: stable output for scanned + previously known devices.
- \`tests/test_persistent_inventory.py\`: persistence, source priority and no false offline claims.

## Run (Windows PowerShell in repo)

\`\`\`powershell
git pull origin main
.\\.venv\\Scripts\\python.exe -m unittest discover -s tests -v
.\\.venv\\Scripts\\python.exe -m netguard.cli scan --network 192.168.68.0/24 --authorized
.\\.venv\\Scripts\\python.exe -m netguard.cli devices
.\\.venv\\Scripts\\python.exe -m netguard.cli alerts
\`\`\`

Use 192.168.68.0/24 only if it is still your authorized LAN. The SQLite data stays in \`results/netguard.sqlite3\` and is gitignored.

After confirming a device identity:

\`\`\`powershell
.\\.venv\\Scripts\\python.exe -m netguard.cli approve 10:68:38:54:d5:bc --name "My Laptop" --owner "IT"
\`\`\`

This is an **example based on your known test laptop**, not an automatic owner determination.

## Optional router-import adapter

If you can **legitimately export/record** the online-client list from your own router at a recent time, create \`results/router-clients.json\` as:

\`\`\`json
{
  "captured_at_utc": "2026-11-11T01:00:00Z",
  "clients": [
    {"ip":"192.168.68.30", "mac":"02:00:00:00:00:30", "name":"Verified Phone", "connected":true}
  ]
}
\`\`\`

The timestamp above is **illustrative and stale**; replace with the **actual current UTC timestamp**, and actual confirmed details. We enforce a 10-minute freshness limit. Do not fabricate router data.

Then run \`python -m netguard.cli scan --network 192.168.68.0/24 --authorized --router-json results/router-clients.json\`.

A real automated router connector is **not implemented**: it must be built for your router make/model and a supported authenticated API. It must never scrape passwords, bypass authentication, or guess vendor endpoints.

## Privacy and security

Only scan permitted RFC1918 LANs. The default database and imported snapshots belong in local \`results/\`, never GitHub. First-seen means "previously unseen MAC" — **not proof of an attacker**. A trusted MAC is an administrative label, not cryptographic device authentication.

The Flask login and seven web screens come next; this CLI and database provide the validated data foundation.
