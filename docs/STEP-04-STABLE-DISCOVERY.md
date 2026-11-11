# Step 04 — Stabilize ARP scan results

## Why did one scan show 17 devices and another show 3?

ARP identifies only devices that **reply to that specific scan**. A device not replying is not proof it disconnected. One extra-long timeout does not fix Wi-Fi isolation, power-save behavior, or intermittent ARP replies.

## Updated behavior

- The scanner now makes **three short ARP sweeps by default**.
- It combines actual replies across all sweeps and removes duplicates.
- It prints `Responded: 1/3 passes` or `3/3 passes`, helping show how consistently the device responded.
- It never fabricates missing results or labels an unresponsive device Offline.

## Run on your laptop

```powershell
git pull origin main
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe scanner\arp_scan.py --network 192.168.68.0/24 --authorized --passes 3 --timeout 3
```

**Network address above was your confirmed Wi-Fi network previously.** Check `ipconfig` and use only a network you own or are authorized to test.

`--passes 3` means three independent attempts to collect ARP replies. `--timeout 3` means each attempt waits up to three seconds for replies. A detected device may show only 1/3 if it answered only once.

## Optional independent Windows observation

```powershell
Get-NetNeighbor -AddressFamily IPv4 -InterfaceAlias "Wi-Fi" | Select-Object IPAddress,State,LinkLayerAddress
```

This displays Windows' **neighbor cache**, which may contain **Stale** devices. These entries are *not* proof that a device is connected now. Do not mix cache entries into the live scanner count.

## When to move on

Continue to Flask + SQLite after the real scanner proves that at least one known test device can be discovered. We will persist first/last-seen and retain devices in the database across scans, so a device missing one scan will not disappear from the inventory.
