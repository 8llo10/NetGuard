# NetGuard — Required Graduation Project Diagrams

These five diagrams document **the implemented local Flask MVP**, not hypothetical vendor connectors. Open this Markdown file on GitHub to render the Mermaid diagrams.

## 1. Network Topology Diagram

```mermaid
flowchart TB
    R["Authorized Wi-Fi router / test hotspot"]
    L["NetGuard local PC: Python + Scapy + Flask"]
    P1["Phone / test device 1"]
    P2["Phone / test device 2"]
    P3["Laptop / IoT test device"]
    R --- L
    R --- P1
    R --- P2
    R --- P3
    B["Browser: 127.0.0.1:8765"] --> L
```

**Coverage:** Scapy discovers *responding* local broadcast-domain devices. VLANs, guest Wi-Fi isolation or privacy controls may prevent complete discovery. Physical Wi-Fi clients need a real AP, such as a compatible Windows Mobile Hotspot or a dedicated test router.

## 2. System Architecture Diagram

```mermaid
flowchart TD
    A["Web browser"] -->|"HTTP locally / HTTPS behind production proxy"| F["Flask routes + session / CSRF"]
    F --> M["Scan Manager / background monitor"]
    M --> C["Authorized Scapy ARP sweeps"]
    M --> S["Optional recent router JSON import"]
    C --> E["Device enrichment: hostname + offline vendor"]
    E --> D["SQLite inventory, first-seen alerts, scan history"]
    S --> D
    F <--> D
    F <--> P["Network/router profiles SQLite"]
    A <-->|"Rendered HTML + JSON status"| F
```

**Note:** A router brand entered in Settings is metadata only; live vendor API connectors are not implemented in this MVP.

## 3. Flowchart — Discovery and Alert Process

```mermaid
flowchart TD
    A([Start monitor / Run scan]) --> B{Authorized network profile?}
    B -- No --> X["Show configuration guidance"]
    B -- Yes --> C["Select adapter + bounded ARP sweeps"]
    C --> D["Collect IP + MAC from real responses"]
    D --> E["Try name, vendor, import optional recent router data"]
    E --> F["Normalize observations"]
    F --> G{MAC already in inventory?}
    G -- No --> H["Save as UNKNOWN + issue NEW_UNKNOWN_DEVICE alert"]
    G -- Yes --> I["Update last-seen evidence, preserve trust"]
    H --> J["Save scan and observations in SQLite"]
    I --> J
    J --> K["Update Dashboard + Devices + Alerts + History"]
    K --> L([Done])
```

**Warning:** A new MAC can be a rotating private address rather than a truly new physical device.

## 4. Use Case Diagram

```mermaid
flowchart LR
    U["Administrator"]
    subgraph "NetGuard Web Application"
      L["Log in securely"]
      S["Configure local network"]
      SC["Start / monitor scans"]
      V["View discovered IP / MAC / names"]
      R["Review UNKNOWN devices"]
      T["Approve / revoke TRUSTED"]
      A["Read first-seen alerts"]
      H["Inspect scan history"]
    end
    U --> L
    U --> S
    U --> SC
    U --> V
    U --> R
    U --> T
    U --> A
    U --> H
```

## 5. ER Diagram — Local SQLite Storage

```mermaid
erDiagram
    USERS {
      INTEGER id PK
      TEXT username UK
      TEXT password_hash
      TEXT created_at_utc
    }
    ROUTER_PROFILES {
      INTEGER id PK
      TEXT name UK
      TEXT vendor
      TEXT model
      TEXT gateway
      TEXT network
      TEXT mode
      TEXT snapshot_path
      TEXT interface
      TEXT ssid
      TEXT trust_policy
      INTEGER active
    }
    DEVICES {
      TEXT mac PK
      TEXT last_ip
      TEXT detected_name
      TEXT detected_name_source
      TEXT custom_name
      TEXT manufacturer
      TEXT estimated_type
      TEXT owner
      TEXT verified_at_utc
      TEXT verification_mode
      TEXT verified_by
      TEXT trust_status
      TEXT first_seen_utc
      TEXT last_seen_utc
      INTEGER last_seen_scan_id
      TEXT last_evidence
    }
    SCANS {
      INTEGER id PK
      TEXT scanned_at_utc
      TEXT network
      INTEGER arp_sweeps
      INTEGER arp_count
      INTEGER router_snapshot_count
      INTEGER observed_count
    }
    OBSERVATIONS {
      INTEGER id PK
      INTEGER scan_id FK
      TEXT mac FK
      TEXT ip
      TEXT evidence
      TEXT observed_at_utc
    }
    ALERTS {
      INTEGER id PK
      INTEGER scan_id FK
      TEXT mac FK
      TEXT event_type
      TEXT created_at_utc
      TEXT details
    }
    SCANS ||--o{ OBSERVATIONS : records
    DEVICES ||--o{ OBSERVATIONS : appears_in
    SCANS ||--o{ ALERTS : triggers
    DEVICES ||--o{ ALERTS : concerning
```

### Storage nuance

`USERS` is stored in `results/web_auth.sqlite3`, profiles in `results/router_profiles.sqlite3`, and devices/scans/observations/alerts in a **separate** `results/router_<id>.sqlite3` per active network profile. The conceptual ER relationships are scoped *inside the inventory database*, not SQL foreign keys across independent files. There is only a single local administrator scope in the MVP, not real enterprise multi-tenant access control.

## Evidence needed to complete the project report

Capture genuine screenshots on the authorized test LAN:
1. Login and working dashboard.
2. Network settings (redact secrets/addresses before public sharing).
3. Actual response with IP/MAC, with private addresses redacted in shared report.
4. Unknown device and first-seen alert.
5. Trusted approval reflected in device list.
6. Scan history with dates/times.
7. One phone joining/leaving the test Wi-Fi, with limits noted.

The diagrams alone are not proof that every connected device can be detected. 

## Visual delivery update

The current UI has a Seen last scan / Saved inventory switch. Treat the default view as latest scan replies, **not** a complete current-Wi-Fi association table. Local launch address is `http://127.0.0.1:8765`. Scan interval defaults to 10 seconds, while status polling refreshes the browser every second. Capture report screenshots **after** updating the installed code; historical screenshots are not proof of the latest release.

## Trust verification policy and address stability

A device is first added as UNKNOWN when a previously unseen MAC replies to ARP. The admin must verify the MAC in the device Wi-Fi settings, confirm a stable address mode **Off** (or **Fixed** if the network permits it), reconnect and compare the observed address before approving. NetGuard stores the manual verification decision and timestamp; it does not remotely enforce the OS setting. Older approvals without verification are presented as requiring review.

**Important:** even a hardware MAC can be spoofed. The system is a rogue-identifier detection and administrative inventory tool, not a hardware-identity proof, wireless authentication server or exact real-time association event engine.
