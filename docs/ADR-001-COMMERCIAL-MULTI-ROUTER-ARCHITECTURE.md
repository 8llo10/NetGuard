# ADR-001 — NetGuard as a commercial multi-router discovery product

**Status:** PROPOSED — research and design review, not an implementation claim  
**Date:** 2026-11-11  
**Scope:** Real-device testing without changing a household router; installable product where customers configure supported routers in the Settings screen.  
**Do not implement arbitrary router integrations before the capability and security checks below.**

## Executive conclusion

The customer's use case is technically viable **with a hardware-independent product architecture** but two concepts must be separated:
1. **A test access point or router** that physical phones can join over Wi-Fi. A purely simulated VM cannot transmit a Wi-Fi SSID without suitable physical Wi-Fi AP hardware.
2. **Production router connectors** that read the client state from individual, explicitly supported router models/versions through authenticated interfaces. IP + password alone cannot imply a universal compatible API.

**"All connected devices" is only truthful with appropriate network visibility**, such as a router plus AP/controller online-station data for every in-scope network/VLAN. ARP alone is opportunistic and not authoritative for complete client membership.

## Evaluated test environments

| Environment | Real phones join? | What it validates | Limitations |
|---|---|---|---|
| Windows Mobile Hotspot on test laptop | Yes, if Windows/adapter support it | Real Wi-Fi client association; MAC/hostnames where reported by Windows, plus optional ARP | Windows-specific; may need a shared connection; cannot promise full IP/name details from the tethering API; WinRT requires wiFiControl app capability |
| RouterOS CHR VM / OpenWrt x86 VM | Needs external AP hardware or supported pass-through Wi-Fi radio configured as AP | Router routing, DHCP, authentication, official management APIs | VM alone does not radiate Wi-Fi. Host Wi-Fi bridging may rewrite MAC addresses |
| Separate physical test AP/router | Yes | Most reliable end-to-end test with independently controlled LAN | Requires separate physical hardware |

**Initial lab**: Windows Mobile Hotspot (separate SSID), phones as real devices, keep the home router settings unchanged. First validate the host Wi-Fi adapter and the resulting hotspot interface. Never assume a fixed hotspot CIDR.

**For reproducible production connector acceptance**: a supported MikroTik RouterOS v7 appliance or CHR + physical AP, or OpenWrt device with suitable AP. Validate via official read-only connector APIs, not just ARP.

## Official capabilities and source notes

- Microsoft supports Windows Mobile Hotspot; WinRT `NetworkOperatorTetheringManager.GetTetheringClients()` can list tethering clients. `NetworkOperatorTetheringClient` exposes `MacAddress` and `HostNames`, **not a guaranteed IP property**. Calling that API from a packaged app requires appropriate `wiFiControl` manifest capability. This is a Windows-specific connector, not a generic router protocol.
- MikroTik RouterOS v7 offers an authenticated REST API over HTTPS. Wi-Fi registration tables identify currently associated wireless clients. DHCP leases and ARP neighbor records have different semantics; neither proves all connected clients. Legacy wireless and new Wi-Fi menus differ.
- OpenWrt exposes `ubus`/`iwinfo assoclist` with relevant components enabled. The backend integration needs authenticated, read-only access and version-specific testing.
- TP-Link Deco shows online clients in its app on supported models, but this **does not demonstrate a supported universal external API**. Such models must be marked Unsupported for automatic live integration until proven otherwise.
- Apple documents per-network private/random/rotating MAC addresses. A MAC address is not a permanent physical device ID; MAC change may create a new unknown inventory record.

## Required commercial system architecture

```text
                   Customer administrator
                           |
                  NetGuard Web Settings/UI
                           |
                   Local NetGuard Agent
     (Windows/Linux on premises; authorized LAN reachability)
                           |
                    Connector Manager
                           |
     +---------------------+----------------------+-------------------+
     |                     |                      |                   |
 WindowsHotspot      MikroTikRouterOS          OpenWrt         ArpDiscovery
 (WinRT; lab)         (HTTPS REST)            (ubus/rpc)     (supplement only)
     |                     |                      |                   |
    real              real router               real AP          local ARP
  joined phones       online-station list       stations          responses
     +---------------------+----------------------+-------------------+
                           |
                   Normalized observations
                           |
          Persistent DB + trust review + alerts + history
                           |
                 Tenant / site / network scoping
```

A cloud-only Flask app hosted on Render/Vercel cannot directly ARP-scan private, non-routable client LANs. Either deploy the app and agent **on premises** or pair a cloud dashboard with a **local agent** using a secure outbound connection. Do not expose routers or credentials directly to the public Internet.

## Interface boundary (proposal)

Each connector declares capabilities instead of pretending to know every device property:

- `get_capabilities() -> {connected_clients, ip, mac, hostname, association_state, timestamps, supported_versions}`
- `test_connection() -> {ok, auth_status, permissions, coverage, error_code}`
- `list_clients() -> observations[]`
- Read-only by default; do not configure Wi-Fi, alter router settings or kick clients.

A normalized observation should include `site_id`, `network_id`, `ip` (nullable), `mac` (nullable only for discovery mechanisms that truly lack it), `reported_name`, `source`, `observed_at`, `presence` (`CONNECTED_CONFIRMED`, `RECENTLY_OBSERVED`, `NOT_SEEN`, `UNKNOWN`), and evidence/capability flags. Do not confuse `TRUSTED/UNKNOWN` (administrator approval) with physical connectivity.

**Name precedence:** Admin verified label > router/AP reported name > device-reported DNS/NetBIOS > Unknown. Preserve original names and provenance; do not invent names or treat an OUI vendor as confirmed device type or owner.

## Critical audit of current repo (verified 2026-11-11)

| Component | Implemented | Limitation / change |
|---|---|---|
| `scanner/arp_scan.py` | Real authorized local ARP, three sweeps, IP/MAC; limited hostnames and vendor | Correct as **supplemental evidence**, not a reliable complete connected-client list. A longer timeout doesn't address isolation or host power save |
| `netguard/inventory.py` | SQLite persistent device records, trust state, first-seen alerts and scan observations | Preserves last-seen properly, but keying physical identity solely by MAC can create duplicate physical devices when the MAC rotates; initial enrollment alerts for every first-seen client |
| `netguard/router_snapshot.py` | Explicitly imported recent JSON | Manual import only; not a live API or production monitor |
| `netguard/profiles.py` | Named vendor/model/gateway/CIDR profiles, separate SQLite inventories | Stores metadata; no authenticated model-specific router connection, no credentials or capability negotiation. Profiles are **not live router connectors** |
| `netguard/cli.py` | CLI scan, list, approve, alerts, profile add/use/edit | No always-on background polling; no Flask login, web Settings screen, tenant authorization or customer installation packaging |
| Whole network scope | Single authorized IPv4 network <= /24 | Does not cover routed sites, multiple VLANs, guest Wi-Fi, other APs or IPv6; enterprise coverage needs site/network inventory and per-network/connector collection |

**Do not overwrite or discard working code.** Refactor scanner into an ARP adapter; preserve persistence and test coverage; evolve profiles into tenant/site/network + router connector configurations. A SQLite file per router is acceptable for a solo prototype, but not equivalent to secured multi-tenant service isolation.

## Commercial/product acceptance criteria (non-negotiable)

1. **Lab real-device proof:** create independent Wi-Fi SSID with Windows hotspot or dedicated AP; connect at least three phones, verify each against its actual Wi-Fi MAC, note private-address behavior, timestamp and source. Do not infer success from simulated data.
2. **True live-source proof:** integrate at least one real supported vendor API (RouterOS v7 or OpenWrt), not only manually typed router metadata. Verify IP/MAC/name and which status fields the API actually supplies, and compare with the vendor UI.
3. **Capability labeling:** if the source cannot provide a current full client list, UI must display `Partial coverage`; a last-seen ARP device must not be marked `Online` with certainty.
4. **First-enrollment workflow:** import baseline as `Pending review`; after admin approves known endpoints, a genuinely new MAC triggers an alert. Distinguish a new MAC from a verified new physical device.
5. **Tenant separation:** Client A and B credentials, devices, alert history, reports, and configuration cannot cross boundaries. Test switching and authorization.
6. **Security:** use TLS, least-privilege credentials, per-site encrypted secrets, role-based login, audit trail, bounded polling/rate limits, explicit network authorization, and clear failure states.
7. **24-hour continuity:** monitoring agent keeps collecting while the browser is closed, retrying after brief disconnections, and records last successful sync.
8. **Legal/license review:** Scapy is GPL-2.0-only; examine distribution/copyleft requirements for a closed-source commercial product. Npcap free license allows limited installation but does **not** give bundling/redistribution rights; OEM redistribution license may be needed. Review Saudi PDPL handling when IP/MAC and owner fields can identify individuals.

## Phased build plan (research-first, no fake completeness)

**A — Prove hardware hotspot lab:** Windows Settings > Network & internet > Mobile hotspot; connect three phones; inspect actual client sources. When Windows WinRT client enumeration is not accessible to a plain Python process, use a small packaged Windows helper with the required app capability, or note support limits rather than claiming fake API access.

**B — Extract reusable connectors:** introduce `Connector` interface with explicit capability flags and source timestamps; wrap existing ARP discovery. Build a `WindowsHotspotConnector` only with verified host support; test on real phone MAC addresses.

**C — Build one production connector:** secure read-only RouterOS v7 API or OpenWrt `ubus`; demonstrate actual client list. Others unsupported until tested by exact device model/firmware.

**D — Correct device model and monitoring:** site-scoped identity, separate trust/presence fields, first-enrollment baseline, alert dedupe, polling service, durable error reporting and scan history.

**E — Flask web app and customer setup:** Login, Dashboard, Connected Devices, Unknown Devices, Trusted Devices, Alerts, Scan History; a Router/Network Settings section may be embedded in Settings or equivalent UI as authorized by the customer requirements. Validate connectivity and show capabilities before enabling monitoring.

**F — Commercial hardening:** installation/updates, support matrix, audits, logs, backup, tests for lost connectivity, privacy and open-source license compliance.

## Official evidence references

- Microsoft Windows Mobile Hotspot: https://support.microsoft.com/en-us/windows/experience/connectivity-networking/use-your-windows-device-as-a-mobile-hotspot
- Microsoft tethering clients: https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringmanager.gettetheringclients
- Microsoft client fields: https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringclient
- Microsoft app capability: https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringmanager.createfromconnectionprofile
- Oracle VirtualBox wireless bridging limitations: https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/networkingdetails.html
- MikroTik RouterOS REST: https://manual.mikrotik.com/docs/developer-guides/rest-api/
- MikroTik Wi-Fi registration table: https://manual.mikrotik.com/docs/wireless/wifi/
- OpenWrt iwinfo ubus: https://openwrt.org/docs/guide-developer/ubus/iwinfo
- TP-Link Deco online clients: https://www.tp-link.com/uk/support/faq/3036/
- Apple MAC private address: https://support.apple.com/en-sg/102509
- IANA private RFC1918 addresses: https://www.iana.org/help/private-addresses
- Scapy GPLv2: https://pypi.org/project/scapy/
- Npcap OEM redistribution terms: https://npcap.com/oem/redist
- Saudi PDPL controller/processor guide: https://dgp.sdaia.gov.sa/wps/portal/pdp/knowledgecenter

**Decision:** retain existing functional discovery and SQLite proof of concept, but **do not market it as router-independent real-time full coverage**. First prove Windows hotspot real phones and one official production router API, then build settings/UI against the common connector contract.
